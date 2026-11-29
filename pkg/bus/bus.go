// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

// Package bus wraps NATS JetStream with the ecosystem's standard semantics:
// protobuf event envelopes, trace propagation, idempotent publish, durable
// at-least-once consumption and consistent logging/metrics.
package bus

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/nats-io/nats.go"
	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	busv1 "github.com/dotcore/dot-core/gen/dot/bus/v1"
)

// ErrDisabled is returned by Connect when no NATS URL is configured.
var ErrDisabled = errors.New("bus: disabled (DOT_NATS_URL is empty)")

// StreamSpec describes a JetStream stream owned by one domain.
type StreamSpec struct {
	Name     string
	Subjects []string
	MaxAge   time.Duration
}

// Bus is a process-wide NATS connection with JetStream enabled.
type Bus struct {
	nc      *nats.Conn
	js      nats.JetStreamContext
	service string
	logger  *slog.Logger
	tracer  trace.Tracer
}

// Connect dials NATS and verifies JetStream is available. An empty url returns
// ErrDisabled so callers can degrade gracefully.
func Connect(url, serviceName string, logger *slog.Logger) (*Bus, error) {
	if url == "" {
		return nil, ErrDisabled
	}
	if logger == nil {
		logger = slog.Default()
	}
	nc, err := nats.Connect(url,
		nats.Name(serviceName),
		nats.Timeout(5*time.Second),
		nats.MaxReconnects(-1),
		nats.ReconnectWait(2*time.Second),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			logger.Warn("nats disconnected", "error", err)
		}),
		nats.ReconnectHandler(func(c *nats.Conn) {
			logger.Info("nats reconnected", "url", c.ConnectedUrl())
		}),
	)
	if err != nil {
		return nil, fmt.Errorf("bus: connect: %w", err)
	}

	js, err := nc.JetStream(nats.PublishAsyncMaxPending(256))
	if err != nil {
		nc.Close()
		return nil, fmt.Errorf("bus: jetstream context: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := js.AccountInfo(nats.Context(ctx)); err != nil {
		nc.Close()
		return nil, fmt.Errorf("bus: jetstream unavailable: %w", err)
	}

	return &Bus{
		nc:      nc,
		js:      js,
		service: serviceName,
		logger:  logger,
		tracer:  otel.Tracer("dot.bus"),
	}, nil
}

// EnsureStream creates the stream when missing. Idempotent by name.
func (b *Bus) EnsureStream(ctx context.Context, spec StreamSpec) error {
	if spec.Name == "" || len(spec.Subjects) == 0 {
		return errors.New("bus: stream name and subjects are required")
	}
	if _, err := b.js.StreamInfo(spec.Name, nats.Context(ctx)); err == nil {
		return nil
	}
	maxAge := spec.MaxAge
	if maxAge <= 0 {
		maxAge = 7 * 24 * time.Hour
	}
	_, err := b.js.AddStream(&nats.StreamConfig{
		Name:      spec.Name,
		Subjects:  spec.Subjects,
		Retention: nats.LimitsPolicy,
		MaxAge:    maxAge,
		Storage:   nats.FileStorage,
		Discard:   nats.DiscardOld,
		// Duplicate window: identical Msg-Id within the window is dropped.
		Duplicates: 2 * time.Minute,
	}, nats.Context(ctx))
	if err != nil {
		return fmt.Errorf("bus: ensure stream %q: %w", spec.Name, err)
	}
	return nil
}

// Publish wraps payload in an EventEnvelope and publishes it with an
// idempotency id. The active trace context travels in envelope headers.
func (b *Bus) Publish(ctx context.Context, subject, eventType string, payload proto.Message, headers map[string]string) error {
	data, err := proto.Marshal(payload)
	if err != nil {
		return fmt.Errorf("bus: marshal payload: %w", err)
	}
	env := &busv1.EventEnvelope{
		Id:         newID(),
		Type:       eventType,
		Producer:   b.service,
		OccurredAt: timestamppb.Now(),
		Headers:    map[string]string{},
		Payload:    data,
	}
	for k, v := range headers {
		env.Headers[k] = v
	}
	carrier := propagation.MapCarrier(env.Headers)
	otel.GetTextMapPropagator().Inject(ctx, carrier)

	raw, err := proto.Marshal(env)
	if err != nil {
		return fmt.Errorf("bus: marshal envelope: %w", err)
	}

	start := time.Now()
	_, err = b.js.Publish(subject, raw, nats.MsgId(env.Id), nats.Context(ctx))
	if err != nil {
		publishedTotal.WithLabelValues(subject, eventType, "error").Inc()
		return fmt.Errorf("bus: publish %q: %w", subject, err)
	}
	publishedTotal.WithLabelValues(subject, eventType, "ok").Inc()
	b.logger.DebugContext(ctx, "event published",
		"subject", subject, "type", eventType, "event_id", env.Id,
		"duration_ms", time.Since(start).Milliseconds(),
	)
	return nil
}

// Handler consumes a decoded envelope. Returning an error triggers Nak so the
// message is redelivered according to the consumer's policy.
type Handler func(context.Context, *busv1.EventEnvelope) error

// Subscription is a durable consumer handle.
type Subscription struct {
	sub *nats.Subscription
}

// Subscribe registers a durable consumer on subject. Every service name gets
// its own durable, so scaling replicas of one service share a consumer group
// while different services each see every event.
func (b *Bus) Subscribe(stream, subject, durable string, handler Handler) (*Subscription, error) {
	if durable == "" {
		return nil, errors.New("bus: durable consumer name is required")
	}
	sub, err := b.js.Subscribe(subject, func(msg *nats.Msg) {
		b.consume(subject, handler, msg)
	},
		nats.BindStream(stream),
		nats.Durable(durable),
		nats.ManualAck(),
		nats.AckExplicit(),
		// Replay retained events on first subscription so a service that was
		// down does not miss identity changes. Handlers must be idempotent.
		nats.DeliverAll(),
		nats.MaxDeliver(20),
		nats.AckWait(30*time.Second),
	)
	if err != nil {
		return nil, fmt.Errorf("bus: subscribe %q: %w", subject, err)
	}
	return &Subscription{sub: sub}, nil
}

func (b *Bus) consume(subject string, handler Handler, msg *nats.Msg) {
	env := &busv1.EventEnvelope{}
	if err := proto.Unmarshal(msg.Data, env); err != nil {
		consumedTotal.WithLabelValues(subject, "unknown", "poison").Inc()
		b.logger.Error("bus: poison event", "subject", subject, "error", err)
		_ = msg.Term()
		return
	}

	ctx := otel.GetTextMapPropagator().Extract(context.Background(), propagation.MapCarrier(env.Headers))
	ctx, span := b.tracer.Start(ctx, "bus.consume "+env.Type, trace.WithAttributes(
		attribute.String("messaging.system", "nats"),
		attribute.String("messaging.destination.name", subject),
		attribute.String("event.type", env.Type),
		attribute.String("event.id", env.Id),
	))
	defer span.End()

	if err := handler(ctx, env); err != nil {
		consumedTotal.WithLabelValues(subject, env.Type, "error").Inc()
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		b.logger.WarnContext(ctx, "event handling failed", "subject", subject, "type", env.Type, "error", err)
		_ = msg.Nak()
		return
	}
	consumedTotal.WithLabelValues(subject, env.Type, "ok").Inc()
	_ = msg.Ack()
}

// HealthCheck reports connection state for readiness probes.
func (b *Bus) HealthCheck(context.Context) error {
	if !b.nc.IsConnected() {
		return errors.New("bus: not connected")
	}
	return nil
}

// Close drains the connection, allowing in-flight handlers to finish.
func (b *Bus) Close() error {
	if b.nc == nil {
		return nil
	}
	return b.nc.Drain()
}

// Unsubscribe stops a consumer without dropping the durable state.
func (s *Subscription) Unsubscribe() error {
	if s == nil || s.sub == nil {
		return nil
	}
	return s.sub.Unsubscribe()
}

// Decode unmarshals an envelope payload into a typed message.
func Decode[T proto.Message](env *busv1.EventEnvelope, out T) error {
	if err := proto.Unmarshal(env.Payload, out); err != nil {
		return fmt.Errorf("bus: decode payload: %w", err)
	}
	return nil
}

var (
	registerMetricsOnce = sync.Once{}
	publishedTotal      = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "dot", Subsystem: "bus", Name: "published_total",
			Help: "Events published by subject, type and result.",
		},
		[]string{"subject", "type", "result"},
	)
	consumedTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "dot", Subsystem: "bus", Name: "consumed_total",
			Help: "Events consumed by subject, type and result.",
		},
		[]string{"subject", "type", "result"},
	)
)

func init() {
	registerMetricsOnce.Do(func() {
		prometheus.MustRegister(publishedTotal, consumedTotal)
	})
}

// newID returns a random unique event id.
func newID() string {
	return uuid.NewString()
}

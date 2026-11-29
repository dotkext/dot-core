// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

// Package telemetry wires structured logging, distributed tracing and metrics
// for every dot service with a single Setup call.
package telemetry

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/prometheus/client_golang/prometheus/promhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

// Options configures telemetry for one service instance.
type Options struct {
	ServiceName    string
	ServiceVersion string
	Env            string
	LogLevel       string
	// OTLPEndpoint is a host:port for the OTLP gRPC collector. Empty disables
	// trace export while keeping tracing APIs active (useful in tests).
	OTLPEndpoint string
	// OTLPInsecure disables TLS for the exporter (local collectors).
	OTLPInsecure bool
}

// Setup installs the global logger, tracer provider and propagator, and returns
// a shutdown function that flushes pending spans.
func Setup(ctx context.Context, opts Options) (func(context.Context) error, error) {
	level, err := parseLevel(opts.LogLevel)
	if err != nil {
		return nil, err
	}

	handlerOpts := &slog.HandlerOptions{Level: level}
	var base slog.Handler
	if isDev(opts.Env) {
		base = slog.NewTextHandler(os.Stdout, handlerOpts)
	} else {
		base = slog.NewJSONHandler(os.Stdout, handlerOpts)
	}
	logger := slog.New(&ctxHandler{inner: base}).
		With(slog.String("service", opts.ServiceName), slog.String("version", opts.ServiceVersion))
	slog.SetDefault(logger)

	res, err := resource.New(ctx,
		resource.WithAttributes(
			attribute.String("service.name", opts.ServiceName),
			attribute.String("service.version", opts.ServiceVersion),
			attribute.String("deployment.environment.name", opts.Env),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("telemetry: resource: %w", err)
	}

	// Always install a provider so spans are created consistently in-process;
	// without an exporter they are cheap no-ops at the edge.
	optsList := []sdktrace.TracerProviderOption{
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.AlwaysSample())),
	}
	if opts.OTLPEndpoint != "" {
		exporterOpts := []otlptracegrpc.Option{
			otlptracegrpc.WithEndpoint(opts.OTLPEndpoint),
		}
		if opts.OTLPInsecure {
			exporterOpts = append(exporterOpts, otlptracegrpc.WithInsecure())
		}
		exp, expErr := otlptracegrpc.New(ctx, exporterOpts...)
		if expErr != nil {
			return nil, fmt.Errorf("telemetry: otlp exporter: %w", expErr)
		}
		optsList = append(optsList, sdktrace.WithBatcher(exp))
	}
	tp := sdktrace.NewTracerProvider(optsList...)
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{}, propagation.Baggage{},
	))

	shutdown := func(ctx context.Context) error {
		return tp.Shutdown(ctx)
	}
	return shutdown, nil
}

// Logger returns the process logger. Prefer logging with a context so trace
// identifiers are attached automatically: telemetry.Logger().InfoContext(ctx, ...).
func Logger() *slog.Logger { return slog.Default() }

// MetricsHandler serves Prometheus metrics.
func MetricsHandler() http.Handler { return promhttp.Handler() }

// Tracer returns the tracer for a package-scoped name.
func Tracer(name string) trace.Tracer { return otel.Tracer(name) }

func parseLevel(level string) (slog.Level, error) {
	switch strings.ToLower(level) {
	case "debug":
		return slog.LevelDebug, nil
	case "", "info":
		return slog.LevelInfo, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("telemetry: unknown log level %q", level)
	}
}

func isDev(env string) bool {
	switch strings.ToLower(env) {
	case "dev", "local", "test":
		return true
	}
	return false
}

// ctxHandler attaches the active trace and span identifiers to every record.
type ctxHandler struct{ inner slog.Handler }

func (h *ctxHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *ctxHandler) Handle(ctx context.Context, r slog.Record) error {
	if sc := trace.SpanContextFromContext(ctx); sc.IsValid() {
		r.AddAttrs(
			slog.String("trace_id", sc.TraceID().String()),
			slog.String("span_id", sc.SpanID().String()),
		)
	}
	return h.inner.Handle(ctx, r)
}

func (h *ctxHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &ctxHandler{inner: h.inner.WithAttrs(attrs)}
}

func (h *ctxHandler) WithGroup(name string) slog.Handler {
	return &ctxHandler{inner: h.inner.WithGroup(name)}
}

// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

// Package grpcx builds gRPC servers and clients with the ecosystem's standard
// interceptor chain: recover, metrics, logging, error translation, tracing and
// authentication. Services get consistent behavior without assembling any of it.
package grpcx

import (
	"context"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/dotcore/dot-core/pkg/auth"
	"github.com/dotcore/dot-core/pkg/errors"
)

// ServerOptions configures a standard dot gRPC server.
type ServerOptions struct {
	ServiceName string
	Logger      *slog.Logger
	Verifier    *auth.Verifier
	Denylist    *auth.Denylist
	// PublicMethods skip authentication (login, register, health, ...).
	PublicMethods map[string]bool
	// ExtraUnary and ExtraStream append platform interceptors after the
	// defaults (rate limiting, auditing, ...).
	ExtraUnary  []grpc.UnaryServerInterceptor
	ExtraStream []grpc.StreamServerInterceptor
}

// NewServer assembles a gRPC server with the standard interceptor chain.
func NewServer(opts ServerOptions) *grpc.Server {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	unary := []grpc.UnaryServerInterceptor{
		recoveryUnary(logger),
		metricsUnary(opts.ServiceName),
		loggingUnary(logger),
		errorUnary(),
		auth.NewUnaryServerInterceptor(auth.InterceptorOptions{
			Verifier:      opts.Verifier,
			Denylist:      opts.Denylist,
			PublicMethods: opts.PublicMethods,
		}),
	}
	unary = append(unary, opts.ExtraUnary...)

	stream := []grpc.StreamServerInterceptor{
		recoveryStream(logger),
		metricsStream(opts.ServiceName),
		loggingStream(logger),
		errorStreamInterceptor(),
		auth.NewStreamServerInterceptor(auth.InterceptorOptions{
			Verifier:      opts.Verifier,
			Denylist:      opts.Denylist,
			PublicMethods: opts.PublicMethods,
		}),
	}
	stream = append(stream, opts.ExtraStream...)

	return grpc.NewServer(
		grpc.ChainUnaryInterceptor(unary...),
		grpc.ChainStreamInterceptor(stream...),
		grpc.StatsHandler(otelgrpc.NewServerHandler()),
	)
}

// ---- unary interceptors -----------------------------------------------------

func recoveryUnary(logger *slog.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (resp any, err error) {
		defer func() {
			if rec := recover(); rec != nil {
				logger.ErrorContext(ctx, "panic recovered",
					"method", info.FullMethod,
					"panic", rec,
					"stack", string(debug.Stack()),
				)
				err = status.Error(codes.Internal, "internal error")
			}
		}()
		return handler(ctx, req)
	}
}

func recoveryStream(logger *slog.Logger) grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) (err error) {
		defer func() {
			if rec := recover(); rec != nil {
				logger.ErrorContext(stream.Context(), "panic recovered in stream",
					"method", info.FullMethod,
					"panic", rec,
					"stack", string(debug.Stack()),
				)
				err = status.Error(codes.Internal, "internal error")
			}
		}()
		return handler(srv, stream)
	}
}

func errorUnary() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		resp, err := handler(ctx, req)
		return resp, errors.ToGRPC(err)
	}
}

func errorStreamInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		return errors.ToGRPC(handler(srv, stream))
	}
}

func loggingUnary(logger *slog.Logger) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		start := time.Now()
		resp, err := handler(ctx, req)
		logCall(ctx, logger, info.FullMethod, time.Since(start), err)
		return resp, err
	}
}

func loggingStream(logger *slog.Logger) grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		start := time.Now()
		err := handler(srv, stream)
		logCall(stream.Context(), logger, info.FullMethod, time.Since(start), err)
		return err
	}
}

func logCall(ctx context.Context, logger *slog.Logger, method string, duration time.Duration, err error) {
	code := status.Code(err).String()
	if err != nil {
		logger.WarnContext(ctx, "rpc failed",
			"method", method, "duration_ms", duration.Milliseconds(), "code", code,
		)
		return
	}
	logger.DebugContext(ctx, "rpc handled",
		"method", method, "duration_ms", duration.Milliseconds(), "code", code,
	)
}

// ---- metrics ----------------------------------------------------------------

var (
	registerMetricsOnce = sync.Once{}
	requestsTotal       = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: "dot",
			Subsystem: "grpc_server",
			Name:      "requests_total",
			Help:      "Total gRPC requests by service, method and code.",
		},
		[]string{"service", "method", "code"},
	)
	requestDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: "dot",
			Subsystem: "grpc_server",
			Name:      "duration_seconds",
			Help:      "gRPC request latency in seconds.",
			Buckets:   prometheus.DefBuckets,
		},
		[]string{"service", "method"},
	)
)

func registerMetrics() {
	registerMetricsOnce.Do(func() {
		prometheus.MustRegister(requestsTotal, requestDuration)
	})
}

func metricsUnary(service string) grpc.UnaryServerInterceptor {
	registerMetrics()
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		start := time.Now()
		resp, err := handler(ctx, req)
		code := status.Code(err).String()
		requestsTotal.WithLabelValues(service, info.FullMethod, code).Inc()
		requestDuration.WithLabelValues(service, info.FullMethod).Observe(time.Since(start).Seconds())
		return resp, err
	}
}

func metricsStream(service string) grpc.StreamServerInterceptor {
	registerMetrics()
	return func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		start := time.Now()
		err := handler(srv, stream)
		code := status.Code(err).String()
		requestsTotal.WithLabelValues(service, info.FullMethod, code).Inc()
		requestDuration.WithLabelValues(service, info.FullMethod).Observe(time.Since(start).Seconds())
		return err
	}
}

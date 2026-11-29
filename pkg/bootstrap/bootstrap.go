// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

// Package bootstrap owns the lifecycle shared by every dot service: telemetry,
// database, event bus, gRPC/HTTP servers, health probes and graceful shutdown.
//
// A service's main function wires dependencies and calls Run. Everything else is
// identical across services, which is what keeps new services cheap to add.
package bootstrap

import (
	"context"
	stderrors "errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"google.golang.org/grpc"
	grpchealth "google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/reflection"

	"github.com/dotcore/dot-core/pkg/auth"
	"github.com/dotcore/dot-core/pkg/bus"
	"github.com/dotcore/dot-core/pkg/config"
	"github.com/dotcore/dot-core/pkg/database"
	"github.com/dotcore/dot-core/pkg/grpcx"
	"github.com/dotcore/dot-core/pkg/health"
	"github.com/dotcore/dot-core/pkg/telemetry"
)

// Service is a runnable dot service.
type Service struct {
	name    string
	version string
	base    config.Base

	db            *database.DB
	eventBus      *bus.Bus
	verifier      *auth.Verifier
	denylist      *auth.Denylist
	publicMethods map[string]bool
	grpcRegister  func(*grpc.Server)
	httpHandler   http.Handler
	health        *health.Registry
}

// New creates a service descriptor. Name and version identify the process in
// telemetry, service tokens and metrics.
func New(name, version string, base config.Base) *Service {
	if base.ServiceName == "" {
		base.ServiceName = name
	}
	return &Service{
		name:          name,
		version:       version,
		base:          base,
		publicMethods: make(map[string]bool),
		health:        health.New(),
	}
}

// WithDatabase attaches an open database and its readiness probe.
func (s *Service) WithDatabase(db *database.DB) *Service {
	s.db = db
	return s
}

// WithBus attaches the event bus. When nil, the service runs without events.
func (s *Service) WithBus(b *bus.Bus) *Service {
	s.eventBus = b
	return s
}

// WithAuth enables token verification. Methods are public only when listed:
// they establish identity themselves (login) or are infrastructure (health).
func (s *Service) WithAuth(verifier *auth.Verifier, denylist *auth.Denylist, publicMethods ...string) *Service {
	s.verifier = verifier
	s.denylist = denylist
	for _, method := range publicMethods {
		s.publicMethods[method] = true
	}
	return s
}

// WithGRPC registers service RPCs on the standard server.
func (s *Service) WithGRPC(register func(*grpc.Server)) *Service {
	s.grpcRegister = register
	return s
}

// WithHTTP mounts service-specific HTTP handlers under /.
func (s *Service) WithHTTP(handler http.Handler) *Service {
	s.httpHandler = handler
	return s
}

// Health exposes the probe registry for extra checks.
func (s *Service) Health() *health.Registry { return s.health }

// Run starts the service and blocks until cancellation or a fatal server error.
// It owns graceful shutdown: readiness is withdrawn, in-flight RPCs drain, the
// bus flushes and the database closes.
func (s *Service) Run(ctx context.Context) error {
	if s.name == "" {
		return fmt.Errorf("bootstrap: service name is required")
	}

	shutdownTelemetry, err := telemetry.Setup(ctx, telemetry.Options{
		ServiceName:    s.name,
		ServiceVersion: s.version,
		Env:            s.base.Env,
		LogLevel:       s.base.LogLevel,
		OTLPEndpoint:   s.base.OTLPEndpoint,
		OTLPInsecure:   s.base.IsDev(),
	})
	if err != nil {
		return err
	}
	logger := telemetry.Logger()
	logger.Info("starting service",
		"grpc_addr", s.base.GRPCAddr,
		"http_addr", s.base.HTTPAddr,
		"env", s.base.Env,
		"db_engine", engine(s.db),
	)

	if s.db != nil {
		s.health.Add("database", s.db.HealthCheck)
	}
	if s.eventBus != nil {
		s.health.Add("bus", s.eventBus.HealthCheck)
		s.wireDenylist(ctx, logger)
	}

	// ---- gRPC ----
	public := make(map[string]bool, len(s.publicMethods)+4)
	for method := range s.publicMethods {
		public[method] = true
	}
	public["/grpc.health.v1.Health/Check"] = true
	public["/grpc.health.v1.Health/Watch"] = true
	public["/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"] = true
	public["/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo"] = true

	grpcServer := grpcx.NewServer(grpcx.ServerOptions{
		ServiceName:   s.name,
		Logger:        logger,
		Verifier:      s.verifier,
		Denylist:      s.denylist,
		PublicMethods: public,
	})

	healthSrv := grpchealth.NewServer()
	healthpb.RegisterHealthServer(grpcServer, healthSrv)
	healthSrv.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	if s.base.IsDev() {
		reflection.Register(grpcServer)
	}
	if s.grpcRegister != nil {
		s.grpcRegister(grpcServer)
	}

	// ---- HTTP ----
	mux := http.NewServeMux()
	mux.Handle("/livez", s.health.LiveHandler())
	mux.Handle("/readyz", s.health.ReadyHandler())
	mux.Handle("/metrics", telemetry.MetricsHandler())
	if s.httpHandler != nil {
		mux.Handle("/", s.httpHandler)
	}
	httpSrv := &http.Server{
		Addr:              s.base.HTTPAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	grpcListener, err := net.Listen("tcp", s.base.GRPCAddr)
	if err != nil {
		return fmt.Errorf("bootstrap: listen grpc %s: %w", s.base.GRPCAddr, err)
	}
	httpListener, err := net.Listen("tcp", s.base.HTTPAddr)
	if err != nil {
		_ = grpcListener.Close()
		return fmt.Errorf("bootstrap: listen http %s: %w", s.base.HTTPAddr, err)
	}

	errCh := make(chan error, 2)
	go func() {
		if serveErr := grpcServer.Serve(grpcListener); serveErr != nil && !stderrors.Is(serveErr, grpc.ErrServerStopped) {
			errCh <- fmt.Errorf("bootstrap: grpc serve: %w", serveErr)
		}
	}()
	go func() {
		if serveErr := httpSrv.Serve(httpListener); serveErr != nil && !stderrors.Is(serveErr, http.ErrServerClosed) {
			errCh <- fmt.Errorf("bootstrap: http serve: %w", serveErr)
		}
	}()
	logger.Info("service ready")

	runCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	var runErr error
	select {
	case <-runCtx.Done():
		logger.Info("shutdown requested")
	case runErr = <-errCh:
		logger.Error("server error", "error", runErr)
	}

	// ---- graceful shutdown ----
	s.health.SetReady(false)
	healthSrv.SetServingStatus("", healthpb.HealthCheckResponse_NOT_SERVING)

	shutdownCtx, cancel := context.WithTimeout(context.Background(), s.base.ShutdownTimeout)
	defer cancel()

	grpcDone := make(chan struct{})
	go func() {
		grpcServer.GracefulStop()
		close(grpcDone)
	}()
	select {
	case <-grpcDone:
	case <-shutdownCtx.Done():
		logger.Warn("grpc graceful stop timed out; forcing")
		grpcServer.Stop()
	}

	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		logger.Warn("http shutdown", "error", err)
	}
	if s.eventBus != nil {
		if err := s.eventBus.Close(); err != nil {
			logger.Warn("bus close", "error", err)
		}
	}
	if s.db != nil {
		if err := s.db.Close(); err != nil {
			logger.Warn("database close", "error", err)
		}
	}
	if err := shutdownTelemetry(context.Background()); err != nil {
		logger.Warn("telemetry shutdown", "error", err)
	}
	logger.Info("service stopped")
	return runErr
}

// wireDenylist connects the local denylist to the master's revocation stream so
// revocations reach every replica without per-request introspection.
func (s *Service) wireDenylist(ctx context.Context, logger *slog.Logger) {
	if s.denylist == nil {
		return
	}
	if err := s.eventBus.EnsureStream(ctx, bus.StreamSpec{
		Name:     auth.StreamAuth,
		Subjects: []string{"dot.auth.>"},
		MaxAge:   72 * time.Hour,
	}); err != nil {
		logger.Warn("revocation stream unavailable; denylist will not receive events", "error", err)
		return
	}
	if _, err := s.eventBus.Subscribe(
		auth.StreamAuth,
		auth.SubjectRevocations,
		"revocations-"+s.name,
		auth.DenylistHandler(s.denylist),
	); err != nil {
		logger.Warn("revocation subscription failed", "error", err)
	}
}

func engine(db *database.DB) string {
	if db == nil {
		return "none"
	}
	return "postgres"
}

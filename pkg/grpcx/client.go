// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package grpcx

import (
	"context"

	"go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/dotcore/dot-core/pkg/auth"
	"github.com/dotcore/dot-core/pkg/errors"
)

// ClientOptions configures a standard dot gRPC client.
type ClientOptions struct {
	// Creds enables TLS. When nil, the client dials insecurely. Production
	// clusters should terminate mTLS at the mesh or supply credentials here.
	Creds credentials.TransportCredentials
	// TokenSource attaches identity to outbound calls. Defaults to forwarding
	// the caller's token (identity propagation).
	TokenSource auth.TokenSource
	// DialOptions are appended for service-specific tuning.
	DialOptions []grpc.DialOption
}

// Dial opens a connection with tracing, identity propagation, round-robin load
// balancing and transparent domain-error reconstruction.
//
// Use a DNS scheme for Kubernetes service discovery:
//
//	grpcx.Dial(ctx, "dns:///dot-auth:50051", grpcx.ClientOptions{})
func Dial(ctx context.Context, target string, opts ClientOptions) (*grpc.ClientConn, error) {
	if opts.TokenSource == nil {
		opts.TokenSource = auth.ForwardTokenSource()
	}

	creds := opts.Creds
	if creds == nil {
		creds = insecure.NewCredentials()
	}

	dialOpts := []grpc.DialOption{
		grpc.WithTransportCredentials(creds),
		grpc.WithStatsHandler(otelgrpc.NewClientHandler()),
		grpc.WithChainUnaryInterceptor(
			auth.UnaryClientInterceptor(opts.TokenSource),
			errorUnaryClient(),
		),
		grpc.WithChainStreamInterceptor(
			auth.StreamClientInterceptor(opts.TokenSource),
			errorStreamClient(),
		),
		// Round-robin across resolved addresses; pairs with headless services
		// or the dns:/// scheme.
		grpc.WithDefaultServiceConfig(`{"loadBalancingConfig":[{"round_robin":{}}]}`),
	}
	dialOpts = append(dialOpts, opts.DialOptions...)

	_ = ctx // reserved for future blocking dial / credentials acquisition
	return grpc.NewClient(target, dialOpts...)
}

// errorUnaryClient converts gRPC statuses back into domain errors so callers
// receive the same error types they would get from in-process calls.
func errorUnaryClient() grpc.UnaryClientInterceptor {
	return func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		return errors.FromGRPC(invoker(ctx, method, req, reply, cc, opts...))
	}
}

func errorStreamClient() grpc.StreamClientInterceptor {
	return func(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
		stream, err := streamer(ctx, desc, cc, method, opts...)
		if err != nil {
			return nil, errors.FromGRPC(err)
		}
		return &errorClientStream{ClientStream: stream}, nil
	}
}

type errorClientStream struct{ grpc.ClientStream }

func (s *errorClientStream) RecvMsg(m any) error {
	return errors.FromGRPC(s.ClientStream.RecvMsg(m))
}

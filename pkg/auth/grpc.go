// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package auth

import (
	"context"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/dotcore/dot-core/pkg/errors"
)

// InterceptorOptions configures authentication for a gRPC server.
type InterceptorOptions struct {
	Verifier *Verifier
	Denylist *Denylist
	// PublicMethods lists fully-qualified methods (e.g.
	// "/dot.auth.v1.AuthService/Login") that skip token verification because
	// they establish identity themselves.
	PublicMethods map[string]bool
}

// NewUnaryServerInterceptor authenticates every non-public unary call and puts
// verified claims into the handler context.
func NewUnaryServerInterceptor(opts InterceptorOptions) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if opts.Verifier == nil || opts.PublicMethods[info.FullMethod] {
			return handler(ctx, req)
		}
		claims, err := authenticate(ctx, opts)
		if err != nil {
			return nil, err
		}
		return handler(WithClaims(ctx, claims), req)
	}
}

// NewStreamServerInterceptor is the streaming counterpart.
func NewStreamServerInterceptor(opts InterceptorOptions) grpc.StreamServerInterceptor {
	return func(srv any, stream grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if opts.Verifier == nil || opts.PublicMethods[info.FullMethod] {
			return handler(srv, stream)
		}
		claims, err := authenticate(stream.Context(), opts)
		if err != nil {
			return err
		}
		return handler(srv, &authenticatedStream{ServerStream: stream, ctx: WithClaims(stream.Context(), claims)})
	}
}

func authenticate(ctx context.Context, opts InterceptorOptions) (*Claims, error) {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return nil, ErrMissingToken
	}
	values := md.Get("authorization")
	if len(values) == 0 {
		return nil, ErrMissingToken
	}
	token, ok := BearerToken(values[0])
	if !ok {
		return nil, ErrMissingToken.WithMeta("reason", "authorization header is not a bearer token")
	}
	claims, err := opts.Verifier.Verify(ctx, token)
	if err != nil {
		return nil, err
	}
	if opts.Denylist != nil && opts.Denylist.IsRevoked(claims.JTI) {
		return nil, ErrRevokedToken
	}
	return claims, nil
}

type authenticatedStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s *authenticatedStream) Context() context.Context { return s.ctx }

// RequireScopes is the handler-side guard.
func RequireScopes(ctx context.Context, scopes ...string) error {
	claims, err := ClaimsOf(ctx)
	if err != nil {
		return err
	}
	return claims.RequireScopes(scopes...)
}

// RequireUser returns claims for an authenticated human token.
func RequireUser(ctx context.Context) (*Claims, error) {
	claims, err := ClaimsOf(ctx)
	if err != nil {
		return nil, err
	}
	if claims.Kind != KindUser {
		return nil, errors.PermissionDenied("user_token_required", "this operation requires a user token")
	}
	return claims, nil
}

// RequireService returns claims for an authenticated service token.
func RequireService(ctx context.Context) (*Claims, error) {
	claims, err := ClaimsOf(ctx)
	if err != nil {
		return nil, err
	}
	if claims.Kind != KindService {
		return nil, errors.PermissionDenied("service_token_required", "this operation requires a service token")
	}
	return claims, nil
}

// TokenSource supplies a bearer token for outbound calls.
type TokenSource func(context.Context) (string, error)

// ForwardTokenSource reuses the caller's token, propagating identity across the
// call graph without re-authenticating.
func ForwardTokenSource() TokenSource {
	return func(ctx context.Context) (string, error) {
		token, _ := RawTokenFromContext(ctx)
		return token, nil
	}
}

// StaticTokenSource always returns the same token (service accounts, jobs).
func StaticTokenSource(token string) TokenSource {
	return func(context.Context) (string, error) { return token, nil }
}

// UnaryClientInterceptor attaches the token from source to outgoing calls.
func UnaryClientInterceptor(source TokenSource) grpc.UnaryClientInterceptor {
	return func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		ctx, err := attachToken(ctx, source)
		if err != nil {
			return err
		}
		return invoker(ctx, method, req, reply, cc, opts...)
	}
}

// StreamClientInterceptor is the streaming counterpart.
func StreamClientInterceptor(source TokenSource) grpc.StreamClientInterceptor {
	return func(ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string, streamer grpc.Streamer, opts ...grpc.CallOption) (grpc.ClientStream, error) {
		ctx, err := attachToken(ctx, source)
		if err != nil {
			return nil, err
		}
		return streamer(ctx, desc, cc, method, opts...)
	}
}

func attachToken(ctx context.Context, source TokenSource) (context.Context, error) {
	if source == nil {
		return ctx, nil
	}
	token, err := source(ctx)
	if err != nil {
		return ctx, err
	}
	if strings.TrimSpace(token) == "" {
		return ctx, nil
	}
	md, ok := metadata.FromOutgoingContext(ctx)
	if !ok {
		md = metadata.New(nil)
	} else {
		md = md.Copy()
	}
	md.Set("authorization", "Bearer "+token)
	return metadata.NewOutgoingContext(ctx, md), nil
}

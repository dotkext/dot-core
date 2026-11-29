// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package errors_test

import (
	stderrors "errors"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/dotcore/dot-core/pkg/errors"
)

func TestGRPCRoundTripPreservesDomainError(t *testing.T) {
	t.Parallel()
	original := errors.PermissionDenied("insufficient_scope", "missing users:read").
		WithMeta("scope", "users:read")

	transportErr := errors.ToGRPC(original)
	st, ok := status.FromError(transportErr)
	if !ok || st.Code() != codes.PermissionDenied {
		t.Fatalf("unexpected status: %v %v", st.Code(), ok)
	}

	restored := errors.FromGRPC(transportErr)
	var domainErr *errors.Error
	if !stderrors.As(restored, &domainErr) {
		t.Fatalf("restored error is not a domain error: %T", restored)
	}
	if domainErr.Kind != errors.KindPermissionDenied ||
		domainErr.Code != "insufficient_scope" ||
		domainErr.Meta["scope"] != "users:read" {
		t.Fatalf("round trip lost information: %+v", domainErr)
	}
	if !stderrors.Is(restored, original) {
		t.Fatal("code/kind identity was not preserved")
	}
}

func TestToGRPCHidesUnknownErrors(t *testing.T) {
	t.Parallel()
	st, _ := status.FromError(errors.ToGRPC(stderrors.New("database password leaked here")))
	if st.Message() != "internal error" {
		t.Fatalf("internal message leaked: %q", st.Message())
	}
	if st.Code() != codes.Internal {
		t.Fatalf("unexpected code %v", st.Code())
	}
}

func TestKindMapping(t *testing.T) {
	t.Parallel()
	cases := []struct {
		err  error
		kind errors.Kind
	}{
		{errors.NotFound("x", "y"), errors.KindNotFound},
		{errors.Invalid("x", "y"), errors.KindInvalidArgument},
		{errors.Unauthenticated("x", "y"), errors.KindUnauthenticated},
		{errors.Conflict("x", "y"), errors.KindAborted},
	}
	for _, tc := range cases {
		if errors.KindOf(tc.err) != tc.kind {
			t.Fatalf("expected %v for %v", tc.kind, tc.err)
		}
	}
}

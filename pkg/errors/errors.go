// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

// Package errors defines the single domain error model of the dot ecosystem.
//
// Services return *Error values from business logic. The gRPC layer converts
// them to statuses with rich details; clients convert them back. Selecting an
// investment that makes this one-to-one mapping possible is what lets errors
// cross process boundaries without losing meaning.
package errors

import (
	stderrors "errors"
	"fmt"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	commonv1 "github.com/dotcore/dot-core/gen/dot/common/v1"
)

// Kind classifies an error independently of transport.
type Kind int

const (
	KindUnknown Kind = iota
	KindInvalidArgument
	KindUnauthenticated
	KindPermissionDenied
	KindNotFound
	KindAlreadyExists
	KindFailedPrecondition
	KindAborted
	KindResourceExhausted
	KindUnavailable
	KindInternal
)

func (k Kind) String() string {
	switch k {
	case KindInvalidArgument:
		return "invalid_argument"
	case KindUnauthenticated:
		return "unauthenticated"
	case KindPermissionDenied:
		return "permission_denied"
	case KindNotFound:
		return "not_found"
	case KindAlreadyExists:
		return "already_exists"
	case KindFailedPrecondition:
		return "failed_precondition"
	case KindAborted:
		return "aborted"
	case KindResourceExhausted:
		return "resource_exhausted"
	case KindUnavailable:
		return "unavailable"
	case KindInternal:
		return "internal"
	default:
		return "unknown"
	}
}

// Error is the canonical domain error. Code is a stable machine-readable
// identifier (snake_case); Message is safe to show to callers.
type Error struct {
	Kind      Kind
	Code      string
	Message   string
	Meta      map[string]string
	Retryable bool
	cause     error
}

func (e *Error) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.Message)
	}
	return e.Message
}

func (e *Error) Unwrap() error { return e.cause }

// Is reports whether target is the same kind and code.
func (e *Error) Is(target error) bool {
	var t *Error
	if !stderrors.As(target, &t) {
		return false
	}
	return e.Kind == t.Kind && e.Code == t.Code
}

// WithMeta attaches structured metadata and returns the error.
func (e *Error) WithMeta(key, value string) *Error {
	if e.Meta == nil {
		e.Meta = make(map[string]string, 2)
	}
	e.Meta[key] = value
	return e
}

// WithCause wraps an underlying cause for logging. Causes never leave the
// process: they may contain sensitive internals.
func (e *Error) WithCause(err error) *Error {
	e.cause = err
	return e
}

// New builds a domain error.
func New(kind Kind, code, message string) *Error {
	return &Error{Kind: kind, Code: code, Message: message}
}

// Convenience constructors. Codes are stable API: services and clients match
// on them.

func Invalid(code, message string) *Error {
	return New(KindInvalidArgument, code, message)
}

func Unauthenticated(code, message string) *Error {
	return New(KindUnauthenticated, code, message)
}

func PermissionDenied(code, message string) *Error {
	return New(KindPermissionDenied, code, message)
}

func NotFound(code, message string) *Error {
	return New(KindNotFound, code, message)
}

func AlreadyExists(code, message string) *Error {
	return New(KindAlreadyExists, code, message)
}

func FailedPrecondition(code, message string) *Error {
	return New(KindFailedPrecondition, code, message)
}

func Aborted(code, message string) *Error {
	return New(KindAborted, code, message)
}

// Conflict is an aborted operation caused by a concurrent or duplicate write.
func Conflict(code, message string) *Error {
	return New(KindAborted, code, message)
}

func ResourceExhausted(code, message string) *Error {
	return New(KindResourceExhausted, code, message)
}

func Unavailable(code, message string) *Error {
	return New(KindUnavailable, code, message)
}

func Internal(code, message string) *Error {
	return New(KindInternal, code, message)
}

// KindOf extracts the kind of any error; unknown errors are KindInternal.
func KindOf(err error) Kind {
	var e *Error
	if stderrors.As(err, &e) {
		return e.Kind
	}
	return KindInternal
}

// IsKind reports whether err has the given kind.
func IsKind(err error, kind Kind) bool {
	return KindOf(err) == kind
}

// ToGRPC converts a domain error into a gRPC status carrying ErrorDetail.
// Unclassified errors become Internal and their message is hidden.
func ToGRPC(err error) error {
	if err == nil {
		return nil
	}
	var e *Error
	if !stderrors.As(err, &e) {
		return status.Error(codes.Internal, "internal error")
	}
	st := status.New(kindToCode(e.Kind), e.Message)
	detail := &commonv1.ErrorDetail{
		Code:      e.Code,
		Message:   e.Message,
		Metadata:  e.Meta,
		Retryable: e.Retryable,
	}
	if detail.Code != "" || detail.Message != "" || len(detail.Metadata) > 0 || detail.Retryable {
		if with, detErr := st.WithDetails(detail); detErr == nil {
			return with.Err()
		}
	}
	return st.Err()
}

// FromGRPC converts a gRPC error back into a domain error, preserving the
// original code, metadata and retryability when ErrorDetail is present.
func FromGRPC(err error) error {
	if err == nil {
		return nil
	}
	var se *Error
	if stderrors.As(err, &se) {
		return err
	}
	st, ok := status.FromError(err)
	if !ok {
		return Internal("transport", err.Error())
	}
	for _, d := range st.Details() {
		if detail, ok := d.(*commonv1.ErrorDetail); ok {
			return &Error{
				Kind:      codeToKind(st.Code()),
				Code:      detail.Code,
				Message:   detail.Message,
				Meta:      detail.Metadata,
				Retryable: detail.Retryable,
				cause:     err,
			}
		}
	}
	return &Error{
		Kind:    codeToKind(st.Code()),
		Code:    strings.ToLower(st.Code().String()),
		Message: st.Message(),
		cause:   err,
	}
}

func kindToCode(k Kind) codes.Code {
	switch k {
	case KindInvalidArgument:
		return codes.InvalidArgument
	case KindUnauthenticated:
		return codes.Unauthenticated
	case KindPermissionDenied:
		return codes.PermissionDenied
	case KindNotFound:
		return codes.NotFound
	case KindAlreadyExists:
		return codes.AlreadyExists
	case KindFailedPrecondition:
		return codes.FailedPrecondition
	case KindAborted:
		return codes.Aborted
	case KindResourceExhausted:
		return codes.ResourceExhausted
	case KindUnavailable:
		return codes.Unavailable
	case KindInternal:
		return codes.Internal
	default:
		return codes.Unknown
	}
}

func codeToKind(c codes.Code) Kind {
	switch c {
	case codes.InvalidArgument:
		return KindInvalidArgument
	case codes.Unauthenticated:
		return KindUnauthenticated
	case codes.PermissionDenied:
		return KindPermissionDenied
	case codes.NotFound:
		return KindNotFound
	case codes.AlreadyExists:
		return KindAlreadyExists
	case codes.FailedPrecondition:
		return KindFailedPrecondition
	case codes.Aborted:
		return KindAborted
	case codes.ResourceExhausted:
		return KindResourceExhausted
	case codes.Unavailable:
		return KindUnavailable
	case codes.Internal:
		return KindInternal
	default:
		return KindUnknown
	}
}

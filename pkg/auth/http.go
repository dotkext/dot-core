// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package auth

import (
	"encoding/json"
	stderrors "errors"
	"net/http"
	"strings"

	"github.com/dotcore/dot-core/pkg/errors"
)

// HTTPMiddleware authenticates REST requests. It exists for the optional gateway
// and for services exposing HTTP endpoints directly; gRPC services use the
// interceptors.
func HTTPMiddleware(verifier *Verifier, denylist *Denylist, publicPaths ...string) func(http.Handler) http.Handler {
	public := make(map[string]bool, len(publicPaths))
	for _, path := range publicPaths {
		public[path] = true
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if verifier == nil || public[r.URL.Path] {
				next.ServeHTTP(w, r)
				return
			}
			token, ok := BearerToken(r.Header.Get("Authorization"))
			if !ok {
				writeAuthError(w, ErrMissingToken)
				return
			}
			claims, err := verifier.Verify(r.Context(), token)
			if err != nil {
				writeAuthError(w, err)
				return
			}
			if denylist != nil && denylist.IsRevoked(claims.JTI) {
				writeAuthError(w, ErrRevokedToken)
				return
			}
			next.ServeHTTP(w, r.WithContext(WithClaims(r.Context(), claims)))
		})
	}
}

func writeAuthError(w http.ResponseWriter, err error) {
	var domainErr *errors.Error
	code := http.StatusUnauthorized
	if stderrors.As(err, &domainErr) && domainErr.Kind == errors.KindPermissionDenied {
		code = http.StatusForbidden
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("WWW-Authenticate", `Bearer realm="dot"`)
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"code":    strings.TrimSpace(errorCode(err)),
		"message": err.Error(),
	})
}

func errorCode(err error) string {
	var domainErr *errors.Error
	if stderrors.As(err, &domainErr) {
		return domainErr.Code
	}
	return "unauthenticated"
}

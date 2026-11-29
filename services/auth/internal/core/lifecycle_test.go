// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package core_test

import (
	"context"
	stderrors "errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	authpkg "github.com/dotcore/dot-core/pkg/auth"
	apperrors "github.com/dotcore/dot-core/pkg/errors"
	testingpkg "github.com/dotcore/dot-core/pkg/testing"
	"github.com/dotcore/dot-core/services/auth/ent"
	"github.com/dotcore/dot-core/services/auth/ent/session"
	"github.com/dotcore/dot-core/services/auth/internal/core"
)

const testPassword = "correct horse battery staple"

func register(t *testing.T, svc *core.Service, emailAddr, username string) *ent.User {
	t.Helper()
	user, err := svc.Register(context.Background(), core.Registration{
		Email:    emailAddr,
		Username: username,
		Password: testPassword,
	})
	if err != nil {
		t.Fatalf("register %s: %v", username, err)
	}
	return user
}

func login(t *testing.T, svc *core.Service, identifier, password, ip string) *core.Tokens {
	t.Helper()
	_, tokens, err := svc.Login(context.Background(), core.LoginInput{
		Identifier: identifier,
		Password:   password,
		IP:         ip,
		UserAgent:  "test",
	})
	if err != nil {
		t.Fatalf("login %s: %v", identifier, err)
	}
	return tokens
}

func authedContext(t *testing.T, svc *core.Service, accessToken string) (context.Context, *authpkg.Claims) {
	t.Helper()
	claims, err := svc.Verifier().Verify(context.Background(), accessToken)
	if err != nil {
		t.Fatalf("verify token: %v", err)
	}
	return authpkg.WithClaims(context.Background(), claims), claims
}

func errorCode(t *testing.T, err error) string {
	t.Helper()
	var domainErr *apperrors.Error
	if !stderrors.As(err, &domainErr) {
		t.Fatalf("not a domain error: %v", err)
	}
	return domainErr.Code
}

func TestEmailVerificationLifecycle(t *testing.T) {
	svc, _, _, mailer := newFixture(t, testingpkg.OpenDB(t, testingpkg.PostgresURL(t)),
		func(cfg *core.Config) { cfg.RequireEmailVerification = true })
	ctx := context.Background()

	user := register(t, svc, "verify@example.com", "verifyuser")
	if user.EmailVerifiedAt != nil {
		t.Fatal("account started verified while verification is required")
	}
	if mailer.count() != 1 {
		t.Fatalf("expected one verification email, got %d", mailer.count())
	}

	_, _, err := svc.Login(ctx, core.LoginInput{
		Identifier: "verifyuser", Password: testPassword, IP: "10.10.0.1",
	})
	if !apperrors.IsKind(err, apperrors.KindUnauthenticated) || errorCode(t, err) != "email_unverified" {
		t.Fatalf("unverified login: %v", err)
	}

	token := tokenFromMail(t, mailer.lastTo(t, "verify@example.com").Body)
	verified, err := svc.VerifyEmail(ctx, token)
	if err != nil {
		t.Fatalf("verify email: %v", err)
	}
	if verified.EmailVerifiedAt == nil {
		t.Fatal("email was not marked verified")
	}
	if _, err := svc.VerifyEmail(ctx, token); !stderrors.Is(err, core.ErrInvalidEmailToken) {
		t.Fatalf("verification token replay: %v", err)
	}

	if tokens := login(t, svc, "verifyuser", testPassword, "10.10.0.2"); tokens.AccessToken == "" {
		t.Fatal("login after verification failed")
	}
}

func TestResendVerificationInvalidatesPreviousToken(t *testing.T) {
	svc, _, _, mailer := newFixture(t, testingpkg.OpenDB(t, testingpkg.PostgresURL(t)),
		func(cfg *core.Config) { cfg.RequireEmailVerification = true })
	ctx := context.Background()

	register(t, svc, "resend@example.com", "resenduser")
	first := tokenFromMail(t, mailer.lastTo(t, "resend@example.com").Body)

	if err := svc.ResendVerification(ctx, "resend@example.com", "10.11.0.1"); err != nil {
		t.Fatalf("resend: %v", err)
	}
	second := tokenFromMail(t, mailer.lastTo(t, "resend@example.com").Body)
	if first == second {
		t.Fatal("resend reused the token")
	}

	if _, err := svc.VerifyEmail(ctx, first); !stderrors.Is(err, core.ErrInvalidEmailToken) {
		t.Fatalf("old token still valid: %v", err)
	}
	if _, err := svc.VerifyEmail(ctx, second); err != nil {
		t.Fatalf("new token invalid: %v", err)
	}
}

func TestPasswordResetRevokesSessions(t *testing.T) {
	svc, _, _, mailer := newFixture(t, testingpkg.OpenDB(t, testingpkg.PostgresURL(t)))
	ctx := context.Background()

	register(t, svc, "reset@example.com", "resetuser")
	tokens := login(t, svc, "resetuser", testPassword, "10.12.0.1")

	before := mailer.count()
	if err := svc.RequestPasswordReset(ctx, "nobody@example.com", "10.12.0.2"); err != nil {
		t.Fatalf("request for unknown account: %v", err)
	}
	if mailer.count() != before {
		t.Fatal("unknown account produced an email")
	}

	if err := svc.RequestPasswordReset(ctx, "reset@example.com", "10.12.0.3"); err != nil {
		t.Fatalf("request reset: %v", err)
	}
	token := tokenFromMail(t, mailer.lastTo(t, "reset@example.com").Body)

	revoked, err := svc.ResetPassword(ctx, token, "a brand new passphrase")
	if err != nil {
		t.Fatalf("reset: %v", err)
	}
	if revoked < 1 {
		t.Fatalf("expected revoked sessions, got %d", revoked)
	}

	// The access token minted before the reset must be denied immediately.
	introspection, err := svc.Introspect(ctx, tokens.AccessToken)
	if err != nil || introspection.Active {
		t.Fatalf("pre-reset access token still active: %+v %v", introspection, err)
	}

	// The reset token is single-use.
	if _, err := svc.ResetPassword(ctx, token, "another password value"); !stderrors.Is(err, core.ErrInvalidEmailToken) {
		t.Fatalf("reset token replay: %v", err)
	}

	if _, _, err := svc.Login(ctx, core.LoginInput{
		Identifier: "resetuser", Password: testPassword, IP: "10.12.0.4",
	}); !apperrors.IsKind(err, apperrors.KindUnauthenticated) {
		t.Fatalf("old password still works: %v", err)
	}
	login(t, svc, "resetuser", "a brand new passphrase", "10.12.0.5")
}

func TestPasswordResetVerifiesPendingEmail(t *testing.T) {
	svc, _, _, mailer := newFixture(t, testingpkg.OpenDB(t, testingpkg.PostgresURL(t)),
		func(cfg *core.Config) { cfg.RequireEmailVerification = true })
	ctx := context.Background()

	register(t, svc, "pending@example.com", "pendinguser")
	if err := svc.RequestPasswordReset(ctx, "pending@example.com", "10.17.0.1"); err != nil {
		t.Fatalf("request reset: %v", err)
	}
	token := tokenFromMail(t, mailer.lastTo(t, "pending@example.com").Body)
	if _, err := svc.ResetPassword(ctx, token, "a verified new passphrase"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	// Possession of the reset link proves mailbox control, so login now works
	// without a separate verification step.
	login(t, svc, "pendinguser", "a verified new passphrase", "10.17.0.2")
}

func TestEmailChangeRequiresPasswordAndConfirmation(t *testing.T) {
	svc, _, _, mailer := newFixture(t, testingpkg.OpenDB(t, testingpkg.PostgresURL(t)))
	ctx := context.Background()

	register(t, svc, "old@example.com", "changer")
	register(t, svc, "carol@example.com", "carol")
	tokens := login(t, svc, "changer", testPassword, "10.13.0.1")
	authed, _ := authedContext(t, svc, tokens.AccessToken)

	if err := svc.ChangeEmail(authed, "wrong password", "new@example.com"); !apperrors.IsKind(err, apperrors.KindUnauthenticated) {
		t.Fatalf("wrong password: %v", err)
	}
	if err := svc.ChangeEmail(authed, testPassword, "new@example.com"); err != nil {
		t.Fatalf("change email: %v", err)
	}

	token := tokenFromMail(t, mailer.lastTo(t, "new@example.com").Body)
	updated, err := svc.ConfirmEmailChange(ctx, token)
	if err != nil {
		t.Fatalf("confirm email change: %v", err)
	}
	if updated.Email != "new@example.com" || updated.EmailVerifiedAt == nil {
		t.Fatalf("unexpected user after change: email=%s verified=%v", updated.Email, updated.EmailVerifiedAt != nil)
	}

	if _, _, err := svc.Login(ctx, core.LoginInput{
		Identifier: "old@example.com", Password: testPassword, IP: "10.13.0.2",
	}); !apperrors.IsKind(err, apperrors.KindUnauthenticated) {
		t.Fatalf("old address still authenticates: %v", err)
	}
	login(t, svc, "new@example.com", testPassword, "10.13.0.3")

	fresh := login(t, svc, "new@example.com", testPassword, "10.13.0.4")
	authed, _ = authedContext(t, svc, fresh.AccessToken)
	if err := svc.ChangeEmail(authed, testPassword, "carol@example.com"); !apperrors.IsKind(err, apperrors.KindAlreadyExists) {
		t.Fatalf("email collision accepted: %v", err)
	}
}

func TestDeleteAccountAnonymizesAndFreesEmail(t *testing.T) {
	svc, _, _, _ := newFixture(t, testingpkg.OpenDB(t, testingpkg.PostgresURL(t)))
	ctx := context.Background()

	user := register(t, svc, "gone@example.com", "goneuser")
	tokens := login(t, svc, "goneuser", testPassword, "10.14.0.1")
	authed, _ := authedContext(t, svc, tokens.AccessToken)

	if deleted, err := svc.DeleteAccount(authed, "wrong password"); err == nil || deleted {
		t.Fatalf("wrong password accepted: deleted=%v err=%v", deleted, err)
	}
	deleted, err := svc.DeleteAccount(authed, testPassword)
	if err != nil || !deleted {
		t.Fatalf("delete: deleted=%v err=%v", deleted, err)
	}

	introspection, err := svc.Introspect(ctx, tokens.AccessToken)
	if err != nil || introspection.Active {
		t.Fatalf("deleted account token still active: %+v %v", introspection, err)
	}
	if _, _, err := svc.Login(ctx, core.LoginInput{
		Identifier: "gone@example.com", Password: testPassword, IP: "10.14.0.2",
	}); !apperrors.IsKind(err, apperrors.KindUnauthenticated) {
		t.Fatalf("deleted account can log in: %v", err)
	}
	if count, err := svc.SessionsForUser(ctx, user.ID); err != nil || count != 0 {
		t.Fatalf("sessions survived deletion: count=%d err=%v", count, err)
	}
	// The address becomes reusable.
	register(t, svc, "gone@example.com", "reborn")
}

func TestSessionManagement(t *testing.T) {
	svc, _, client, _ := newFixture(t, testingpkg.OpenDB(t, testingpkg.PostgresURL(t)))
	ctx := context.Background()

	user := register(t, svc, "sessions@example.com", "sessionsuser")
	tokensA := login(t, svc, "sessionsuser", testPassword, "10.15.0.1")
	tokensB := login(t, svc, "sessionsuser", testPassword, "10.15.0.2")
	tokensC := login(t, svc, "sessionsuser", testPassword, "10.15.0.3")
	authed, _ := authedContext(t, svc, tokensA.AccessToken)

	rows, err := client.Session.Query().
		Where(session.UserIDEQ(user.ID), session.RevokedAtIsNil()).
		All(ctx)
	if err != nil {
		t.Fatalf("list sessions from db: %v", err)
	}
	byIP := make(map[string]string, len(rows))
	for _, row := range rows {
		byIP[row.IP] = row.ID
	}
	if len(byIP) != 3 {
		t.Fatalf("expected 3 sessions, got %d", len(byIP))
	}

	list, err := svc.ListSessions(authed)
	if err != nil {
		t.Fatalf("list sessions: %v", err)
	}
	if len(list.Sessions) != 3 {
		t.Fatalf("expected 3 listed sessions, got %d", len(list.Sessions))
	}
	if list.CurrentSessionID != byIP["10.15.0.1"] {
		t.Fatalf("current session mismatch: %q", list.CurrentSessionID)
	}

	revoked, revokedCurrent, err := svc.RevokeSession(authed, byIP["10.15.0.2"])
	if err != nil || !revoked || revokedCurrent {
		t.Fatalf("revoke other session: revoked=%v current=%v err=%v", revoked, revokedCurrent, err)
	}
	if _, err := svc.Refresh(ctx, tokensB.RefreshToken); err == nil {
		t.Fatal("revoked session refreshed successfully")
	}
	if introspection, err := svc.Introspect(ctx, tokensA.AccessToken); err != nil || !introspection.Active {
		t.Fatalf("caller session lost: %+v %v", introspection, err)
	}

	revokedCount, err := svc.RevokeAllSessions(authed, true)
	if err != nil {
		t.Fatalf("revoke all except current: %v", err)
	}
	if revokedCount != 1 {
		t.Fatalf("expected 1 revoked session, got %d", revokedCount)
	}
	if _, err := svc.Refresh(ctx, tokensC.RefreshToken); err == nil {
		t.Fatal("other device survived revoke-all")
	}
	if introspection, err := svc.Introspect(ctx, tokensA.AccessToken); err != nil || !introspection.Active {
		t.Fatalf("current session lost after except_current: %+v %v", introspection, err)
	}

	other := register(t, svc, "other@example.com", "otheruser")
	login(t, svc, "otheruser", testPassword, "10.15.0.4")
	otherRows, _ := client.Session.Query().
		Where(session.UserIDEQ(other.ID), session.RevokedAtIsNil()).
		All(ctx)
	if len(otherRows) != 1 {
		t.Fatalf("expected one other session, got %d", len(otherRows))
	}
	if _, _, err := svc.RevokeSession(authed, otherRows[0].ID); !apperrors.IsKind(err, apperrors.KindNotFound) {
		t.Fatalf("foreign session revoke not rejected: %v", err)
	}

	revokedCount, err = svc.RevokeAllSessions(authed, false)
	if err != nil || revokedCount != 1 {
		t.Fatalf("revoke everything: count=%d err=%v", revokedCount, err)
	}
	if introspection, err := svc.Introspect(ctx, tokensA.AccessToken); err != nil || introspection.Active {
		t.Fatalf("caller token survived full revoke: %+v %v", introspection, err)
	}
}

func TestHTTPResetPassword(t *testing.T) {
	svc, _, _, mailer := newFixture(t, testingpkg.OpenDB(t, testingpkg.PostgresURL(t)))
	ctx := context.Background()

	register(t, svc, "browser@example.com", "browseruser")
	if err := svc.RequestPasswordReset(ctx, "browser@example.com", "10.16.0.1"); err != nil {
		t.Fatalf("request reset: %v", err)
	}
	token := tokenFromMail(t, mailer.lastTo(t, "browser@example.com").Body)

	formRecorder := httptest.NewRecorder()
	svc.HTTPResetPasswordForm(formRecorder, httptest.NewRequest(http.MethodGet,
		"/v1/auth/reset-password?token="+token, nil))
	if formRecorder.Code != http.StatusOK || !strings.Contains(formRecorder.Body.String(), `name="token"`) {
		t.Fatalf("reset form: status=%d body=%s", formRecorder.Code, formRecorder.Body.String())
	}

	form := url.Values{
		"token":            {token},
		"new_password":     {"a browser-chosen passphrase"},
		"confirm_password": {"a browser-chosen passphrase"},
	}
	request := httptest.NewRequest(http.MethodPost, "/v1/auth/reset-password",
		strings.NewReader(form.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder := httptest.NewRecorder()
	svc.HTTPResetPassword(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), "Password updated") {
		t.Fatalf("reset POST: status=%d body=%s", recorder.Code, recorder.Body.String())
	}
	login(t, svc, "browseruser", "a browser-chosen passphrase", "10.16.0.2")
}

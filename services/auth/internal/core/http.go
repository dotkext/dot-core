// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package core

import (
	stderrors "errors"
	"fmt"
	"html"
	"net/http"
	"net/url"

	apperrors "github.com/dotcore/dot-core/pkg/errors"
)

// Browser endpoints let emailed links work without any frontend. They delegate
// to the same core methods as gRPC; nothing is duplicated.
//
// When DOT_AUTH_REDIRECT_URL is configured, successful and failed actions
// redirect there with ?status=ok|error instead of rendering a page.

// HTTPVerifyEmail handles GET /v1/auth/verify-email?token=...
func (s *Service) HTTPVerifyEmail(w http.ResponseWriter, r *http.Request) {
	_, err := s.VerifyEmail(r.Context(), r.URL.Query().Get("token"))
	s.finishBrowserAction(w, r, "Email verified",
		"Your email address is verified. You can sign in now.", err)
}

// HTTPConfirmEmailChange handles GET /v1/auth/confirm-email-change?token=...
func (s *Service) HTTPConfirmEmailChange(w http.ResponseWriter, r *http.Request) {
	_, err := s.ConfirmEmailChange(r.Context(), r.URL.Query().Get("token"))
	s.finishBrowserAction(w, r, "Email address updated",
		"Your email address has been updated. You can sign in with the new address.", err)
}

// HTTPResetPasswordForm handles GET /v1/auth/reset-password?token=...
func (s *Service) HTTPResetPasswordForm(w http.ResponseWriter, r *http.Request) {
	token := r.URL.Query().Get("token")
	if token == "" {
		renderPage(w, http.StatusBadRequest, "Invalid link",
			"This password reset link is invalid or has expired.")
		return
	}
	s.renderResetForm(w, token, "", http.StatusOK)
}

// HTTPResetPassword handles POST /v1/auth/reset-password with token,
// new_password and confirm_password form fields.
func (s *Service) HTTPResetPassword(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		renderPage(w, http.StatusBadRequest, "Invalid request", "The form could not be read.")
		return
	}
	token := r.PostFormValue("token")
	password := r.PostFormValue("new_password")
	if token == "" {
		renderPage(w, http.StatusBadRequest, "Invalid link",
			"This password reset link is invalid or has expired.")
		return
	}
	if password != r.PostFormValue("confirm_password") {
		s.renderResetForm(w, token, "The passwords do not match.", http.StatusBadRequest)
		return
	}
	revoked, err := s.ResetPassword(r.Context(), token, password)
	if err == nil {
		message := "Your password was updated and every session was signed out."
		if revoked > 0 {
			message = fmt.Sprintf("%s (%d session(s) signed out.)", message, revoked)
		}
		s.finishBrowserAction(w, r, "Password updated", message, nil)
		return
	}
	s.finishBrowserAction(w, r, "Password reset failed", "", err)
}

func (s *Service) finishBrowserAction(w http.ResponseWriter, r *http.Request, title, success string, actionErr error) {
	status := "ok"
	if actionErr != nil {
		status = "error"
	}
	if s.cfg.RedirectURL != "" {
		if target, err := url.Parse(s.cfg.RedirectURL); err == nil {
			query := target.Query()
			query.Set("status", status)
			target.RawQuery = query.Encode()
			browserHeaders(w)
			http.Redirect(w, r, target.String(), http.StatusSeeOther)
			return
		}
	}

	if actionErr == nil {
		renderPage(w, http.StatusOK, title, success)
		return
	}
	renderPage(w, http.StatusBadRequest, title, browserErrorMessage(actionErr))
}

func browserErrorMessage(err error) string {
	if stderrors.Is(err, ErrInvalidEmailToken) {
		return "This link is invalid or has expired. Request a new email and try again."
	}
	if apperrors.KindOf(err) == apperrors.KindInvalidArgument {
		return err.Error()
	}
	return "Something went wrong. Please try again."
}

func (s *Service) renderResetForm(w http.ResponseWriter, token, message string, status int) {
	browserHeaders(w)
	w.WriteHeader(status)
	if message != "" {
		fmt.Fprintf(w, `<p class="error">%s</p>`, html.EscapeString(message))
	}
	fmt.Fprintf(w, resetFormHTML,
		html.EscapeString(token),
	)
}

func renderPage(w http.ResponseWriter, status int, title, message string) {
	browserHeaders(w)
	w.WriteHeader(status)
	fmt.Fprintf(w, pageHTML,
		html.EscapeString(title),
		html.EscapeString(title),
		html.EscapeString(message),
	)
}

func browserHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
}

const pageHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f1115;color:#e7e9ee;display:grid;place-items:center;min-height:100vh;margin:0}
main{max-width:28rem;padding:2rem;background:#171a21;border:1px solid #262a33;border-radius:12px}
h1{font-size:1.25rem;margin:0 0 .75rem}
p{line-height:1.55;margin:0;color:#b6bcc9}
.error{color:#ff8b8b;margin-bottom:1rem}
label{display:block;margin:1rem 0 .35rem;font-size:.85rem;color:#b6bcc9}
input{width:100%%;box-sizing:border-box;padding:.6rem .7rem;border-radius:8px;border:1px solid #333947;background:#0f1115;color:#e7e9ee}
button{margin-top:1.25rem;width:100%%;padding:.7rem;border:0;border-radius:8px;background:#5b8cff;color:#fff;font-weight:600;cursor:pointer}
</style>
</head>
<body><main><h1>%s</h1><p>%s</p></main></body>
</html>`

const resetFormHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Choose a new password</title>
<style>
body{font-family:system-ui,sans-serif;background:#0f1115;color:#e7e9ee;display:grid;place-items:center;min-height:100vh;margin:0}
main{max-width:28rem;padding:2rem;background:#171a21;border:1px solid #262a33;border-radius:12px}
h1{font-size:1.25rem;margin:0 0 .75rem}
p{line-height:1.55;margin:0;color:#b6bcc9}
.error{color:#ff8b8b;margin-bottom:1rem}
label{display:block;margin:1rem 0 .35rem;font-size:.85rem;color:#b6bcc9}
input{width:100%%;box-sizing:border-box;padding:.6rem .7rem;border-radius:8px;border:1px solid #333947;background:#0f1115;color:#e7e9ee}
button{margin-top:1.25rem;width:100%%;padding:.7rem;border:0;border-radius:8px;background:#5b8cff;color:#fff;font-weight:600;cursor:pointer}
</style>
</head>
<body><main>
<h1>Choose a new password</h1>
<form method="post" action="/v1/auth/reset-password">
<input type="hidden" name="token" value="%s">
<label for="new_password">New password</label>
<input id="new_password" name="new_password" type="password" minlength="10" maxlength="128" required autocomplete="new-password">
<label for="confirm_password">Confirm new password</label>
<input id="confirm_password" name="confirm_password" type="password" minlength="10" maxlength="128" required autocomplete="new-password">
<button type="submit">Update password</button>
</form>
</main></body>
</html>`

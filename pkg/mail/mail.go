// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

// Package mail sends transactional email through SMTP, with a development
// fallback that logs messages instead of delivering them.
package mail

import (
	"context"
	"log/slog"
	"strings"

	"github.com/dotcore/dot-core/pkg/config"
)

// Message is a plain-text transactional email.
type Message struct {
	To      string
	Subject string
	Text    string
}

// Mailer delivers transactional email.
type Mailer interface {
	Send(ctx context.Context, msg Message) error
}

// LogMailer writes messages to the log. It is the default when SMTP is not
// configured, so development never depends on a mail server. Production
// deployments that forget SMTP get a warning without token-bearing bodies.
type LogMailer struct {
	Logger      *slog.Logger
	IncludeBody bool
}

// Send implements Mailer.
func (m *LogMailer) Send(ctx context.Context, msg Message) error {
	logger := m.Logger
	if logger == nil {
		logger = slog.Default()
	}
	if !m.IncludeBody {
		logger.WarnContext(ctx, "email not delivered: SMTP is not configured",
			"to", msg.To, "subject", msg.Subject)
		return nil
	}
	logger.InfoContext(ctx, "email printed to log (SMTP not configured)",
		"to", msg.To,
		"subject", msg.Subject,
		"body", msg.Text,
	)
	return nil
}

// FromConfig selects an SMTP mailer when DOT_SMTP_HOST is set, otherwise the
// development log mailer.
func FromConfig(base config.Base, logger *slog.Logger) (Mailer, error) {
	if strings.TrimSpace(base.SMTPHost) == "" {
		if logger == nil {
			logger = slog.Default()
		}
		return &LogMailer{Logger: logger, IncludeBody: base.IsDev()}, nil
	}
	return NewSMTP(SMTPConfig{
		Host:     base.SMTPHost,
		Port:     base.SMTPPort,
		Username: base.SMTPUsername,
		Password: base.SMTPPassword,
		From:     base.SMTPFrom,
		TLSMode:  base.SMTPTLS,
	})
}

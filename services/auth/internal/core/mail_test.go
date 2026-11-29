// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 dotkext

package core_test

import (
	"context"
	"regexp"
	"sync"
	"testing"

	"github.com/dotcore/dot-core/pkg/mail"
)

type sentMail struct {
	To      string
	Subject string
	Body    string
}

type fakeMailer struct {
	mu   sync.Mutex
	sent []sentMail
}

func (f *fakeMailer) Send(_ context.Context, msg mail.Message) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, sentMail{To: msg.To, Subject: msg.Subject, Body: msg.Text})
	return nil
}

func (f *fakeMailer) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}

func (f *fakeMailer) lastTo(t *testing.T, address string) sentMail {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.sent) - 1; i >= 0; i-- {
		if f.sent[i].To == address {
			return f.sent[i]
		}
	}
	t.Fatalf("no email to %s", address)
	return sentMail{}
}

var tokenPattern = regexp.MustCompile(`token=([A-Za-z0-9_\-]+)`)

func tokenFromMail(t *testing.T, body string) string {
	t.Helper()
	match := tokenPattern.FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("no token in email body:\n%s", body)
	}
	return match[1]
}

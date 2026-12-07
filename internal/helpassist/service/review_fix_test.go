// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/secretguard"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpdocs"
	"github.com/nebula-operation-station/nebula-operation-station/internal/llmclient"
)

// zeroWidth is U+200B, built from its code point so that the source holds
// no literal format character.
var zeroWidth = string(rune(0x200B))

// TestAnswerWithoutIndexBackedCitationIsUnsupported checks finding 1 of
// the PR #984 review: a citation that the prompt offered but the index
// cannot resolve does not support the answer. The fixed text replaces the
// model summary, the citations stay empty and every command is red.
func TestAnswerWithoutIndexBackedCitationIsUnsupported(t *testing.T) {
	content := `{"in_scope":true,"language":"de","summary":"Ungezitierte Zusammenfassung.","steps":[` +
		`{"text":"Anzeigen","command":"ip a","where":"nos-host"}],"citations":["c1"]}`
	cases := []struct {
		name string
		drop func(s *Service)
	}{
		{name: "lookup fails", drop: func(s *Service) { s.docs = &helpdocs.Index{} }},
		{name: "nil docs", drop: func(s *Service) { s.docs = nil }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeLLM{content: content}
			s, err := New(Config{Enabled: true, LLM: f, Docs: codeDocsIndex()})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			// The prompt is built from the index at New, so c1 is offered;
			// the drop only breaks the lookup that follows the call.
			tc.drop(s)
			got, err := s.Ask(context.Background(), Request{User: "alice", Session: "s1", Question: testQuestion, Lang: "de"})
			if err != nil {
				t.Fatalf("Ask: %v", err)
			}
			if got.Supported || got.Notice != UnsupportedText {
				t.Errorf("Answer = {Supported:%v Notice:%q}, want unsupported with the fixed text", got.Supported, got.Notice)
			}
			if got.Summary != "" {
				t.Errorf("Summary = %q, want none: an unsupported answer shows no model summary", got.Summary)
			}
			if len(got.Citations) != 0 {
				t.Errorf("Citations = %+v, want none", got.Citations)
			}
			if len(got.Steps) != 1 || got.Steps[0].Flag != FlagRed {
				t.Fatalf("steps = %+v, want one red-flagged step", got.Steps)
			}
			if got.Steps[0].Command != "ip a" {
				t.Errorf("command = %q, want the unchanged %q", got.Steps[0].Command, "ip a")
			}
		})
	}
}

// TestSecretGuardRefusalRecordsNoHash checks finding 2: a question the
// secret guard refuses is audited with the outcome only. The zero hash
// replaces the SHA-256 of the question, so a low-entropy secret cannot be
// recovered offline from the audit log.
func TestSecretGuardRefusalRecordsNoHash(t *testing.T) {
	cases := []struct {
		name     string
		question string
		want     error
	}{
		{name: "nos token", question: "Mein Token ist " + nosToken(), want: secretguard.ErrLooksLikeSecret},
		{name: "too long", question: strings.Repeat("a", secretguard.MaxQuestionBytes+1), want: secretguard.ErrTooLong},
		{name: "invalid utf8", question: "Frage \xff", want: secretguard.ErrInvalidText},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			log := &auditLog{}
			f := &fakeLLM{content: validAnswerContent}
			s, err := New(Config{Enabled: true, LLM: f, Docs: docsIndex(), Audit: log.record})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_, err = s.Ask(context.Background(), Request{User: "alice", Question: tc.question, Lang: "de"})
			if !errors.Is(err, tc.want) {
				t.Fatalf("Ask error = %v, want %v", err, tc.want)
			}
			if f.callCount() != 0 {
				t.Errorf("LLM calls = %d, want 0", f.callCount())
			}
			entries := log.all()
			if len(entries) != 1 {
				t.Fatalf("audit entries = %+v, want one", entries)
			}
			if entries[0].outcome != OutcomeRefused || entries[0].user != "alice" {
				t.Errorf("audit entry = %+v, want a refused entry for alice", entries[0])
			}
			if entries[0].sum != ([32]byte{}) {
				t.Errorf("audit sum = %x, want the zero value: no hash of a guarded question", entries[0].sum)
			}
			if sum := sha256.Sum256([]byte(tc.question)); entries[0].sum == sum {
				t.Errorf("audit sum is the SHA-256 of the guarded question")
			}
		})
	}
}

// TestHistoryStoresCommandsWithFlagAndCleanedText checks finding 3: the
// turn history keeps every command with its flag and its cleaned text,
// so a history view cannot show an unflagged or hostile command.
func TestHistoryStoresCommandsWithFlagAndCleanedText(t *testing.T) {
	// The third command holds a zero-width space and an ESC sequence in
	// JSON escape form; the decoder keeps them, the history must not.
	content := `{"in_scope":true,"language":"de","summary":"Zwei Schritte.","steps":[` +
		`{"text":"Anzeigen","command":"ip a","where":"nos-host"},` +
		`{"text":"Neu starten","command":"systemctl restart nebula-node","where":"nos-host"},` +
		`{"text":"Hostil","command":"ip a` + zeroWidth + `\u001b[0m","where":"nos-host"}` +
		`],"citations":["c1"]}`
	f := &fakeLLM{content: content}
	s, err := New(Config{Enabled: true, LLM: f, Docs: codeDocsIndex()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := s.Ask(context.Background(), Request{User: "alice", Session: "s1", Question: testQuestion, Lang: "de"}); err != nil {
		t.Fatalf("Ask: %v", err)
	}
	hist := s.History("s1", "alice")
	if len(hist) != 1 {
		t.Fatalf("len(History) = %d, want 1", len(hist))
	}
	text := hist[0].Answer
	for _, want := range []string{
		"[green: ip a]",
		"[amber: systemctl restart nebula-node]",
		"[red: ip a��[0m]",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("turn answer = %q, want it to contain %q", text, want)
		}
	}
	if strings.ContainsAny(text, "\x1b"+zeroWidth) {
		t.Errorf("turn answer = %q carries an uncleaned control or zero-width character", text)
	}
}

// TestLLMErrorTextHasNoQuestionOrProviderBody checks finding 4: the error
// of a failed model call has a fixed text, never the question or the
// provider body, and the error kind still matches with errors.Is.
func TestLLMErrorTextHasNoQuestionOrProviderBody(t *testing.T) {
	const body = "provider-body-SECRET-XYZ"
	cases := []struct {
		name  string
		cause error
		kind  error
	}{
		{name: "plain error with body", cause: errors.New(marker + " " + body)},
		{name: "llmclient call error", cause: fmt.Errorf("status 500: %s: %w", body, llmclient.ErrCall), kind: llmclient.ErrCall},
		{name: "cancelled caller", cause: fmt.Errorf("%s: %w", body, context.Canceled), kind: context.Canceled},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeLLM{err: tc.cause}
			s, err := New(Config{Enabled: true, LLM: f, Docs: docsIndex()})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_, err = s.Ask(context.Background(), Request{User: "alice", Question: marker + " Wie erstelle ich Backups?", Lang: "de"})
			if err == nil {
				t.Fatal("Ask accepted a failing LLM")
			}
			if !errors.Is(err, ErrLLMCall) {
				t.Errorf("Ask error = %v, want ErrLLMCall", err)
			}
			if tc.kind != nil && !errors.Is(err, tc.kind) {
				t.Errorf("Ask error = %v, want the kind %v to match with errors.Is", err, tc.kind)
			}
			if err.Error() != ErrLLMCall.Error() {
				t.Errorf("error text = %q, want the fixed text %q", err.Error(), ErrLLMCall.Error())
			}
			for _, forbidden := range []string{marker, body, "Wie erstelle"} {
				if strings.Contains(err.Error(), forbidden) {
					t.Errorf("error text carries %q: %v", forbidden, err)
				}
			}
		})
	}
}

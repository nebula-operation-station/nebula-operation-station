// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/prompt"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/ratelimit"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/secretguard"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpdocs"
	"github.com/nebula-operation-station/nebula-operation-station/internal/llmclient"
)

// fakeLLM counts every call and records every request. entered is a
// buffered channel that receives one token when the first call starts;
// gate, when non-nil, blocks every call until it is closed.
type fakeLLM struct {
	mu      sync.Mutex
	calls   int
	reqs    []llmclient.Request
	content string
	err     error

	entered chan struct{}
	gate    chan struct{}
}

func (f *fakeLLM) Chat(_ context.Context, req llmclient.Request) (llmclient.Response, error) {
	f.mu.Lock()
	f.calls++
	f.reqs = append(f.reqs, req)
	f.mu.Unlock()
	if f.entered != nil {
		select {
		case f.entered <- struct{}{}:
		default:
		}
	}
	if f.gate != nil {
		<-f.gate
	}
	if f.err != nil {
		return llmclient.Response{}, f.err
	}
	return llmclient.Response{Content: f.content}, nil
}

func (f *fakeLLM) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeLLM) lastRequest() llmclient.Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.reqs) == 0 {
		return llmclient.Request{}
	}
	return f.reqs[len(f.reqs)-1]
}

// docsIndex is a one-chunk help index whose terms the valid test
// question also uses, so retrieval finds something.
func docsIndex() *helpdocs.Index {
	return &helpdocs.Index{Chunks: []helpdocs.Chunk{{
		ID:        "handbuch#backups",
		Slug:      "handbuch",
		File:      "handbuch.md",
		Anchor:    "backups",
		Path:      []string{"Handbuch", "Backups"},
		StartLine: 1,
		EndLine:   2,
		Text:      "Backups werden mit nebula backup erstellt und sicher verwahrt.",
	}}}
}

// nosToken builds a token of the NOS API format: the prefix plus 43
// base64url characters, the shortest form the guard recognises.
func nosToken() string {
	return "nos_" + strings.Repeat("A", 43)
}

const marker = "FRAGE-MARKER-7"

// TestRefusalsHappenBeforeAnyLLMCall checks every guard of the chain:
// the secret pattern guard, the kill switch, the rate limit guards and
// the prompt budget all refuse with zero LLM calls, and no error text
// ever carries the question.
func TestRefusalsHappenBeforeAnyLLMCall(t *testing.T) {
	long := marker + strings.Repeat("x", secretguard.MaxQuestionBytes)
	invalidUTF8 := marker + string([]byte{0xff, 0xfe})
	tests := []struct {
		name    string
		enabled bool
		req     Request
		want    error
	}{
		{
			name:    "private key block",
			enabled: true,
			req:     Request{User: "alice", Question: marker + " -----BEGIN OPENSSH PRIVATE KEY-----", Lang: "de"},
			want:    secretguard.ErrLooksLikeSecret,
		},
		{
			name:    "age secret key",
			enabled: true,
			req:     Request{User: "alice", Question: marker + " AGE-SECRET-KEY-1qwerty", Lang: "de"},
			want:    secretguard.ErrLooksLikeSecret,
		},
		{
			name:    "otpauth uri",
			enabled: true,
			req:     Request{User: "alice", Question: marker + " otpauth://totp/nos?secret=***", Lang: "de"},
			want:    secretguard.ErrLooksLikeSecret,
		},
		{
			name:    "NOS API token",
			enabled: true,
			req:     Request{User: "alice", Question: marker + " " + nosToken(), Lang: "de"},
			want:    secretguard.ErrLooksLikeSecret,
		},
		{
			name:    "oversized question",
			enabled: true,
			req:     Request{User: "alice", Question: long, Lang: "de"},
			want:    secretguard.ErrTooLong,
		},
		{
			name:    "invalid UTF-8 question",
			enabled: true,
			req:     Request{User: "alice", Question: invalidUTF8, Lang: "de"},
			want:    secretguard.ErrInvalidText,
		},
		{
			name:    "disabled switch",
			enabled: false,
			req:     Request{User: "alice", Question: marker + "Wie erstelle ich Backups?", Lang: "de"},
			want:    ErrDisabled,
		},
		{
			name:    "empty user",
			enabled: true,
			req:     Request{User: "", Question: marker + "Wie erstelle ich Backups?", Lang: "de"},
			want:    ratelimit.ErrEmptyUser,
		},
		{
			name:    "invalid answer language",
			enabled: true,
			req:     Request{User: "alice", Question: marker + "Wie erstelle ich Backups?", Lang: "fr"},
			want:    nil, // checked separately: prompt.ErrInvalidLanguage
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeLLM{}
			s, err := New(Config{Enabled: tt.enabled, LLM: f, Docs: docsIndex()})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_, err = s.Ask(context.Background(), tt.req)
			if err == nil {
				t.Fatal("Ask accepted a question that must be refused")
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Errorf("Ask error %v does not match %v", err, tt.want)
			}
			if tt.name == "invalid answer language" && !errors.Is(err, prompt.ErrInvalidLanguage) {
				t.Errorf("Ask error %v does not match prompt.ErrInvalidLanguage", err)
			}
			if n := f.callCount(); n != 0 {
				t.Errorf("LLM was called %d times, want 0", n)
			}
			if strings.Contains(err.Error(), marker) {
				t.Errorf("error text carries the question: %v", err)
			}
		})
	}
}

func TestValidQuestionCallsTheLLMOnce(t *testing.T) {
	f := &fakeLLM{content: "antwort"}
	s, err := New(Config{Enabled: true, LLM: f, Docs: docsIndex()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got, err := s.Ask(context.Background(), Request{
		User:     "alice",
		Session:  "s1",
		Question: "Wie erstelle ich Backups mit nebula?",
		Lang:     "de",
	})
	if err != nil {
		t.Fatalf("Ask: %v", err)
	}
	if n := f.callCount(); n != 1 {
		t.Fatalf("LLM was called %d times, want 1", n)
	}
	user := f.lastRequest()
	if len(user.Messages) != 2 || user.Messages[0].Role != "system" || user.Messages[1].Role != "user" {
		t.Fatalf("unexpected messages: %+v", user.Messages)
	}
	if !strings.Contains(user.Messages[1].Content, "<docs>") {
		t.Errorf("user message has no <docs> block: %q", user.Messages[1].Content)
	}
	if got.Raw != "antwort" {
		t.Errorf("Answer.Raw = %q, want %q", got.Raw, "antwort")
	}
}

func TestHourlyLimitRefusesTheTwentyFirstQuestion(t *testing.T) {
	f := &fakeLLM{content: "antwort"}
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	s, err := New(Config{Enabled: true, LLM: f, Docs: docsIndex(), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	req := Request{User: "alice", Question: "Wie erstelle ich Backups mit nebula?", Lang: "de"}
	for i := 0; i < ratelimit.PerUserPerHour; i++ {
		if _, err := s.Ask(context.Background(), req); err != nil {
			t.Fatalf("question %d: %v", i+1, err)
		}
	}
	if _, err := s.Ask(context.Background(), req); !errors.Is(err, ratelimit.ErrUserLimit) {
		t.Fatalf("21st question error = %v, want ratelimit.ErrUserLimit", err)
	}
	if n := f.callCount(); n != ratelimit.PerUserPerHour {
		t.Errorf("LLM was called %d times, want %d", n, ratelimit.PerUserPerHour)
	}
}

func TestSecondQuestionInFlightIsRefused(t *testing.T) {
	f := &fakeLLM{content: "antwort", entered: make(chan struct{}, 1), gate: make(chan struct{})}
	s, err := New(Config{Enabled: true, LLM: f, Docs: docsIndex()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	req := Request{User: "alice", Question: "Wie erstelle ich Backups mit nebula?", Lang: "de"}
	first := make(chan error, 1)
	go func() {
		_, err := s.Ask(context.Background(), req)
		first <- err
	}()
	<-f.entered // the first question is inside the LLM now
	if _, err := s.Ask(context.Background(), req); !errors.Is(err, ratelimit.ErrUserBusy) {
		t.Errorf("second question error = %v, want ratelimit.ErrUserBusy", err)
	}
	close(f.gate)
	if err := <-first; err != nil {
		t.Errorf("first question error = %v", err)
	}
	if n := f.callCount(); n != 1 {
		t.Errorf("LLM was called %d times, want 1", n)
	}
}

func TestNewRefusesAnUnfitConfiguration(t *testing.T) {
	if _, err := New(Config{Enabled: true}); !errors.Is(err, ErrNoLLM) {
		t.Errorf("enabled without LLM: error = %v, want ErrNoLLM", err)
	}
	if _, err := New(Config{Enabled: false}); err != nil {
		t.Errorf("disabled configuration refused: %v", err)
	}
	if _, err := New(Config{Enabled: true, LLM: &fakeLLM{}}); err != nil {
		t.Errorf("valid configuration refused: %v", err)
	}
}

func TestLLMFailureErrorCarriesNoQuestion(t *testing.T) {
	f := &fakeLLM{err: errors.New("llm down")}
	s, err := New(Config{Enabled: true, LLM: f, Docs: docsIndex()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = s.Ask(context.Background(), Request{
		User:     "alice",
		Question: marker + "Wie erstelle ich Backups?",
		Lang:     "de",
	})
	if err == nil {
		t.Fatal("Ask accepted a failing LLM")
	}
	if strings.Contains(err.Error(), marker) {
		t.Errorf("error text carries the question: %v", err)
	}
}

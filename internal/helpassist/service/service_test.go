// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/prompt"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/ratelimit"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/secretguard"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpdocs"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpsearch"
	"github.com/nebula-operation-station/nebula-operation-station/internal/llmclient"
)

// validAnswerContent is a schema-valid answer the fake LLM returns: it
// cites the one chunk of docsIndex ("c1" is its prompt reference) and
// carries no commands.
const validAnswerContent = `{"in_scope":true,"language":"de","summary":"Backups werden mit nebula backup erstellt und sicher verwahrt.","steps":[],"citations":["c1"]}`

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
		{
			name:    "user name too long",
			enabled: true,
			req:     Request{User: strings.Repeat("u", maxUserBytes+1), Question: marker + "Wie erstelle ich Backups?", Lang: "de"},
			want:    ErrUserTooLong,
		},
		{
			name:    "blank question",
			enabled: true,
			req:     Request{User: "alice", Question: " \t\n ", Lang: "de"},
			want:    prompt.ErrInvalidQuestion,
		},
		{
			name:    "query over the retrieval limit",
			enabled: true,
			req:     Request{User: "alice", Question: marker + strings.Repeat(" backup", helpsearch.MaxQueryBytes/7+1), Lang: "de"},
			want:    helpsearch.ErrQueryTooLarge,
		},
		{
			name:    "query over the token limit within the byte limit",
			enabled: true,
			req:     Request{User: "alice", Question: marker + strings.Repeat(" backup", helpsearch.MaxQueryTokens), Lang: "de"},
			want:    helpsearch.ErrQueryTooLarge,
		},
		{
			name:    "question that expands past the prompt limit when escaped",
			enabled: true,
			req:     Request{User: "alice", Question: marker + strings.Repeat("[", prompt.MaxQuestionBytes/len("&#91;")+1), Lang: "de"},
			want:    prompt.ErrInvalidQuestion,
		},
		{
			name:    "question without search terms",
			enabled: true,
			req:     Request{User: "alice", Question: "the and ich will", Lang: "de"},
			want:    helpsearch.ErrEmptyQuery,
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
	f := &fakeLLM{content: validAnswerContent}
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
	if !got.Supported || !got.InScope {
		t.Errorf("Answer = %+v, want a supported, in-scope answer", got)
	}
	if got.Summary == "" {
		t.Errorf("Answer.Summary is empty, want the cleaned model summary")
	}
	if len(got.Citations) != 1 || got.Citations[0].Ref != "c1" || got.Citations[0].Slug != "handbuch" || got.Citations[0].Anchor != "backups" {
		t.Errorf("Answer.Citations = %+v, want the one cited chunk of the docs index", got.Citations)
	}
}

func TestHourlyLimitRefusesTheTwentyFirstQuestion(t *testing.T) {
	f := &fakeLLM{content: validAnswerContent}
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
	f := &fakeLLM{content: validAnswerContent, entered: make(chan struct{}, 1), gate: make(chan struct{})}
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

// TestInvalidRequestsDoNotUseTheBudget: requests refused for an empty
// question or an unsupported language never reach the rate limit. They
// neither block the user's next valid question nor move the installation
// wide daily counter, and the LLM is never called for them.
func TestInvalidRequestsDoNotUseTheBudget(t *testing.T) {
	f := &fakeLLM{content: validAnswerContent}
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	s, err := New(Config{Enabled: true, LLM: f, Docs: docsIndex(), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	const question = "Wie erstelle ich Backups mit nebula?"
	blanks := []string{"", " ", "\t\n "}
	langs := []string{"", "fr", "DE", " en"}
	for i := 0; i < 25; i++ {
		blank := blanks[i%len(blanks)]
		if _, err := s.Ask(ctx, Request{User: "alice", Question: blank, Lang: "de"}); !errors.Is(err, prompt.ErrInvalidQuestion) {
			t.Fatalf("blank question %d: error %v, want prompt.ErrInvalidQuestion", i+1, err)
		}
		lang := langs[i%len(langs)]
		if _, err := s.Ask(ctx, Request{User: "alice", Question: question, Lang: lang}); !errors.Is(err, prompt.ErrInvalidLanguage) {
			t.Fatalf("language %q, request %d: error %v, want prompt.ErrInvalidLanguage", lang, i+1, err)
		}
	}
	if n := f.callCount(); n != 0 {
		t.Fatalf("LLM was called %d times for refused requests, want 0", n)
	}
	// The hourly budget of alice is intact: all 20 valid questions pass.
	for i := 0; i < ratelimit.PerUserPerHour; i++ {
		if _, err := s.Ask(ctx, Request{User: "alice", Question: question, Lang: "de"}); err != nil {
			t.Fatalf("valid question %d of alice: %v, want nil", i+1, err)
		}
	}
	if _, err := s.Ask(ctx, Request{User: "alice", Question: question, Lang: "de"}); !errors.Is(err, ratelimit.ErrUserLimit) {
		t.Fatalf("21st question of alice: %v, want ratelimit.ErrUserLimit", err)
	}
	// The daily budget is intact too: exactly GlobalPerDay-PerUserPerHour
	// more questions from other users pass, then the global limit applies.
	for u := 0; u < ratelimit.GlobalPerDay-ratelimit.PerUserPerHour; u++ {
		user := fmt.Sprintf("user-%03d", u)
		if _, err := s.Ask(ctx, Request{User: user, Question: question, Lang: "de"}); err != nil {
			t.Fatalf("question of %s: %v, want nil", user, err)
		}
	}
	if _, err := s.Ask(ctx, Request{User: "bob", Question: question, Lang: "de"}); !errors.Is(err, ratelimit.ErrGlobalLimit) {
		t.Fatalf("question after %d accepted: %v, want ratelimit.ErrGlobalLimit", ratelimit.GlobalPerDay, err)
	}
	if n := f.callCount(); n != ratelimit.GlobalPerDay {
		t.Errorf("LLM was called %d times, want %d", n, ratelimit.GlobalPerDay)
	}
}

// TestRequestChecksRunBeforeTheRateLimit: a question refused by a request
// check (too many tokens, too large once escaped, no search terms, empty
// user) never reaches the rate limit. It uses no slot of the user or of the
// installation, and the LLM is never called for it.
func TestRequestChecksRunBeforeTheRateLimit(t *testing.T) {
	f := &fakeLLM{content: validAnswerContent}
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	s, err := New(Config{Enabled: true, LLM: f, Docs: docsIndex(), Now: func() time.Time { return now }})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	const question = "Wie erstelle ich Backups mit nebula?"
	refused := []struct {
		req  Request
		want error
	}{
		{Request{User: "alice", Question: strings.Repeat(" backup", helpsearch.MaxQueryTokens+1), Lang: "de"}, helpsearch.ErrQueryTooLarge},
		{Request{User: "alice", Question: strings.Repeat("[", prompt.MaxQuestionBytes/len("&#91;")+1), Lang: "de"}, prompt.ErrInvalidQuestion},
		{Request{User: "alice", Question: "the and ich will", Lang: "de"}, helpsearch.ErrEmptyQuery},
		{Request{User: "", Question: question, Lang: "de"}, ratelimit.ErrEmptyUser},
	}
	for i := 0; i < ratelimit.PerUserPerHour; i++ {
		for _, r := range refused {
			if _, err := s.Ask(ctx, r.req); !errors.Is(err, r.want) {
				t.Fatalf("request %d: error %v, want %v", i+1, err, r.want)
			}
		}
	}
	if n := f.callCount(); n != 0 {
		t.Fatalf("LLM was called %d times for refused requests, want 0", n)
	}
	// alice's hourly budget is intact: all 20 valid questions pass.
	for i := 0; i < ratelimit.PerUserPerHour; i++ {
		if _, err := s.Ask(ctx, Request{User: "alice", Question: question, Lang: "de"}); err != nil {
			t.Fatalf("valid question %d of alice: %v, want nil", i+1, err)
		}
	}
	// The daily budget is intact too: exactly GlobalPerDay-PerUserPerHour
	// questions of other users pass before the global limit applies.
	for u := 0; u < ratelimit.GlobalPerDay-ratelimit.PerUserPerHour; u++ {
		user := fmt.Sprintf("user-%03d", u)
		if _, err := s.Ask(ctx, Request{User: user, Question: question, Lang: "de"}); err != nil {
			t.Fatalf("question of %s: %v, want nil", user, err)
		}
	}
	if _, err := s.Ask(ctx, Request{User: "bob", Question: question, Lang: "de"}); !errors.Is(err, ratelimit.ErrGlobalLimit) {
		t.Fatalf("question after %d accepted: %v, want ratelimit.ErrGlobalLimit", ratelimit.GlobalPerDay, err)
	}
}

// TestInvalidLanguageIsNotEchoed: the language value is attacker-chosen
// text and must not appear in the error.
func TestInvalidLanguageIsNotEchoed(t *testing.T) {
	s, err := New(Config{Enabled: true, LLM: &fakeLLM{}, Docs: docsIndex()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	lang := marker + "-lang"
	_, err = s.Ask(context.Background(), Request{User: "alice", Question: "Wie erstelle ich Backups?", Lang: lang})
	if !errors.Is(err, prompt.ErrInvalidLanguage) {
		t.Fatalf("error = %v, want prompt.ErrInvalidLanguage", err)
	}
	if strings.Contains(err.Error(), marker) {
		t.Errorf("error text echoes the language: %v", err)
	}
}

// TestGuardOrderIsFixed pins the order of ADR 0014: the secret guard runs
// before the kill switch, and the kill switch before the request checks.
// The request checks run before the rate limit, so a user at the hourly
// limit still gets the validation error for an empty question.
func TestGuardOrderIsFixed(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	off, err := New(Config{Enabled: false, LLM: &fakeLLM{}, Docs: docsIndex(), Now: clock})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := off.Ask(ctx, Request{User: "alice", Question: marker + " " + nosToken(), Lang: "de"}); !errors.Is(err, secretguard.ErrLooksLikeSecret) {
		t.Errorf("secret while disabled: error = %v, want secretguard.ErrLooksLikeSecret", err)
	}
	if _, err := off.Ask(ctx, Request{User: "alice", Question: " ", Lang: "fr"}); !errors.Is(err, ErrDisabled) {
		t.Errorf("blank question while disabled: error = %v, want ErrDisabled", err)
	}

	f := &fakeLLM{content: validAnswerContent}
	on, err := New(Config{Enabled: true, LLM: f, Docs: docsIndex(), Now: clock})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	valid := Request{User: "alice", Question: "Wie erstelle ich Backups mit nebula?", Lang: "de"}
	for i := 0; i < ratelimit.PerUserPerHour; i++ {
		if _, err := on.Ask(ctx, valid); err != nil {
			t.Fatalf("question %d: %v", i+1, err)
		}
	}
	if _, err := on.Ask(ctx, Request{User: "alice", Question: " ", Lang: "de"}); !errors.Is(err, prompt.ErrInvalidQuestion) {
		t.Errorf("blank question at the hourly limit: error = %v, want prompt.ErrInvalidQuestion", err)
	}
	if n := f.callCount(); n != ratelimit.PerUserPerHour {
		t.Errorf("LLM was called %d times, want %d", n, ratelimit.PerUserPerHour)
	}
}

// SPDX-License-Identifier: AGPL-3.0-or-later

// Package service is the in-app help assistant service of ADR 0014. It
// assembles the prompt for one question and puts the guard chain of
// rules A1, A8 and A9 in front of every language model call: the secret
// pattern guard, the kill switch, the per-user rate limit, retrieval over
// the help index and the prompt budget. A question is refused before any
// LLM call whenever a guard rejects it, and the text of a question never
// appears in a log line or an error.
package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/prompt"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/ratelimit"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/secretguard"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpdocs"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpsearch"
	"github.com/nebula-operation-station/nebula-operation-station/internal/llmclient"
)

// LLM is the language model the assistant asks. *llmclient.Client
// satisfies it.
type LLM interface {
	// Chat sends one request and returns one response.
	Chat(ctx context.Context, req llmclient.Request) (llmclient.Response, error)
}

// ErrDisabled reports that the assistant is switched off. The text is
// fixed; it never names the question.
var ErrDisabled = errors.New("help assistant is disabled")

// ErrNoLLM reports an enabled configuration without a language model.
// The text is fixed; it never names the question.
var ErrNoLLM = errors.New("help assistant is enabled but no language model is configured")

// ErrUserTooLong reports a user name longer than maxUserBytes. The text is
// fixed; it never names the user.
var ErrUserTooLong = errors.New("help assistant: user name too long")

// maxUserBytes is the longest user name accepted. The rate limit keeps one
// entry per user name, so the bound also bounds the memory per user.
const maxUserBytes = 256

// Answer languages the prompt package accepts. They are checked here so an
// invalid language is refused before the rate limit and never echoed.
const (
	langDE = "de"
	langEN = "en"
)

// Config is the startup configuration of the Service. New refuses an
// unfit configuration: an enabled service without an LLM, or a prompt
// layout that does not fit its budget.
type Config struct {
	// Enabled is the kill switch of ADR 0014. When it is false every
	// question is refused with ErrDisabled and no LLM is ever called.
	Enabled bool
	// LLM is the language model. It must be non-nil when Enabled is
	// true.
	LLM LLM
	// Docs is the help document index the questions are answered
	// from. A nil index answers from no documents.
	Docs *helpdocs.Index
	// Now reads the current time for the rate limit. A nil value means
	// time.Now.
	Now func() time.Time
}

// Request is one question of one user. The fields are data only; the
// service never logs or stores them.
type Request struct {
	// User names the asker for the rate limit. It must not be empty.
	User string
	// Session names the in-memory turn session the question belongs
	// to. The skeleton passes it through untouched; ha04 wires the
	// turns store.
	Session string
	// Question is the text of the question, at most
	// secretguard.MaxQuestionBytes bytes.
	Question string
	// Lang is the answer language, "de" or "en".
	Lang string
}

// Answer is the placeholder result of one question. ha04 replaces Raw
// with the checked answer handling of ADR 0014.
type Answer struct {
	// Raw is the raw response content of the language model. It is
	// unchecked here.
	Raw string
}

// Service answers help questions. Its zero value is not usable; create
// one with New.
type Service struct {
	enabled bool
	llm     LLM
	search  *helpsearch.Index
	limiter *ratelimit.Limiter
}

// New checks the configuration and returns a Service. It refuses an
// enabled configuration without an LLM and a prompt layout that does not
// fit the token budget of the prompt package.
func New(cfg Config) (*Service, error) {
	if err := prompt.CheckFit(); err != nil {
		return nil, fmt.Errorf("help assistant configuration: %w", err)
	}
	if cfg.Enabled && cfg.LLM == nil {
		return nil, ErrNoLLM
	}
	return &Service{
		enabled: cfg.Enabled,
		llm:     cfg.LLM,
		search:  helpsearch.New(cfg.Docs),
		limiter: ratelimit.New(cfg.Now),
	}, nil
}

// Ask runs the guard chain and asks the language model once. Every guard
// refuses before any LLM call: the secret pattern guard, the kill switch,
// the per-user rate limit, retrieval over the help index and the prompt
// budget. The error text never contains the question.
func (s *Service) Ask(ctx context.Context, req Request) (Answer, error) {
	p, release, err := s.prepare(req)
	if err != nil {
		return Answer{}, err
	}
	defer release()
	resp, err := s.llm.Chat(ctx, llmclient.Request{
		Messages: []llmclient.Message{
			{Role: "system", Content: p.System},
			{Role: "user", Content: p.User},
		},
		MaxTokens: prompt.MaxOutputTokens,
	})
	if err != nil {
		return Answer{}, fmt.Errorf("help assistant: language model call failed: %w", err)
	}
	return Answer{Raw: resp.Content}, nil
}

// prepare runs the guard chain of ADR 0014 in its fixed order and returns
// the assembled prompt plus the rate-limit release function. On error the
// release function is nil and no question was counted against the LLM.
//
// Refusals before step 3 never touch the rate limit. A question that fails
// in step 4 or 5 (for example a query with too many tokens, or a prompt
// over the budget) has already been counted: the limiter has no way to
// return a slot, so such a question uses one slot of the user and of the
// day, and it still never reaches the LLM.
func (s *Service) prepare(req Request) (prompt.Prompt, func(), error) {
	// 1. Secret pattern guard: a question that carries a secret is
	// refused before anything else, and before any counter moves.
	if err := secretguard.Check(req.Question); err != nil {
		return prompt.Prompt{}, nil, fmt.Errorf("help assistant: question guard: %w", err)
	}
	// 2. Kill switch.
	if !s.enabled {
		return prompt.Prompt{}, nil, ErrDisabled
	}
	// 3. Request checks: an empty question, an unsupported language or an
	// oversized user name is refused before the rate limit, so it uses
	// no slot of the user or of the installation.
	if err := validateRequest(req); err != nil {
		return prompt.Prompt{}, nil, err
	}
	// 4. Per-user rate limit: the question counts against the hourly
	// and the in-flight limit only when it is let through.
	release, err := s.limiter.Acquire(req.User)
	if err != nil {
		return prompt.Prompt{}, nil, fmt.Errorf("help assistant: rate limit: %w", err)
	}
	// 5. Retrieval over the help index.
	hits, err := s.search.Search(req.Question)
	if err != nil {
		release()
		return prompt.Prompt{}, nil, fmt.Errorf("help assistant: retrieval: %w", err)
	}
	chunks := make([]helpdocs.Chunk, 0, len(hits))
	for _, h := range hits {
		chunks = append(chunks, h.Chunk)
	}
	// 6. Prompt assembly with the token budget.
	p, err := prompt.Build(prompt.Input{
		Chunks:   chunks,
		Question: req.Question,
		Language: req.Lang,
	})
	if err != nil {
		release()
		return prompt.Prompt{}, nil, fmt.Errorf("help assistant: prompt: %w", err)
	}
	return p, release, nil
}

// validateRequest checks the fields of a request that can be refused
// without any state. The error texts are fixed or carry only sizes and
// sentinel names, never the question, the user or the language value.
func validateRequest(req Request) error {
	if len(req.User) > maxUserBytes {
		return ErrUserTooLong
	}
	if strings.TrimSpace(req.Question) == "" {
		return fmt.Errorf("help assistant: question is empty: %w", prompt.ErrInvalidQuestion)
	}
	if req.Lang != langDE && req.Lang != langEN {
		return fmt.Errorf("help assistant: answer language is not supported: %w", prompt.ErrInvalidLanguage)
	}
	if len(req.Question) > helpsearch.MaxQueryBytes {
		return fmt.Errorf("help assistant: question is longer than %d bytes: %w", helpsearch.MaxQueryBytes, helpsearch.ErrQueryTooLarge)
	}
	return nil
}

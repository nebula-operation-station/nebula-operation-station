// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/prototext"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
	"github.com/nebula-operation-station/nebula-operation-station/internal/panapi"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/schedgrant"
)

const (
	// panosTestDevice is the firewall the PAN-OS read tests register; its
	// endpoint is never dialled, the test dialer maps it to loopback.
	panosTestDevice = "lab-fw"
	panosTestAddr   = "10.20.0.7"
	// panosTestKey is a synthetic API key. No test output may contain it.
	panosTestKey = "LUFRPT1-synthetic-executor-key-0123456789abcdefABCDEF="
)

// panosFixture reads a sanitized ND-09 fixture (documentation addresses
// and example names only).
func panosFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "panapi", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// panosRequest is what the loopback firewall saw of one request.
type panosRequest struct {
	panKey, auth, rawQuery string
	form                   url.Values
}

// panosServer is a loopback HTTPS firewall with a self-signed leaf for
// panosTestAddr. reply answers each request; nil answers from the
// fixtures by request.
type panosServer struct {
	*httptest.Server
	pin   string
	hits  atomic.Int32
	mu    sync.Mutex
	reqs  []panosRequest
	reply func(w http.ResponseWriter, r panosRequest)
}

func newPANOSServer(t *testing.T) *panosServer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "lab-fw.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP(panosTestAddr)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	ps := &panosServer{pin: hex.EncodeToString(sum[:])}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ps.hits.Add(1)
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		form, _ := url.ParseQuery(string(body))
		req := panosRequest{panKey: r.Header.Get("X-PAN-KEY"), auth: r.Header.Get("Authorization"), rawQuery: r.URL.RawQuery, form: form}
		ps.mu.Lock()
		ps.reqs = append(ps.reqs, req)
		reply := ps.reply
		ps.mu.Unlock()
		w.Header().Set("Content-Type", "application/xml")
		if reply != nil {
			reply(w, req)
			return
		}
		_, _ = w.Write(panosReplyFor(t, req.form))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	ps.Server = srv
	return ps
}

// panosFixtureFor picks the fixture answering a request by its fixed form.
func panosFixtureFor(form url.Values) string {
	switch {
	case form.Get("type") == "op" && strings.Contains(form.Get("cmd"), "rule-hit-count"):
		return "hitcount.xml"
	case strings.HasSuffix(form.Get("xpath"), "/zone"):
		return "zones.xml"
	case strings.HasSuffix(form.Get("xpath"), "/rulebase/security/rules"):
		return "rules.xml"
	case strings.HasSuffix(form.Get("xpath"), "/rulebase/nat/rules"):
		return "nat.xml"
	}
	return "status-error.xml"
}

// panosObjectContainers are the vsys1 object containers the objects read
// requests one by one.
var panosObjectContainers = []string{"address", "address-group", "service", "service-group", "tag"}

// panosReplyFor answers a request: an object container with its part of
// objects.xml in the subtree reply form, everything else by
// panosFixtureFor. The whole /vsys is never served.
func panosReplyFor(t *testing.T, form url.Values) []byte {
	for _, c := range panosObjectContainers {
		if form.Get("xpath") == "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']/"+c {
			s := string(panosFixture(t, "objects.xml"))
			open, closing := "\n        <"+c+">", "\n        </"+c+">"
			i, j := strings.Index(s, open), strings.Index(s, closing)
			if i < 0 || j < i {
				t.Errorf("objects.xml has no %s container", c)
				return nil
			}
			return []byte(`<response status="success"><result total-count="1" count="1">` + s[i:j+len(closing)] + `</result></response>`)
		}
	}
	return panosFixture(t, panosFixtureFor(form))
}

func (ps *panosServer) requests() []panosRequest {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	return append([]panosRequest(nil), ps.reqs...)
}

func (ps *panosServer) setReply(f func(w http.ResponseWriter, r panosRequest)) {
	ps.mu.Lock()
	ps.reply = f
	ps.mu.Unlock()
}

// panosEnv is a grant env with a PAN-OS firewall served by a loopback
// server, a read credential holding panosTestKey and a lease for every
// PAN-OS read.
type panosEnv struct {
	*netDevGrantEnv
	srv *panosServer
}

func newPANOSEnv(t *testing.T, pin string, kind netdevcontract.PinKind) *panosEnv {
	t.Helper()
	ge := newNetDevGrantEnv(t)
	srv := newPANOSServer(t)
	if pin == "" {
		pin = srv.pin
	}
	reg := &NetDeviceRegistry{Store: ge.db, Vault: ge.svc.vault}
	req := cbsReq(panosTestDevice, panosTestAddr)
	req.Family, req.PinKind, req.Pin, req.Port = netdevcontract.FamilyPANOS, kind, pin, 443
	if _, err := reg.RegisterNetDevice(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if _, v, err := ge.svc.netDevAdmin().SetCredential(context.Background(), NetDevCredential{DeviceID: panosTestDevice,
		Username: "nos-read", Secret: []byte(panosTestKey), By: "admin"}); err != nil || v != 1 {
		t.Fatalf("set credential: v%d %v", v, err)
	}
	// Every dial goes to the loopback server; the device address is
	// checked by the client before this runs.
	ge.svc.transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != panosTestAddr+":443" {
			return nil, fmt.Errorf("unexpected dial to %s", address)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, srv.Listener.Addr().String())
	}
	ge.grant(schedgrant.NetDeviceMaxRunBudget, 900, permit.DefaultReadGrantLifetime,
		ge.target(panosTestDevice, schedgrant.NetDeviceReadPANOSZones, schedgrant.NetDeviceReadPANOSObjects,
			schedgrant.NetDeviceReadPANOSSecurityRules, schedgrant.NetDeviceReadPANOSNATRules,
			schedgrant.NetDeviceReadPANOSRuleHitCounts))
	return &panosEnv{netDevGrantEnv: ge, srv: srv}
}

func (e *panosEnv) readPANOS(r pb.NetDeviceRead) (*pb.ReadNetDeviceResponse, error) {
	return e.svc.ReadNetDevice(context.Background(), &pb.ReadNetDeviceRequest{DeviceId: panosTestDevice, Read: r})
}

// assertNoSecret fails if the API key or the vault reference shows up in
// s, the logs or (if err is set) the error.
func (e *panosEnv) assertNoSecret(what string, outputs ...string) {
	e.t.Helper()
	e.logs.mu.Lock()
	for _, r := range e.logs.records {
		outputs = append(outputs, fmt.Sprintf("%s %v", r.msg, r.attrs))
	}
	e.logs.mu.Unlock()
	for _, s := range outputs {
		for _, leak := range []string{panosTestKey, panosTestKey[:20], "-rc"} {
			if strings.Contains(s, leak) {
				e.t.Fatalf("%s: output contains %q: %s", what, leak, s)
			}
		}
	}
}

// TestReadNetDevicePANOSReturnsTypedReads: each PAN-OS read sends one
// fixed request with the key in the X-PAN-KEY header only, and returns the
// parsed, redacted fixture in the netdevcontract shape under the device's
// trust generation. No key, vault reference or dropped content appears in
// the reply or the logs.
func TestReadNetDevicePANOSReturnsTypedReads(t *testing.T) {
	e := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)
	gen := e.device(panosTestDevice).TrustGeneration
	for _, r := range panosReads {
		got, err := e.readPANOS(r)
		if err != nil {
			t.Fatalf("%v: %v", r, err)
		}
		// rules.xml holds a rule with negate-source and nat.xml one with an
		// unreviewed element (secret-hint), which the reply cannot express:
		// those reads are marked incomplete, the others are complete.
		wantIncomplete := r == pb.NetDeviceRead_NET_DEVICE_READ_PANOS_SECURITY_RULES ||
			r == pb.NetDeviceRead_NET_DEVICE_READ_PANOS_NAT_RULES
		if got.DeviceId != panosTestDevice || got.TrustGeneration != gen || got.ObservedAtUnix != e.clock.Now().Unix() || got.Incomplete != wantIncomplete {
			t.Errorf("%v: header %v", r, got)
		}
		text := prototext.Format(got)
		for _, dropped := range []string{"should-be-dropped", "secret-hint", "example-zpp", "example-log", "example-admin", "color1"} {
			if strings.Contains(text, dropped) {
				t.Errorf("%v: reply contains dropped content %q", r, dropped)
			}
		}
		e.assertNoSecret(r.String(), text)
	}
	// One request per read, the objects read one per object container.
	reqs := e.srv.requests()
	if want := len(panosReads) - 1 + len(panosObjectContainers); len(reqs) != want {
		t.Fatalf("server saw %d requests, want %d", len(reqs), want)
	}
	for i, q := range reqs {
		if strings.HasSuffix(q.form.Get("xpath"), "/vsys") {
			t.Errorf("request %d reads the whole /vsys", i)
		}
	}
	for i, q := range reqs {
		if q.panKey != panosTestKey || q.auth != "" || q.rawQuery != "" {
			t.Errorf("request %d: key header %v, authorization %q, query %q", i, q.panKey == panosTestKey, q.auth, q.rawQuery)
		}
		for k, vs := range q.form {
			for _, v := range vs {
				if strings.Contains(v, panosTestKey) {
					t.Errorf("request %d: form field %s carries the key", i, k)
				}
			}
			if k != "type" && k != "cmd" && k != "action" && k != "xpath" {
				t.Errorf("request %d: unexpected form field %s", i, k)
			}
		}
		if q.form.Get("type") == "config" && q.form.Get("action") != "show" {
			t.Errorf("request %d: config action %q, want show (running config)", i, q.form.Get("action"))
		}
	}

	// Content spot checks against the parser of the same fixture.
	zones, _ := e.readPANOSAgain(t, pb.NetDeviceRead_NET_DEVICE_READ_PANOS_ZONES)
	want, err := panapi.ParseZones(panosFixture(t, "zones.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(zones.GetPanosZones().GetZones()); n == 0 || n > len(want.List) {
		t.Errorf("zones: %d, parser %d", n, len(want.List))
	}
	if z := zones.GetPanosZones().GetZones()[0]; z.Name != "trust" || z.Type != pb.NetDevZoneType_NET_DEV_ZONE_TYPE_LAYER3 ||
		strings.Join(z.Interfaces, ",") != "ethernet1/2,ethernet1/3.10" {
		t.Errorf("first zone %v", z)
	}
}

// readPANOSAgain re-runs a read after its minimum interval.
func (e *panosEnv) readPANOSAgain(t *testing.T, r pb.NetDeviceRead) (*pb.ReadNetDeviceResponse, error) {
	t.Helper()
	e.clock.Add(16 * time.Minute)
	got, err := e.readPANOS(r)
	if err != nil {
		t.Fatalf("%v: %v", r, err)
	}
	return got, err
}

// TestReadNetDevicePANOSPayloadsMatchParsers: every payload carries what
// the ND-09 parser reads from the fixture, in device order.
func TestReadNetDevicePANOSPayloadsMatchParsers(t *testing.T) {
	e := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)

	rules, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_SECURITY_RULES)
	if err != nil {
		t.Fatal(err)
	}
	wantRules, err := panapi.ParseSecurityRules(panosFixture(t, "rules.xml"))
	if err != nil {
		t.Fatal(err)
	}
	gotRules := rules.GetPanosSecurityRules().GetRules()
	if len(gotRules) != len(wantRules.Rules) {
		t.Fatalf("rules %d, parser %d", len(gotRules), len(wantRules.Rules))
	}
	negated := false
	for _, r := range wantRules.Rules {
		negated = negated || r.NegateSource || r.NegateDestination
	}
	if !negated || !rules.Incomplete {
		t.Errorf("a negated rule (fixture has one: %v) must mark the read incomplete, got %v", negated, rules.Incomplete)
	}
	for i, r := range gotRules {
		if r.Name != wantRules.Rules[i].Name || r.Disabled != wantRules.Rules[i].Disabled ||
			r.Action == pb.NetDevRuleAction_NET_DEV_RULE_ACTION_UNSPECIFIED {
			t.Errorf("rule %d: %v, parser %+v", i, r, wantRules.Rules[i])
		}
	}

	nat, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_NAT_RULES)
	if err != nil {
		t.Fatal(err)
	}
	wantNAT, err := panapi.ParseNATRules(panosFixture(t, "nat.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if got := nat.GetPanosNatRules().GetRules(); len(got) != len(wantNAT.Rules) || got[0].Name != wantNAT.Rules[0].Name ||
		got[0].SourceTranslation != "dynamic-ip-and-port interface ethernet1/1 ip 203.0.113.1/24" {
		t.Errorf("nat rules %v", got)
	}
	// The parser reports the fixture's unreviewed element on the rule, not
	// the set; the read is incomplete because of it (fail closed).
	unmapped := false
	for _, r := range wantNAT.Rules {
		unmapped = unmapped || len(r.Unmapped) > 0
	}
	if wantNAT.Incomplete || !unmapped || !nat.Incomplete {
		t.Errorf("nat incomplete %v, parser set incomplete %v, unmapped rule (fixture has one) %v", nat.Incomplete, wantNAT.Incomplete, unmapped)
	}

	objs, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_OBJECTS)
	if err != nil {
		t.Fatal(err)
	}
	wantObjs, err := panapi.ParseObjects(panosFixture(t, "objects.xml"))
	if err != nil {
		t.Fatal(err)
	}
	o := objs.GetPanosObjects()
	if len(o.GetAddresses()) != len(wantObjs.Addresses) || len(o.GetServices()) != len(wantObjs.Services) ||
		len(o.GetAddressGroups()) != len(wantObjs.AddressGroups) || len(o.GetTags()) != len(wantObjs.Tags) {
		t.Errorf("objects %v, parser %+v", o, wantObjs.Policy())
	}

	hits, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_RULE_HIT_COUNTS)
	if err != nil {
		t.Fatal(err)
	}
	wantHits, err := panapi.ParseRuleHitCounts(panosFixture(t, "hitcount.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if n := len(hits.GetPanosRuleHitCounts().GetEntries()); n != len(wantHits.Rules) {
		t.Errorf("hit counts %d, parser %d", n, len(wantHits.Rules))
	}
	for _, h := range hits.GetPanosRuleHitCounts().GetEntries() {
		w := wantHits.Rules[h.RuleName]
		if h.Hits != w.HitCount {
			t.Errorf("hit count %s: %d, parser %d", h.RuleName, h.Hits, w.HitCount)
		}
		if (h.ResetAtUnix != nil) != (!w.LastReset.IsZero()) {
			t.Errorf("hit count %s: reset %v, parser %v", h.RuleName, h.ResetAtUnix, w.LastReset)
		}
	}
}

// TestReadNetDevicePANOSWrongPinBlocksWithoutRequest: a served certificate
// that does not match the pin aborts in the handshake. No request (and so
// no key) reaches the server, the device is blocked, and the reply is a
// fixed error without device or certificate text.
func TestReadNetDevicePANOSWrongPinBlocksWithoutRequest(t *testing.T) {
	e := newPANOSEnv(t, strings.Repeat("5a", 32), netdevcontract.PinTLSLeaf)
	got, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_ZONES)
	if status.Code(err) != codes.FailedPrecondition || got != nil {
		t.Fatalf("got %v, %v; want FailedPrecondition", got, err)
	}
	if n := e.srv.hits.Load(); n != 0 {
		t.Fatalf("server received %d requests despite the pin mismatch", n)
	}
	if d := e.device(panosTestDevice); !d.Blocked {
		t.Fatal("device not blocked after the pin mismatch")
	}
	msg := status.Convert(err).Message()
	for _, leak := range []string{e.srv.pin, panosTestAddr, "lab-fw.example", "fingerprint"} {
		if strings.Contains(msg, leak) {
			t.Errorf("error repeats %q: %s", leak, msg)
		}
	}
	e.assertNoSecret("pin mismatch", err.Error())
	// Blocked now: the next read is refused before any I/O.
	e.clock.Add(16 * time.Minute)
	if _, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_ZONES); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("read of blocked device: %v", err)
	}
	if n := e.srv.hits.Load(); n != 0 {
		t.Fatalf("server received %d requests", n)
	}
}

// TestReadNetDevicePANOSCAPinRefusedWithoutIO: a CA-pinned device cannot be
// read yet (the executor holds only the CA digest, not the certificate):
// refused before any dial.
func TestReadNetDevicePANOSCAPinRefusedWithoutIO(t *testing.T) {
	e := newPANOSEnv(t, strings.Repeat("6b", 32), netdevcontract.PinTLSCA)
	dialled := false
	e.svc.transport.DialContext = func(context.Context, string, string) (net.Conn, error) {
		dialled = true
		return nil, errors.New("no dial expected")
	}
	if _, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_ZONES); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("CA pin read: %v, want FailedPrecondition", err)
	}
	if dialled || e.srv.hits.Load() != 0 {
		t.Fatal("CA pin read dialled the device")
	}
}

// nestedXML is a reply nested deeper than the XML depth limit.
func nestedXML(depth int) string {
	return `<response status="success"><result>` + strings.Repeat("<a>", depth) + strings.Repeat("</a>", depth) + `</result></response>`
}

// TestReadNetDevicePANOSLimits: an over-size, too deep, malformed or
// error reply is refused with a fixed message and no payload; a list over
// its count limit is returned marked incomplete. Device text never shows
// up in an error.
func TestReadNetDevicePANOSLimits(t *testing.T) {
	const devText = "DEVICE-TEXT-MARKER"
	for _, tc := range []struct {
		name  string
		reply func(w http.ResponseWriter, r panosRequest)
		code  codes.Code
	}{
		{"oversize", func(w http.ResponseWriter, _ panosRequest) {
			_, _ = io.WriteString(w, `<response status="success"><result><zone><entry name="a"><description>`)
			_, _ = io.WriteString(w, strings.Repeat(devText, netdevcontract.MaxPANOSConfigResponseBytes/len(devText)+1))
		}, codes.FailedPrecondition},
		{"too deep", func(w http.ResponseWriter, _ panosRequest) {
			_, _ = io.WriteString(w, nestedXML(netdevcontract.MaxXMLDepth+1))
		}, codes.FailedPrecondition},
		{"malformed", func(w http.ResponseWriter, _ panosRequest) {
			_, _ = io.WriteString(w, `<response status="success"><result>`+devText)
		}, codes.FailedPrecondition},
		{"invalid content", func(w http.ResponseWriter, _ panosRequest) {
			_, _ = io.WriteString(w, `<response status="success"><result><zone><entry name="`+devText+`!"/></zone></result></response>`)
		}, codes.FailedPrecondition},
		{"api error", func(w http.ResponseWriter, _ panosRequest) {
			_, _ = io.WriteString(w, `<response status="error" code="403"><msg><line>`+devText+` `+panosTestKey+`</line></msg></response>`)
		}, codes.Unavailable},
		{"unauthorized", func(w http.ResponseWriter, _ panosRequest) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, devText+panosTestKey)
		}, codes.FailedPrecondition},
		{"redirect", func(w http.ResponseWriter, _ panosRequest) {
			w.Header().Set("Location", "https://192.0.2.1/api/")
			w.WriteHeader(http.StatusFound)
		}, codes.Unavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)
			e.srv.setReply(tc.reply)
			got, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_ZONES)
			if status.Code(err) != tc.code || got != nil {
				t.Fatalf("got %v, %v; want %v and no reply", got, err, tc.code)
			}
			if strings.Contains(err.Error(), devText) || strings.Contains(err.Error(), "192.0.2.1") {
				t.Fatalf("error repeats device text: %v", err)
			}
			if e.srv.hits.Load() != 1 {
				t.Fatalf("server saw %d requests, want 1 (no retry, no redirect follow)", e.srv.hits.Load())
			}
			e.assertNoSecret(tc.name, err.Error())
			if d := e.device(panosTestDevice); d.Blocked {
				t.Fatal("a refused reply must not block the device")
			}
		})
	}
}

// TestReadNetDevicePANOSOverCountIsIncomplete: more zones than the limit
// returns the first MaxZones zones, marked incomplete (never silently
// truncated).
func TestReadNetDevicePANOSOverCountIsIncomplete(t *testing.T) {
	e := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)
	var b strings.Builder
	b.WriteString(`<response status="success"><result><zone>`)
	for i := 0; i <= netdevcontract.MaxZones; i++ {
		fmt.Fprintf(&b, `<entry name="z%d"><network><layer3><member>ethernet1/%d</member></layer3></network></entry>`, i, i+1)
	}
	b.WriteString(`</zone></result></response>`)
	body := b.String()
	e.srv.setReply(func(w http.ResponseWriter, _ panosRequest) { _, _ = io.WriteString(w, body) })
	got, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_ZONES)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Incomplete || len(got.GetPanosZones().GetZones()) != netdevcontract.MaxZones {
		t.Fatalf("incomplete %v, %d zones; want incomplete and %d", got.Incomplete, len(got.GetPanosZones().GetZones()), netdevcontract.MaxZones)
	}
}

// TestReadNetDevicePANOSRedactsBeforeReturn: content outside the
// allowlist in an otherwise valid reply (secret-looking elements,
// attributes, a foreign subtree) never reaches the reply.
func TestReadNetDevicePANOSRedactsBeforeReturn(t *testing.T) {
	e := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)
	const hostile = `<response status="success"><result><rules>
<entry name="allow-web" uuid="00000000-0000-4000-8000-000000000001" secret="ATTR-SECRET">
<from><member>trust</member><pre-shared-key>PSK-SECRET</pre-shared-key></from>
<to><member>untrust</member></to><source><member>any</member></source><destination><member>any</member></destination>
<application><member>any</member></application><service><member>any</member></service><action>allow</action>
<profile-setting><profiles><virus><member>PROFILE-SECRET</member></virus></profiles></profile-setting>
<private-key>KEY-SECRET</private-key></entry></rules><mgt-config>MGT-SECRET</mgt-config></result></response>`
	e.srv.setReply(func(w http.ResponseWriter, _ panosRequest) { _, _ = io.WriteString(w, hostile) })
	got, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_SECURITY_RULES)
	if err != nil {
		t.Fatal(err)
	}
	text := prototext.Format(got)
	for _, s := range []string{"ATTR-SECRET", "PSK-SECRET", "PROFILE-SECRET", "KEY-SECRET", "MGT-SECRET"} {
		if strings.Contains(text, s) {
			t.Errorf("reply contains %s", s)
		}
		e.assertNoSecret("redaction", text)
		e.logs.mu.Lock()
		for _, r := range e.logs.records {
			if strings.Contains(fmt.Sprint(r.attrs), s) {
				t.Errorf("log contains %s", s)
			}
		}
		e.logs.mu.Unlock()
	}
	if rs := got.GetPanosSecurityRules().GetRules(); len(rs) != 1 || rs[0].Name != "allow-web" {
		t.Fatalf("rules %v", rs)
	}
}

// TestReadNetDevicePANOSRedactionRunsBeforeParser: content the ND-09
// parser would read but the allowlist drops never reaches the reply. A
// namespaced <n:description> matches the parser's description field
// (encoding/xml ignores the namespace there) but is not on the allowlist,
// which admits un-namespaced elements only; the same holds for a
// namespaced zone member. The audit line counts the dropped elements.
func TestReadNetDevicePANOSRedactionRunsBeforeParser(t *testing.T) {
	for _, tc := range []struct {
		name  string
		read  pb.NetDeviceRead
		reply string
		check func(*pb.ReadNetDeviceResponse) bool
	}{
		{"rule description", pb.NetDeviceRead_NET_DEVICE_READ_PANOS_SECURITY_RULES,
			strings.Replace(panosRuleReply("", "trust", "untrust"), "<action>allow</action>",
				`<action>allow</action><n:description xmlns:n="urn:x">NS-SECRET</n:description>`, 1),
			func(r *pb.ReadNetDeviceResponse) bool {
				rs := r.GetPanosSecurityRules().GetRules()
				return len(rs) == 1 && rs[0].Description == ""
			}},
		{"zone member", pb.NetDeviceRead_NET_DEVICE_READ_PANOS_ZONES,
			`<response status="success"><result><zone><entry name="trust"><network><layer3>` +
				`<member>ethernet1/2</member><n:member xmlns:n="urn:x">NS-SECRET</n:member>` +
				`</layer3></network></entry></zone></result></response>`,
			func(r *pb.ReadNetDeviceResponse) bool {
				zs := r.GetPanosZones().GetZones()
				return len(zs) == 1 && strings.Join(zs[0].Interfaces, ",") == "ethernet1/2"
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)
			e.srv.setReply(func(w http.ResponseWriter, _ panosRequest) { _, _ = io.WriteString(w, tc.reply) })
			got, err := e.readPANOS(tc.read)
			if err != nil {
				t.Fatal(err)
			}
			if text := prototext.Format(got); strings.Contains(text, "NS-SECRET") || !tc.check(got) {
				t.Fatalf("reply carries content outside the allowlist: %s", text)
			}
			audits := e.logs.find("netdev_read", "")
			if len(audits) != 1 || audits[0].attrs["dropped_elements"] != int64(1) {
				t.Fatalf("audit lines %v, want one with dropped_elements=1", audits)
			}
		})
	}
}

// TestReadNetDevicePANOSDiscardsReadAcrossIdentityChange: a new credential
// version, a block or a removal of the device while the request is in
// flight discards the result: no payload, a fixed error. (An admin
// rotation waits for the read on netDevCredWriteMu; the credential case
// writes the vault directly, the path the post-read re-check guards.)
func TestReadNetDevicePANOSDiscardsReadAcrossIdentityChange(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(e *panosEnv) error
	}{
		{"credential version changed", func(e *panosEnv) error {
			ref := netDevReadCredRef(e.device(panosTestDevice))
			value, _, err := e.svc.vault.OpenVersion(ref)
			if err != nil {
				return err
			}
			defer clear(value)
			v, err := e.svc.vault.Put(ref, value, "test")
			if err == nil && v != 2 {
				err = fmt.Errorf("credential version %d, want 2", v)
			}
			return err
		}},
		{"device blocked", func(e *panosEnv) error {
			_, err := e.db.BlockNetDevice(panosTestDevice, "test block")
			return err
		}},
		{"device removed", func(e *panosEnv) error {
			_, err := e.db.TombstoneNetDevice(panosTestDevice)
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)
			var changeErr error
			e.srv.setReply(func(w http.ResponseWriter, r panosRequest) {
				changeErr = tc.change(e)
				_, _ = w.Write(panosReplyFor(t, r.form))
			})
			got, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_ZONES)
			if changeErr != nil {
				t.Fatalf("change: %v", changeErr)
			}
			if status.Code(err) != codes.FailedPrecondition || got != nil ||
				status.Convert(err).Message() != status.Convert(errNetDevPANOSChanged).Message() {
				t.Fatalf("got %v, %v; want the discard error and no reply", got, err)
			}
			if a := e.logs.find("netdev_read", ""); len(a) != 0 {
				t.Fatalf("discarded read was audited as served: %v", a)
			}
			e.assertNoSecret(tc.name, err.Error())
		})
	}
}

// panosRuleReply is a security rulebase reply with one rule of the given
// rule-type element ("" leaves it out) and zone lists.
func panosRuleReply(ruleType, from, to string) string {
	rt := ""
	if ruleType != "" {
		rt = "<rule-type>" + ruleType + "</rule-type>"
	}
	zones := func(s string) string {
		var b strings.Builder
		for z := range strings.SplitSeq(s, ",") {
			b.WriteString("<member>" + z + "</member>")
		}
		return b.String()
	}
	return `<response status="success"><result><rules><entry name="r1" uuid="00000000-0000-4000-8000-000000000001">` + rt +
		`<from>` + zones(from) + `</from><to>` + zones(to) + `</to><source><member>any</member></source>` +
		`<destination><member>any</member></destination><application><member>any</member></application>` +
		`<service><member>any</member></service><action>allow</action></entry></rules></result></response>`
}

// TestReadNetDevicePANOSRuleTypeMarksIncomplete: the reply has no rule-type
// field, so only a universal rule (explicit or by default) is a complete
// read; an intrazone rule and an interzone rule (also one whose from and to
// zones overlap, which does not match traffic within one zone) mark the
// read incomplete. An unknown rule-type is refused, never taken as
// universal.
func TestReadNetDevicePANOSRuleTypeMarksIncomplete(t *testing.T) {
	for _, tc := range []struct {
		name, ruleType, from, to string
		wantIncomplete           bool
		wantErr                  bool
	}{
		{"default universal", "", "trust", "untrust", false, false},
		{"universal", "universal", "trust,dmz", "trust,dmz", false, false},
		{"intrazone", "intrazone", "trust", "trust", true, false},
		{"interzone", "interzone", "trust", "untrust", true, false},
		{"interzone overlapping zones", "interzone", "trust,dmz", "trust,dmz", true, false},
		{"unknown type", "crosszone", "trust", "untrust", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)
			body := panosRuleReply(tc.ruleType, tc.from, tc.to)
			e.srv.setReply(func(w http.ResponseWriter, _ panosRequest) { _, _ = io.WriteString(w, body) })
			got, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_SECURITY_RULES)
			if tc.wantErr {
				if status.Code(err) != codes.FailedPrecondition || got != nil {
					t.Fatalf("got %v, %v; want a refused read", got, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Incomplete != tc.wantIncomplete || len(got.GetPanosSecurityRules().GetRules()) != 1 {
				t.Fatalf("incomplete %v, rules %v; want incomplete %v and the rule kept", got.Incomplete,
					got.GetPanosSecurityRules().GetRules(), tc.wantIncomplete)
			}
		})
	}
}

// TestReadNetDevicePANOSUnmappedConditionMarksIncomplete: a rule with a
// match condition the reply has no field for (schedule, HIP, 5G, target,
// or any unreviewed element, fail closed) is returned in a read marked
// incomplete, with the condition's fixed label as the reason in the audit
// line and its value nowhere. Counter-probes: an "any" condition and the
// reviewed non-narrowing elements keep the read complete.
func TestReadNetDevicePANOSUnmappedConditionMarksIncomplete(t *testing.T) {
	for _, tc := range []struct {
		name, extra string
		reason      string // "" for a complete read
	}{
		{"schedule", `<schedule>SCHED-VAL</schedule>`, "schedule"},
		{"source-hip", `<source-hip><member>HIP-VAL</member></source-hip>`, "source-hip"},
		{"destination-hip", `<destination-hip><member>HIP-VAL</member></destination-hip>`, "destination-hip"},
		{"hip-profiles", `<hip-profiles><member>HIP-VAL</member></hip-profiles>`, "hip-profiles"},
		{"source-imsi", `<source-imsi><member>001010123456789</member></source-imsi>`, "source-imsi"},
		{"source-imei", `<source-imei><member>490154203237518</member></source-imei>`, "source-imei"},
		{"source-nw-slice", `<source-nw-slice><member>SLICE-VAL</member></source-nw-slice>`, "source-nw-slice"},
		{"target", `<target><devices><entry name="SERIAL-VAL"/></devices></target>`, "target"},
		{"unknown element", `<future-condition>FUT-VAL</future-condition>`, "unknown-element"},
		{"negate-destination", `<negate-destination>yes</negate-destination>`, "negate-destination"},
		{"any HIP and 5G", `<source-hip><member>any</member></source-hip><destination-hip><member>any</member></destination-hip>` +
			`<source-imsi><member>any</member></source-imsi>`, ""},
		{"target negate no", `<target><negate>no</negate></target>`, ""},
		{"non-narrowing elements", `<profile-setting><group><member>PROF-VAL</member></group></profile-setting>` +
			`<log-setting>LOG-VAL</log-setting><option><disable-server-response-inspection>no</disable-server-response-inspection></option>`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)
			body := strings.Replace(panosRuleReply("", "trust", "untrust"), "<action>allow</action>", "<action>allow</action>"+tc.extra, 1)
			e.srv.setReply(func(w http.ResponseWriter, _ panosRequest) { _, _ = io.WriteString(w, body) })
			got, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_SECURITY_RULES)
			if err != nil {
				t.Fatal(err)
			}
			if got.Incomplete != (tc.reason != "") || len(got.GetPanosSecurityRules().GetRules()) != 1 {
				t.Fatalf("incomplete %v, rules %v; want incomplete %v and the rule kept", got.Incomplete,
					got.GetPanosSecurityRules().GetRules(), tc.reason != "")
			}
			audits := e.logs.find("netdev_read", "")
			if len(audits) != 1 || audits[0].attrs["incomplete_reasons"] != tc.reason {
				t.Fatalf("audit lines %v, want one with incomplete_reasons=%q", audits, tc.reason)
			}
			text := prototext.Format(got) + fmt.Sprint(audits[0].attrs)
			for _, v := range []string{"SCHED-VAL", "SERIAL-VAL", "FUT-VAL", "PROF-VAL", "LOG-VAL", "SLICE-VAL", "HIP-VAL"} {
				if strings.Contains(text, v) {
					t.Errorf("reply or audit carries %q", v)
				}
			}
		})
	}
}

// panosNATReply is one NAT rule in a rules subtree reply, with extra
// elements.
func panosNATReply(extra string) string {
	return `<response status="success"><result><rules><entry name="n1" uuid="00000000-0000-4000-8000-0000000000c1">` +
		`<from><member>trust</member></from><to><member>untrust</member></to><source><member>any</member></source>` +
		`<destination><member>any</member></destination><service>any</service>` + extra + `</entry></rules></result></response>`
}

// TestReadNetDevicePANOSNATUnmappedMarksIncomplete: a NAT rule with an
// element that changes its match or translation without a reply field
// (to-interface, nat-type, target, active-active binding, dns-rewrite, or
// any unreviewed element, fail closed) is returned in a read marked
// incomplete, with the element's fixed label as the reason in the audit
// line and its value nowhere. Counter-probes: the defaults and the
// reviewed group-tag keep the read complete.
func TestReadNetDevicePANOSNATUnmappedMarksIncomplete(t *testing.T) {
	dnat := func(inner string) string {
		return `<destination-translation><translated-address>web-1</translated-address>` + inner + `</destination-translation>`
	}
	for _, tc := range []struct {
		name, extra string
		reason      string // "" for a complete read
	}{
		{"none", "", ""},
		{"to-interface", `<to-interface>ethernet1/9</to-interface>`, "to-interface"},
		{"nat-type", `<nat-type>nat64</nat-type>`, "nat-type"},
		{"target", `<target><devices><entry name="SERIAL-VAL"/></devices></target>`, "target"},
		{"active-active binding", `<active-active-device-binding>primary</active-active-device-binding>`, "active-active-device-binding"},
		{"dns-rewrite", dnat(`<dns-rewrite><direction>DNS-VAL</direction></dns-rewrite>`), "dns-rewrite"},
		{"unknown element", `<future-nat>FUT-VAL</future-nat>`, "unknown-element"},
		{"unknown in source translation", `<source-translation><dynamic-ip-and-port><interface-address>` +
			`<interface>ethernet1/1</interface><FUT-VAL/></interface-address></dynamic-ip-and-port></source-translation>`, "unknown-element"},
		{"unknown in destination translation", dnat(`<future>FUT-VAL</future>`), "unknown-element"},
		{"several", `<nat-type>nptv6</nat-type><to-interface>ethernet1/9</to-interface><future-nat/>`,
			"nat-type,to-interface,unknown-element"},
		{"defaults", `<to-interface>any</to-interface><nat-type>ipv4</nat-type><target><negate>no</negate></target>`, ""},
		{"group-tag", `<group-tag>GTAG-VAL</group-tag>`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)
			body := panosNATReply(tc.extra)
			e.srv.setReply(func(w http.ResponseWriter, _ panosRequest) { _, _ = io.WriteString(w, body) })
			got, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_NAT_RULES)
			if err != nil {
				t.Fatal(err)
			}
			if got.Incomplete != (tc.reason != "") || len(got.GetPanosNatRules().GetRules()) != 1 {
				t.Fatalf("incomplete %v, rules %v; want incomplete %v and the rule kept", got.Incomplete,
					got.GetPanosNatRules().GetRules(), tc.reason != "")
			}
			audits := e.logs.find("netdev_read", "")
			if len(audits) != 1 || audits[0].attrs["incomplete_reasons"] != tc.reason {
				t.Fatalf("audit lines %v, want one with incomplete_reasons=%q", audits, tc.reason)
			}
			text := prototext.Format(got) + fmt.Sprint(audits[0].attrs)
			for _, v := range []string{"SERIAL-VAL", "DNS-VAL", "FUT-VAL", "GTAG-VAL", "ethernet1/9"} {
				if strings.Contains(text, v) {
					t.Errorf("reply or audit carries %q", v)
				}
			}
		})
	}
}

// TestPANOSNATRulesUnmappedIsIncomplete: the mapping marks the read
// incomplete for every NAT rule with Unmapped set, whatever the label, and
// lists the labels sorted without duplicates; the parser's own Incomplete
// is kept.
func TestPANOSNATRulesUnmappedIsIncomplete(t *testing.T) {
	two := strings.Replace(panosNATReply(`<nat-type>nat64</nat-type><x/>`), "</rules>",
		`<entry name="n2"><from><member>trust</member></from><to><member>untrust</member></to><source><member>any</member></source>`+
			`<destination><member>any</member></destination><service>any</service><nat-type>nat64</nat-type></entry></rules>`, 1)
	res, err := parsePANOSNATRules([]byte(two))
	if err != nil {
		t.Fatal(err)
	}
	if !res.incomplete || strings.Join(res.reasons, ",") != "nat-type,unknown-element" || len(res.policy.NATRules) != 2 {
		t.Fatalf("incomplete %v, reasons %q, rules %d", res.incomplete, res.reasons, len(res.policy.NATRules))
	}
	res, err = parsePANOSNATRules([]byte(panosNATReply("")))
	if err != nil || res.incomplete || res.reasons != nil {
		t.Fatalf("plain rule: incomplete %v, reasons %q, %v", res.incomplete, res.reasons, err)
	}
}

// TestPANOSRuleUnexpressedListsEveryReason: the reasons are the rule type,
// the negations and the parser's Unmapped labels, all fixed strings.
func TestPANOSRuleUnexpressedListsEveryReason(t *testing.T) {
	r := panapi.Rule{Type: panapi.RuleTypeInterzone, NegateSource: true, NegateDestination: true,
		Unmapped: []string{panapi.UnmappedSchedule, panapi.UnmappedUnknown}}
	want := []string{"rule-type", "negate-source", "negate-destination", panapi.UnmappedSchedule, panapi.UnmappedUnknown}
	if got := panosRuleUnexpressed(r); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("reasons %q, want %q", got, want)
	}
	if panosRuleExpressible(panapi.Rule{Type: panapi.RuleTypeUniversal, Unmapped: []string{panapi.UnmappedTarget}}) {
		t.Fatal("a rule with an unmapped condition is expressible")
	}
}

// TestPANOSRuleExpressibleRefusesUnknownType: a rule type outside the known
// set (including the zero value) is never taken as universal, and negation
// is never expressible.
func TestPANOSRuleExpressibleRefusesUnknownType(t *testing.T) {
	for _, tc := range []struct {
		rule panapi.Rule
		want bool
	}{
		{panapi.Rule{Type: panapi.RuleTypeUniversal}, true},
		{panapi.Rule{Type: panapi.RuleTypeIntrazone}, false},
		{panapi.Rule{Type: panapi.RuleTypeInterzone}, false},
		{panapi.Rule{Type: ""}, false},
		{panapi.Rule{Type: "crosszone"}, false},
		{panapi.Rule{Type: panapi.RuleTypeUniversal, NegateSource: true}, false},
		{panapi.Rule{Type: panapi.RuleTypeUniversal, NegateDestination: true}, false},
	} {
		if got := panosRuleExpressible(tc.rule); got != tc.want {
			t.Errorf("%+v: expressible %v, want %v", tc.rule, got, tc.want)
		}
	}
}

// TestReadNetDevicePANOSOneReadPerDevice: while one read of a device is in
// flight a second one is refused as Unavailable before its lease is spent.
func TestReadNetDevicePANOSOneReadPerDevice(t *testing.T) {
	e := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	e.srv.setReply(func(w http.ResponseWriter, r panosRequest) {
		if calls.Add(1) == 1 {
			close(entered)
			<-release
		}
		_, _ = w.Write(panosReplyFor(t, r.form))
	})
	done := make(chan error, 1)
	go func() {
		_, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_ZONES)
		done <- err
	}()
	<-entered
	before := e.spentNoProbe(panosTestDevice)
	_, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_OBJECTS)
	if status.Code(err) != codes.Unavailable {
		t.Errorf("second read: %v, want Unavailable", err)
	}
	if after := e.spentNoProbe(panosTestDevice); after != before {
		t.Errorf("refused read spent the lease: %d -> %d", before, after)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("first read: %v", err)
	}
	if n := e.srv.hits.Load(); n != 1 {
		t.Fatalf("server saw %d requests, want 1", n)
	}
	// The slot is free again.
	if _, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_OBJECTS); status.Code(err) == codes.Unavailable {
		t.Fatalf("read after release: %v", err)
	}
}

// TestReadNetDevicePANOSObjectsReadsContainersOnly: the objects read
// requests each vsys1 object container, never /vsys; a refused reply to any
// one of them (here the last, an over-limit tag list) refuses the whole
// read without a partial payload.
func TestReadNetDevicePANOSObjectsReadsContainersOnly(t *testing.T) {
	e := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)
	e.srv.setReply(func(w http.ResponseWriter, r panosRequest) {
		if strings.HasSuffix(r.form.Get("xpath"), "/tag") {
			_, _ = io.WriteString(w, nestedXML(netdevcontract.MaxXMLDepth+1))
			return
		}
		_, _ = w.Write(panosReplyFor(t, r.form))
	})
	got, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_OBJECTS)
	if status.Code(err) != codes.FailedPrecondition || got != nil {
		t.Fatalf("got %v, %v; want a refused read and no reply", got, err)
	}
	var xpaths []string
	for _, q := range e.srv.requests() {
		xpaths = append(xpaths, strings.TrimPrefix(q.form.Get("xpath"), "/config/devices/entry[@name='localhost.localdomain']/vsys/entry[@name='vsys1']"))
	}
	if want := []string{"/address", "/address-group", "/service", "/service-group", "/tag"}; strings.Join(xpaths, " ") != strings.Join(want, " ") {
		t.Fatalf("requests %q, want %q", xpaths, want)
	}
	if a := e.logs.find("netdev_read", ""); len(a) != 0 {
		t.Fatalf("refused read audited as served: %v", a)
	}
}

// spentNoProbe counts the device's recorded reservations without adding
// any (spent() reserves probes and would consume the budget).
func (e *panosEnv) spentNoProbe(id string) int {
	e.t.Helper()
	n := 0
	for _, r := range panosReads {
		name, _ := netDeviceGrantRead(r)
		if _, ok, err := e.db.ReadActionLastRun(netDevActionKey(name), netDevBudgetKey(id)); err != nil {
			e.t.Fatal(err)
		} else if ok {
			n++
		}
	}
	return n
}

// TestReadNetDevicePANOSDiscardsReadAcrossVaultLock: a vault lock during
// the device request discards the result.
func TestReadNetDevicePANOSDiscardsReadAcrossVaultLock(t *testing.T) {
	e := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)
	e.srv.setReply(func(w http.ResponseWriter, r panosRequest) {
		e.svc.vault.Lock()
		_, _ = w.Write(panosReplyFor(t, r.form))
	})
	got, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_ZONES)
	if status.Code(err) != codes.FailedPrecondition || got != nil {
		t.Fatalf("got %v, %v; want FailedPrecondition and no reply", got, err)
	}
}

// TestReadNetDevicePANOSLockedVaultSendsNothing: with the vault locked
// the authorized read is refused without dialling.
func TestReadNetDevicePANOSLockedVaultSendsNothing(t *testing.T) {
	e := newPANOSEnv(t, "", netdevcontract.PinTLSLeaf)
	e.svc.vault.Lock()
	if _, err := e.readPANOS(pb.NetDeviceRead_NET_DEVICE_READ_PANOS_ZONES); err == nil {
		t.Fatal("read with locked vault succeeded")
	}
	if e.srv.hits.Load() != 0 {
		t.Fatal("request sent with locked vault")
	}
}

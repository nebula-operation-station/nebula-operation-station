// SPDX-License-Identifier: AGPL-3.0-or-later

package executor

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/prototext"

	"github.com/nebula-operation-station/nebula-operation-station/internal/cbsparse"
	"github.com/nebula-operation-station/nebula-operation-station/internal/permit"
	pb "github.com/nebula-operation-station/nebula-operation-station/internal/rpc/executorv1"
	"github.com/nebula-operation-station/nebula-operation-station/internal/schedgrant"
)

const (
	// cbsTestDevice is the switch the CBS read tests register; its
	// endpoint is never dialled, the test dialer maps it to loopback.
	cbsTestDevice = "lab-sw"
	cbsTestAddr   = "10.20.0.8"
	cbsTestUser   = "nos-read"
	cbsTestPrompt = "sw-lab1#"
	// cbsTestBanner is synthetic; it is plain text without a question.
	cbsTestBanner = "\r\nSYNTHETIC BANNER - authorised access only\r\n\r\n"
)

// cbsFixture reads a sanitized ND-06 fixture (documentation MACs and
// synthetic names only).
func cbsFixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "cbsparse", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// cbsServer is a loopback x/crypto/ssh server that plays a CBS350 shell.
type cbsServer struct {
	t       *testing.T
	ln      net.Listener
	hostKey ssh.Signer
	// clientPEM is the OpenSSH private key of the read account, stored in
	// the vault; no test output may contain any of it.
	clientPEM []byte
	clientPub ssh.PublicKey

	mu       sync.Mutex
	banner   string
	noPrompt bool              // the banner is not followed by the EXEC prompt
	outputs  map[string]string // command -> output (LF); the prompt follows
	replies  map[string]string // command -> raw bytes after the echo (no prompt)
	hook     func(cmd string)  // runs before the answer
	auth     func(user string, k ssh.PublicKey) bool
	cmds     []string
	conns    atomic.Int32 // TCP connections (probe included)
	auths    atomic.Int32 // public key auth attempts
}

func newCBSServer(t *testing.T) *cbsServer {
	t.Helper()
	_, hk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	host, err := ssh.NewSignerFromKey(hk)
	if err != nil {
		t.Fatal(err)
	}
	_, ck, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(ck, "")
	if err != nil {
		t.Fatal(err)
	}
	cs, err := ssh.NewSignerFromKey(ck)
	if err != nil {
		t.Fatal(err)
	}
	cs350 := map[string]string{
		"terminal datadump":           "",
		"show version":                cbsFixture(t, "version_cbs350.txt"),
		"show vlan":                   cbsFixture(t, "vlan_cbs350.txt"),
		"show interfaces status":      cbsFixture(t, "interfaces_status_cbs350.txt"),
		"show interfaces description": cbsFixture(t, "interfaces_description_cbs350.txt"),
		"show mac address-table":      cbsFixture(t, "mac_table_cbs350.txt"),
		"show lldp neighbors":         cbsFixture(t, "lldp_neighbors_cbs350.txt"),
	}
	s := &cbsServer{t: t, hostKey: host, clientPEM: pem.EncodeToMemory(blk), clientPub: cs.PublicKey(),
		banner: cbsTestBanner, outputs: cs350, replies: map[string]string{}}
	s.auth = func(user string, k ssh.PublicKey) bool {
		return user == cbsTestUser && string(k.Marshal()) == string(s.clientPub.Marshal())
	}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			s.auths.Add(1)
			s.mu.Lock()
			ok := s.auth(m.User(), k)
			s.mu.Unlock()
			if ok {
				return nil, nil
			}
			return nil, errors.New("denied")
		},
	}
	cfg.AddHostKey(host)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s.ln = ln
	var wg sync.WaitGroup
	t.Cleanup(func() { ln.Close(); wg.Wait() })
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.conns.Add(1)
			wg.Add(1)
			go func() { defer wg.Done(); s.serve(c, cfg) }()
		}
	}()
	return s
}

// pin is the registry pin of the server's host key.
func (s *cbsServer) pin() string {
	sum := sha256.Sum256(s.hostKey.PublicKey().Marshal())
	return hex.EncodeToString(sum[:])
}

func (s *cbsServer) commands() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.cmds...)
}

func (s *cbsServer) set(f func(s *cbsServer)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(s)
}

func (s *cbsServer) serve(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go func() {
			for r := range creqs {
				switch r.Type {
				case "pty-req":
					r.Reply(true, nil)
				case "shell":
					r.Reply(true, nil)
					go s.shell(ch)
				default:
					r.Reply(false, nil)
				}
			}
		}()
	}
}

func (s *cbsServer) shell(ch ssh.Channel) {
	defer ch.Close()
	s.mu.Lock()
	first := s.banner
	if !s.noPrompt {
		first += cbsTestPrompt
	}
	s.mu.Unlock()
	io.WriteString(ch, first)
	r := bufio.NewReader(ch)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimRight(line, "\r\n")
		s.mu.Lock()
		s.cmds = append(s.cmds, cmd)
		hook := s.hook
		raw, isRaw := s.replies[cmd]
		out, isOut := s.outputs[cmd]
		s.mu.Unlock()
		if hook != nil {
			hook(cmd)
		}
		io.WriteString(ch, cmd+"\r\n")
		switch {
		case isRaw:
			io.WriteString(ch, raw)
		case isOut:
			io.WriteString(ch, strings.ReplaceAll(out, "\n", "\r\n")+cbsTestPrompt)
		default:
			io.WriteString(ch, "% Unrecognized command\r\n"+cbsTestPrompt)
		}
	}
}

type cbsEnv struct {
	*netDevGrantEnv
	srv *cbsServer
}

// newCBSEnv registers the switch with pin (the server's own if empty),
// stores the server's client key as the read credential of user (or
// secret instead, if set) and grants every CBS read.
func newCBSEnv(t *testing.T, pin, user string, secret []byte) *cbsEnv {
	t.Helper()
	ge := newNetDevGrantEnv(t)
	srv := newCBSServer(t)
	if pin == "" {
		pin = srv.pin()
	}
	if secret == nil {
		secret = srv.clientPEM
	}
	reg := &NetDeviceRegistry{Store: ge.db, Vault: ge.svc.vault}
	req := cbsReq(cbsTestDevice, cbsTestAddr)
	req.Pin = pin
	if _, err := reg.RegisterNetDevice(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if _, v, err := ge.svc.netDevAdmin().SetCredential(context.Background(), NetDevCredential{DeviceID: cbsTestDevice,
		Username: user, Secret: secret, By: "admin"}); err != nil || v != 1 {
		t.Fatalf("set credential: v%d %v", v, err)
	}
	ge.svc.transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != cbsTestAddr+":22" {
			return nil, fmt.Errorf("unexpected dial to %s", address)
		}
		var d net.Dialer
		return d.DialContext(ctx, network, srv.ln.Addr().String())
	}
	ge.grant(schedgrant.NetDeviceMaxRunBudget, 900, permit.DefaultReadGrantLifetime,
		ge.target(cbsTestDevice, schedgrant.NetDeviceReadCBSVersion, schedgrant.NetDeviceReadCBSVLANs,
			schedgrant.NetDeviceReadCBSInterfaces, schedgrant.NetDeviceReadCBSMACTable, schedgrant.NetDeviceReadCBSLLDP))
	return &cbsEnv{netDevGrantEnv: ge, srv: srv}
}

func (e *cbsEnv) read(r pb.NetDeviceRead) (*pb.ReadNetDeviceResponse, error) {
	return e.svc.ReadNetDevice(context.Background(), &pb.ReadNetDeviceRequest{DeviceId: cbsTestDevice, Read: r})
}

// assertNoSecret fails if any part of the private key, the vault
// reference or the raw banner shows up in outputs or the logs.
func (e *cbsEnv) assertNoSecret(what string, outputs ...string) {
	e.t.Helper()
	e.logs.mu.Lock()
	for _, r := range e.logs.records {
		outputs = append(outputs, fmt.Sprintf("%s %v", r.msg, r.attrs))
	}
	e.logs.mu.Unlock()
	leaks := []string{"-rc", "PRIVATE KEY", "SYNTHETIC BANNER"}
	for _, line := range strings.Split(string(e.srv.clientPEM), "\n") {
		if len(line) >= 16 && !strings.HasPrefix(line, "-----") {
			leaks = append(leaks, line[:16])
		}
	}
	for _, s := range outputs {
		for _, leak := range leaks {
			if strings.Contains(s, leak) {
				e.t.Fatalf("%s: output contains %q: %s", what, leak, s)
			}
		}
	}
}

// TestReadNetDeviceCBSReturnsTypedReads: each CBS read logs in with the
// pinned host key, disables paging and sends exactly its allowlisted
// commands in one shell session, and returns what the ND-06 parser reads
// from the fixture under the device's trust generation. No key, vault
// reference or banner appears in a reply or a log line.
func TestReadNetDeviceCBSReturnsTypedReads(t *testing.T) {
	e := newCBSEnv(t, "", cbsTestUser, nil)
	gen := e.device(cbsTestDevice).TrustGeneration
	wantCmds := map[pb.NetDeviceRead][]string{
		pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION:    {"show version"},
		pb.NetDeviceRead_NET_DEVICE_READ_CBS_VLANS:      {"show vlan"},
		pb.NetDeviceRead_NET_DEVICE_READ_CBS_INTERFACES: {"show interfaces status", "show interfaces description"},
		pb.NetDeviceRead_NET_DEVICE_READ_CBS_MAC_TABLE:  {"show mac address-table"},
		pb.NetDeviceRead_NET_DEVICE_READ_CBS_LLDP:       {"show lldp neighbors"},
	}
	var texts []string
	for _, r := range cbsReads {
		before := len(e.srv.commands())
		got, err := e.read(r)
		if err != nil {
			t.Fatalf("%v: %v", r, err)
		}
		if got.DeviceId != cbsTestDevice || got.TrustGeneration != gen || got.ObservedAtUnix != e.clock.Now().Unix() {
			t.Errorf("%v: header %v", r, got)
		}
		want := append([]string{"terminal datadump"}, wantCmds[r]...)
		if cmds := e.srv.commands()[before:]; strings.Join(cmds, "|") != strings.Join(want, "|") {
			t.Errorf("%v: device received %q, want %q", r, cmds, want)
		}
		texts = append(texts, prototext.Format(got))
	}
	e.assertNoSecret("reads", texts...)

	// Payloads match the parsers.
	e.clock.Add(16 * time.Minute)
	v, err := e.read(pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION)
	if err != nil {
		t.Fatal(err)
	}
	if cv := v.GetCbsVersion(); cv.Model != "CBS350-24T-4G" || cv.Firmware != "3.2.1.5" || cv.Serial != "PSZ00000001" || v.Incomplete {
		t.Errorf("version %v incomplete %v", cv, v.Incomplete)
	}
	vl, err := e.read(pb.NetDeviceRead_NET_DEVICE_READ_CBS_VLANS)
	if err != nil {
		t.Fatal(err)
	}
	pv, pinc, err := cbsparse.ParseVLANs([]byte(cbsFixture(t, "vlan_cbs350.txt")))
	if err != nil || len(vl.GetCbsVlans().GetVlans()) != len(pv) || len(pv) == 0 || vl.Incomplete != pinc {
		t.Errorf("vlans: %d, parser %d (%v), incomplete %v/%v", len(vl.GetCbsVlans().GetVlans()), len(pv), err, vl.Incomplete, pinc)
	}
	ifs, err := e.read(pb.NetDeviceRead_NET_DEVICE_READ_CBS_INTERFACES)
	if err != nil {
		t.Fatal(err)
	}
	ports := ifs.GetCbsInterfaces().GetPorts()
	if len(ports) == 0 || ports[0].Name != "gi1/0/1" || ports[0].OperState != pb.NetDevLinkState_NET_DEV_LINK_STATE_UP ||
		ports[0].GetSpeedMbps() != 1000 || ports[0].Description != "synthetic access port 1" ||
		ports[0].Mode != pb.NetDevPortMode_NET_DEV_PORT_MODE_UNKNOWN || ports[0].AdminState != pb.NetDevLinkState_NET_DEV_LINK_STATE_UNKNOWN {
		t.Errorf("first port %v", ports[0])
	}
	if ports[2].OperState != pb.NetDevLinkState_NET_DEV_LINK_STATE_DOWN || ports[2].SpeedMbps != nil {
		t.Errorf("third port %v", ports[2])
	}
	mac, err := e.read(pb.NetDeviceRead_NET_DEVICE_READ_CBS_MAC_TABLE)
	if err != nil {
		t.Fatal(err)
	}
	pm, _, err := cbsparse.ParseMACTable([]byte(cbsFixture(t, "mac_table_cbs350.txt")))
	if err != nil || len(mac.GetCbsMacTable().GetEntries()) != len(pm) || len(pm) == 0 {
		t.Fatalf("mac: %d, parser %d (%v)", len(mac.GetCbsMacTable().GetEntries()), len(pm), err)
	}
	for i, en := range mac.GetCbsMacTable().GetEntries() {
		if en.Mac != pm[i].MAC || en.Vlan != uint32(pm[i].VLAN) || en.Port != pm[i].Port {
			t.Errorf("mac %d: %v, parser %v", i, en, pm[i])
		}
	}
	ll, err := e.read(pb.NetDeviceRead_NET_DEVICE_READ_CBS_LLDP)
	if err != nil {
		t.Fatal(err)
	}
	ns := ll.GetCbsLldp().GetNeighbors()
	if len(ns) == 0 || ns[0].LocalPort != "gi1/0/1" || ns[0].ChassisId != "00:00:5e:00:53:a1" || ns[0].PortId != "eth0" ||
		ns[0].SystemName != "pve-node-a" {
		t.Errorf("first neighbor %v", ns)
	}
	// One credentialed login per read, nothing else authenticates.
	if a := e.srv.auths.Load(); a != int32(2*len(cbsReads)) {
		t.Errorf("auth attempts %d, want %d", a, 2*len(cbsReads))
	}
}

// TestReadNetDeviceCBSWrongPinBlocksBeforeLogin: a host key whose SHA-256 is
// not the pin stops the read before authentication: the device sees no
// user name, key or command, the device is blocked, and the next read is
// refused before any connection.
func TestReadNetDeviceCBSWrongPinBlocksBeforeLogin(t *testing.T) {
	e := newCBSEnv(t, strings.Repeat("5a", 32), cbsTestUser, nil)
	got, err := e.read(pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION)
	if status.Code(err) != codes.FailedPrecondition || got != nil || err.Error() != errNetDevCBSPin.Error() {
		t.Fatalf("got %v, %v; want %v", got, err, errNetDevCBSPin)
	}
	if a := e.srv.auths.Load(); a != 0 {
		t.Fatalf("%d auth attempts despite the pin mismatch", a)
	}
	if cmds := e.srv.commands(); len(cmds) != 0 {
		t.Fatalf("device received %q", cmds)
	}
	d := e.device(cbsTestDevice)
	if !d.Blocked || d.BlockReason != netDevCBSPinMismatchReason {
		t.Fatalf("device blocked %v reason %q", d.Blocked, d.BlockReason)
	}
	for _, leak := range []string{e.srv.pin(), cbsTestAddr, "SHA256:"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("error repeats %q", leak)
		}
	}
	e.assertNoSecret("pin mismatch", err.Error())
	conns := e.srv.conns.Load()
	e.clock.Add(16 * time.Minute)
	if _, err := e.read(pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION); status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("read of blocked device: %v", err)
	}
	if e.srv.conns.Load() != conns {
		t.Fatal("blocked device was dialled")
	}
}

// TestReadNetDeviceCBSPromptTrapsAbortWithoutAnswer: every trap from the
// handbook ("Fallstricke bei CBS-Auto-Login und Prompt") ends the read
// with the fixed prompt error, and the driver never sends an answer: an
// in-band login before the first prompt, a pager, a confirmation, a
// configuration-mode prompt, a changed host name and an interactive banner.
func TestReadNetDeviceCBSPromptTrapsAbortWithoutAnswer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		banner string            // replaces the banner + prompt sequence when set
		reply  map[string]string // raw replies
		sent   []string          // what the device may have received
	}{
		{name: "in-band login", banner: "\r\nUser Name:", sent: nil},
		{name: "password prompt", banner: "\r\nPassword:", sent: nil},
		{name: "interactive banner", banner: "\r\nPress any key to continue", sent: nil},
		{name: "pager", reply: map[string]string{"show version": "Model : CBS350\r\nMore: <space>,  Quit: q or CTRL+Z, One line: <return> "},
			sent: []string{"terminal datadump", "show version"}},
		{name: "more marker", reply: map[string]string{"show version": "Model : CBS350\r\n--More--"},
			sent: []string{"terminal datadump", "show version"}},
		{name: "confirmation", reply: map[string]string{"show version": "Continue? (y/n) "},
			sent: []string{"terminal datadump", "show version"}},
		{name: "config mode", reply: map[string]string{"show version": "sw-lab1(config)#"},
			sent: []string{"terminal datadump", "show version"}},
		{name: "other host name", reply: map[string]string{"show version": "Model : x\r\nother-sw#"},
			sent: []string{"terminal datadump", "show version"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newCBSEnv(t, "", cbsTestUser, nil)
			e.srv.set(func(s *cbsServer) {
				if tc.banner != "" {
					// The banner ends in the trap; no EXEC prompt follows.
					s.banner, s.noPrompt = tc.banner, true
				}
				for k, v := range tc.reply {
					s.replies[k] = v
				}
			})
			got, err := e.read(pb.NetDeviceRead_NET_DEVICE_READ_CBS_VERSION)
			if got != nil || err == nil || err.Error() != errNetDevCBSPrompt.Error() {
				t.Fatalf("got %v, %v; want %v", got, err, errNetDevCBSPrompt)
			}
			if cmds := e.srv.commands(); strings.Join(cmds, "|") != strings.Join(tc.sent, "|") {
				t.Fatalf("device received %q, want %q", cmds, tc.sent)
			}
			if e.device(cbsTestDevice).Blocked {
				t.Fatal("a prompt trap blocked the device")
			}
			e.assertNoSecret(tc.name, err.Error())
		})
	}
}

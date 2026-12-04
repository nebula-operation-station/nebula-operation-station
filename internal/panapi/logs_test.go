// SPDX-License-Identifier: AGPL-3.0-or-later

package panapi

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nebula-operation-station/nebula-operation-station/internal/netdevcontract"
)

var logTestHour = time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)

const (
	logTrafficUUID = "0b6f6d6e-1a2b-4c3d-8e9f-001122334455"
	logTestJobID   = 42
)

// trafficFields is one valid traffic entry, field by field.
func trafficFields() [][2]string {
	return [][2]string{
		{"time_generated", "2026/12/04 10:15:03"}, {"src", "10.0.0.5"}, {"dst", "192.0.2.9"}, {"dport", "443"},
		{"proto", "tcp"}, {"app", "ssl"}, {"action", "allow"}, {"rule", "allow-web"}, {"rule_uuid", logTrafficUUID},
		{"from", "lan"}, {"to", "wan"}, {"bytes", "1200"}, {"repeatcnt", "2"},
	}
}

func threatFields() [][2]string {
	return [][2]string{
		{"time_generated", "2026/12/04 10:59:59"}, {"src", "10.0.0.5"}, {"dst", "192.0.2.9"}, {"app", "web-browsing"},
		{"action", "reset-both"}, {"rule", "allow-web"}, {"from", "lan"}, {"to", "wan"}, {"tid", "39040"},
		{"threatid", "Eicar Test File(39040)"}, {"severity", "medium"}, {"direction", "server-to-client"},
	}
}

func xmlEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '&':
			b.WriteString("&amp;")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func entryXML(fields [][2]string) string {
	var b strings.Builder
	b.WriteString(`<entry logid="7000000000000000001">`)
	for _, f := range fields {
		fmt.Fprintf(&b, "<%s>%s</%s>", f[0], xmlEscape(f[1]), f[0])
	}
	b.WriteString("</entry>")
	return b.String()
}

func logReply(id uint64, status string, entries ...string) []byte {
	return []byte(fmt.Sprintf(`<response status="success"><result><job><tenq>10:00:00</tenq><id>%d</id>`+
		`<status>%s</status><cached-logs>%d</cached-logs></job><log><logs count="%d" progress="100">%s</logs></log>`+
		`</result></response>`, id, status, len(entries), len(entries), strings.Join(entries, "")))
}

func TestLogQueryRequestIsFixed(t *testing.T) {
	req, err := LogQueryRequest(netdevcontract.FWLogTraffic, logTestHour, 3)
	if err != nil {
		t.Fatal(err)
	}
	if !req.valid() || req.maxBytes != MaxOtherResponseBytes {
		t.Fatal("query request not valid")
	}
	got, err := url.ParseQuery(req.body())
	if err != nil {
		t.Fatal(err)
	}
	want := url.Values{
		"type": {"log"}, "log-type": {"traffic"}, "nlogs": {"1250"}, "skip": {"3750"}, "dir": {"forward"},
		"query": {"(time_generated geq '2026/12/04 10:00:00') and (time_generated leq '2026/12/04 10:59:59')"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("form %v, want %v", got, want)
	}
	res, err := LogResultRequest(logTestJobID)
	if err != nil || !res.valid() || res.body() != "action=get&job-id=42&type=log" ||
		res.maxBytes != int64(netdevcontract.MaxPANOSLogResponseBytes) {
		t.Fatalf("result request %q %v", res.body(), err)
	}
}

func TestLogQueryRequestRefusesOtherInput(t *testing.T) {
	for name, tc := range map[string]struct {
		typ  netdevcontract.FWLogType
		hour time.Time
		page int
	}{
		"type url":     {"url", logTestHour, 0},
		"type empty":   {"", logTestHour, 0},
		"hour minute":  {netdevcontract.FWLogTraffic, logTestHour.Add(time.Minute), 0},
		"hour nano":    {netdevcontract.FWLogTraffic, logTestHour.Add(1), 0},
		"hour local":   {netdevcontract.FWLogTraffic, logTestHour.In(time.FixedZone("x", 7200)), 0},
		"page < 0":     {netdevcontract.FWLogTraffic, logTestHour, -1},
		"page too far": {netdevcontract.FWLogTraffic, logTestHour, netdevcontract.MaxFWLogPagesPerHour},
	} {
		if _, err := LogQueryRequest(tc.typ, tc.hour, tc.page); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := LogResultRequest(0); !errors.Is(err, ErrInvalidRequest) {
		t.Errorf("job 0: %v", err)
	}
	// A Request built without a constructor is never sent.
	if (Request{typ: "log"}).valid() || (Request{typ: "log", form: "x", cmd: "y", maxBytes: 1}).valid() {
		t.Fatal("hand-built log request accepted")
	}
}

func TestParseLogJobEnqueued(t *testing.T) {
	ok := `<response status="success"><result><msg><line>query job enqueued with jobid 42</line></msg><job>42</job></result></response>`
	if id, err := ParseLogJobEnqueued([]byte(ok)); err != nil || id != 42 {
		t.Fatalf("%d %v", id, err)
	}
	for name, body := range map[string]string{
		"no job":   `<response status="success"><result><msg><line>x</line></msg></result></response>`,
		"two jobs": `<response status="success"><result><job>1</job><job>2</job></result></response>`,
		"job 0":    `<response status="success"><result><job>0</job></result></response>`,
		"job text": `<response status="success"><result><job>4x</job></result></response>`,
		"job long": `<response status="success"><result><job>99999999999999999999</job></result></response>`,
		"api err":  `<response status="error" code="17"><msg>bad</msg></response>`,
		"doctype":  `<!DOCTYPE r [<!ENTITY x "y">]><response status="success"><result><job>&x;</job></result></response>`,
	} {
		if _, err := ParseLogJobEnqueued([]byte(body)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestParseLogPageTraffic(t *testing.T) {
	second := trafficFields()
	second[1][1] = "::ffff:10.0.0.6" // IPv4-mapped: unmapped
	second[4][1] = "17"
	page, err := ParseLogPage(logReply(logTestJobID, "FIN", entryXML(trafficFields()), entryXML(second)),
		netdevcontract.FWLogTraffic, logTestJobID, logTestHour)
	if err != nil {
		t.Fatal(err)
	}
	if !page.Done || page.Seen != 2 || page.Invalid != 0 || len(page.Records) != 2 {
		t.Fatalf("page %+v", page)
	}
	r := page.Records[0]
	if r.Src.String() != "10.0.0.5" || r.Dst.String() != "192.0.2.9" || r.DstPort != 443 || r.Proto != 6 ||
		r.Application != "ssl" || r.Action != "allow" || r.Rule != "allow-web" || r.RuleUUID != logTrafficUUID ||
		r.SrcZone != "lan" || r.DstZone != "wan" || r.Bytes != 1200 || r.Sessions != 2 ||
		!r.Time.Equal(logTestHour.Add(15*time.Minute+3*time.Second)) {
		t.Fatalf("record %+v", r)
	}
	if page.Records[1].Src.String() != "10.0.0.6" || page.Records[1].Proto != 17 {
		t.Fatalf("second record %+v", page.Records[1])
	}
}

func TestParseLogPageThreat(t *testing.T) {
	page, err := ParseLogPage(logReply(logTestJobID, "FIN", entryXML(threatFields())),
		netdevcontract.FWLogThreat, logTestJobID, logTestHour)
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Records) != 1 {
		t.Fatalf("page %+v", page)
	}
	r := page.Records[0]
	if r.ThreatID != 39040 || r.ThreatName != "Eicar Test File" || r.Severity != "medium" ||
		r.Direction != "server-to-client" || r.Action != "reset-both" || r.Sessions != 1 || r.Bytes != 0 {
		t.Fatalf("record %+v", r)
	}
}

func TestParseLogPageRunningJob(t *testing.T) {
	for _, st := range []string{"ACT", "PEND"} {
		page, err := ParseLogPage(logReply(logTestJobID, st, entryXML(trafficFields())), netdevcontract.FWLogTraffic,
			logTestJobID, logTestHour)
		if err != nil || page.Done || len(page.Records) != 0 {
			t.Fatalf("%s: %+v %v", st, page, err)
		}
	}
	if _, err := ParseLogPage(logReply(logTestJobID, "FAIL"), netdevcontract.FWLogTraffic, logTestJobID,
		logTestHour); !errors.Is(err, ErrLogJobFailed) {
		t.Fatalf("FAIL: %v", err)
	}
}

// TestLogMinimisationDropsEveryForbiddenField has one case per field ADR
// 0012 D5 drops always: the field carries a marker value next to a valid
// record, and the marker appears nowhere in the parsed page.
func TestLogMinimisationDropsEveryForbiddenField(t *testing.T) {
	forbidden := []string{
		// source-user and every User-ID field
		"srcuser", "dstuser", "src_user", "dst_user", "user", "userid", "user_agent", "src_uuid", "dst_uuid",
		// URLs and URL categories per request
		"url", "misc", "referer", "category", "url_category_list", "url_idx",
		// file names and hashes
		"filename", "filedigest", "filetype", "file_hash",
		// packet captures
		"pcap_id", "pcap",
		// X-Forwarded-For
		"xff", "xff_ip",
		// host names
		"src_host", "dst_host", "hostname", "src_hostname", "dst_hostname",
		// device serials of endpoints
		"src_dvc_serial", "dst_dvc_serial", "serial", "src_mac", "dst_mac",
		// session IDs
		"sessionid", "session_id", "parent_session_id",
		// NAT-translated source ports (and NAT addresses)
		"natsport", "natsrc", "natdport", "natdst",
	}
	for _, typ := range []netdevcontract.FWLogType{netdevcontract.FWLogTraffic, netdevcontract.FWLogThreat} {
		for _, field := range forbidden {
			t.Run(string(typ)+"/"+field, func(t *testing.T) {
				marker := "LEAKMARK-" + field
				fields := trafficFields()
				if typ == netdevcontract.FWLogThreat {
					fields = threatFields()
				}
				fields = append(fields, [2]string{field, marker})
				page, err := ParseLogPage(logReply(logTestJobID, "FIN", entryXML(fields)), typ, logTestJobID, logTestHour)
				if err != nil {
					t.Fatal(err)
				}
				if len(page.Records) != 1 || page.Invalid != 0 {
					t.Fatalf("record with a dropped field not kept: %+v", page)
				}
				if dump := fmt.Sprintf("%#v", page); strings.Contains(dump, "LEAKMARK") {
					t.Fatalf("forbidden field %s reached the parsed page", field)
				}
			})
		}
	}
}

func TestParseLogPageCountsInvalidRecords(t *testing.T) {
	set := func(name, value string) [][2]string {
		f := trafficFields()
		for i := range f {
			if f[i][0] == name {
				f[i][1] = value
				return f
			}
		}
		return append(f, [2]string{name, value})
	}
	drop := func(name string) [][2]string {
		var out [][2]string
		for _, f := range trafficFields() {
			if f[0] != name {
				out = append(out, f)
			}
		}
		return out
	}
	cases := map[string][][2]string{
		"before hour":      set("time_generated", "2026/12/04 09:59:59"),
		"after hour":       set("time_generated", "2026/12/04 11:00:00"),
		"bad time":         set("time_generated", "2026-12-04T10:00:00Z"),
		"zone id":          set("src", "fe80::1%eth0"),
		"bad address":      set("dst", "10.0.0.256"),
		"hostname as addr": set("dst", "example.org"),
		"port 65536":       set("dport", "65536"),
		"port sign":        set("dport", "-1"),
		"proto unknown":    set("proto", "sctp"),
		"proto 256":        set("proto", "256"),
		"action unknown":   set("action", "alert"),
		"uuid upper":       set("rule_uuid", strings.ToUpper(logTrafficUUID)),
		"uuid short":       set("rule_uuid", "0b6f"),
		"app control":      set("app", "ss\u0085l"),                   // C1 control: valid XML, not printable
		"app bidi":         set("app", "ss"+string(rune(0x202e))+"l"), // RIGHT-TO-LEFT OVERRIDE
		"zone bidi":        set("to", "w"+string(rune(0x2066))+"an"),  // LEFT-TO-RIGHT ISOLATE
		"rule long":        set("rule", strings.Repeat("r", netdevcontract.MaxFWLogTextBytes+1)),
		"zone empty":       set("from", ""),
		"bytes text":       set("bytes", "1k"),
		"repeatcnt 0":      set("repeatcnt", "0"),
		"no src":           drop("src"),
		"no rule_uuid":     drop("rule_uuid"),
		"no time":          drop("time_generated"),
		"repeated src":     append(trafficFields(), [2]string{"src", "10.9.9.9"}),
	}
	for name, fields := range cases {
		t.Run(name, func(t *testing.T) {
			page, err := ParseLogPage(logReply(logTestJobID, "FIN", entryXML(trafficFields()), entryXML(fields)),
				netdevcontract.FWLogTraffic, logTestJobID, logTestHour)
			if err != nil {
				t.Fatal(err)
			}
			if page.Seen != 2 || page.Invalid != 1 || len(page.Records) != 1 {
				t.Fatalf("seen %d invalid %d kept %d", page.Seen, page.Invalid, len(page.Records))
			}
		})
	}
	threat := map[string][2]string{
		"severity": {"severity", "severe"}, "direction": {"direction", "both"}, "tid": {"tid", "x"},
		"action": {"action", "drop-icmp"}, "name": {"threatid", "(39040)"},
	}
	for name, kv := range threat {
		t.Run("threat "+name, func(t *testing.T) {
			f := threatFields()
			for i := range f {
				if f[i][0] == kv[0] {
					f[i][1] = kv[1]
				}
			}
			page, err := ParseLogPage(logReply(logTestJobID, "FIN", entryXML(f)), netdevcontract.FWLogThreat, logTestJobID, logTestHour)
			if err != nil || page.Invalid != 1 || len(page.Records) != 0 {
				t.Fatalf("%+v %v", page, err)
			}
		})
	}
}

func TestParseLogPageRefusesHostileReplies(t *testing.T) {
	entry := entryXML(trafficFields())
	big := strings.Repeat("A", netdevcontract.MaxPANOSLogResponseBytes)
	deep := strings.Repeat("<a>", netdevcontract.MaxXMLDepth+1) + strings.Repeat("</a>", netdevcontract.MaxXMLDepth+1)
	tooMany := make([]string, netdevcontract.FWLogPageRecords+1)
	short := `<entry><src>1</src></entry>`
	for i := range tooMany {
		tooMany[i] = short
	}
	cases := map[string]struct {
		body []byte
		want error
	}{
		"other job":   {logReply(7, "FIN", entry), ErrInvalidLog},
		"status ??":   {logReply(logTestJobID, "DONE", entry), ErrUnknownJobState},
		"two jobs":    {[]byte(`<response status="success"><result><job><id>42</id><status>FIN</status></job><job><id>42</id><status>FIN</status></job></result></response>`), ErrInvalidLog},
		"no job":      {[]byte(`<response status="success"><result><log><logs count="0"/></log></result></response>`), ErrInvalidLog},
		"count lies":  {[]byte(`<response status="success"><result><job><id>42</id><status>FIN</status></job><log><logs count="3">` + entry + `</logs></log></result></response>`), ErrInvalidLog},
		"two logs":    {[]byte(`<response status="success"><result><job><id>42</id><status>FIN</status></job><log><logs>` + entry + `</logs><logs>` + entry + `</logs></log></result></response>`), ErrInvalidLog},
		"over nlogs":  {logReply(logTestJobID, "FIN", tooMany...), ErrInvalidLog},
		"doctype":     {[]byte(`<!DOCTYPE response [<!ENTITY e "x">]>` + string(logReply(logTestJobID, "FIN", entry))), ErrMalformedResponse},
		"entity":      {[]byte(strings.Replace(string(logReply(logTestJobID, "FIN", entry)), "ssl", "&e;", 1)), ErrMalformedResponse},
		"oversize":    {[]byte(`<response status="success"><result><job><id>42</id><status>FIN</status></job><x>` + big + `</x></result></response>`), ErrXMLLimit},
		"deep":        {[]byte(`<response status="success"><result>` + deep + `</result></response>`), ErrXMLLimit},
		"long text":   {[]byte(strings.Replace(string(logReply(logTestJobID, "FIN", entry)), "ssl", strings.Repeat("s", netdevcontract.MaxXMLTextBytes+1), 1)), ErrXMLLimit},
		"bad utf8":    {[]byte(strings.Replace(string(logReply(logTestJobID, "FIN", entry)), "ssl", "s\xffl", 1)), ErrMalformedResponse},
		"api error":   {[]byte(`<response status="error" code="13"><msg><line>x</line></msg></response>`), ErrAPIStatus},
		"not closed":  {[]byte(`<response status="success"><result>`), ErrMalformedResponse},
		"trailing":    {append(logReply(logTestJobID, "FIN", entry), "<x/>"...), ErrMalformedResponse},
		"wrong root":  {[]byte(`<reply status="success"/>`), ErrMalformedResponse},
		"charset":     {[]byte(`<?xml version="1.0" encoding="ISO-8859-1"?>` + string(logReply(logTestJobID, "FIN", entry))), ErrMalformedResponse},
		"id repeated": {[]byte(`<response status="success"><result><job><id>42</id><id>42</id><status>FIN</status></job></result></response>`), ErrInvalidLog},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseLogPage(tc.body, netdevcontract.FWLogTraffic, logTestJobID, logTestHour)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if err != nil && strings.Contains(err.Error(), "LEAK") {
				t.Fatal("device text in error")
			}
		})
	}
}

// TestFullLogPageOfRealisticEntriesStaysUnderXMLLimit sends a full page of
// FWLogPageRecords entries, each padded to FWLogMaxEntryElements elements
// like a real PAN-OS entry with all its non-allowlisted fields, through
// the ND-09 checks and the parser: it must parse, not fail with xml_limit.
func TestFullLogPageOfRealisticEntriesStaysUnderXMLLimit(t *testing.T) {
	for _, typ := range []netdevcontract.FWLogType{netdevcontract.FWLogTraffic, netdevcontract.FWLogThreat} {
		t.Run(string(typ), func(t *testing.T) {
			fields := trafficFields()
			if typ == netdevcontract.FWLogThreat {
				fields = threatFields()
			}
			for i := len(fields); i < netdevcontract.FWLogMaxEntryElements-1; i++ { // -1: the entry element
				fields = append(fields, [2]string{fmt.Sprintf("extra_field_%03d", i), "0x8000000000000000"})
			}
			entry := entryXML(fields)
			if n := strings.Count(entry, "</"); n != netdevcontract.FWLogMaxEntryElements {
				t.Fatalf("entry has %d elements, want %d", n, netdevcontract.FWLogMaxEntryElements)
			}
			entries := make([]string, netdevcontract.FWLogPageRecords)
			for i := range entries {
				entries[i] = entry
			}
			body := logReply(logTestJobID, "FIN", entries...)
			if elems := strings.Count(string(body), "</") + strings.Count(string(body), "/>"); 2*elems > MaxXMLElements {
				t.Fatalf("full page has %d elements, more than half of %d", elems, MaxXMLElements)
			}
			if err := checkResponse(body); err != nil {
				t.Fatalf("ND-09 check refused a full page: %v", err)
			}
			page, err := ParseLogPage(body, typ, logTestJobID, logTestHour)
			if err != nil {
				t.Fatalf("full page refused: %v", err)
			}
			if page.Seen != netdevcontract.FWLogPageRecords || len(page.Records) != netdevcontract.FWLogPageRecords {
				t.Fatalf("seen %d, kept %d, want %d", page.Seen, len(page.Records), netdevcontract.FWLogPageRecords)
			}
		})
	}
}

func TestParseLogPageErrorsCarryNoDeviceText(t *testing.T) {
	f := trafficFields()
	f[1][1] = "SECRET-ADDR"
	body := logReply(9, "FIN", entryXML(f))
	_, err := ParseLogPage(body, netdevcontract.FWLogTraffic, logTestJobID, logTestHour)
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("%v", err)
	}
}

func FuzzParseLogPage(f *testing.F) {
	f.Add(logReply(logTestJobID, "FIN", entryXML(trafficFields())), false)
	f.Add(logReply(logTestJobID, "FIN", entryXML(threatFields())), true)
	f.Add(logReply(logTestJobID, "ACT"), false)
	f.Fuzz(func(t *testing.T, data []byte, threat bool) {
		typ := netdevcontract.FWLogTraffic
		if threat {
			typ = netdevcontract.FWLogThreat
		}
		page, err := ParseLogPage(data, typ, logTestJobID, logTestHour)
		if err != nil {
			return
		}
		if page.Seen != len(page.Records)+page.Invalid || page.Seen > netdevcontract.FWLogPageRecords {
			t.Fatalf("inconsistent page %d/%d/%d", page.Seen, len(page.Records), page.Invalid)
		}
		for _, r := range page.Records {
			if r.Time.Before(logTestHour) || !r.Time.Before(logTestHour.Add(time.Hour)) || r.Sessions == 0 ||
				!r.Src.IsValid() || r.Src.Is4In6() || r.Src.Zone() != "" || !netdevcontract.ValidFWLogAction(typ, r.Action) {
				t.Fatalf("invalid record kept: %+v", r)
			}
		}
	})
}

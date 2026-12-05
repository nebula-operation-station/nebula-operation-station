// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Run with: node --test web/static/trafficmap/*.test.mjs

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  validateFirewall,
  readFirewall,
  drawFirewall,
  tooltipLines,
  noticeLines,
  edgeSegments,
  hoveredEdge,
  internetPosition,
  formatBytes,
  FirewallError,
  FIREWALL_LIMITS,
  FIREWALL_COLORS,
  DENIED_DASH,
  INTERNET_LABEL,
  REJECTED,
  ARROW,
  ELLIPSIS,
} from "./firewall.js";

function edge(over = {}) {
  return {
    from: "host-a",
    to: null,
    denied: false,
    actions: ["allow"],
    rules: ["allow-web"],
    rules_more: false,
    sources: ["fw-1"],
    sources_more: false,
    sessions: 42,
    bytes: 4200,
    incomplete: false,
    ...over,
  };
}

function valid() {
  return {
    version: 1,
    window: "24h",
    source: "Firewall log",
    edges: [
      edge(),
      edge({ denied: true, actions: ["deny", "drop"], rules: ["block-out"], sessions: 8, bytes: 60, incomplete: true }),
      edge({ from: null, to: "asset:nas", rules: ["nas-in"], sessions: 5, bytes: 500 }),
    ],
    hours: 24,
    incomplete_hours: 1,
    unmatched_addresses: 2,
    not_drawn: 4,
    omitted: 0,
    omitted_log_keys: 0,
    truncated: false,
  };
}

function rootWith(attr) {
  return { getAttribute: (k) => (k === "data-firewall" ? attr : null) };
}

// recorder is a 2D context that records calls and property writes.
function recorder() {
  const calls = [];
  const target = { calls, measureText: (s) => ({ width: s.length * 6 }) };
  return new Proxy(target, {
    get(t, k) {
      if (k in t) return t[k];
      return (...args) => calls.push([k, ...args]);
    },
    set(t, k, v) {
      calls.push(["set:" + String(k), Array.isArray(v) ? [...v] : v]);
      return true;
    },
  });
}

// World (x, y) is drawn at (x + 200, y + 100) by this camera.
const cam = { cx: 0, cy: 0, scale: 1, fitScale: 1, width: 400, height: 200 };
const layout = {
  extent: 100,
  nodes: new Map([
    ["host-a", { x: -50, y: 0, r: 4 }],
    ["asset:nas", { x: 50, y: 50, r: 4 }],
  ]),
};
const nodeById = new Map([
  ["host-a", { id: "host-a", label: "Web server" }],
  ["asset:nas", { id: "asset:nas", label: "NAS" }],
]);

test("ValidLayerIsCopiedAndFrozen", () => {
  const raw = valid();
  const v = validateFirewall(raw);
  assert.equal(v.edges.length, 3);
  assert.equal(v.rejected, false);
  assert.equal(v.edges[0].to, null, "null is the collective node");
  assert.ok(Object.isFrozen(v) && Object.isFrozen(v.edges) && Object.isFrozen(v.edges[0]) && Object.isFrozen(v.edges[0].rules));
  raw.edges[0].from = "changed";
  assert.equal(v.edges[0].from, "host-a");
});

test("MalformedLayersAreRejectedWithoutEchoingValues", () => {
  const cases = {
    "unknown top key": (o) => (o.export = "<script>"),
    "address field": (o) => (o.edges[0].dst_addr = "8.8.8.8"),
    "missing key": (o) => delete o.truncated,
    "bad version": (o) => (o.version = 2),
    "30d window": (o) => (o.window = "30d"),
    "other source": (o) => (o.source = "Host report"),
    "address as end": (o) => (o.edges[0].to = "8.8.8.8/24"),
    "hostile id": (o) => (o.edges[0].from = "<img src=x onerror=alert(1)>"),
    "both ends external": (o) => (o.edges[0].from = null),
    "self loop": (o) => (o.edges[0].to = "host-a"),
    "denied with allow": (o) => (o.edges[1].actions = ["allow", "deny"]),
    "allowed with deny": (o) => (o.edges[0].actions = ["deny"]),
    "unknown action": (o) => (o.edges[0].actions = ["permit"]),
    "bidi rule": (o) => (o.edges[0].rules = ["a" + String.fromCharCode(0x202e) + "b"]),
    "long rule": (o) => (o.edges[0].rules = ["r".repeat(FIREWALL_LIMITS.ruleLength + 1)]),
    "too many rules": (o) => (o.edges[0].rules = ["a", "b", "c", "d", "e"]),
    "repeated source": (o) => (o.edges[0].sources = ["fw-1", "fw-1"]),
    "negative sessions": (o) => (o.edges[0].sessions = -1),
    "fraction bytes": (o) => (o.edges[0].bytes = 1.5),
    "unsafe bytes": (o) => (o.edges[0].bytes = 2 ** 60),
    "flag not bool": (o) => (o.edges[0].incomplete = "yes"),
    "too many edges": (o) => (o.edges = Array.from({ length: FIREWALL_LIMITS.edges + 1 }, () => edge())),
    "proto pollution": (o) => (o.edges[0] = JSON.parse('{"__proto__":{"x":1},"from":"a","to":null}')),
  };
  for (const [name, edit] of Object.entries(cases)) {
    const o = valid();
    edit(o);
    assert.throws(() => validateFirewall(o), (err) => {
      assert.ok(err instanceof FirewallError, name);
      for (const m of err.errors) {
        for (const bad of ["<img", "8.8.8.8", "permit", "Host report"]) assert.ok(!m.includes(bad), name + " echoed a value: " + m);
      }
      return true;
    }, name);
  }
});

test("ReadFirewallDistinguishesAbsentRejectedAndValid", () => {
  assert.equal(readFirewall(rootWith(null)), null, "the normal renderer has no layer");
  assert.equal(readFirewall(rootWith("{")), REJECTED);
  assert.equal(readFirewall(rootWith(" ".repeat(FIREWALL_LIMITS.bytes + 1))), REJECTED);
  assert.equal(readFirewall(rootWith(JSON.stringify(valid()))).edges.length, 3);
});

test("ExternalEndsMeetInTheInternetNode", () => {
  const fw = validateFirewall(valid());
  const { segs, skipped } = edgeSegments(cam, fw, layout.nodes, layout);
  assert.equal(skipped, 0);
  const net = internetPosition(layout);
  // Every external end is within a few pixels (the side offset) of the
  // one collective node.
  for (const s of segs) {
    const [ex, ey] = s.edge.to === null ? [s.x2, s.y2] : [s.x1, s.y1];
    if (s.edge.to === null || s.edge.from === null) assert.ok(Math.hypot(ex - (net.x + 200), ey - (net.y + 100)) <= 6);
  }
  assert.ok(net.x > 0 && net.y < 0 && Math.hypot(net.x, net.y) > layout.extent, "outside the ring of zones");
});

test("DeniedEdgesAreDashedRedAndLabelled", () => {
  const fw = validateFirewall(valid());
  const ctx = recorder();
  const r = drawFirewall(ctx, cam, fw, layout, nodeById, null);
  assert.equal(r.drawn, 3);
  const calls = ctx.calls;
  // Each edge stroke is preceded by its dash and colour.
  const dashes = calls.filter((c) => c[0] === "setLineDash").map((c) => c[1]);
  assert.ok(dashes.some((d) => d.length === 2 && d[0] === DENIED_DASH[0] && d[1] === DENIED_DASH[1]), "denied edge is dashed");
  const strokes = calls.filter((c) => c[0] === "set:strokeStyle").map((c) => c[1]);
  assert.ok(strokes.includes(FIREWALL_COLORS.denied) && strokes.includes(FIREWALL_COLORS.allowed));
  const texts = calls.filter((c) => c[0] === "fillText").map((c) => c[1]);
  assert.equal(texts.filter((t) => t === "denied").length, 1, "one text label per denied edge");
  assert.ok(texts.includes(INTERNET_LABEL), "the collective node is labelled");
  assert.ok(!calls.some((c) => c[0] === "set:innerHTML"));
});

test("TooltipNamesSourceSessionsBytesActionAndRule", () => {
  const fw = validateFirewall(valid());
  const labelOf = (id) => (id === null ? INTERNET_LABEL : nodeById.get(id).label);
  assert.deepEqual(tooltipLines(fw.edges[1], labelOf), [
    "Web server " + ARROW + " Internet/extern",
    "Source: Firewall log (fw-1)",
    "Action: denied (deny, drop)",
    "Sessions: 8",
    "Bytes: 60 B",
    "Rule: block-out",
    "Incomplete log hours: the counts are lower bounds",
  ]);
  const lines = tooltipLines({ ...fw.edges[0], sessions: 1234567, bytes: 5 * 1024 * 1024, rulesMore: true, sourcesMore: true }, labelOf);
  assert.deepEqual(lines.slice(1), ["Source: Firewall log (fw-1, " + ELLIPSIS + ")", "Action: allowed (allow)", "Sessions: 1,234,567", "Bytes: 5.0 MiB", "Rule: allow-web, " + ELLIPSIS]);
});

test("HoverDrawsTheTooltipOfTheNearestEdge", () => {
  const fw = validateFirewall(valid());
  const { segs } = edgeSegments(cam, fw, layout.nodes, layout);
  const s = segs.find((x) => x.edge.from === null);
  const mid = [(s.x1 + s.x2) / 2, (s.y1 + s.y2) / 2];
  assert.equal(hoveredEdge(segs, mid[0], mid[1]).edge, s.edge);
  assert.equal(hoveredEdge(segs, 0, 199), null, "far from every edge");
  const ctx = recorder();
  const r = drawFirewall(ctx, cam, fw, layout, nodeById, mid);
  assert.equal(r.hovered, s.edge);
  const texts = ctx.calls.filter((c) => c[0] === "fillText").map((c) => c[1]);
  for (const want of ["Internet/extern " + ARROW + " NAS", "Source: Firewall log (fw-1)", "Action: allowed (allow)", "Sessions: 5", "Bytes: 500 B", "Rule: nas-in"]) {
    assert.ok(texts.includes(want), "tooltip lacks " + want);
  }
});

test("NoticeCountsWhatIsNotDrawn", () => {
  const fw = validateFirewall({ ...valid(), truncated: true, omitted: 7 });
  const text = noticeLines(fw, 3).join(" ");
  for (const want of ["only traffic the firewall logged", "2 internal addresses match no map node", "4 log aggregates not drawn", "3 edges end on nodes outside this view", "1 of 24 log hours incomplete", "7 edges left out"]) {
    assert.ok(text.includes(want), "notice lacks: " + want);
  }
  assert.deepEqual(noticeLines(REJECTED, 0), ["Firewall layer rejected: invalid data"]);
  const keys = noticeLines(validateFirewall({ ...valid(), truncated: true, omitted_log_keys: 9 }), 0).join(" ");
  assert.ok(keys.includes("9 log keys left out before drawing") && !keys.includes("edges left out"), "store cut in map-edge units: " + keys);
  const stopped = noticeLines(validateFirewall({ ...valid(), truncated: true }), 0).join(" ");
  assert.ok(stopped.includes("truncated: the log read stopped early"), "scan cut without a count: " + stopped);
  const empty = validateFirewall({ ...valid(), edges: [], hours: 0, incomplete_hours: 0 });
  assert.ok(noticeLines(empty, 0).join(" ").includes("no firewall log hour stored"));
});

test("EdgesToNodesOutsideTheViewAreSkippedAndCounted", () => {
  const fw = validateFirewall({ ...valid(), edges: [edge({ from: "not-on-map" }), edge()] });
  const r = drawFirewall(recorder(), cam, fw, layout, nodeById, null);
  assert.equal(r.drawn, 1);
  assert.equal(r.skipped, 1);
});

test("RejectedLayerDrawsOnlyTheNotice", () => {
  const ctx = recorder();
  const r = drawFirewall(ctx, cam, REJECTED, layout, nodeById, [10, 10]);
  assert.equal(r.drawn, 0);
  const texts = ctx.calls.filter((c) => c[0] === "fillText").map((c) => c[1]);
  assert.deepEqual(texts, ["Firewall layer rejected: invalid data"]);
});

test("FormatBytes", () => {
  assert.equal(formatBytes(0), "0 B");
  assert.equal(formatBytes(1023), "1023 B");
  assert.equal(formatBytes(1536), "1.5 KiB");
});

test("BootScriptsKeepTheLayerOutOfTheNormalRenderer", () => {
  const boot = readFileSync(new URL("./boot.js", import.meta.url), "utf8");
  assert.ok(!boot.includes("firewall"), "boot.js must not start the layer");
  const fwBoot = readFileSync(new URL("./firewall-boot.js", import.meta.url), "utf8");
  assert.ok(fwBoot.includes("readFirewall(root) || REJECTED"), "a missing layer must be a rejection");
});

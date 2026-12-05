// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Firewall layer of the traffic map (ADR 0009 D1 "Firewall layer", ADR
// 0012 D5 amendment 2026-12-01, spec 12 v31-12-05). The layer is served
// only inside the admin-only layer frame document, which carries it in the
// data-firewall attribute of the map root; the normal renderer document has
// no such attribute and never draws it.
//
// The data holds map node IDs (or null for the collective node
// "Internet/extern"), counts, actions, rule names and firewall device IDs:
// no address at all, so nothing can be copied out. It is validated like
// the model (exact shape, explicit limits, unknown keys rejected, values
// never echoed) and drawn with canvas primitives and fillText only; nothing
// here touches the DOM beyond reading the attribute. Denied edges are
// dashed, red and labelled "denied" in text, so they are told apart without
// colour.

import { worldToScreen } from "./camera.js";
import { WINDOWS } from "./model.js";

/** Supported layer schema version (Go: layerVersion). */
export const FIREWALL_VERSION = 1;

/** Limits enforced by validateFirewall; bytes and edges equal the Go side. */
export const FIREWALL_LIMITS = Object.freeze({
  bytes: 524288,
  edges: 1000,
  idLength: 128,
  rules: 4,
  ruleLength: 128,
  sources: 4,
  count: Number.MAX_SAFE_INTEGER,
  errors: 20,
});

/** The closed set of logged traffic actions. */
export const ACTIONS = Object.freeze(["allow", "deny", "drop", "drop-icmp", "reset-both", "reset-client", "reset-server"]);

/** Label of the collective node of every external address. */
export const INTERNET_LABEL = "Internet/extern";
/** Source label every layer edge carries (Go: layerSource). */
export const SOURCE_LABEL = "Firewall log";

/** Colours; denied is also dashed and labelled, never colour alone. */
export const FIREWALL_COLORS = Object.freeze({
  allowed: "#4fd1a5",
  denied: "#ff4d4d",
  internet: "#9aa4b5",
  notice: "#ffa94d",
  hover: "#ffffff",
  tipBack: "rgba(8, 11, 20, 0.92)",
  tipText: "#e6ebf5",
});

/** Tooltip punctuation, by code point so the source stays ASCII. */
export const ARROW = String.fromCharCode(0x2192);
export const ELLIPSIS = String.fromCharCode(0x2026);

/** Pointer distance in CSS pixels within which an edge is hovered. */
export const HOVER_PX = 6;
/** Dash pattern of denied edges. */
export const DENIED_DASH = Object.freeze([6, 4]);

const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]*$/;
// Same set as the model validator: C0 and C1 controls with DEL, line and
// paragraph separators, bidi embeddings, overrides and isolates,
// zero-width characters and BOM. Built from code points, so the source
// holds no invisible character.
const RANGES = [[0x0000, 0x001f], [0x007f, 0x009f], [0x2028, 0x2029], [0x202a, 0x202e], [0x2066, 0x2069], [0x200b, 0x200f], [0xfeff, 0xfeff]];
const esc = (c) => String.fromCharCode(0x5c) + "u" + c.toString(16).padStart(4, "0");
const UNPRINTABLE_RE = new RegExp("[" + RANGES.map(([lo, hi]) => esc(lo) + "-" + esc(hi)).join("") + "]");

const TOP_KEYS = ["version", "window", "source", "edges", "hours", "incomplete_hours", "unmatched_addresses", "not_drawn", "omitted", "omitted_log_keys", "truncated"];
const EDGE_KEYS = ["from", "to", "denied", "actions", "rules", "rules_more", "sources", "sources_more", "sessions", "bytes", "incomplete"];

/** FirewallError carries the list of problems found in the layer data. */
export class FirewallError extends Error {
  constructor(errors) {
    super("invalid firewall layer: " + errors.join("; "));
    this.name = "FirewallError";
    this.errors = errors;
  }
}

function fail(errors, path, msg) {
  // Only the path and a fixed message: never echo untrusted values.
  if (errors.length < FIREWALL_LIMITS.errors) errors.push(path + ": " + msg);
}

function plainObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
}

function exactKeys(errors, v, path, keys) {
  if (!plainObject(v)) {
    fail(errors, path, "is not an object");
    return false;
  }
  let ok = true;
  for (const k of Object.keys(v)) {
    if (!keys.includes(k)) {
      fail(errors, path, "has an unknown key");
      ok = false;
    }
  }
  for (const k of keys) {
    if (!Object.prototype.hasOwnProperty.call(v, k)) {
      fail(errors, path + "." + k, "is missing");
      ok = false;
    }
  }
  return ok;
}

function isID(v) {
  return typeof v === "string" && v.length > 0 && v.length <= FIREWALL_LIMITS.idLength && ID_RE.test(v);
}

function count(errors, v, path) {
  if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > FIREWALL_LIMITS.count) {
    fail(errors, path, "is not a count");
    return 0;
  }
  return v;
}

function bool(errors, v, path) {
  if (typeof v !== "boolean") {
    fail(errors, path, "is not a boolean");
    return false;
  }
  return v;
}

function isText(v, max) {
  if (typeof v !== "string" || v.length === 0 || v.length > max || UNPRINTABLE_RE.test(v)) return false;
  return typeof v.isWellFormed !== "function" || v.isWellFormed();
}

function list(errors, v, path, max, check) {
  if (!Array.isArray(v) || v.length > max) {
    fail(errors, path, "is not a list within the limit");
    return [];
  }
  const out = [];
  const seen = new Set();
  v.forEach((x, i) => {
    if (!check(x) || seen.has(x)) {
      fail(errors, path + "[" + i + "]", "is invalid or repeated");
      return;
    }
    seen.add(x);
    out.push(x);
  });
  return Object.freeze(out);
}

function checkEdge(errors, e, path) {
  if (!exactKeys(errors, e, path, EDGE_KEYS)) return null;
  const from = e.from === null ? null : isID(e.from) ? e.from : (fail(errors, path + ".from", "is not a node id or null"), undefined);
  const to = e.to === null ? null : isID(e.to) ? e.to : (fail(errors, path + ".to", "is not a node id or null"), undefined);
  if (from === undefined || to === undefined) return null;
  if (from === to) fail(errors, path, "must connect two different ends");
  const denied = bool(errors, e.denied, path + ".denied");
  const actions = list(errors, e.actions, path + ".actions", ACTIONS.length, (a) => ACTIONS.includes(a));
  // An edge is either allowed or denied, never both (Go fwKey.denied).
  if (actions.some((a) => (a === "allow") === denied)) fail(errors, path + ".actions", "contradicts denied");
  const rules = list(errors, e.rules, path + ".rules", FIREWALL_LIMITS.rules, (r) => isText(r, FIREWALL_LIMITS.ruleLength));
  const sources = list(errors, e.sources, path + ".sources", FIREWALL_LIMITS.sources, isID);
  return Object.freeze({
    from,
    to,
    denied,
    actions,
    rules,
    rulesMore: bool(errors, e.rules_more, path + ".rules_more"),
    sources,
    sourcesMore: bool(errors, e.sources_more, path + ".sources_more"),
    sessions: count(errors, e.sessions, path + ".sessions"),
    bytes: count(errors, e.bytes, path + ".bytes"),
    incomplete: bool(errors, e.incomplete, path + ".incomplete"),
  });
}

/**
 * validateFirewall checks parsed layer data and returns a fresh frozen
 * copy with only the known fields. It throws FirewallError on any problem.
 */
export function validateFirewall(raw) {
  const errors = [];
  if (!exactKeys(errors, raw, "firewall", TOP_KEYS)) throw new FirewallError(errors);
  if (raw.version !== FIREWALL_VERSION) fail(errors, "firewall.version", "is not supported");
  if (!WINDOWS.includes(raw.window)) fail(errors, "firewall.window", "has an unsupported value");
  if (raw.source !== SOURCE_LABEL) fail(errors, "firewall.source", "has an unsupported value");
  const edges = [];
  if (!Array.isArray(raw.edges) || raw.edges.length > FIREWALL_LIMITS.edges) {
    fail(errors, "firewall.edges", "is not a list within the limit");
  } else {
    raw.edges.forEach((e, i) => {
      const v = checkEdge(errors, e, "firewall.edges[" + i + "]");
      if (v) edges.push(v);
    });
  }
  const out = {
    rejected: false,
    window: raw.window,
    edges: Object.freeze(edges),
    hours: count(errors, raw.hours, "firewall.hours"),
    incompleteHours: count(errors, raw.incomplete_hours, "firewall.incomplete_hours"),
    unmatchedAddresses: count(errors, raw.unmatched_addresses, "firewall.unmatched_addresses"),
    notDrawn: count(errors, raw.not_drawn, "firewall.not_drawn"),
    omitted: count(errors, raw.omitted, "firewall.omitted"),
    omittedLogKeys: count(errors, raw.omitted_log_keys, "firewall.omitted_log_keys"),
    truncated: bool(errors, raw.truncated, "firewall.truncated"),
  };
  if (errors.length > 0) throw new FirewallError(errors);
  return Object.freeze(out);
}

/** REJECTED is the layer used when the data is invalid: nothing drawn, a notice instead. */
export const REJECTED = Object.freeze({
  rejected: true,
  window: null,
  edges: Object.freeze([]),
  hours: 0,
  incompleteHours: 0,
  unmatchedAddresses: 0,
  notDrawn: 0,
  omitted: 0,
  omittedLogKeys: 0,
  truncated: false,
});

/**
 * readFirewall reads the layer from root's data-firewall attribute. It
 * returns null when the attribute is absent (the normal traffic map), the
 * validated layer, or REJECTED when the data is oversized or invalid.
 */
export function readFirewall(root) {
  if (!root || typeof root.getAttribute !== "function") return null;
  const text = root.getAttribute("data-firewall");
  if (text === null) return null;
  if (typeof text !== "string" || text.length > FIREWALL_LIMITS.bytes) return REJECTED;
  try {
    return validateFirewall(JSON.parse(text));
  } catch {
    return REJECTED;
  }
}

/**
 * internetPosition places the collective node "Internet/extern" in world
 * units: outside the ring of zones (beyond the layout extent), top right,
 * still inside the fitted view.
 */
export function internetPosition(layout) {
  const e = Math.max(layout.extent, 1);
  return { x: 0.8 * e, y: -0.8 * e };
}

/** formatCount writes an integer with thousands separators. */
export function formatCount(n) {
  return String(n).replace(/\B(?=(\d{3})+(?!\d))/g, ",");
}

/** formatBytes writes a byte count with a binary unit. */
export function formatBytes(n) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
  let v = n;
  let u = 0;
  while (v >= 1024 && u < units.length - 1) {
    v /= 1024;
    u++;
  }
  return (u === 0 ? String(v) : v.toFixed(1)) + " " + units[u];
}

/**
 * tooltipLines returns the text lines of an edge's tooltip: ends, source,
 * action (allowed or denied, with the logged actions), sessions, bytes and
 * rule. labelOf maps a node id (or null for the collective node) to its
 * label. The lines are drawn with fillText only.
 */
export function tooltipLines(edge, labelOf) {
  const more = (flag) => (flag ? ", " + ELLIPSIS : "");
  const lines = [
    labelOf(edge.from) + " " + ARROW + " " + labelOf(edge.to),
    "Source: " + SOURCE_LABEL + (edge.sources.length > 0 ? " (" + edge.sources.join(", ") + more(edge.sourcesMore) + ")" : ""),
    "Action: " + (edge.denied ? "denied" : "allowed") + (edge.actions.length > 0 ? " (" + edge.actions.join(", ") + ")" : ""),
    "Sessions: " + formatCount(edge.sessions),
    "Bytes: " + formatBytes(edge.bytes),
    "Rule: " + (edge.rules.length > 0 ? edge.rules.join(", ") + more(edge.rulesMore) : "not logged"),
  ];
  if (edge.incomplete) lines.push("Incomplete log hours: the counts are lower bounds");
  return lines;
}

/**
 * noticeLines returns the layer's notice: what it shows, and every count
 * of what it does not show (never silent).
 */
export function noticeLines(fw, skipped) {
  if (fw.rejected) return ["Firewall layer rejected: invalid data"];
  const out = [
    "Firewall layer (" + SOURCE_LABEL + ", " + fw.window + "): " + formatCount(fw.edges.length) + " edges; solid = allowed, dashed and labelled 'denied' = denied; only traffic the firewall logged.",
  ];
  const parts = [];
  if (fw.unmatchedAddresses > 0) parts.push(formatCount(fw.unmatchedAddresses) + " internal addresses match no map node");
  if (fw.notDrawn > 0) parts.push(formatCount(fw.notDrawn) + " log aggregates not drawn");
  if (skipped > 0) parts.push(formatCount(skipped) + " edges end on nodes outside this view");
  if (fw.incompleteHours > 0) parts.push(formatCount(fw.incompleteHours) + " of " + formatCount(fw.hours) + " log hours incomplete");
  if (fw.truncated || fw.omitted > 0 || fw.omittedLogKeys > 0) {
    const cuts = [];
    if (fw.omitted > 0) cuts.push(formatCount(fw.omitted) + " edges left out");
    if (fw.omittedLogKeys > 0) cuts.push(formatCount(fw.omittedLogKeys) + " log keys left out before drawing");
    if (cuts.length === 0) cuts.push("the log read stopped early");
    parts.push("truncated: " + cuts.join(", "));
  }
  if (fw.hours === 0) parts.push("no firewall log hour stored in this window");
  if (parts.length > 0) out.push(parts.join("; ") + ".");
  return out;
}

// distanceToSegment is the distance of (px, py) from the segment.
function distanceToSegment(px, py, x1, y1, x2, y2) {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const len2 = dx * dx + dy * dy;
  const t = len2 === 0 ? 0 : Math.max(0, Math.min(1, ((px - x1) * dx + (py - y1) * dy) / len2));
  return Math.hypot(px - (x1 + t * dx), py - (y1 + t * dy));
}

/**
 * edgeSegments places every edge in CSS pixels. positions maps node ids
 * to world positions; an edge with an end not on the map is skipped and
 * counted. Allowed and denied edges between the same ends, and the two
 * directions, are offset sideways so each stays visible and hoverable.
 */
export function edgeSegments(cam, fw, positions, layout) {
  const net = internetPosition(layout);
  const segs = [];
  let skipped = 0;
  for (const e of fw.edges) {
    const p = e.from === null ? net : positions.get(e.from);
    const q = e.to === null ? net : positions.get(e.to);
    if (!p || !q) {
      skipped++;
      continue;
    }
    let [x1, y1] = worldToScreen(cam, p.x, p.y);
    let [x2, y2] = worldToScreen(cam, q.x, q.y);
    const len = Math.hypot(x2 - x1, y2 - y1) || 1;
    // The side depends on direction and action, so the up to four edges
    // of one pair never overlap.
    const forward = (e.from === null ? "" : e.from) < (e.to === null ? "" : e.to);
    const side = (forward ? 1 : -1) * (e.denied ? 2 : 1) * 2.5;
    const ox = (-(y2 - y1) / len) * side;
    const oy = ((x2 - x1) / len) * side;
    x1 += ox;
    y1 += oy;
    x2 += ox;
    y2 += oy;
    segs.push({ edge: e, x1, y1, x2, y2 });
  }
  return { segs, skipped };
}

/** hoveredEdge returns the segment nearest to (x, y) within HOVER_PX, or null. */
export function hoveredEdge(segs, x, y) {
  let best = null;
  let bestD = HOVER_PX;
  for (const s of segs) {
    const d = distanceToSegment(x, y, s.x1, s.y1, s.x2, s.y2);
    if (d <= bestD) {
      best = s;
      bestD = d;
    }
  }
  return best;
}

function drawTooltip(ctx, cam, lines, x, y) {
  ctx.font = "11px sans-serif";
  ctx.textAlign = "left";
  ctx.textBaseline = "top";
  const lineH = 14;
  let w = 0;
  for (const l of lines) w = Math.max(w, ctx.measureText(l).width || 0);
  w += 12;
  const h = lines.length * lineH + 8;
  const bx = Math.min(Math.max(4, x + 12), Math.max(4, cam.width - w - 4));
  const by = Math.min(Math.max(4, y + 12), Math.max(4, cam.height - h - 4));
  ctx.globalAlpha = 1;
  ctx.fillStyle = FIREWALL_COLORS.tipBack;
  ctx.fillRect(bx, by, w, h);
  ctx.fillStyle = FIREWALL_COLORS.tipText;
  lines.forEach((l, i) => ctx.fillText(l, bx + 6, by + 4 + i * lineH));
}

/**
 * drawFirewall draws the layer over the current overlay canvas in CSS
 * pixels (drawOverlay has set the transform): the collective node, the
 * edges (allowed solid, denied dashed, red and labelled), the notice and,
 * when hover = [x, y] is near an edge, its tooltip. nodeById maps node ids
 * to validated model nodes (for labels). It returns { drawn, skipped,
 * hovered } where hovered is the tooltip's edge or null.
 */
export function drawFirewall(ctx, cam, fw, layout, nodeById, hover) {
  const out = { drawn: 0, skipped: 0, hovered: null };
  if (!fw) return out;
  const positions = layout.nodes;
  const { segs, skipped } = fw.rejected ? { segs: [], skipped: 0 } : edgeSegments(cam, fw, positions, layout);
  out.skipped = skipped;
  ctx.globalAlpha = 1;

  if (!fw.rejected) {
    // The collective node of every external address.
    const net = internetPosition(layout);
    const [nx, ny] = worldToScreen(cam, net.x, net.y);
    ctx.strokeStyle = FIREWALL_COLORS.internet;
    ctx.fillStyle = "rgba(154, 164, 181, 0.18)";
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.arc(nx, ny, 12, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();
    ctx.font = "600 12px sans-serif";
    ctx.textAlign = "center";
    ctx.textBaseline = "top";
    ctx.fillStyle = FIREWALL_COLORS.tipText;
    ctx.fillText(INTERNET_LABEL, nx, ny + 16);
  }

  // Allowed edges first, denied on top.
  const ordered = [...segs].sort((a, b) => Number(a.edge.denied) - Number(b.edge.denied));
  for (const s of ordered) {
    const e = s.edge;
    const color = e.denied ? FIREWALL_COLORS.denied : FIREWALL_COLORS.allowed;
    ctx.strokeStyle = color;
    ctx.fillStyle = color;
    ctx.globalAlpha = 0.9;
    ctx.lineWidth = Math.min(4, 1 + Math.log10(1 + e.sessions) / 2);
    ctx.setLineDash(e.denied ? DENIED_DASH : []);
    ctx.beginPath();
    ctx.moveTo(s.x1, s.y1);
    ctx.lineTo(s.x2, s.y2);
    ctx.stroke();
    ctx.setLineDash([]);
    // Arrow head at the destination.
    const ang = Math.atan2(s.y2 - s.y1, s.x2 - s.x1);
    const len = 8;
    ctx.beginPath();
    ctx.moveTo(s.x2, s.y2);
    ctx.lineTo(s.x2 - len * Math.cos(ang - 0.4), s.y2 - len * Math.sin(ang - 0.4));
    ctx.lineTo(s.x2 - len * Math.cos(ang + 0.4), s.y2 - len * Math.sin(ang + 0.4));
    ctx.closePath();
    ctx.fill();
    if (e.denied) {
      // The text label, so denied is not told by colour alone.
      ctx.globalAlpha = 1;
      ctx.font = "10px sans-serif";
      ctx.textAlign = "center";
      ctx.textBaseline = "bottom";
      ctx.fillText("denied", (s.x1 + s.x2) / 2, (s.y1 + s.y2) / 2 - 3);
    }
    out.drawn++;
  }
  ctx.globalAlpha = 1;

  // The notice: what the layer shows and what it leaves out.
  ctx.font = "11px sans-serif";
  ctx.textAlign = "left";
  ctx.textBaseline = "bottom";
  ctx.fillStyle = FIREWALL_COLORS.notice;
  const notice = noticeLines(fw, skipped);
  notice.forEach((l, i) => ctx.fillText(l, 12, cam.height - 8 - (notice.length - 1 - i) * 14));

  if (Array.isArray(hover) && segs.length > 0) {
    const s = hoveredEdge(segs, hover[0], hover[1]);
    if (s !== null) {
      ctx.strokeStyle = FIREWALL_COLORS.hover;
      ctx.lineWidth = 1;
      ctx.setLineDash([]);
      ctx.beginPath();
      ctx.moveTo(s.x1, s.y1);
      ctx.lineTo(s.x2, s.y2);
      ctx.stroke();
      const labelOf = (id) => {
        if (id === null) return INTERNET_LABEL;
        const n = nodeById.get(id);
        return n ? n.label : id;
      };
      drawTooltip(ctx, cam, tooltipLines(s.edge, labelOf), hover[0], hover[1]);
      out.hovered = s.edge;
    }
  }
  return out;
}

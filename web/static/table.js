// SPDX-License-Identifier: AGPL-3.0-or-later
//
// table.js: client side of the per-user table layouts (docs/ui/tables.md,
// nl05b). For every <table data-table> it adds
//
//   - a "Columns" button (page header, or above the table when the page has
//     several tables) with a menu: show/hide columns (required ones cannot
//     be hidden), reorder by drag and drop or the arrow buttons, row
//     density and "Reset";
//   - a resize handle on every column edge: drag, double-click to fit the
//     content, or focus it and use the arrow keys (16 px per step);
//   - drag and drop of the header cells to reorder columns;
//   - auto-hiding by data-priority when the table does not fit its card
//     (instead of scrolling sideways); the menu marks those columns
//     "hidden – too narrow";
//   - the width class cookie (narrow below 1600 px viewport width, wide
//     otherwise); a change reloads the page with the matching layout.
//
// Changes are saved debounced with PUT /ui/tables/{table}?w=… (same-origin
// fetch: the server's exact-Origin check plus the SameSite=Strict session
// cookie are the UI's CSRF protection). A failed save shows a quiet note.
//
// Progressive enhancement: without this script the server-rendered table
// (visible columns, order, density, widths from /ui/tables.css) is
// complete. The script never uses eval, innerHTML or style attributes;
// live widths go through the CSSOM of the same-origin app.css.
(function () {
  'use strict';

  const COOKIE = 'nebula_table_w';
  const NARROW_BELOW = 1600; // px viewport width
  const STEP = 16; // px per arrow key press on a resize handle
  const MIN_WIDTH = 40; // tablelayout.MinWidth
  const MAX_WIDTH = 1200; // tablelayout.MaxWidth
  const SAVE_DELAY_MS = 700;
  const CLASS_DELAY_MS = 400;
  const RELOAD_GUARD_MS = 10000;
  const ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
  const RELOAD_KEY = 'nebula_table_w_reload';

  const states = [];

  // --- small helpers ------------------------------------------------------

  function el(tag, className, text) {
    const e = document.createElement(tag);
    if (className) e.className = className;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  function clamp(n, lo, hi) {
    return Math.max(lo, Math.min(hi, n));
  }

  function intAttr(node, name) {
    const v = node.getAttribute(name);
    if (v === null || !/^[0-9]{1,5}$/.test(v)) return null;
    return parseInt(v, 10);
  }

  // --- width class --------------------------------------------------------

  function viewportClass() {
    return window.innerWidth < NARROW_BELOW ? 'narrow' : 'wide';
  }

  function cookieClass() {
    const m = document.cookie.match(/(?:^|;\s*)nebula_table_w=(narrow|wide)(?:;|$)/);
    return m ? m[1] : '';
  }

  function setCookieClass(c) {
    let v = COOKIE + '=' + c + '; Path=/; Max-Age=31536000; SameSite=Strict';
    if (location.protocol === 'https:') v += '; Secure';
    document.cookie = v;
  }

  // reloadGuarded reloads the page for width class c unless it already did
  // so for c a moment ago (a server or browser that ignores the cookie
  // must not cause a reload loop).
  function reloadGuarded(c) {
    try {
      const last = JSON.parse(sessionStorage.getItem(RELOAD_KEY) || 'null');
      if (last && last.c === c && Date.now() - last.t < RELOAD_GUARD_MS) return false;
      sessionStorage.setItem(RELOAD_KEY, JSON.stringify({ c: c, t: Date.now() }));
    } catch (e) {
      return false;
    }
    location.reload();
    return true;
  }

  // --- live widths through the CSSOM -------------------------------------

  let liveSheet;
  const liveRules = new Map();

  function sheet() {
    if (liveSheet !== undefined) return liveSheet;
    liveSheet = null;
    for (const s of Array.from(document.styleSheets)) {
      try {
        if (s.href && new URL(s.href).pathname === '/static/app.css' && s.cssRules) {
          liveSheet = s;
          break;
        }
      } catch (e) {
        // Not readable; try the next one.
      }
    }
    return liveSheet;
  }

  // setLiveWidth sets the width of column cid of table tid; w null means
  // "auto" (overrides a width from /ui/tables.css). The extra "html" in
  // the selector outranks the per-user stylesheet's rule. IDs are checked
  // against ID_RE and w is an integer, so no input reaches the CSS text.
  function setLiveWidth(tid, cid, w) {
    const s = sheet();
    if (!s || !ID_RE.test(tid) || !ID_RE.test(cid)) return;
    const sel = 'html [data-table="' + tid + '"] [data-col="' + cid + '"]';
    const old = liveRules.get(sel);
    if (old) {
      const i = Array.prototype.indexOf.call(s.cssRules, old);
      if (i >= 0) s.deleteRule(i);
      liveRules.delete(sel);
    }
    const body = w === null ? 'width:auto' : 'width:' + Math.round(w) + 'px';
    try {
      const i = s.insertRule(sel + '{' + body + '}', s.cssRules.length);
      liveRules.set(sel, s.cssRules[i]);
    } catch (e) {
      // A browser that rejects the rule keeps the server's width.
    }
  }

  // --- reading the table --------------------------------------------------

  function findMeta(id) {
    for (const t of document.querySelectorAll('template[data-table-meta]')) {
      if (t.getAttribute('data-table-meta') === id) return t;
    }
    return null;
  }

  function headerCell(st, id) {
    const head = st.table.tHead;
    if (!head) return null;
    for (const th of head.querySelectorAll('th[data-col]')) {
      if (th.getAttribute('data-col') === id) return th;
    }
    return null;
  }

  function readCols(table, meta) {
    const cols = [];
    const seen = new Set();
    const inPage = new Set();
    const head = table.tHead;
    const ths = head ? Array.from(head.querySelectorAll('th[data-col]')) : [];
    for (const th of ths) inPage.add(th.getAttribute('data-col'));
    const src = meta ? Array.from(meta.content.querySelectorAll('[data-col]')) : ths;
    for (const n of src) {
      const id = n.getAttribute('data-col');
      if (!ID_RE.test(id) || seen.has(id)) continue;
      seen.add(id);
      const min = clamp(intAttr(n, 'data-min') || MIN_WIDTH, MIN_WIDTH, MAX_WIDTH);
      const w = intAttr(n, 'data-width');
      cols.push({
        id: id,
        label: (n.textContent || '').trim() || id,
        required: n.hasAttribute('data-required'),
        priority: intAttr(n, 'data-priority') || 9,
        min: min,
        width: w === null ? null : clamp(w, MIN_WIDTH, MAX_WIDTH),
        visible: !n.hasAttribute('data-hidden'),
        inPage: inPage.has(id),
      });
    }
    return cols;
  }

  function colById(st, id) {
    return st.cols.find((c) => c.id === id) || null;
  }

  function cellsOf(st, id) {
    const out = [];
    for (const row of st.table.rows) {
      for (const cell of row.cells) {
        if (cell.getAttribute('data-col') === id) out.push(cell);
      }
    }
    return out;
  }

  // --- applying the state to the DOM -------------------------------------

  function applyVisibility(st) {
    for (const c of st.cols) {
      if (!c.inPage) continue;
      const hide = !c.required && (!c.visible || st.auto.has(c.id));
      for (const cell of cellsOf(st, c.id)) {
        if (cell.hidden !== hide) cell.hidden = hide;
      }
    }
    syncSpans(st);
  }

  // syncSpans keeps full-width body cells (a row with one cell that spans
  // the table, such as the operations group row) as wide as the columns
  // that are shown, so a hidden column does not stay in their span.
  function syncSpans(st) {
    const head = st.table.tHead && st.table.tHead.rows[0];
    if (!head) return;
    let n = 0;
    for (const th of head.cells) if (!th.hidden) n += th.colSpan;
    if (n < 1) return;
    for (const body of st.table.tBodies) {
      for (const row of body.rows) {
        if (row.cells.length !== 1) continue;
        const cell = row.cells[0];
        if (cell.hasAttribute('data-col') || !cell.hasAttribute('colspan')) continue;
        if (cell.colSpan !== n) cell.colSpan = n;
      }
    }
  }

  function markSized(st, c) {
    for (const cell of cellsOf(st, c.id)) {
      if (c.width === null) cell.removeAttribute('data-sized');
      else cell.setAttribute('data-sized', '');
    }
  }

  // applyOrder moves the layout cells of every row into st.cols order;
  // cells without data-col (the selection checkbox) keep their place.
  function applyOrder(st) {
    const pos = new Map(st.cols.map((c, i) => [c.id, i]));
    for (const row of st.table.rows) {
      const cells = Array.from(row.cells).filter((c) => pos.has(c.getAttribute('data-col')));
      if (cells.length < 2) continue;
      const slots = cells.map((cell) => {
        const ph = document.createComment('');
        row.replaceChild(ph, cell);
        return ph;
      });
      const sorted = cells.slice().sort((a, b) => pos.get(a.getAttribute('data-col')) - pos.get(b.getAttribute('data-col')));
      slots.forEach((ph, i) => row.replaceChild(sorted[i], ph));
    }
  }

  function applyDensity(st) {
    if (st.density === 'compact') st.table.setAttribute('data-density', 'compact');
    else st.table.removeAttribute('data-density');
  }

  // contentWidth is the width a table can use inside box (its content
  // box); 0 when box is not displayed.
  function contentWidth(box) {
    if (!box || box.clientWidth === 0) return 0;
    const cs = getComputedStyle(box);
    return box.clientWidth - (parseFloat(cs.paddingLeft) || 0) - (parseFloat(cs.paddingRight) || 0);
  }

  // fit hides optional columns, highest data-priority first (and the
  // rightmost of equal priority), until the table fits its card. Required
  // columns are never hidden; if they alone do not fit, the card scrolls.
  function fit(st) {
    if (st.resizing) return;
    st.auto.clear();
    applyVisibility(st);
    const room = contentWidth(st.box);
    if (room > 0) {
      const order = st.cols.slice();
      const cands = order
        .filter((c) => c.inPage && c.visible && !c.required)
        .sort((a, b) => b.priority - a.priority || order.indexOf(b) - order.indexOf(a));
      for (const c of cands) {
        if (st.table.offsetWidth <= room + 1) break;
        st.auto.add(c.id);
        for (const cell of cellsOf(st, c.id)) cell.hidden = true;
        syncSpans(st);
      }
    }
    updateStates(st);
  }

  // --- saving -------------------------------------------------------------

  function layoutDoc(st) {
    return JSON.stringify({
      columns: st.cols.map((c) => ({ id: c.id, visible: c.required ? true : c.visible, width: c.width })),
      density: st.density,
    });
  }

  function tableURL(st) {
    return '/ui/tables/' + encodeURIComponent(st.id) + '?w=' + st.cls;
  }

  function notify(st, text) {
    st.ui.note.textContent = text;
    st.ui.note.hidden = text === '';
  }

  function scheduleSave(st) {
    st.pending = true;
    clearTimeout(st.timer);
    st.timer = setTimeout(() => {
      save(st, false);
    }, SAVE_DELAY_MS);
  }

  // save sends the layout when a change is pending. A failed save keeps
  // the change pending (the next change, a width class switch or leaving
  // the page tries again) and returns false.
  async function save(st, keepalive) {
    clearTimeout(st.timer);
    st.timer = 0;
    if (!st.pending) return true;
    st.pending = false;
    try {
      const res = await fetch(tableURL(st), {
        method: 'PUT',
        credentials: 'same-origin',
        cache: 'no-store',
        keepalive: keepalive,
        headers: { 'Content-Type': 'application/json' },
        body: layoutDoc(st),
      });
      if (!res.ok) {
        st.pending = true;
        notify(st, 'Column layout not saved (HTTP ' + res.status + ').');
        return false;
      }
      st.stored = true;
      notify(st, '');
      return true;
    } catch (e) {
      st.pending = true;
      notify(st, 'Column layout not saved: the server could not be reached.');
      return false;
    }
  }

  async function reset(st) {
    clearTimeout(st.timer);
    st.pending = false;
    try {
      const res = await fetch(tableURL(st), { method: 'DELETE', credentials: 'same-origin', cache: 'no-store' });
      if (!res.ok) {
        notify(st, 'Column layout not reset (HTTP ' + res.status + ').');
        return;
      }
    } catch (e) {
      notify(st, 'Column layout not reset: the server could not be reached.');
      return;
    }
    location.reload();
  }

  // --- changes ------------------------------------------------------------

  async function setVisible(st, c, on) {
    if (c.required) return;
    c.visible = on;
    if (on && !c.inPage) {
      // The server did not render the column; save and reload to get it.
      notify(st, 'Loading the column…');
      st.pending = true;
      if (await save(st, false)) location.reload();
      return;
    }
    // fit updates the state texts; the list itself stays (the checkbox
    // keeps focus).
    fit(st);
    scheduleSave(st);
  }

  function move(st, from, to) {
    if (from === to || from < 0 || to < 0 || from >= st.cols.length || to >= st.cols.length) return;
    const [c] = st.cols.splice(from, 1);
    st.cols.splice(to, 0, c);
    applyOrder(st);
    fit(st);
    renderList(st);
    scheduleSave(st);
  }

  function moveBeside(st, id, targetId, after) {
    if (id === targetId) return;
    const from = st.cols.findIndex((c) => c.id === id);
    if (from < 0) return;
    const [c] = st.cols.splice(from, 1);
    let to = st.cols.findIndex((x) => x.id === targetId);
    if (to < 0) {
      st.cols.splice(from, 0, c);
      return;
    }
    if (after) to++;
    st.cols.splice(to, 0, c);
    applyOrder(st);
    fit(st);
    renderList(st);
    scheduleSave(st);
  }

  function setWidth(st, c, w) {
    c.width = clamp(Math.round(w), Math.max(c.min, MIN_WIDTH), MAX_WIDTH);
    setLiveWidth(st.id, c.id, c.width);
    markSized(st, c);
    const h = st.handles.get(c.id);
    if (h) h.setAttribute('aria-valuenow', String(c.width));
  }

  // fitWidth sizes column c to its content: the table is laid out at its
  // max-content width for one measurement.
  function fitWidth(st, c) {
    const th = headerCell(st, c.id);
    if (!th) return;
    setLiveWidth(st.id, c.id, null);
    for (const cell of cellsOf(st, c.id)) cell.removeAttribute('data-sized');
    st.table.classList.add('table--measure');
    const w = th.getBoundingClientRect().width;
    st.table.classList.remove('table--measure');
    setWidth(st, c, w);
  }

  function setDensity(st, d) {
    st.density = d === 'compact' ? 'compact' : 'normal';
    applyDensity(st);
    fit(st);
    scheduleSave(st);
  }

  // --- header: resize handles and drag and drop ---------------------------

  function decorateHeader(st) {
    for (const c of st.cols) {
      const th = headerCell(st, c.id);
      if (!th) continue;
      th.draggable = true;
      th.classList.add('table-col--movable');
      const h = el('span', 'table-resize');
      h.setAttribute('role', 'separator');
      h.setAttribute('aria-orientation', 'vertical');
      h.setAttribute('aria-label', 'Resize column ' + c.label);
      h.setAttribute('aria-valuemin', String(c.min));
      h.setAttribute('aria-valuemax', String(MAX_WIDTH));
      h.setAttribute('aria-valuenow', String(c.width || Math.round(th.getBoundingClientRect().width)));
      h.title = 'Drag to resize, double-click to fit, arrow keys ±' + STEP + ' px';
      h.tabIndex = 0;
      h.draggable = false;
      st.handles.set(c.id, h);
      th.appendChild(h);

      let startX = 0;
      let startW = 0;
      h.addEventListener('pointerdown', (e) => {
        if (e.button !== 0) return;
        e.preventDefault();
        e.stopPropagation();
        st.resizing = true;
        startX = e.clientX;
        startW = th.getBoundingClientRect().width;
        h.setPointerCapture(e.pointerId);
        h.classList.add('table-resize--active');
      });
      h.addEventListener('pointermove', (e) => {
        if (!st.resizing || !h.hasPointerCapture(e.pointerId)) return;
        setWidth(st, c, startW + e.clientX - startX);
      });
      // Releasing the capture (or losing it) ends the resize exactly once.
      const release = (e) => {
        if (h.hasPointerCapture(e.pointerId)) h.releasePointerCapture(e.pointerId);
      };
      h.addEventListener('pointerup', release);
      h.addEventListener('pointercancel', release);
      h.addEventListener('lostpointercapture', () => {
        if (!st.resizing) return;
        h.classList.remove('table-resize--active');
        st.resizing = false;
        fit(st);
        scheduleSave(st);
      });
      h.addEventListener('click', (e) => e.stopPropagation());
      h.addEventListener('dblclick', (e) => {
        e.preventDefault();
        e.stopPropagation();
        fitWidth(st, c);
        fit(st);
        scheduleSave(st);
      });
      h.addEventListener('keydown', (e) => {
        // Steps start from the shown width: a stored width can be smaller
        // than what the table gives the column.
        const cur = th.getBoundingClientRect().width;
        let w = null;
        if (e.key === 'ArrowLeft') w = cur - STEP;
        else if (e.key === 'ArrowRight') w = cur + STEP;
        else if (e.key === 'Home') w = c.min;
        else if (e.key === 'End') w = MAX_WIDTH;
        else if (e.key === 'Enter') {
          e.preventDefault();
          fitWidth(st, c);
          fit(st);
          scheduleSave(st);
          return;
        } else return;
        e.preventDefault();
        setWidth(st, c, w);
        fit(st);
        scheduleSave(st);
      });

      th.addEventListener('dragstart', (e) => {
        if (st.resizing || e.target !== th) {
          if (st.resizing) e.preventDefault();
          return;
        }
        st.drag = c.id;
        e.dataTransfer.effectAllowed = 'move';
        e.dataTransfer.setData('text/plain', c.id);
        th.classList.add('table-col--dragging');
      });
      th.addEventListener('dragover', (e) => {
        if (!st.drag || st.drag === c.id) return;
        e.preventDefault();
        e.dataTransfer.dropEffect = 'move';
        const r = th.getBoundingClientRect();
        const after = e.clientX > r.left + r.width / 2;
        th.classList.toggle('table-col--drop-before', !after);
        th.classList.toggle('table-col--drop-after', after);
      });
      th.addEventListener('dragleave', () => {
        th.classList.remove('table-col--drop-before', 'table-col--drop-after');
      });
      th.addEventListener('drop', (e) => {
        if (!st.drag) return;
        e.preventDefault();
        const r = th.getBoundingClientRect();
        const id = st.drag;
        st.drag = null;
        th.classList.remove('table-col--drop-before', 'table-col--drop-after');
        moveBeside(st, id, c.id, e.clientX > r.left + r.width / 2);
      });
      th.addEventListener('dragend', () => {
        st.drag = null;
        th.classList.remove('table-col--dragging');
        for (const x of st.table.querySelectorAll('.table-col--drop-before, .table-col--drop-after')) {
          x.classList.remove('table-col--drop-before', 'table-col--drop-after');
        }
      });
    }
  }

  // --- the menu -------------------------------------------------------------

  function stateText(st, c) {
    if (c.required) return 'required';
    if (c.visible && st.auto.has(c.id)) return 'hidden – too narrow';
    if (c.visible && !c.inPage) return 'shown after reload';
    return '';
  }

  function updateStates(st) {
    if (!st.ui.list) return;
    for (const li of st.ui.list.children) {
      const c = colById(st, li.getAttribute('data-col'));
      const s = li.querySelector('.table-menu__state');
      if (c && s) s.textContent = stateText(st, c);
    }
  }

  function renderList(st, focus) {
    const list = st.ui.list;
    list.replaceChildren();
    st.cols.forEach((c, i) => {
      const li = el('li', 'table-menu__col');
      li.setAttribute('data-col', c.id);
      li.draggable = true;
      const grip = el('span', 'table-menu__grip', '⋮⋮');
      grip.setAttribute('aria-hidden', 'true');
      const label = el('label', 'table-menu__label');
      const box = document.createElement('input');
      box.type = 'checkbox';
      box.checked = c.required || c.visible;
      box.disabled = c.required;
      if (c.required) box.setAttribute('aria-describedby', st.ui.prefix + 'req');
      box.addEventListener('change', () => setVisible(st, c, box.checked));
      label.append(box, ' ', el('span', '', c.label));
      const state = el('span', 'table-menu__state hint', stateText(st, c));
      const up = el('button', 'button button--secondary button--small table-menu__move', '↑');
      up.type = 'button';
      up.setAttribute('aria-label', 'Move ' + c.label + ' up');
      up.disabled = i === 0;
      up.addEventListener('click', () => {
        move(st, i, i - 1);
        focusMove(st, c.id, i - 1 === 0 ? 'down' : 'up');
      });
      const down = el('button', 'button button--secondary button--small table-menu__move', '↓');
      down.type = 'button';
      down.setAttribute('aria-label', 'Move ' + c.label + ' down');
      down.disabled = i === st.cols.length - 1;
      down.addEventListener('click', () => {
        move(st, i, i + 1);
        focusMove(st, c.id, i + 1 === st.cols.length - 1 ? 'up' : 'down');
      });
      li.append(grip, label, state, up, down);

      li.addEventListener('dragstart', (e) => {
        st.menuDrag = c.id;
        e.dataTransfer.effectAllowed = 'move';
        e.dataTransfer.setData('text/plain', c.id);
        li.classList.add('table-menu__col--dragging');
      });
      li.addEventListener('dragover', (e) => {
        if (!st.menuDrag || st.menuDrag === c.id) return;
        e.preventDefault();
        e.dataTransfer.dropEffect = 'move';
      });
      li.addEventListener('drop', (e) => {
        if (!st.menuDrag) return;
        e.preventDefault();
        const r = li.getBoundingClientRect();
        const id = st.menuDrag;
        st.menuDrag = null;
        moveBeside(st, id, c.id, e.clientY > r.top + r.height / 2);
      });
      li.addEventListener('dragend', () => {
        st.menuDrag = null;
        li.classList.remove('table-menu__col--dragging');
      });
      list.appendChild(li);
    });
    if (focus) focus();
  }

  function focusMove(st, id, which) {
    for (const li of st.ui.list.children) {
      if (li.getAttribute('data-col') !== id) continue;
      const btns = li.querySelectorAll('.table-menu__move');
      const b = which === 'up' ? btns[0] : btns[1];
      if (b && !b.disabled) b.focus();
      else if (btns[0] && !btns[0].disabled) btns[0].focus();
      else if (btns[1]) btns[1].focus();
    }
  }

  function tableName(st) {
    const l = st.table.getAttribute('aria-label');
    if (l) return l;
    const cap = st.table.caption;
    return cap ? cap.textContent.trim() : 'this table';
  }

  function buildTools(st, single) {
    const prefix = 'table-menu-' + st.id + '-';
    st.ui.prefix = prefix;
    const tools = el('div', 'table-tools');
    tools.setAttribute('data-table-tools', st.id);
    const btn = el('button', 'button button--secondary button--small table-tools__button', 'Columns');
    btn.type = 'button';
    btn.setAttribute('aria-expanded', 'false');
    btn.setAttribute('aria-controls', prefix + 'panel');
    btn.setAttribute('aria-label', 'Columns of ' + tableName(st));
    const panel = el('div', 'table-menu');
    panel.id = prefix + 'panel';
    panel.hidden = true;
    panel.setAttribute('role', 'dialog');
    panel.setAttribute('aria-label', 'Columns of ' + tableName(st));

    const title = el('p', 'table-menu__title', 'Columns');
    const hint = el('p', 'hint table-menu__hint', 'Drag to reorder, or use the arrow buttons. Required columns cannot be hidden.');
    hint.id = prefix + 'req';
    const list = el('ul', 'table-menu__cols');
    list.setAttribute('aria-label', 'Columns');

    const fs = el('fieldset', 'table-menu__density');
    fs.appendChild(el('legend', '', 'Density'));
    for (const [v, text] of [['normal', 'Normal'], ['compact', 'Compact']]) {
      const lab = el('label', 'choice');
      const r = document.createElement('input');
      r.type = 'radio';
      r.name = prefix + 'density';
      r.value = v;
      r.checked = st.density === v;
      r.addEventListener('change', () => {
        if (r.checked) setDensity(st, v);
      });
      lab.append(r, ' ' + text);
      fs.appendChild(lab);
    }

    const actions = el('div', 'table-menu__actions');
    const resetBtn = el('button', 'button button--secondary button--small table-menu__reset', 'Reset');
    resetBtn.type = 'button';
    resetBtn.setAttribute('aria-label', 'Reset the columns of ' + tableName(st) + ' to the default');
    resetBtn.addEventListener('click', () => reset(st));
    const closeBtn = el('button', 'button button--small table-menu__close', 'Done');
    closeBtn.type = 'button';
    closeBtn.addEventListener('click', () => close(st, true));
    actions.append(resetBtn, closeBtn);

    panel.append(title, hint, list, fs, actions);
    const note = el('span', 'table-notice');
    note.setAttribute('role', 'status');
    note.setAttribute('aria-live', 'polite');
    note.hidden = true;
    tools.append(btn, panel, note);

    st.ui.tools = tools;
    st.ui.button = btn;
    st.ui.panel = panel;
    st.ui.list = list;
    st.ui.note = note;

    btn.addEventListener('click', () => {
      if (panel.hidden) open(st);
      else close(st, true);
    });
    panel.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        close(st, true);
      }
    });
    tools.addEventListener('focusout', (e) => {
      if (!panel.hidden && e.relatedTarget && !tools.contains(e.relatedTarget)) close(st, false);
    });
    document.addEventListener('pointerdown', (e) => {
      if (!panel.hidden && !tools.contains(e.target)) close(st, false);
    });

    placeTools(st, tools, single);
    renderList(st);
  }

  function placeTools(st, tools, single) {
    if (single) {
      const head = document.querySelector('main .toolbar, main .page-head');
      if (head) {
        let actions = head.querySelector(':scope > .actions');
        if (!actions) {
          actions = el('div', 'actions table-tools__actions');
          head.appendChild(actions);
        }
        actions.appendChild(tools);
        return;
      }
    }
    const bar = el('div', 'table-tools__bar');
    bar.appendChild(tools);
    const anchor = st.table.closest('.table-wrap') || st.table;
    anchor.parentNode.insertBefore(bar, anchor);
  }

  function open(st) {
    for (const o of states) if (o !== st) close(o, false);
    renderList(st);
    st.ui.panel.hidden = false;
    st.ui.button.setAttribute('aria-expanded', 'true');
    const first = st.ui.panel.querySelector('input:not([disabled]), button:not([disabled])');
    if (first) first.focus();
  }

  function close(st, refocus) {
    if (st.ui.panel.hidden) return;
    st.ui.panel.hidden = true;
    st.ui.button.setAttribute('aria-expanded', 'false');
    if (refocus) st.ui.button.focus();
    maybeSwitchClass();
  }

  // --- setup ----------------------------------------------------------------

  function setup(table, meta, single) {
    const id = table.getAttribute('data-table');
    const cols = readCols(table, meta);
    if (cols.length === 0) return;
    const stored = !!(meta && meta.hasAttribute('data-stored'));
    const metaClass = meta && meta.getAttribute('data-w');
    const st = {
      id: id,
      table: table,
      box: table.closest('.table-wrap') || table.parentElement,
      // Changes are saved for the class whose layout the page shows: the
      // rendered one when the user has a stored layout (init reloaded if
      // it could), else the viewport's (both classes show the default).
      cls: stored && (metaClass === 'narrow' || metaClass === 'wide') ? metaClass : viewportClass(),
      stored: stored,
      cols: cols,
      density: table.getAttribute('data-density') === 'compact' ? 'compact' : 'normal',
      auto: new Set(),
      handles: new Map(),
      pending: false,
      timer: 0,
      resizing: false,
      drag: null,
      menuDrag: null,
      ui: {},
    };
    states.push(st);
    table.classList.add('table--adjustable');
    for (const c of cols) if (c.width !== null) markSized(st, c);
    decorateHeader(st);
    buildTools(st, single);
    fit(st);
    if (typeof ResizeObserver === 'function' && st.box) {
      let last = st.box.clientWidth;
      new ResizeObserver(() => {
        const w = st.box.clientWidth;
        if (w === last) return;
        last = w;
        fit(st);
      }).observe(st.box);
    }
  }

  // maybeSwitchClass moves to the layout of the viewport's width class
  // when it changed. Without a stored layout (data-stored, or a save in
  // this page view) both classes show the default layout: the table just
  // saves for the new class from now on. Otherwise pending saves go out
  // first (they belong to the old class), then the page reloads; when one
  // of them fails, the page stays in the old class with the change still
  // pending and its note shown, and the next resize or blur tries again.
  // It waits while the user is busy with a menu, a resize or a form field.
  async function maybeSwitchClass() {
    const want = viewportClass();
    if (cookieClass() !== want) setCookieClass(want);
    const changed = states.filter((s) => s.cls !== want);
    if (changed.length === 0) return;
    if (!changed.some((s) => s.stored || s.pending)) {
      for (const s of changed) s.cls = want;
      return;
    }
    if (states.some((s) => s.resizing || !s.ui.panel.hidden)) return;
    const a = document.activeElement;
    if (a && a.matches && a.matches('input:not([type="checkbox"]):not([type="radio"]), textarea, select, [contenteditable]')) return;
    if (cookieClass() !== want) return; // cookies are off: stay
    const saved = await Promise.all(states.map((s) => save(s, false)));
    if (saved.includes(false)) return;
    reloadGuarded(want);
  }

  function init() {
    const want = viewportClass();
    if (cookieClass() !== want) setCookieClass(want);
    const tables = Array.from(document.querySelectorAll('table[data-table]')).filter((t) => ID_RE.test(t.getAttribute('data-table') || ''));
    if (tables.length === 0) return;
    // The page was rendered for the other width class and the user has a
    // stored layout of one of its tables: load the matching layout before
    // decorating anything. Without one, both classes look the same.
    for (const t of tables) {
      const meta = findMeta(t.getAttribute('data-table'));
      const c = meta && meta.getAttribute('data-w');
      if ((c === 'narrow' || c === 'wide') && c !== want && meta.hasAttribute('data-stored') &&
        cookieClass() === want && reloadGuarded(want)) return;
    }
    for (const t of tables) setup(t, findMeta(t.getAttribute('data-table')), tables.length === 1);

    let timer = 0;
    window.addEventListener('resize', () => {
      clearTimeout(timer);
      timer = setTimeout(maybeSwitchClass, CLASS_DELAY_MS);
    });
    document.addEventListener('focusout', () => {
      clearTimeout(timer);
      timer = setTimeout(maybeSwitchClass, CLASS_DELAY_MS);
    });
    // Flush a pending save when the page goes away.
    window.addEventListener('pagehide', () => {
      for (const s of states) if (s.pending) save(s, true);
    });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();

// SPDX-License-Identifier: AGPL-3.0-or-later
// Browser acceptance test of the adjustable tables (nl05b; contract in
// docs/ui/tables.md). Run with `make test-browser` (test/browser/run.sh
// starts a fresh harness for it, with the table layout store wired).
//
// On the inventory it checks the "Columns" menu (keyboard, required
// columns cannot be hidden, hide and show, reorder with the arrow
// buttons), reordering by dragging a header cell, resizing with the
// keyboard, the mouse and a double-click, the row density, that every
// change is saved with PUT and comes back from the server after a reload,
// the quiet note on a failed save, the width class cookie (a class change
// loads the other class's layout), auto-hiding by data-priority instead of
// scrolling sideways, and Reset. It also checks that nothing violates the
// CSP and that no style attribute appears.
'use strict';
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

function check(cond, what) {
  if (!cond) throw new Error('check failed: ' + what);
  console.log('ok  ', what);
}

const authenticator = { protocol: 'ctap2', transport: 'usb', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true };

async function signIn(base) {
  const browser = await chromium.launch();
  try {
    const ctx = await browser.newContext();
    const page = await ctx.newPage();
    const cdp = await ctx.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', { options: authenticator });
    const code = await (await page.request.get(base + '/__code')).text();
    await page.goto(base + '/setup');
    await page.fill('#code', code);
    await page.click('#setup button');
    await page.waitForFunction(() => /registered/i.test(document.getElementById('message').textContent));
    await page.goto(base + '/login');
    await page.click('#login');
    await page.waitForURL('**/dashboard', { timeout: 15000 });
    check(true, 'signed in for the table tests');
    return await ctx.storageState();
  } finally {
    await browser.close();
  }
}

const T = 'table[data-table="inventory"]';
const REGISTER = ['host', 'os', 'status', 'updates', 'containers', 'key', 'lastseen'];

// order returns the data-col values of the header cells in the page.
function order(page) {
  return page.evaluate((t) => Array.from(document.querySelectorAll(t + ' thead th[data-col]'), (th) => th.getAttribute('data-col')), T);
}

// shown returns the data-col values of the header cells that are displayed.
function shown(page) {
  return page.evaluate((t) => Array.from(document.querySelectorAll(t + ' thead th[data-col]'))
    .filter((th) => !th.hidden && th.getBoundingClientRect().width > 0).map((th) => th.getAttribute('data-col')), T);
}

function colWidth(page, id) {
  return page.evaluate(([t, id]) => document.querySelector(t + ' thead th[data-col="' + id + '"]').getBoundingClientRect().width, [T, id]);
}

// put waits for the next layout PUT for width class w and returns its
// status and parsed body.
async function put(page, w, action) {
  const [res] = await Promise.all([
    page.waitForResponse((r) => r.request().method() === 'PUT' && r.url().endsWith('/ui/tables/inventory?w=' + w), { timeout: 10000 }),
    action(),
  ]);
  return { status: res.status(), body: JSON.parse(res.request().postData()) };
}

async function openMenu(page) {
  const btn = page.locator('[data-table-tools="inventory"] .table-tools__button');
  if ((await btn.getAttribute('aria-expanded')) !== 'true') await btn.click();
  await page.waitForSelector('[data-table-tools="inventory"] .table-menu:not([hidden])');
}

function menuItem(page, id) {
  return page.locator('[data-table-tools="inventory"] .table-menu__col[data-col="' + id + '"]');
}

async function cookie(ctx) {
  const c = (await ctx.cookies()).find((x) => x.name === 'nebula_table_w');
  return c ? c.value : '';
}

// noStyleAttributes checks the table, its cells and the column menu; other
// page scripts are not this test's subject.
async function noStyleAttributes(page, what) {
  const n = await page.evaluate(() => document.querySelectorAll(
    'table[data-table][style], table[data-table] [style], [data-table-tools][style], [data-table-tools] [style]').length);
  check(n === 0, what + ': no table or menu element has a style attribute');
}

(async () => {
  const base = 'http://localhost:' + process.argv[2];
  const state = await signIn(base);
  const browser = await chromium.launch();
  try {
    const ctx = await browser.newContext({ storageState: state, viewport: { width: 1700, height: 1000 } });
    const page = await ctx.newPage();
    const pageErrors = [];
    const cspReports = [];
    page.on('pageerror', (e) => pageErrors.push(e.message));
    page.on('console', (m) => { if (/Content Security Policy/i.test(m.text())) cspReports.push(m.text()); });

    // --- Width class cookie and the menu ----------------------------------
    await page.goto(base + '/inventory');
    await page.waitForSelector('[data-table-tools="inventory"]');
    check(await cookie(ctx) === 'wide', 'a 1700 px viewport sets the width class cookie to wide');
    check(JSON.stringify(await order(page)) === JSON.stringify(REGISTER), 'without a layout the inventory shows the register order');
    check(await page.evaluate(() => !!document.querySelector('main .toolbar [data-table-tools="inventory"] .table-tools__button')),
      'the Columns button sits in the page header');

    const btn = page.locator('[data-table-tools="inventory"] .table-tools__button');
    await btn.focus();
    await page.keyboard.press('Enter');
    await page.waitForSelector('[data-table-tools="inventory"] .table-menu:not([hidden])');
    check(await btn.getAttribute('aria-expanded') === 'true', 'Enter on the Columns button opens the menu');
    check(await page.evaluate(() => document.activeElement.closest('.table-menu') !== null), 'focus moves into the menu');
    const items = await page.evaluate(() => Array.from(document.querySelectorAll('[data-table-tools="inventory"] .table-menu__col'), (li) => ({
      id: li.getAttribute('data-col'),
      disabled: li.querySelector('input[type=checkbox]').disabled,
      checked: li.querySelector('input[type=checkbox]').checked,
      state: li.querySelector('.table-menu__state').textContent,
    })));
    check(items.length === 7, 'the menu lists all seven columns');
    for (const id of ['host', 'status']) {
      const it = items.find((x) => x.id === id);
      check(it.disabled && it.checked && it.state === 'required', 'required column ' + id + ' is checked, disabled and marked required');
    }
    check(items.filter((x) => !['host', 'status'].includes(x.id)).every((x) => !x.disabled && x.checked), 'optional columns can be switched');
    await page.keyboard.press('Escape');
    check(await btn.getAttribute('aria-expanded') === 'false', 'Escape closes the menu');
    check(await page.evaluate(() => document.activeElement.classList.contains('table-tools__button')), 'focus returns to the Columns button');

    // A required column cannot be hidden by clicking it, nor by a crafted PUT.
    await openMenu(page);
    await menuItem(page, 'host').locator('input').click({ force: true }).catch(() => {});
    check(await menuItem(page, 'host').locator('input').isChecked(), 'clicking the disabled Host box leaves it checked');
    const crafted = await page.evaluate(async () => (await fetch('/ui/tables/inventory?w=wide', {
      method: 'PUT', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ columns: [{ id: 'host', visible: false }], density: 'normal' }),
    })).status);
    check(crafted === 400, 'the server rejects a layout that hides a required column (400)');

    // --- Hide and show a column -----------------------------------------
    let r = await put(page, 'wide', () => menuItem(page, 'os').locator('input').uncheck());
    check(r.status === 200, 'hiding OS saves the layout (PUT 200)');
    check(r.body.columns.find((c) => c.id === 'os').visible === false && r.body.columns.find((c) => c.id === 'host').visible === true,
      'the saved layout hides OS and keeps Host');
    check(!(await shown(page)).includes('os'), 'the OS column disappears at once');
    await page.reload();
    await page.waitForSelector('[data-table-tools="inventory"]');
    check(!(await order(page)).includes('os'), 'after a reload the server no longer renders the OS column');
    await openMenu(page);
    check(!(await menuItem(page, 'os').locator('input').isChecked()), 'the menu still lists OS, unchecked');
    // Showing a column the server did not render saves, then reloads.
    await Promise.all([page.waitForNavigation({ waitUntil: 'load' }), menuItem(page, 'os').locator('input').click()]);
    await page.waitForSelector('[data-table-tools="inventory"]');
    check((await order(page)).includes('os'), 'showing OS again saves and reloads with the column');

    // --- Reorder with the arrow buttons ---------------------------------
    await openMenu(page);
    r = await put(page, 'wide', () => page.locator('button[aria-label="Move Last seen up"]').click());
    let o = await order(page);
    check(o.indexOf('lastseen') === o.indexOf('key') - 1, 'Move up puts Last seen before Key');
    check(r.body.columns.map((c) => c.id).join() === o.join(), 'the saved order is the shown order');
    check(await page.evaluate(() => /Last seen/.test(document.activeElement.getAttribute('aria-label') || '')),
      'focus stays on the moved column\'s buttons');
    await page.keyboard.press('Escape');

    // --- Reorder by dragging a header cell ------------------------------
    r = await put(page, 'wide', () => page.dragAndDrop(T + ' th[data-col="key"]', T + ' th[data-col="host"]', { targetPosition: { x: 4, y: 8 } }));
    o = await order(page);
    check(o[0] === 'key' && o[1] === 'host', 'dropping Key on the left half of Host puts it first');
    const rows = await page.evaluate((t) => Array.from(document.querySelectorAll(t + ' tbody tr'), (tr) =>
      Array.from(tr.querySelectorAll('td[data-col]'), (td) => td.getAttribute('data-col')).join()), T);
    check(rows.length > 0 && rows.every((x) => x === o.join()), 'every row\'s cells follow the header order');
    check(await page.evaluate((t) => document.querySelector(t + ' tbody tr td').classList.contains('select'), T),
      'the selection checkbox stays in the first cell');
    await page.reload();
    await page.waitForSelector('[data-table-tools="inventory"]');
    check((await order(page)).join() === o.join(), 'the server renders the dragged order after a reload');

    // --- Resize: keyboard, mouse, double-click ---------------------------
    const handle = page.locator(T + ' th[data-col="host"] .table-resize');
    check(await handle.getAttribute('role') === 'separator' && await handle.getAttribute('tabindex') === '0', 'the resize handle is a focusable separator');
    const w0 = await colWidth(page, 'host');
    await handle.focus();
    await page.keyboard.press('ArrowRight');
    await page.keyboard.press('ArrowRight');
    r = await put(page, 'wide', () => page.keyboard.press('ArrowRight'));
    const w1 = await colWidth(page, 'host');
    check(Math.abs(w1 - w0 - 48) <= 3, 'three ArrowRight presses widen Host by 48 px (' + Math.round(w0) + ' → ' + Math.round(w1) + ')');
    const saved = r.body.columns.find((c) => c.id === 'host').width;
    check(Number.isInteger(saved) && Math.abs(saved - w1) <= 3, 'the saved width is the shown width (' + saved + ')');
    const css = await (await page.request.get(base + '/ui/tables.css?w=wide')).text();
    check(css.includes('[data-table="inventory"] [data-col="host"]{width:' + saved + 'px}'), 'the per-user stylesheet carries the new width');
    await put(page, 'wide', () => page.keyboard.press('ArrowLeft'));
    check(Math.abs(await colWidth(page, 'host') - (w1 - 16)) <= 3, 'ArrowLeft narrows by 16 px');

    const box = await page.locator(T + ' th[data-col="status"] .table-resize').boundingBox();
    const s0 = await colWidth(page, 'status');
    r = await put(page, 'wide', async () => {
      await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
      await page.mouse.down();
      await page.mouse.move(box.x + box.width / 2 + 40, box.y + box.height / 2, { steps: 4 });
      await page.mouse.move(box.x + box.width / 2 + 80, box.y + box.height / 2, { steps: 4 });
      await page.mouse.up();
    });
    const s1 = await colWidth(page, 'status');
    check(s1 - s0 >= 60, 'dragging the Status edge 80 px to the right widens it (' + Math.round(s0) + ' → ' + Math.round(s1) + ')');
    check(r.body.columns.find((c) => c.id === 'status').width >= s0 + 60, 'the dragged width is saved');
    check(JSON.stringify(await order(page)) === JSON.stringify(o), 'resizing does not start a column drag');

    r = await put(page, 'wide', () => page.locator(T + ' th[data-col="status"] .table-resize').dblclick());
    const fitW = r.body.columns.find((c) => c.id === 'status').width;
    check(Number.isInteger(fitW) && fitW >= 100 && fitW < s1, 'double-click fits Status to its content (' + fitW + ' px)');

    // --- Density ----------------------------------------------------------
    await openMenu(page);
    r = await put(page, 'wide', () => page.locator('[data-table-tools="inventory"] input[type=radio][value="compact"]').check());
    check(r.body.density === 'compact', 'choosing Compact saves density compact');
    check(await page.getAttribute(T, 'data-density') === 'compact', 'the table turns compact at once');
    await page.keyboard.press('Escape');

    // --- A failed save shows a quiet note ---------------------------------
    await page.route('**/ui/tables/inventory?w=*', (route) => (route.request().method() === 'PUT'
      ? route.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"x"}' }) : route.continue()));
    await handle.focus();
    await page.keyboard.press('ArrowRight');
    await page.waitForFunction(() => {
      const n = document.querySelector('[data-table-tools="inventory"] .table-notice');
      return n && !n.hidden && /not saved \(HTTP 500\)/.test(n.textContent);
    }, null, { timeout: 10000 });
    check(true, 'a failed save shows "Column layout not saved (HTTP 500)."');
    check(await page.getAttribute('[data-table-tools="inventory"] .table-notice', 'role') === 'status', 'the note is a polite status region');
    await page.unroute('**/ui/tables/inventory?w=*');
    r = await put(page, 'wide', () => page.keyboard.press('ArrowLeft'));
    check(r.status === 200 && await page.evaluate(() => document.querySelector('[data-table-tools="inventory"] .table-notice').hidden),
      'the next successful save clears the note');
    await noStyleAttributes(page, 'wide inventory after editing');
    const wideOrder = await order(page);

    // --- Width class change: narrow has its own (default) layout ----------
    await Promise.all([page.waitForNavigation({ waitUntil: 'load', timeout: 15000 }), page.setViewportSize({ width: 640, height: 1000 })]);
    await page.waitForSelector('[data-table-tools="inventory"]');
    check(await cookie(ctx) === 'narrow', 'below 1600 px the cookie switches to narrow');
    check(await page.evaluate(() => document.querySelector('template[data-table-meta="inventory"]').getAttribute('data-w')) === 'narrow',
      'the page reloaded with the narrow layout');
    check(JSON.stringify(await order(page)) === JSON.stringify(REGISTER), 'the narrow layout is still the default one');
    check(await page.getAttribute(T, 'data-density') === null, 'the narrow layout has normal density');

    // --- Auto-hide by priority instead of scrolling sideways ---------------
    const fitState = () => page.evaluate((t) => {
      const table = document.querySelector(t);
      const wrap = table.closest('.table-wrap');
      const cols = Array.from(table.querySelectorAll('thead th[data-col]'), (th) => ({
        id: th.getAttribute('data-col'), hidden: th.hidden, required: th.hasAttribute('data-required'),
        priority: parseInt(th.getAttribute('data-priority'), 10),
      }));
      const cs = getComputedStyle(wrap);
      const room = wrap.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight);
      return { cols, fits: table.offsetWidth <= room + 1 && wrap.scrollWidth <= wrap.clientWidth + 1 };
    }, T);
    let f = await fitState();
    const hidden640 = f.cols.filter((c) => c.hidden);
    check(hidden640.length > 0, 'at 640 px some columns are hidden automatically (' + hidden640.map((c) => c.id).join(', ') + ')');
    check(f.cols.filter((c) => c.required).every((c) => !c.hidden), 'required columns are never hidden automatically');
    const minHiddenPrio = Math.min(...hidden640.map((c) => c.priority));
    check(f.cols.filter((c) => !c.hidden && !c.required).every((c) => c.priority <= minHiddenPrio),
      'columns are hidden by data-priority, highest number first');
    check(f.fits || f.cols.filter((c) => !c.required).every((c) => c.hidden), 'the table fits its card instead of scrolling sideways');
    await openMenu(page);
    for (const c of hidden640) {
      check(await menuItem(page, c.id).locator('.table-menu__state').textContent() === 'hidden – too narrow',
        'the menu marks ' + c.id + ' "hidden – too narrow"');
      check(await menuItem(page, c.id).locator('input').isChecked(), c.id + ' stays chosen (it comes back when there is room)');
    }
    await page.keyboard.press('Escape');
    await page.setViewportSize({ width: 1500, height: 1000 });
    await page.waitForFunction((n) => document.querySelectorAll('table[data-table="inventory"] thead th[data-col][hidden]').length < n, hidden640.length, { timeout: 5000 });
    f = await fitState();
    check(f.fits, 'with more room auto-hidden columns come back and the table still fits');
    check(await cookie(ctx) === 'narrow', '1500 px is still narrow (no reload)');
    await noStyleAttributes(page, 'narrow inventory');

    // --- Reset ---------------------------------------------------------
    // Back to wide: the stored wide layout returns.
    await Promise.all([page.waitForNavigation({ waitUntil: 'load', timeout: 15000 }), page.setViewportSize({ width: 1700, height: 1000 })]);
    await page.waitForSelector('[data-table-tools="inventory"]');
    check(await cookie(ctx) === 'wide', 'at 1700 px the cookie switches back to wide');
    check((await order(page)).join() === wideOrder.join() && await page.getAttribute(T, 'data-density') === 'compact',
      'the reload brings back the stored wide layout');
    await openMenu(page);
    const [del] = await Promise.all([
      page.waitForResponse((x) => x.request().method() === 'DELETE' && x.url().endsWith('/ui/tables/inventory?w=wide')),
      page.waitForNavigation({ waitUntil: 'load' }),
      page.locator('[data-table-tools="inventory"] .table-menu__reset').click(),
    ]);
    check(del.status() === 204, 'Reset deletes the stored layout (204)');
    await page.waitForSelector('[data-table-tools="inventory"]');
    check(JSON.stringify(await order(page)) === JSON.stringify(REGISTER) && await page.getAttribute(T, 'data-density') === null,
      'after Reset the inventory shows the default layout');
    check(!(await page.evaluate(() => Array.from(document.querySelectorAll('link[rel=stylesheet]'), (l) => l.getAttribute('href')).some((h) => h.startsWith('/ui/tables.css')))),
      'after Reset the page links no width stylesheet');

    check(cspReports.length === 0, 'no Content Security Policy violation' + (cspReports.length ? ': ' + cspReports.join('; ') : ''));
    check(pageErrors.length === 0, 'no script errors' + (pageErrors.length ? ': ' + pageErrors.join('; ') : ''));
  } finally {
    await browser.close();
  }
  console.log('table browser test passed');
})().catch((e) => {
  console.error(e);
  process.exit(1);
});

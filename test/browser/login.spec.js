// SPDX-License-Identifier: AGPL-3.0-or-later
// Browser test of setup, login and logout with virtual authenticators
// (Chrome DevTools WebAuthn domain). Run with `make test-browser`.
'use strict';
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');

function check(cond, what) {
  if (!cond) throw new Error('check failed: ' + what);
  console.log('ok  ', what);
}
(async () => {
  const base = 'http://localhost:' + process.argv[2];
  const browser = await chromium.launch();
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  const cdp = await ctx.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const opts = { protocol: 'ctap2', transport: 'usb', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true };
  const { authenticatorId: first } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: opts });

  await page.goto(base + '/dashboard');
  check(new URL(page.url()).pathname === '/login', 'without a session the dashboard redirects to the login');
  await page.click('#login');
  await page.waitForFunction(() => /No security key/.test(document.getElementById('message').textContent));
  check(true, 'login before any registration points to the setup');

  const code = await (await page.request.get(base + '/__code')).text();
  await page.goto(base + '/setup');
  await page.fill('#code', code);
  await page.click('#setup button');
  await page.waitForFunction(() => /registered/i.test(document.getElementById('message').textContent));
  check(/registered/i.test(await page.textContent('#message')), 'first key registered with the one-time code');

  // Same key again -> friendly message.
  const codeDup = await (await page.request.get(base + '/__code')).text();
  await page.fill('#code', codeDup);
  await page.click('#setup button');
  await page.waitForFunction(() => /already|failed|not accepted/i.test(document.getElementById('message').textContent));
  check(/already registered/i.test(await page.textContent('#message')), 'the same key cannot be registered twice');

  // Login with the first key; the second one goes in from Settings.
  await page.goto(base + '/login');
  await page.click('#login');
  await page.waitForURL('**/dashboard', { timeout: 15000 });
  check(true, 'login with the first key opens the dashboard');

  // Settings: the key table lists the registered key, marks the key of
  // the current session, and shows the CLI remove command with the full
  // credential ID.
  await page.goto(base + '/settings');
  const keyTable = page.locator('#key-table');
  check((await keyTable.locator('tbody tr').count()) === 1, 'settings lists the registered key');
  check(/this session/.test(await keyTable.textContent()), 'the key of the current session is marked');
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId: first });
  const cmd = await keyTable.locator('tbody input').first().inputValue();
  // The executor stores and returns the credential ID as base64url (raw),
  // which is what `nebula webauthn remove` takes; CDP reports it as padded
  // base64, so re-encode the raw bytes.
  check(cmd === 'nebula webauthn remove ' + Buffer.from(credentials[0].credentialId, 'base64').toString('base64url'), 'the remove command shows the full credential ID');
  check(/not set up/.test(await page.locator('section:has(h2:text-is("Recovery"))').textContent()), 'the recovery section shows the TOTP status');

  // Add the second key through the panel: unplug the first, create with
  // the second, plug the first back in for confirmation.
  await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: first });
  const { authenticatorId: second } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: opts });
  // __swapKeys unplugs the authenticator holding the new key and plugs in
  // one with the carried credentials of the first key (for the
  // confirmation assertion); `current` is the authenticator plugged in.
  let swaps = 0;
  let newKey = second;
  let carry = credentials;
  let current = second;
  await page.exposeBinding('__swapKeys', async () => {
    await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: newKey });
    const { authenticatorId: back } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: opts });
    for (const c of carry) await cdp.send('WebAuthn.addCredential', { authenticatorId: back, credential: c });
    current = back;
    swaps++;
  });
  // Wrap create() in the CURRENT document (the panel runs create/get here and
  // only reloads after success, so an init script would be too late): after
  // the new key creates, swap it out and plug the first key back in for the
  // confirmation assertion.
  await page.evaluate(() => {
    const orig = navigator.credentials.create.bind(navigator.credentials);
    navigator.credentials.create = async (o) => { const c = await orig(o); await window.__swapKeys(); return c; };
  });
  const code2 = await (await page.request.get(base + '/__code')).text();
  await page.fill('#key-label', 'Second key');
  await page.fill('#key-code', code2);
  const panelReloaded = page.waitForEvent('load', { timeout: 30000 });
  await page.click('#key-submit');
  await panelReloaded;
  check(swaps === 1, 'the panel asked for the new key and confirmation with the first');
  check((await keyTable.locator('tbody tr').count()) === 2, 'two keys are listed after the panel registration');

  // /setup still adds a further key while keys exist: one-time code, the
  // new key, then confirmation with a registered key (review rv72). The
  // first key's credentials are carried with their current sign counter.
  ({ credentials: carry } = await cdp.send('WebAuthn.getCredentials', { authenticatorId: current }));
  await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: current });
  ({ authenticatorId: newKey } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: opts }));
  await page.goto(base + '/setup');
  await page.evaluate(() => {
    const orig = navigator.credentials.create.bind(navigator.credentials);
    navigator.credentials.create = async (o) => { const c = await orig(o); await window.__swapKeys(); return c; };
  });
  const code3 = await (await page.request.get(base + '/__code')).text();
  await page.fill('#code', code3);
  await page.click('#setup button');
  await page.waitForFunction(() => /registered\. You can|failed|not accepted|expired|Cancelled/i.test(document.getElementById('message').textContent), null, { timeout: 30000 });
  check(swaps === 2 && /registered\. You can/i.test(await page.textContent('#message')), 'a third key registered through /setup, confirmed by the first');
  await page.goto(base + '/settings');
  check((await keyTable.locator('tbody tr').count()) === 3, 'three keys are listed after the /setup registration');
  // Back to the dashboard for the privileged session and operations.
  await page.goto(base + '/dashboard');
  // Privileged session from the dashboard, then lock.
  check(/Privileged session: none/.test(await page.textContent('main')), 'no privileged session after login');
  await Promise.all([page.waitForNavigation({ timeout: 15000 }), page.click('#session-open')]);
  check(/Privileged session: active/.test(await page.textContent('main')), 'privileged session opened with the security key');

  // Operation: collect facts on the enrolled test host, approved with the key.
  await page.goto(base + '/operations/new');
  await page.check('input[name="host"][value="e2e-host"]');
  await Promise.all([page.waitForURL(/\/operations\/[0-9a-f-]{36}$/, { timeout: 15000 }), page.click('#operation-create')]);
  check(/Risk \(decided by the executor\): HIGH/.test(await page.textContent('main')), 'the executor raises the untrusted built-in script to HIGH');
  await Promise.all([page.waitForNavigation({ timeout: 15000 }), page.click('#operation-approve')]);
  let finished = false;
  for (let i = 0; i < 30 && !finished; i++) {
    finished = /State: finished/.test(await page.textContent('main'));
    if (!finished) { await new Promise((r) => setTimeout(r, 500)); await page.reload(); }
  }
  const main = await page.textContent('main');
  check(finished && /success/.test(main) && /Kernel/.test(main) && /Linux/.test(main), 'approved operation ran on the host and shows its facts');
  await page.goto(base + '/operations');
  check(/core\.facts/.test(await page.textContent('main')), 'the operation is listed');

  // Staged operation: the canary first; the second host only after the
  // gate, which a HIGH rollout opens with the security key.
  await page.goto(base + '/operations/new');
  check(await page.locator('#plan-size').isHidden(), 'rollout options stay hidden for "all at once"');
  await page.check('input[name="host"][value="e2e-host"]');
  await page.check('input[name="host"][value="e2e-two"]');
  await page.check('input[name="preset"][value="canary"]');
  check(await page.locator('#plan-size').isVisible(), 'choosing a canary rollout shows its options');
  await Promise.all([page.waitForURL(/\/operations\/[0-9a-f-]{36}$/, { timeout: 15000 }), page.click('#operation-create')]);
  let staged = await page.textContent('main');
  check(/1\. canary/.test(staged) && /2\. rest/.test(staged) && /e2e-two/.test(staged), 'the planned rollout shows its stages before approval');
  await Promise.all([page.waitForNavigation({ timeout: 15000 }), page.click('#operation-approve')]);
  let gate = false;
  for (let i = 0; i < 40 && !gate; i++) {
    gate = (await page.locator('.gate-button[data-kind="open"]').count()) > 0;
    if (!gate) { await new Promise((r) => setTimeout(r, 500)); await page.reload(); }
  }
  staged = await page.textContent('main');
  check(gate && /continue to stage 2/.test(staged) && /Continue to stage 2 with security key/.test(staged),
    'the canary ran and the rollout waits at the gate');
  await Promise.all([page.waitForNavigation({ timeout: 15000 }), page.click('.gate-button[data-kind="open"]')]);
  finished = false;
  for (let i = 0; i < 40 && !finished; i++) {
    finished = /State: finished/.test(await page.textContent('main'));
    if (!finished) { await new Promise((r) => setTimeout(r, 500)); await page.reload(); }
  }
  check(finished && (await page.locator('td:text-is("success")').count()) === 2, 'stage 2 ran after the gate was opened with the key');

  // Scheduled checks: only actions the executor rates LOW can be
  // scheduled; a schedule is approved once with the security key.
  await page.goto(base + '/schedules');
  await page.check('input[name="action"][value="core.facts"]');
  await page.check('input[name="host"][value="e2e-host"]');
  await page.click('#schedule-create');
  await page.waitForFunction(() => /refused|LOW/.test(document.getElementById('message').textContent), null, { timeout: 15000 });
  check(/not LOW/.test(await page.textContent('#message')), 'an action the executor does not trust as LOW cannot be scheduled');
  await page.uncheck('input[name="action"][value="core.facts"]');
  await page.check('input[name="action"][value="service.list"]');
  await Promise.all([page.waitForNavigation({ timeout: 15000 }), page.click('#schedule-create')]);
  const schedCard = await page.textContent('section[aria-label="Scheduled checks"] .schedule-card');
  check(/service\.list/.test(schedCard) && /active/.test(schedCard) && /e2e-host/.test(schedCard), 'a schedule of a trusted LOW action is approved with the key');

  // Check updates on the same host (a real apt simulation on the test machine).
  await page.goto(base + '/operations/new');
  await page.check('input[name="action"][value="package.list_updates"]');
  await page.check('input[name="host"][value="e2e-host"]');
  await Promise.all([page.waitForURL(/\/operations\/[0-9a-f-]{36}$/, { timeout: 15000 }), page.click('#operation-create')]);
  await Promise.all([page.waitForNavigation({ timeout: 15000 }), page.click('#operation-approve')]);
  finished = false;
  for (let i = 0; i < 60 && !finished; i++) {
    finished = /State: finished/.test(await page.textContent('main'));
    if (!finished) { await new Promise((r) => setTimeout(r, 500)); await page.reload(); }
  }
  check(finished && /\d+ updates, \d+ security/.test(await page.textContent('main')), 'update check ran and shows the update list');
  await page.goto(base + '/inventory');
  check(/checked \S/.test(await page.textContent('tr[data-id="e2e-host"]')) && await page.locator('tr[data-id="e2e-host"] .host-updates time[datetime]').count() === 1, 'the inventory shows the update status');
  check(/(ready|warning|ok)/i.test(await page.textContent('tr[data-id="e2e-host"]')), 'the inventory shows the Ops State');
  // Selection: the bulk bar appears; reboot confirms inline in the bar
  // (no navigation, no browser dialog) and asks for the key; refresh
  // runs the four reads in place and reloads the table when they are done.
  check(await page.locator('#bulkbar').isHidden(), 'no bulk bar without a selection');
  await page.check('tr[data-id="e2e-host"] input.host-select');
  check(/1 selected/.test(await page.textContent('#bulkbar')), 'selecting a host shows the bulk bar');
  await page.fill('#inventory-filter', 'no-such-host');
  check(await page.locator('#bulkbar').isHidden(), 'a host hidden by the filter is unselected');
  await page.fill('#inventory-filter', '');
  await page.check('tr[data-id="e2e-host"] input.host-select');
  // Reboot confirms inline in the bulk bar and stays on the inventory;
  // the key tap is answered by the virtual authenticator. The test host
  // is not root, so the reboot precheck fails and nothing reboots.
  await page.click('#bulk-reboot');
  check(!await page.locator('#bulk-reboot-confirm').isHidden() && /Reboot 1 host/.test(await page.textContent('#bulk-reboot-confirm')),
    'reboot asks for an inline confirmation in the bulk bar');
  check(page.url() === base + '/inventory', 'the inline confirm does not navigate away');
  await page.click('#bulk-reboot-cancel');
  check(await page.locator('#bulk-reboot-confirm').isHidden(), 'cancelling hides the inline confirm');
  check((await page.getAttribute('#bulk-reboot-plan', 'href')).includes('action=system.reboot&host=e2e-host'),
    'the staged-reboot link opens the form with the selected hosts');
  await page.click('#bulk-update');
  check(!await page.locator('#bulk-update-confirm').isHidden() && /Install on 1 host/.test(await page.textContent('#bulk-update-confirm')),
    'install updates asks for an inline confirmation');
  check((await page.getAttribute('#bulk-update-plan', 'href')).includes('action=package.install_security&host=e2e-host'), 'the plan link carries security updates and the selection');
  await page.check('input[name="bulk-update-kind"][value="package.install_all"]');
  check((await page.getAttribute('#bulk-update-plan', 'href')).includes('action=package.install_all&host=e2e-host'), 'choosing all updates changes the plan link');
  await Promise.all([page.waitForURL(/\/operations\/new\?/, { timeout: 15000 }), page.click('#bulk-update-plan')]);
  check(await page.isChecked('input[name="action"][value="package.install_all"]') && await page.isChecked('input[name="host"][value="e2e-host"]'),
    'the operation form opens with the action and the selected host checked');
  await page.goto(base + '/inventory');
  await page.check('tr[data-id="e2e-host"] input.host-select');
  await page.click('#bulk-reboot');
  await page.click('#bulk-reboot-go');
  // Approved in place with the key: the status line follows the
  // operation (the durable reboot job on the test host does not finish
  // within the test, so only approval and status are checked).
  await page.waitForFunction(() => /: (approved|running|finished|failed)/.test(document.getElementById('bulkbar').textContent), null, { timeout: 60000 });
  check(true, 'the reboot was approved in place and its status follows in the bulk bar');
  // One-click refresh: the privileged session is open (from the
  // dashboard); the reads the executor does not trust as LOW are
  // approved in place one after the other (the virtual authenticator
  // answers the taps), and the table reloads when all are done.
  await page.goto(base + '/inventory');
  await page.check('tr[data-id="e2e-host"] input.host-select');
  const reloaded = page.waitForEvent('load', { timeout: 180000 });
  await page.click('#bulk-refresh');
  await page.waitForSelector('#bulkbar .runop-links a', { timeout: 180000 });
  await reloaded;
  check(/checked \S/.test(await page.textContent('tr[data-id="e2e-host"]')) && /(ready|warning|ok)/i.test(await page.textContent('tr[data-id="e2e-host"]')),
    'one-click refresh ran the reads and reloaded the table');
  // Host page: the quick-action bar has the built-ins plus the actions
  // pinned to the host; a pinned read runs in place and the page
  // reloads when it is done. A pinned action with parameters opens the
  // operation form prefilled for the host instead of running directly.
  // Pin three actions on the settings tab (a read, another read, one
  // with parameters), then use them from the quick-action bar.
  await page.goto(base + '/hosts/e2e-host?tab=settings');
  await page.waitForSelector('#pins-form');
  for (const a of ['core.facts', 'service.list', 'service.status']) await page.check(`#pins-form input[name="pin"][value="${a}"]`);
  await page.click('#pins-submit');
  await page.waitForFunction(() => /Pins saved/.test(document.getElementById('pins-message').textContent), null, { timeout: 15000 });
  await page.goto(base + '/hosts/e2e-host?tab=settings');
  check(await page.isChecked('#pins-form input[name="pin"][value="core.facts"]') &&
    await page.isChecked('#pins-form input[name="pin"][value="service.list"]') &&
    await page.isChecked('#pins-form input[name="pin"][value="service.status"]'),
    'pins are saved and shown checked on the settings tab');
  await page.goto(base + '/hosts/e2e-host');
  await page.waitForSelector('#quick-actions');
  const qa = await page.textContent('#quick-actions');
  check(/Refresh/.test(qa) && /Install security updates/.test(qa) && /Reboot/.test(qa), 'the quick-action bar has the built-ins');
  check(/Collect facts/.test(qa) && /List services/.test(qa) && /Service status/.test(qa), 'the pinned actions are on the quick-action bar');
  check((await page.getAttribute('#quick-actions a[href*="action=service.status"]', 'href') || '').includes('host=e2e-host'),
    'a pinned action with parameters opens the operation form prefilled for the host');
  const qaReloaded = page.waitForEvent('load', { timeout: 180000 });
  await page.click('#quick-actions button[data-action="core.facts"]');
  await page.waitForSelector('#quick-status .runop-links a', { timeout: 180000 });
  await qaReloaded;
  check(new URL(page.url()).pathname === '/hosts/e2e-host', 'the pinned read ran in place and the host page reloaded');
  // The bulk bar can open the schedules page with the four reads and the
  // selection preselected; the More menu offers to keep all hosts fresh.
  await page.goto(base + '/inventory');
  check(await page.locator('a[href*="/schedules?all=1"]').count() === 1, 'the inventory offers to keep all hosts fresh');
  await page.check('tr[data-id="e2e-host"] input.host-select');
  await Promise.all([page.waitForURL(/\/schedules\?/, { timeout: 15000 }), page.click('#bulk-schedule')]);
  check(await page.isChecked('input[name="host"][value="e2e-host"]') &&
    (await page.locator('input[name="action"]:checked').count()) === 4 &&
    (await page.inputValue('#schedule-interval')) === '360' &&
    (await page.inputValue('#schedule-days')) === '30',
    'the bulk bar opens the schedules page with the four reads, the host and the 6 h preset preselected');
  // Runbooks: write one, save it as version 1, plan it with a parameter;
  // the executor does not know the script, so it needs the key (HIGH).
  await page.goto(base + '/runbooks/new');
  await page.fill('#runbook-slug', 'hello');
  await page.fill('#runbook-title', 'Say hello');
  await page.selectOption('#runbook-risk', 'LOW');
  await page.click('#runbook-param-add');
  await page.fill('.param-row .param-name', 'who');
  await page.fill('.param-row .param-label', 'Who');
  await page.fill('#runbook-body', 'echo "hello $NEBULA_P_WHO from runbook"\n');
  await Promise.all([page.waitForURL(/\/runbooks\/hello$/, { timeout: 15000 }), page.click('#runbook-save')]);
  check(/Runbook hello, version 1/.test(await page.textContent('main')), 'a saved runbook shows its first version');
  await Promise.all([page.waitForNavigation({ timeout: 15000 }), page.click('a[href="/operations/new?action=runbook.hello"]')]);
  check(await page.isChecked('input[name="action"][value="runbook.hello"]'), 'planning from the runbook preselects it');
  await page.check('input[name="host"][value="e2e-host"]');
  await page.fill('label.param[data-action="runbook.hello"] input', 'nebula');
  await Promise.all([page.waitForURL(/\/operations\/[0-9a-f-]{36}$/, { timeout: 15000 }), page.click('#operation-create')]);
  check(/Risk \(decided by the executor\): HIGH/.test(await page.textContent('main')), 'an untrusted runbook script is HIGH');
  await Promise.all([page.waitForNavigation({ timeout: 15000 }), page.click('#operation-approve')]);
  finished = false;
  for (let i = 0; i < 60 && !finished; i++) {
    finished = /State: finished/.test(await page.textContent('main'));
    if (!finished) { await new Promise((r) => setTimeout(r, 500)); await page.reload(); }
  }
  check(finished && /hello nebula from runbook/.test(await page.textContent('main')), 'the runbook ran with its parameter');
  // Trust that version on the executor with the key: it then runs LOW.
  await page.goto(base + '/runbooks/hello');
  check(/not trusted/.test(await page.textContent('main')), 'the runbook version is not trusted yet');
  await Promise.all([page.waitForNavigation({ timeout: 15000 }), page.click('#runbook-trust')]);
  check(/Executor: trusted as LOW/.test(await page.textContent('main')), 'the runbook version is trusted with the security key');
  await page.goto(base + '/operations/new?action=runbook.hello');
  await page.check('input[name="host"][value="e2e-host"]');
  await page.fill('label.param[data-action="runbook.hello"] input', 'again');
  await Promise.all([page.waitForURL(/\/operations\/[0-9a-f-]{36}$/, { timeout: 15000 }), page.click('#operation-create')]);
  check(/Risk \(decided by the executor\): LOW/.test(await page.textContent('main')), 'a trusted runbook runs at its declared risk');
  // Service actions take a unit name; the server refuses anything but a plain unit name.
  await page.goto(base + '/operations/new');
  check(await page.locator('label.param[data-action="service.restart"]').isHidden(), 'parameter fields stay hidden until their action is chosen');
  await page.check('input[name="action"][value="service.restart"]');
  await page.check('input[name="host"][value="e2e-host"]');
  check(await page.locator('label.param[data-action="service.restart"]').isVisible(), 'choosing a service action shows its unit field');
  await page.fill('label.param[data-action="service.restart"] input', '-x');
  await page.click('#operation-create');
  await page.waitForFunction(() => /unit/.test(document.getElementById('message').textContent), null, { timeout: 15000 });
  check(/\/operations\/new$/.test(page.url()), 'an invalid unit name is refused before anything is proposed');
  await page.fill('label.param[data-action="service.restart"] input', 'cron.service');
  await Promise.all([page.waitForURL(/\/operations\/[0-9a-f-]{36}$/, { timeout: 15000 }), page.click('#operation-create')]);
  check(/service\.restart .*with \{"unit":"cron\.service"\}/.test(await page.textContent('main')), 'the planned service operation shows its parameters');
  // Re-pin a host whose key changed, from the dashboard, with the key (UV).
  await page.goto(base + '/dashboard');
  check(/e2e-moved/.test(await page.textContent('section[aria-label="Host key mismatch"]')), 'the dashboard shows the host with a changed key');
  await page.click('.repin-start[data-host="e2e-moved"]');
  await page.waitForSelector('#repin-panel:not([hidden])', { timeout: 15000 });
  check(/SHA256:/.test(await page.textContent('#repin-presented')) && /HIGH|CRITICAL/.test(await page.textContent('#repin-risk')),
    'the re-pin proposal shows the new key and a HIGH risk');
  await page.click('#repin-approve');
  await page.waitForFunction(() => /compared the fingerprint/.test(document.getElementById('message').textContent), null, { timeout: 15000 });
  check(true, 're-pin needs the fingerprint comparison to be confirmed');
  await page.check('#repin-confirm');
  await page.click('#repin-approve');
  await page.waitForFunction(() => /Re-pinned|failed|refused|not accepted/.test(document.getElementById('message').textContent), null, { timeout: 30000 });
  check(/Re-pinned e2e-moved/.test(await page.textContent('#message')), 'host re-pinned after the security key approval');
  await page.goto(base + '/dashboard');
  check(!/e2e-moved/.test(await page.textContent('main')), 'the re-pinned host is no longer blocked');
  // Bulk enrollment: read the new host's key, approve the table, pin.
  await page.goto(base + '/inventory/enroll');
  check(await page.locator('tr.enroll-row[data-host="e2e-new"]').count() === 1 &&
    await page.locator('tr.enroll-row[data-host="e2e-host"]').count() === 0, 'the enrollment page lists only hosts without a pinned key');
  await page.check('tr.enroll-row[data-host="e2e-new"] .enroll-pick');
  await page.click('#enroll-read');
  await page.waitForFunction(() => /SHA256:/.test(document.querySelector('tr.enroll-row[data-host="e2e-new"] .enroll-fp').textContent), null, { timeout: 30000 });
  check(true, 'the executor read the new host key');
  await page.check('#enroll-confirm');
  await page.click('#enroll-approve');
  await page.waitForFunction(() => /enrolled|failed|refused|not accepted/.test(document.getElementById('message').textContent), null, { timeout: 30000 });
  check(/1 of 1 hosts enrolled/.test(await page.textContent('#message')) &&
    /pinned, login works/.test(await page.textContent('tr.enroll-row[data-host="e2e-new"] .enroll-result')), 'host enrolled after the security key approval, login works');
  await page.goto(base + '/dashboard');
  await Promise.all([page.waitForNavigation({ timeout: 15000 }), page.click('#executor-lock')]);
  check(/Privileged session: none/.test(await page.textContent('main')), 'lock ends the privileged session');

  // Inventory: add (dialog, JSON POST), edit and delete (host page settings
  // tab, form POSTs), reject a duplicate ID. All with a real Origin.
  await page.goto(base + '/inventory');
  await page.click('a.add-host');
  await page.waitForSelector('#add-host-dialog[open]');
  await page.fill('#host-id', 'web-01');
  await page.fill('#host-display-name', 'Web 1');
  await page.selectOption('#host-environment', 'PROD');
  await page.fill('#host-endpoints', '192.168.0.10\n[fd00::10]:2222');
  await page.fill('#host-tags', 'role=web');
  await Promise.all([page.waitForURL(/\/hosts\/web-01/, { timeout: 15000 }), page.click('#host-submit')]);
  check(/Next: read and pin the host key/.test(await page.textContent('main')) && /\[fd00::10\]:2222/.test(await page.textContent('main')),
    'host added from the inventory dialog; its page points to enrollment');
  const row = () => page.locator('tr[data-id="web-01"]');
  await page.goto(base + '/hosts/web-01?tab=settings');
  check(await page.inputValue('textarea[name="tags"]') === 'role=web' && await page.$eval('#host-settings-form input[name="id"]', (e) => e.readOnly),
    'the settings tab shows the host and locks the ID');
  // The Endpoints section posts to the same /settings action (one form per
  // move/remove button), so address the settings form by its id: a bare
  // form[action$="/settings"] selector clicks the first endpoint button.
  await page.fill('#host-settings-form input[name="display_name"]', 'Web one');
  await Promise.all([page.waitForNavigation({ timeout: 15000 }), page.click('#host-settings-submit')]);
  await page.goto(base + '/inventory');
  check(/Web one/.test(await row().textContent()), 'host edited');
  await page.click('a.add-host');
  await page.waitForSelector('#add-host-dialog[open]');
  await page.fill('#host-id', 'web-01');
  await page.fill('#host-endpoints', '192.168.0.11');
  await page.click('#host-submit');
  await page.waitForFunction(() => /already exists/.test(document.getElementById('message').textContent), null, { timeout: 15000 });
  check(true, 'a duplicate host ID is refused');
  await page.goto(base + '/hosts/web-01?tab=settings');
  const del = page.locator('form[action$="/delete"] button[type="submit"]');
  check(await del.isDisabled(), 'delete stays disabled until the ID is typed');
  await page.fill('input[name="confirm_id"]', 'web-01');
  await Promise.all([page.waitForNavigation({ timeout: 15000 }), del.click()]);
  await page.goto(base + '/inventory');
  check(await row().count() === 0, 'host deleted after typing its ID');

  // Network (M9-1): a network with its address grid, a reservation, an
  // asset that becomes a managed host.
  await page.goto(base + '/network');
  check(/Scan a network/.test(await page.textContent('main')), 'the network page opens in quick mode');
  await page.goto(base + '/network?mode=expert');
  await page.click('summary:has-text("Add network")');
  await page.fill('#net-id', 'lan');
  await page.fill('#net-name', 'LAN');
  await page.fill('#net-prefix', '192.168.10.0/24');
  await page.fill('#net-gateway', '192.168.10.1');
  await page.fill('#net-pools', 'servers 192.168.10.10-192.168.10.19');
  await Promise.all([page.waitForURL(/\/network\/n\/lan$/, { timeout: 15000 }), page.click('#network-form button[type="submit"]')]);
  check(await page.locator('.ipgrid__cell').count() === 256 && await page.locator('.ipgrid__cell.ip--ASSIGNED').count() === 1,
    'a /24 shows every address, the gateway as assigned');
  await page.fill('#entry-address', '192.168.10.40');
  await page.fill('#entry-note', 'new switch');
  await Promise.all([page.waitForNavigation({ timeout: 15000 }), page.click('#entry-form button[type="submit"]')]);
  check(await page.getAttribute('.ipgrid__cell.ip--RESERVED', 'title') === '192.168.10.40 RESERVED: new switch', 'an address is reserved with a note');
  check(/192\.168\.10\.2\b/.test(await page.textContent('section[aria-label="Network"]')), 'a free address is suggested');
  await page.goto(base + '/network');
  check(/seg-item--active[^>]*>Expert/.test(await page.innerHTML('main')), 'the expert mode is remembered');
  await page.click('summary:has-text("Add asset")');
  await page.fill('#asset-id', 'nas');
  await page.fill('#asset-name', 'NAS');
  await page.selectOption('#asset-kind', 'nas');
  await page.fill('#asset-addresses', '192.168.10.21');
  await Promise.all([page.waitForURL(/\/network\/a\/nas$/, { timeout: 15000 }), page.click('#asset-form button[type="submit"]')]);
  await Promise.all([page.waitForNavigation({ timeout: 15000 }), page.click('a[href="/inventory?asset=nas"]')]);
  check(await page.inputValue('#host-id') === 'nas' && await page.inputValue('#host-endpoints') === '192.168.10.21',
    'add to managed hosts prefills the inventory form');
  await Promise.all([page.waitForURL(/\/network\/a\/nas$/, { timeout: 15000 }), page.click('#host-submit')]);
  check(await page.locator('a[href="/hosts/nas"]').count() === 1, 'the asset is linked to the new managed host');
  // Discovery (M9-2): queue a host discovery, let the test hook answer it
  // like nebula-discovery, review the staging and import.
  await page.goto(base + '/network/discovery');
  await page.fill('#scan-targets', '10.99.0.0/24');
  await page.click('#scan-form button[type="submit"]');
  await page.waitForFunction(() => /not inside a known network/.test(document.getElementById('message').textContent), null, { timeout: 15000 });
  check(true, 'a scan outside the known networks is refused');
  await page.fill('#scan-targets', '192.168.10.0/24');
  await Promise.all([page.waitForURL(/\/network\/discovery\/[0-9a-f-]{36}$/, { timeout: 15000 }), page.click('#scan-form button[type="submit"]')]);
  check(/Waiting for nebula-discovery/.test(await page.textContent('main')), 'the queued scan waits for nebula-discovery');
  check(await (await page.request.get(base + '/__discovery/answer')).text() === '1', 'the queued job reached the spool');
  await page.reload();
  check(/POSSIBLE MATCH/.test(await page.textContent('#staging')) && /NEW/.test(await page.textContent('#staging')) &&
    await page.locator('#staging b').count() === 0, 'the staging classifies the hosts and shows network text as text');
  await page.click('#import-all');
  await page.waitForFunction(() => /imported as/.test(document.getElementById('staging').textContent), null, { timeout: 15000 });
  check(await page.locator('#staging a[href="/network/a/printer"]').count() === 1, 'a new host is imported as an asset');
  await page.goto(base + '/network/a/nas');
  check(/aa:bb:cc:dd:ee:21/.test(await page.textContent('main')), 'the import adds the MAC the asset lacked');
  // Global search (M9-3) from the navigation.
  await page.fill('.nav__search input[name="q"]', '192.168.10.21');
  await Promise.all([page.waitForNavigation({ timeout: 15000 }), page.press('.nav__search input[name="q"]', 'Enter')]);
  check(await page.locator('main a[href="/network/a/nas"]').count() === 1 && /Address/.test(await page.textContent('main')) &&
    await page.locator('main a[href="/hosts/nas"]').count() >= 1, 'search by IP finds the asset, the managed host and the address');
  await page.goto(base + '/search?q=e2e-host');
  await Promise.all([page.waitForNavigation({ timeout: 15000 }), page.click('main a[href="/operations/new?host=e2e-host"]')]);
  check(await page.isChecked('input[name="host"][value="e2e-host"]'), 'the quick action opens the planner with the host selected');
  // History (M10-1): signed executor events and the server audit.
  await page.goto(base + '/history');
  check(/the newest page verified/.test(await page.textContent('main')) && /unlocked/.test(await page.textContent('section[aria-label="Executor events"]')),
    'history shows the verified executor events');
  check(/asset_saved/.test(await page.textContent('section[aria-label="Server audit"]')) && /hash chain intact/.test(await page.textContent('main')),
    'history shows the server audit with its hash chain');

  // CSV import: map columns, preview, import the importable rows.
  await page.goto(base + '/inventory/import');
  await page.setInputFiles('#csv-file', { name: 'hosts.csv', mimeType: 'text/csv',
    buffer: Buffer.from('server_name,ip,vpn_ip,env\ncsv-01,10.0.0.1,10.8.0.1,PROD\ncsv-02,10.0.0.2,,DEV\ncsv-bad,not an ip,,DEV\n') });
  await page.waitForSelector('#mapping-panel:not([hidden])', { timeout: 15000 });
  await page.selectOption('select[data-field="id"]', 'server_name');
  await page.selectOption('select[data-field="endpoint1"]', 'ip');
  await page.selectOption('select[data-field="endpoint2"]', 'vpn_ip');
  await page.selectOption('select[data-field="environment"]', 'env');
  await page.click('#import-preview');
  await page.waitForSelector('#preview-panel:not([hidden])', { timeout: 15000 });
  check(await page.isDisabled('.import-row[value="3"]') && await page.isChecked('.import-row[value="1"]'), 'CSV preview marks the bad row as not importable');
  await page.click('#import-commit');
  await page.waitForSelector('#result-panel:not([hidden])', { timeout: 15000 });
  check((await page.textContent('#results')).split('created').length === 3, 'two rows imported');
  await page.goto(base + '/inventory');
  check(await page.locator('tr[data-id="csv-01"]').count() === 1 && await page.locator('tr[data-id="csv-02"]').count() === 1, 'imported hosts are in the inventory');
  await page.goto(base + '/dashboard');

  const cookies = await ctx.cookies();
  const sc = cookies.find((c) => c.name === '__Host-nebula_session');
  check(sc && sc.secure && sc.httpOnly && sc.sameSite === 'Strict', 'session cookie is __Host-, Secure, HttpOnly, SameSite=Strict');
  await Promise.all([page.waitForURL('**/login', { timeout: 10000 }), page.click('#logout')]);
  await page.goto(base + '/dashboard');
  check(new URL(page.url()).pathname === '/login', 'after logout the dashboard redirects to the login');

  // TOTP recovery: reading session, privileged work blocked.
  await page.request.get(base + '/__totp/setup');
  const rcode = await (await page.request.get(base + '/__totp/next')).text();
  await page.goto(base + '/login');
  await page.click('details.recovery summary');
  await page.fill('#recovery-code', rcode);
  await Promise.all([page.waitForURL('**/dashboard', { timeout: 15000 }), page.click('#recovery button')]);
  check(/Recovery login: privileged work is blocked/.test(await page.textContent('main')), 'recovery login opens the dashboard with the recovery notice');
  await page.click('#session-open');
  await page.waitForFunction(() => /blocked after a recovery login/.test(document.getElementById('message').textContent), null, { timeout: 15000 });
  check(true, 'privileged session refused after a recovery login');
  await browser.close();
})().catch(e => { console.error('E2E FAIL', e); process.exit(1); });

/**
 * End-to-End Browser Specifications for Router Agent Mesh Inspector (GUI-01)
 *
 * Requirements:
 * - G07: Network Origin (100% loopback, 0 external), Clean Console/PageError (strict offline window), XSS Canary (window.__xss_executed !== true, literal textContent).
 * - G08: Login flow (#login-panel, #login-error-banner on 401, valid observer token, no credential leaks in URL/cookies/storage/DOM text).
 * - G03 & G05: Truthful severity mappings (failed/input-required/quarantined/unknown != success), unknown cleanup detail warning + completed simultaneously, reload restore (session preserved, selected task restored, filter restored), responsive viewports (1280x800 desktop, 390x844 mobile without horizontal scroll or overflow), empty & schema_unknown views.
 * - G06 & G09: Unsupported capabilities on legacy_c68 ("Не поддерживается этой версией ядра", wall-clock budget estimate), late snapshot rejection (data-rejected-snapshots >= 1, fresh DOM intact), offline->online recovery badge, journal_v2 sessions list, guardian monotonic budget, 5 event provenances (agent_reported, tool, stdout, stderr, guardian), journal cursor replay without duplicate data-event-seq.
 */

const path = require('path');

function assert(condition, message) {
  if (!condition) {
    throw new Error(message || 'Assertion failed');
  }
}

async function runGuiBrowserSpecs({
  browser,
  fixtures,
  outDir,
  screenshotsDir,
  startServer,
  stopServer,
  insertJournalV2Events,
  transitionCoreV3,
}) {
  const completedChecks = [];
  const failures = [];

  async function recordCheck(checkId, description, fn) {
    console.log(`[spec] RUNNING ${checkId}: ${description}...`);
    try {
      await fn();
      completedChecks.push(checkId);
      console.log(`[spec] PASSED ${checkId}: ${description}`);
    } catch (err) {
      console.error(`[spec] FAILED ${checkId}: ${err.message}`);
      failures.push(`[${checkId}] ${err.stack || err.message}`);
    }
  }

  // =========================================================================
  // G07: Network, Console, and XSS Canary
  // =========================================================================
  let legacyServer = null;
  let sharedContext = null;
  let mainPage = null;

  const networkRequests = [];
  const pageErrors = [];
  const consoleErrors = [];
  let inExpectedOfflineInterval = false;

  await recordCheck(
    'G07_network_console_xss_canary',
    'Verify 100% loopback requests, clean console/page errors, and XSS canary non-execution',
    async () => {
      legacyServer = await startServer({
        name: 'legacy_c68',
        ...fixtures.legacy_c68,
      });

      sharedContext = await browser.newContext();
      mainPage = await sharedContext.newPage();

      mainPage.on('request', (req) => {
        networkRequests.push({ url: req.url(), method: req.method() });
      });

      mainPage.on('pageerror', (err) => {
        if (!inExpectedOfflineInterval) {
          pageErrors.push(err.message || String(err));
        }
      });

      mainPage.on('console', (msg) => {
        if (msg.type() === 'error' && !inExpectedOfflineInterval) {
          consoleErrors.push(msg.text());
        }
      });

      await mainPage.goto(legacyServer.url);

      // Login
      await mainPage.waitForSelector('#login-panel:not([hidden])');
      await mainPage.fill('#observer-token-input', fixtures.legacy_c68.token);
      await mainPage.click('#login-submit-btn');
      await mainPage.waitForSelector('#app-shell:not([hidden])');

      // Verify 100% requests to local origin
      assert(networkRequests.length > 0, 'Should have recorded network requests');
      const originExpected = new URL(legacyServer.url).origin;
      for (const req of networkRequests) {
        const reqOrigin = new URL(req.url).origin;
        assert(
          reqOrigin === originExpected,
          `External or unexpected network request detected: ${req.url} (expected origin: ${originExpected})`
        );
      }

      // Verify no page errors or console errors
      assert(pageErrors.length === 0, `Unexpected page errors observed: ${JSON.stringify(pageErrors)}`);
      assert(consoleErrors.length === 0, `Unexpected console errors observed: ${JSON.stringify(consoleErrors)}`);

      // XSS Canary Check
      const canaryRow = mainPage.locator('#tasks-tbody tr[data-task-id="task-xss-canary-08"]');
      await canaryRow.waitFor({ state: 'visible', timeout: 5000 });
      await canaryRow.click();

      await mainPage.waitForSelector('#task-detail-panel[data-selected-task-id="task-xss-canary-08"]');
      await mainPage.waitForSelector('#detail-error-cause .mono-val');

      const xssExecuted = await mainPage.evaluate(() => window.__xss_executed === true);
      assert(!xssExecuted, 'XSS canary executed! window.__xss_executed was true.');

      const errorCauseText = await mainPage.textContent('#detail-error-cause');
      assert(
        errorCauseText.includes('<img src=x onerror='),
        'Literal XSS payload must be visible in textContent of #detail-error-cause'
      );
      assert(
        !errorCauseText.includes('CANARY_BROWSER_SECRET_555'),
        'Secret CANARY_BROWSER_SECRET_555 must not leak into error cause text!'
      );
    }
  );

  // =========================================================================
  // G08: Login flow and Absence of Secret Leaks in Browser
  // =========================================================================
  await recordCheck(
    'G08_login_and_secret_leak_check',
    'Verify login validation, 401 banner, and absence of observer token/canary secrets in browser storage/DOM',
    async () => {
      const authContext = await browser.newContext();
      const authPage = await authContext.newPage();
      await authPage.goto(legacyServer.url);

      await authPage.waitForSelector('#login-panel:not([hidden])');

      // 1. Invalid token verification
      await authPage.fill('#observer-token-input', 'INVALID_OBSERVER_TOKEN_401');
      await authPage.click('#login-submit-btn');

      await authPage.waitForSelector('#login-error-banner:not([hidden])');
      const errBannerText = await authPage.textContent('#login-error-banner');
      assert(
        errBannerText.includes('Неверный токен'),
        `Login error banner should display Russian 401 error message, got: ${errBannerText}`
      );
      assert(await authPage.isVisible('#login-panel'), 'Login panel should remain visible on 401');

      // 2. Valid token login
      await authPage.fill('#observer-token-input', fixtures.legacy_c68.token);
      await authPage.click('#login-submit-btn');
      await authPage.waitForSelector('#app-shell:not([hidden])');
      assert(!await authPage.isVisible('#login-panel'), 'Login panel should be hidden after successful login');

      // 3. Secret leak assertions
      const currentUrl = authPage.url();
      assert(!currentUrl.includes(fixtures.legacy_c68.token), 'Observer token leaked in page URL');
      assert(!currentUrl.includes('CANARY_BROWSER_SECRET_555'), 'Canary secret leaked in page URL');

      const docCookie = await authPage.evaluate(() => document.cookie);
      assert(!docCookie.includes(fixtures.legacy_c68.token), 'Observer token must not appear in document.cookie (HttpOnly)');
      assert(!docCookie.includes('CANARY_BROWSER_SECRET_555'), 'Canary secret must not appear in document.cookie');

      const lsData = await authPage.evaluate(() => JSON.stringify(localStorage));
      assert(!lsData.includes(fixtures.legacy_c68.token), 'Observer token must not appear in localStorage');
      assert(!lsData.includes('CANARY_BROWSER_SECRET_555'), 'Canary secret must not appear in localStorage');

      const ssData = await authPage.evaluate(() => JSON.stringify(sessionStorage));
      assert(!ssData.includes(fixtures.legacy_c68.token), 'Observer token must not appear in sessionStorage');
      assert(!ssData.includes('CANARY_BROWSER_SECRET_555'), 'Canary secret must not appear in sessionStorage');

      const bodyText = await authPage.evaluate(() => document.body.innerText);
      assert(!bodyText.includes('CANARY_BROWSER_SECRET_555'), 'Canary secret CANARY_BROWSER_SECRET_555 leaked into visible page text');

      await authContext.close();
    }
  );

  // =========================================================================
  // G03 & G05: Severities, Filters, Reload Restore, Responsive Viewports
  // =========================================================================
  await recordCheck(
    'G03_G05_truthful_severities_and_cleanup_detail',
    'Verify non-success severities, unknown cleanup detail display and screenshot',
    async () => {
      // Non-success severity verification for non-healthy states
      const testCases = [
        'task-quarantine-07',
        'task-input-req-03',
        'task-cancel-unconf-06',
        'task-comp-unk-05',
        'task-xss-canary-08',
      ];

      for (const taskId of testCases) {
        const row = mainPage.locator(`#tasks-tbody tr[data-task-id="${taskId}"]`);
        await row.waitFor({ state: 'visible', timeout: 5000 });
        const severity = await row.getAttribute('data-severity');
        assert(
          severity !== 'success',
          `Task ${taskId} MUST NOT have data-severity="success", got: ${severity}`
        );
      }

      // Completed + cleanup unknown: both facts visible simultaneously
      const unkTaskRow = mainPage.locator('#tasks-tbody tr[data-task-id="task-comp-unk-05"]');
      await unkTaskRow.click();
      await mainPage.waitForSelector('#task-detail-panel[data-selected-task-id="task-comp-unk-05"]');

      const stateText = await mainPage.textContent('#detail-state');
      assert(stateText.includes('completed'), `Expected completed state, got: ${stateText}`);

      const stopConfirmedText = await mainPage.textContent('#detail-stop-confirmed');
      assert(
        stopConfirmedText.toLowerCase().includes('нет') || stopConfirmedText.toLowerCase().includes('false'),
        `stop_confirmed must be false/Нет for unknown cleanup, got: ${stopConfirmedText}`
      );

      const cleanupBadgeText = await mainPage.textContent('#detail-cleanup-badge');
      assert(
        cleanupBadgeText.includes('UNKNOWN') || cleanupBadgeText.includes('НЕ подтверждена') || cleanupBadgeText.includes('unknown'),
        `Cleanup badge must show warning/unknown, got: ${cleanupBadgeText}`
      );

      // Screenshot unknown cleanup
      await mainPage.screenshot({
        path: path.join(screenshotsDir, 'unknown_cleanup.png'),
        fullPage: true,
      });
    }
  );

  await recordCheck(
    'G03_G05_filter_and_reload_restore',
    'Verify filter application, task selection, and state restoration on page reload',
    async () => {
      // Apply status filter: completed
      await mainPage.selectOption('#filter-status', 'completed');
      await mainPage.click('#filter-apply-btn');

      // Wait for table to reflect filtered items
      await mainPage.waitForSelector('#tasks-tbody tr[data-task-id="task-comp-ver-04"]');
      assert(!await mainPage.isVisible('#tasks-tbody tr[data-task-id="task-queued-01"]'), 'Queued task should be hidden by filter');

      // Select task-comp-ver-04
      await mainPage.click('#tasks-tbody tr[data-task-id="task-comp-ver-04"]');
      await mainPage.waitForSelector('#task-detail-panel[data-selected-task-id="task-comp-ver-04"]');

      // Reload page
      await mainPage.reload();
      await mainPage.waitForSelector('#app-shell:not([hidden])');

      // Verify session preserved (no login form)
      assert(!await mainPage.isVisible('#login-panel'), 'User should stay logged in after reload');

      // Verify selected task restored
      await mainPage.waitForSelector('#task-detail-panel[data-selected-task-id="task-comp-ver-04"]');

      // Verify filter value restored
      const restoredFilter = await mainPage.$eval('#filter-status', (el) => el.value);
      assert(restoredFilter === 'completed', `Filter value should be preserved on reload, got: ${restoredFilter}`);

      // Reset filter for subsequent tests
      await mainPage.click('#filter-reset-btn');
      await mainPage.waitForSelector('#tasks-tbody tr[data-task-id="task-queued-01"]');
    }
  );

  await recordCheck(
    'G05_responsive_desktop_and_mobile_viewports',
    'Verify layout without horizontal overflow at 1280x800 and 390x844 with screenshots',
    async () => {
      // 1. Desktop 1280x800
      await mainPage.setViewportSize({ width: 1280, height: 800 });
      await mainPage.waitForTimeout(250);

      const desktopOverflow = await mainPage.evaluate(() => {
        return document.documentElement.scrollWidth > document.documentElement.clientWidth;
      });
      assert(!desktopOverflow, 'Desktop 1280x800 must not have horizontal scrollbar overflow');

      const desktopControls = ['#filter-status', '#refresh-btn', '#logout-btn', '#tasks-table', '#task-detail-panel'];
      for (const sel of desktopControls) {
        const box = await mainPage.locator(sel).boundingBox();
        assert(box && box.width > 0 && box.height > 0, `Control ${sel} should be visible with non-zero dimensions at 1280x800`);
      }

      await mainPage.screenshot({
        path: path.join(screenshotsDir, 'desktop_1280x800.png'),
        fullPage: true,
      });

      // 2. Mobile 390x844
      await mainPage.setViewportSize({ width: 390, height: 844 });
      await mainPage.waitForTimeout(250);

      const mobileOverflow = await mainPage.evaluate(() => {
        return document.documentElement.scrollWidth > document.documentElement.clientWidth;
      });
      assert(!mobileOverflow, 'Mobile 390x844 must not have horizontal scrollbar overflow');

      const mobileControls = ['#filter-status', '#refresh-btn', '#logout-btn', '#tasks-table'];
      for (const sel of mobileControls) {
        const box = await mainPage.locator(sel).boundingBox();
        assert(box && box.width > 0, `Control ${sel} should be visible at 390x844`);
        assert(box.x + box.width <= 391, `Control ${sel} overflows right boundary: ${box.x + box.width} > 391`);
      }

      await mainPage.screenshot({
        path: path.join(screenshotsDir, 'mobile_390x844.png'),
        fullPage: true,
      });

      // Restore viewport to 1280x800
      await mainPage.setViewportSize({ width: 1280, height: 800 });
    }
  );

  await recordCheck(
    'G05_empty_and_unknown_schema_views',
    'Verify empty database and unknown schema banner states with screenshot',
    async () => {
      // Empty state
      const emptyServer = await startServer({
        name: 'empty',
        ...fixtures.empty,
      });
      const emptyPage = await browser.newPage();
      await emptyPage.goto(emptyServer.url);
      await emptyPage.fill('#observer-token-input', fixtures.empty.token);
      await emptyPage.click('#login-submit-btn');
      await emptyPage.waitForSelector('#app-shell:not([hidden])');

      const sourceMsg = await emptyPage.textContent('#source-message-text');
      assert(
        sourceMsg.includes('tasks.sqlite3') || sourceMsg.includes('не создана') || sourceMsg.includes('пока не поступало'),
        `Empty state message expected, got: ${sourceMsg}`
      );
      await emptyPage.close();
      stopServer(emptyServer.pid);

      // Schema unknown state
      const unkServer = await startServer({
        name: 'schema_unknown',
        ...fixtures.schema_unknown,
      });
      const unkPage = await browser.newPage();
      await unkPage.goto(unkServer.url);
      await unkPage.fill('#observer-token-input', fixtures.schema_unknown.token);
      await unkPage.click('#login-submit-btn');
      await unkPage.waitForSelector('#app-shell:not([hidden])');

      const unkBannerText = await unkPage.textContent('#source-message-text');
      assert(
        unkBannerText.includes('Неизвестная') || unkBannerText.includes('схема') || unkBannerText.includes('tasks'),
        `Schema unknown message expected in banner, got: ${unkBannerText}`
      );

      await unkPage.screenshot({
        path: path.join(screenshotsDir, 'error_schema_unknown.png'),
        fullPage: true,
      });

      await unkPage.close();
      stopServer(unkServer.pid);
    }
  );

  // =========================================================================
  // G06 & G09: Capabilities, Late Snapshot Rejection, Offline Recovery, Journal V2
  // =========================================================================
  await recordCheck(
    'G06_G09_legacy_c68_unsupported_capabilities_and_budget',
    'Verify unavailable capabilities notice and wall-clock budget estimate on legacy_c68',
    async () => {
      // Sessions & events unavailable notice
      const sessUnavail = await mainPage.textContent('#sessions-unavailable-msg');
      assert(
        sessUnavail.includes('Не поддерживается этой версией ядра'),
        `Expected sessions unavailable notice, got: ${sessUnavail}`
      );

      // Select running task to inspect budget
      await mainPage.click('#tasks-tbody tr[data-task-id="task-running-02"]');
      await mainPage.waitForSelector('#task-detail-panel[data-selected-task-id="task-running-02"]');

      const budgetText = await mainPage.textContent('#detail-budget');
      assert(
        budgetText.includes('оценочный') || budgetText.includes('legacy_wall_clock_estimate') || budgetText.includes('Оценочный'),
        `Legacy budget must be labeled as wall-clock estimate, got: ${budgetText}`
      );
      assert(
        !budgetText.includes('guardian_monotonic') && !budgetText.includes('guardian monotonic'),
        `Legacy budget must NOT be marked guardian_monotonic: ${budgetText}`
      );
    }
  );

  await recordCheck(
    'G06_late_snapshot_rejection',
    'Verify that out-of-order snapshots with sequence < current are rejected',
    async () => {
      const diag = await mainPage.evaluate(() => window.__meshGuiApp.getDiagnostics());
      const currentSeq = diag.lastAppliedSequence || 1;

      // Attempt to apply older snapshot
      const applied = await mainPage.evaluate((seq) => {
        return window.__meshGuiApp.applySnapshotPayload({
          sequence: seq - 1,
          snapshot_id: 'snap-stale-001',
          tasks: [],
        });
      }, currentSeq);

      assert(!applied, 'Late snapshot should be rejected by applySnapshotPayload');

      const rejectedAttr = await mainPage.getAttribute('#rejected-snapshots-badge', 'data-rejected-snapshots');
      assert(Number(rejectedAttr) >= 1, `data-rejected-snapshots should be >= 1, got: ${rejectedAttr}`);

      // DOM tasks preserved
      const taskRowCount = await mainPage.$$eval('#tasks-tbody tr', (rows) => rows.length);
      assert(taskRowCount > 0, 'DOM tasks must be preserved after late snapshot rejection');
    }
  );

  await recordCheck(
    'G06_offline_to_online_recovery',
    'Verify connection state badge transitions to offline then restores to online with screenshot',
    async () => {
      inExpectedOfflineInterval = true;

      // Intercept /gui/api/snapshot to simulate offline
      await mainPage.route('**/gui/api/snapshot*', (route) => route.abort('failed'));
      await mainPage.click('#refresh-btn');

      await mainPage.waitForSelector('#connection-badge[data-connection-state="offline"]', { timeout: 8000 });

      await mainPage.screenshot({
        path: path.join(screenshotsDir, 'offline_state.png'),
        fullPage: true,
      });

      // Restore online
      inExpectedOfflineInterval = false;
      await mainPage.unroute('**/gui/api/snapshot*');

      await mainPage.click('#refresh-btn');
      await mainPage.waitForSelector('#connection-badge[data-connection-state="online"]', { timeout: 8000 });

      // Clean up legacy server
      if (mainPage) await mainPage.close();
      if (sharedContext) await sharedContext.close();
      if (legacyServer) stopServer(legacyServer.pid);
    }
  );

  await recordCheck(
    'G06_G09_journal_v2_capabilities_and_cursor_replay',
    'Verify journal_v2 sessions, guardian monotonic budget, 5 provenances, and cursor dedup replay',
    async () => {
      const v2Server = await startServer({
        name: 'journal_v2',
        ...fixtures.journal_v2,
      });

      const v2Context = await browser.newContext();
      const v2Page = await v2Context.newPage();
      await v2Page.goto(v2Server.url);

      // Login to journal_v2
      await v2Page.fill('#observer-token-input', fixtures.journal_v2.token);
      await v2Page.click('#login-submit-btn');
      await v2Page.waitForSelector('#app-shell:not([hidden])');

      // 1. Sessions list visible
      await v2Page.waitForSelector('#sessions-list .session-item');
      const sessionCount = await v2Page.$$eval('#sessions-list .session-item', (items) => items.length);
      assert(sessionCount >= 2, `Expected at least 2 sessions in journal_v2, got: ${sessionCount}`);

      // 2. Monotonic budget proof
      await v2Page.click('#tasks-tbody tr[data-task-id="task-guardian-01"]');
      await v2Page.waitForSelector('#task-detail-panel[data-selected-task-id="task-guardian-01"]');

      const budgetBoxText = await v2Page.textContent('#detail-budget');
      assert(
        budgetBoxText.includes('guardian_monotonic') || budgetBoxText.includes('guardian monotonic') || budgetBoxText.includes('Авторитетный (guardian monotonic)'),
        `Budget must be signed as guardian_monotonic, got: ${budgetBoxText}`
      );

      // 3. Timeline tab & 5 distinct provenances
      await v2Page.click('#tab-btn-timeline');
      await v2Page.waitForSelector('#events-list li.event-item');

      const initialEvents = await v2Page.$$eval('#events-list li.event-item', (items) => {
        return items.map((el) => ({
          seq: Number(el.getAttribute('data-event-seq')),
          prov: el.getAttribute('data-provenance'),
        }));
      });

      assert(initialEvents.length >= 5, `Expected 5 initial events, got: ${initialEvents.length}`);
      const provSet = new Set(initialEvents.map((e) => e.prov));
      const requiredProvs = ['agent_reported', 'tool', 'stdout', 'stderr', 'guardian'];
      for (const p of requiredProvs) {
        assert(provSet.has(p), `Missing required event provenance: ${p} (found: ${Array.from(provSet)})`);
      }

      // 4. Cursor Replay & Deduplication
      insertJournalV2Events([
        {
          sequence: 6,
          event_id: 'ev-06',
          task_id: 'task-guardian-01',
          session_id: 'sess-01',
          kind: 'checkpoint',
          provenance: 'guardian',
          created_at: 1700000201.0,
          payload: { step: 6, status: 'ok' },
        },
        {
          sequence: 7,
          event_id: 'ev-07',
          task_id: 'task-guardian-01',
          session_id: 'sess-01',
          kind: 'agent_finish',
          provenance: 'agent_reported',
          created_at: 1700000202.0,
          payload: { done: true },
        },
      ]);

      // Trigger events load
      const loadMoreBtn = v2Page.locator('#events-load-more-btn');
      if (await loadMoreBtn.isVisible()) {
        await loadMoreBtn.click();
      } else {
        await v2Page.click('#refresh-btn');
      }

      await v2Page.waitForSelector('#events-list li.event-item[data-event-seq="7"]', { timeout: 8000 });

      // Verify no duplicates
      const allSeqs = await v2Page.$$eval('#events-list li.event-item', (items) => {
        return items.map((el) => Number(el.getAttribute('data-event-seq')));
      });

      const uniqueSeqs = new Set(allSeqs);
      assert(
        allSeqs.length === uniqueSeqs.size,
        `Duplicate event sequences detected: ${allSeqs.filter((s, i) => allSeqs.indexOf(s) !== i)}`
      );
      assert(uniqueSeqs.has(6) && uniqueSeqs.has(7), 'New events 6 and 7 must be appended to the list');

      await v2Page.close();
      await v2Context.close();
      stopServer(v2Server.pid);
    }
  );

  await recordCheck('G06_G07_G09_production_core_v3', 'Production schemas, permissions, leases, memory, publisher and lossless event replay', async () => {
    const server = await startServer({name:'core_v3', ...fixtures.core_v3});
    const context = await browser.newContext(); const page=await context.newPage(); const errors=[];
    page.on('pageerror', error => errors.push(error.message));
    try {
      await page.goto(server.url); await page.fill('#observer-token-input',fixtures.core_v3.token); await page.click('#login-submit-btn');
      await page.waitForSelector('#app-shell:not([hidden])');
      await page.waitForSelector('#observer-panel-permissions[data-availability="available"]');
      const api = endpoint => page.evaluate(async endpoint => {const r=await fetch('/gui/api/'+endpoint);if(!r.ok) throw new Error('HTTP '+r.status);return r.json();},endpoint);
      const permissions=await api('permissions');
      assert(permissions.items.length===3,'Real permission history must contain three requests');
      assert(permissions.items.some(p=>p.status==='pending'&&!p.observed_expired),'Pending live permission missing');
      assert(permissions.items.some(p=>p.observed_expired),'Expired pending permission must be observed without mutation');
      assert(permissions.items.some(p=>p.status==='resolved'),'Resolved history missing');
      assert(await page.locator('[data-permission-expires]').count()===2,'Permission TTL DOM missing');
      await page.click('#observer-tab-leases'); const leases=await api('leases');
      assert(leases.items.length===2&&leases.items.some(x=>x.is_expired),'Separate production leases database missing');
      assert((await page.locator('#observer-panel-leases').innerText()).includes('active.py'),'Lease DOM missing');
      await page.click('#observer-tab-memory'); const memory=await api('memory/summary');
      assert(memory.total_rows===2&&memory.expired_count===1,'Memory counts mismatch');
      assert(memory.items.some(x=>x.revision===2),'Per-fact revision missing');
      assert((await page.locator('#observer-panel-memory').innerText()).includes('version two'),'Memory DOM missing');
      await page.click('#observer-tab-pool'); const pool=await api('pool');
      assert(pool.instance_id==='fixture-owned-pool'&&pool.publication_sequence===2&&pool.slots[0].state==='IDLE','Owner pool publication mismatch');
      assert((await page.locator('#observer-panel-pool').innerText()).includes('IDLE'),'Pool DOM missing');
      const first=await api('events?limit=100');
      assert(first.events.length===100&&first.has_more,'Production multi-page journal missing');
      assert(first.events[0].id==='9007199254740993'&&first.events[1].id==='9007199254740994','Wide event IDs were rounded');
      const second=await api('events?limit=100&after_id='+encodeURIComponent(first.next_after_id));
      assert(second.events.length>=25,'Second event page missing');
      const all=[...first.events,...second.events];
      assert(new Set(all.map(x=>x.id)).size===all.length,'Replay duplicated IDs');
      assert(all[0].seq===all[1].seq&&all[0].id!==all[1].id,'Scoped sequence fixture missing');
      const provenance=new Set(all.map(x=>x.provenance));
      ['agent_reported','client_executed','guardian_observed','independently_verified'].forEach(p=>assert(provenance.has(p),'Canonical provenance missing: '+p));
      const filtered=await api('events?limit=2&producer=fixture-owner&provenance=guardian_observed&kind=fixture_event');
      assert(filtered.events.length===2&&filtered.events.every(x=>x.producer==='fixture-owner'&&x.provenance==='guardian_observed'&&x.kind==='fixture_event'),'SQL filters mismatch');
      await page.click('#tasks-tbody tr[data-task-id="v3-task-a"]');
      await page.waitForSelector('#events-list [data-event-id="9007199254740993"]');
      assert((await page.locator('#events-list').innerText()).includes('producer=fixture-owner'),'Producer correlation DOM missing');
      await page.selectOption('#event-provenance-filter','guardian_observed'); await page.click('#event-filter-apply');
      await page.waitForSelector('#events-list li[data-provenance="guardian_observed"]');
      assert(await page.locator('#events-list li:not([data-provenance="guardian_observed"])').count()===0,'Event DOM filter mixed provenance');
      // Delayed old task response must not contaminate a new task/filter context.
      await page.route('**/gui/api/events?**', async route => {
        if(new URL(route.request().url()).searchParams.get('task_id')==='v3-task-a') {
          const response=await route.fetch(); await new Promise(resolve=>setTimeout(resolve,200));
          try {await route.fulfill({response});} catch(error) {if(!/closed|cancel|abort/i.test(error.message)) throw error;}
        } else await route.continue();
      });
      await page.selectOption('#event-provenance-filter','');
      await page.evaluate(() => {window.__meshGuiApp.loadEventsForSelectedTask('v3-task-a',true); window.__meshGuiApp.loadEventsForSelectedTask('v3-task-b',true);});
      await page.waitForSelector('#events-list [data-event-id="9007199254740994"]');
      await page.waitForTimeout(300); // greater than the explicit injected old-response delay
      assert(await page.locator('#events-list [data-event-id="9007199254740993"]').count()===0,'Late old task response contaminated new task');
      await page.unroute('**/gui/api/events?**');
      await page.screenshot({path:path.join(screenshotsDir,'production-core-v3-events.png'),fullPage:true});
      await page.screenshot({path:path.join(screenshotsDir,'production-core-v3-pool.png'),fullPage:true});
      await page.click('#observer-tab-pool');
      transitionCoreV3('restart_pool');
      await page.evaluate(() => window.__meshGuiApp.refreshNow());
      assert((await api('pool')).publication_sequence===1,'Restarted pool sequence must restart at one');
      assert((await page.locator('#observer-panel-pool').innerText()).includes('fixture-restarted-pool'),'New pool incarnation not shown');
      transitionCoreV3('expire_pool');
      await page.evaluate(() => window.__meshGuiApp.refreshNow());
      assert(await page.locator('#observer-panel-pool').getAttribute('data-availability')==='stale','Expired owner observation not marked stale');
      await page.click('#tasks-tbody tr[data-task-id="v3-task-a"]');
      await page.waitForSelector('#events-list [data-event-id="9007199254740993"]');
      transitionCoreV3('replace_database');
      await page.evaluate(async () => {await window.__meshGuiApp.refreshNow();await window.__meshGuiApp.loadEventsForSelectedTask('v3-task-a',false);});
      const replacedPage=await api('events?after_id=0');
      assert(replacedPage.events[0].id==='1'&&replacedPage.events[0].producer==='replacement-owner','Fixture replacement did not reach production API');
      await page.screenshot({path:path.join(screenshotsDir,'source-replacement-observation.png'),fullPage:true});
      await page.waitForSelector('#events-list [data-event-id="1"]', {timeout:3000});
      assert((await page.locator('#events-list').innerText()).includes('NEW_SOURCE_MARKER'),'New source journal not rendered');
      assert(await page.locator('#events-list [data-event-id="9007199254740993"]').count()===0,'Old source events retained after replacement');
      assert(errors.length===0,'Unexpected v3 page errors: '+errors.join(','));
    } finally {await context.close(); stopServer(server.pid);}
  });

  return {
    completed_checks: completedChecks,
    failures,
  };
}

module.exports = {
  runGuiBrowserSpecs,
};

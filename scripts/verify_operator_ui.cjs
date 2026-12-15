// Optional browser acceptance check. All HTTP requests are intercepted locally.
const { chromium } = require('playwright');
const fs = require('fs');
const path = require('path');
const assert = require('assert/strict');
(async () => {
  const browser = await chromium.launch({ headless: true, ...(process.env.EVILGUM_TEST_BROWSER_CHANNEL ? { channel: process.env.EVILGUM_TEST_BROWSER_CHANNEL } : {}) });
  try {
    const page = await browser.newPage({ viewport: { width: 1280, height: 960 } });
    const errors = [], requests = [];
    let holdInventory = false, releaseInventory;
    page.on('pageerror', error => errors.push(error.message));
    page.on('dialog', dialog => dialog.accept());
    const html = fs.readFileSync(path.join(__dirname, '../interceptor/assets/operator.html'), 'utf8').replaceAll('__NONCE__', 'local-test-nonce');
    await page.route('**/*', async route => {
      const request = route.request();
      if (request.url() === 'https://operator.test/operator') {
        return route.fulfill({ contentType: 'text/html', body: html, headers: {
          'Content-Security-Policy': "default-src 'none'; script-src 'nonce-local-test-nonce'; style-src 'nonce-local-test-nonce'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
        } });
      }
      if (request.url().startsWith('https://operator.test/admin/security/')) {
        requests.push({ path: new URL(request.url()).pathname, headers: request.headers(), body: request.postDataJSON() });
        if (new URL(request.url()).pathname.includes('/inventory/')) {
          if (holdInventory) await new Promise(resolve => { releaseInventory = resolve; });
          const next = new URL(request.url()).searchParams.get('after_seq') === '1';
          return route.fulfill({ contentType: 'application/json', body: JSON.stringify({tenant:'local-test',
            items:[{name: next ? 'second-page' : '<img src=x onerror="window.injected=true">',status:'REJECTED'}],
            next_after_seq:next?null:1,provider_completion_verified:false}) });
        }
        return route.fulfill({ contentType: 'application/json', body: JSON.stringify({ status: 'synthetic-success', token: 'synthetic-result' }) });
      }
      return route.abort();
    });
    await page.goto('https://operator.test/operator');
    await page.locator('#token').fill('synthetic-operator-token');
    await page.locator('#agent').fill('agent-1');
    await page.locator('#tool').fill('github_create_issue');
    await page.locator('#args').fill('{"owner":"test","repo":"demo","title":"test"}');
    await page.locator('#approve').click();
    await page.waitForFunction(() => document.querySelector('#result').textContent.includes('synthetic-success'));
    assert.equal(requests[0].path, '/admin/security/approvals');
    assert.equal(requests[0].headers.authorization, 'Bearer synthetic-operator-token');
    assert.equal(requests[0].body.arguments.repo, 'demo');
    await page.locator('#kind').selectOption('agent');
    await page.locator('#target').fill('agent-1');
    await page.locator('#contain').click();
    await page.waitForFunction(() => document.querySelector('#result').textContent.includes('synthetic-success'));
    assert.equal(requests[1].path, '/admin/security/containment');
    await page.locator('#delegateAgent').fill('agent-1');
    await page.locator('#sessionId').fill('test-session');
    await page.locator('#delegate').click();
    await page.waitForFunction(() => document.querySelector('#result').textContent.includes('synthetic-success'));
    assert.equal(requests[2].body.session_id, 'test-session');
    await page.locator('#inventoryRefresh').click();
    await page.waitForFunction(() => document.querySelector('#inventoryResult').textContent.includes('local-test'));
    assert.equal(await page.locator('#inventoryResult img').count(), 0);
    assert.equal(await page.evaluate(() => window.injected), undefined);
    assert.equal(requests[3].path, '/admin/security/inventory/events');
    assert.equal(requests[3].headers.authorization, 'Bearer synthetic-operator-token');
    await page.locator('#inventoryNext').click();
    await page.waitForFunction(() => document.querySelector('#inventoryResult').textContent.includes('second-page'));
    assert.equal(await page.locator('#inventoryNext').isDisabled(), true);
    await page.locator('#inventoryView').selectOption('agents');
    assert.equal(await page.locator('#inventoryResult').textContent(), 'No inventory loaded.');
    await page.locator('#inventoryRefresh').click();
    await page.waitForFunction(() => document.querySelector('#inventoryResult').textContent.includes('local-test'));
    assert.equal(requests[5].path, '/admin/security/inventory/agents');
    fs.mkdirSync(path.join(__dirname, '../.staging-work/phase15-ui'), {recursive:true});
    await page.screenshot({path:path.join(__dirname, '../.staging-work/phase15-ui/desktop.png'),fullPage:true});
    await page.setViewportSize({width:390,height:844});
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),true);
    await page.screenshot({path:path.join(__dirname, '../.staging-work/phase15-ui/mobile.png'),fullPage:true});
    holdInventory=true;
    await page.locator('#inventoryRefresh').click();
    await page.waitForFunction(() => document.querySelector('#inventoryResult').textContent === 'Loading…');
    // Wait for the intercepted request, then clear while its response is pending.
    const deadline=Date.now()+5000;
    while(!releaseInventory && Date.now()<deadline) await new Promise(resolve=>setTimeout(resolve,20));
    assert.equal(typeof releaseInventory,'function');
    await page.locator('#clear').click();
    const finished=page.waitForResponse(response=>response.url().includes('/inventory/'));
    releaseInventory();await finished;
    await page.waitForTimeout(50);
    assert.equal(await page.locator('#inventoryResult').textContent(),'No inventory loaded.');
    assert.equal(await page.locator('#inventoryNext').isDisabled(),true);
    assert.equal(await page.evaluate(() => localStorage.length), 0);
    await page.locator('#clear').click();
    assert.equal(await page.locator('#token').inputValue(), '');
    assert.deepEqual(errors, []);
    await page.screenshot({ path: path.join(__dirname, '../docs/operator-local-desktop.png'), fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true);
    await page.screenshot({ path: path.join(__dirname, '../docs/operator-local-mobile.png'), fullPage: true });
    console.log('Operator UI: approval, containment, delegation, tenant inventory, pagination, text-only rendering, in-flight session clearing, memory-only token handling, CSP and mobile layout checks passed.');
  } finally { await browser.close(); }
})().catch(error => { console.error(error.message); process.exitCode = 1; });

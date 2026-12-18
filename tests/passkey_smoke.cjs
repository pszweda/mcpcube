const {chromium} = require('playwright-core');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const origin = process.argv[2];
const settings = origin + '/?_task=settings&_action=plugin.twofactor_gauthenticator';
const endpoint = settings + '-passkey';

async function test(browser) {
  const context = await browser.newContext({locale: 'pl-PL'});
  const page = await context.newPage();
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  page.on('dialog', dialog => dialog.accept());
  const session = await context.newCDPSession(page);
  await session.send('WebAuthn.enable');
  const addAuthenticator = () => session.send('WebAuthn.addVirtualAuthenticator', {options: {
    protocol: 'ctap2', transport: 'internal', hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true
  }});

  const first = await addAuthenticator();

  async function login(path = '/') {
    await context.clearCookies();
    await page.goto(origin + path);
    await page.fill('input[name=_user]', 'test');
    await page.fill('input[name=_pass]', 'example');
    await page.press('input[name=_pass]', 'Enter');
  }

  await login();
  await page.waitForSelector('#messagelist', {state: 'attached'});
  await page.goto(origin + '/?_task=settings');
  const access = page.locator('a[href*="plugin.mcpcube-agents"]').first();
  assert.equal((await access.innerText()).trim(), 'Dostęp asystentów AI');
  assert.match(await access.evaluate(node => getComputedStyle(node, '::before').maskImage), /svg/);
  const shield = page.locator('.listing li.factor-security > a');
  assert.match(await shield.evaluate(node => getComputedStyle(node, '::before').maskImage), /svg/);
  await access.click();
  await page.waitForSelector('.mcp-guide');
  assert.match(await page.innerText('.mcp-note'), /2FA/);
  assert.equal(await page.locator('.mcp-scroll').count(), 0);
  assert.deepEqual(await page.locator('.mcp-tabs button').allTextContents(), ['Codex (ChatGPT)', 'ChatGPT', 'Claude Code', 'Google Gemini CLI']);
  await context.grantPermissions(['clipboard-read', 'clipboard-write']);
  for (const [client, command] of [
    ['codex', 'codex mcp login mcpcube --scopes mail.read,contacts.read,settings.read'],
    ['claude', 'claude mcp login mcpcube'],
    ['gemini', '/mcp auth mcpcube']
  ]) {
    await page.click('[aria-controls="mcp-' + client + '"]');
    const panel = page.locator('.mcp-panel:visible');
    assert.equal(await panel.count(), 1);
    assert.ok((await panel.locator('code').first().textContent()).endsWith('https://mail.example.test/mcp'));
    await panel.locator('.mcp-copy').nth(1).click();
    await panel.getByText('Skopiowano', {exact: true}).waitFor();
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), command);
  }
  await page.click('[aria-controls="mcp-chatgpt"]');
  const chat = page.locator('#mcp-chatgpt');
  assert.equal(await chat.locator('a').first().getAttribute('href'), 'https://chatgpt.com/plugins');
  assert.match(await chat.innerText(), /Abeon Mail[\s\S]*OAuth[\s\S]*CIMD/);
  assert.doesNotMatch(await chat.innerText(), /codex mcp|\[mcpcube\./);
  await chat.locator('.mcp-copy').click();
  await chat.getByText('Skopiowano', {exact: true}).waitFor();
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), 'https://mail.example.test/mcp');
  await page.setViewportSize({width: 390, height: 844});
  await page.reload();
  await page.click('[aria-controls="mcp-chatgpt"]');
  assert.ok(await chat.isVisible());
  assert.ok(await page.locator('.mcp-guide').evaluate(node => node.scrollWidth <= node.clientWidth));
  await page.setViewportSize({width: 1280, height: 800});
  console.log('OK Polish settings, four guides, copy buttons and mobile layout');
  await page.click('.mcp-note a');
  assert.equal((await context.request.post(endpoint, {
    headers: {Origin: 'https://other.example.test'},
    form: {_token: await page.inputValue('#twofactor_gauthenticator-form [name=_token]'), operation: 'create'}
  })).status(), 400);
  await page.fill('#passkey-label', 'Test key');
  await page.click('#passkey-add');
  await page.waitForSelector('.passkey-remove');
  console.log('OK First passkey registered without TOTP');
  await session.send('WebAuthn.removeVirtualAuthenticator', first);
  await addAuthenticator();
  const disableJsonHelpers = () => {
    delete PublicKeyCredential.parseCreationOptionsFromJSON;
    delete PublicKeyCredential.parseRequestOptionsFromJSON;
    delete PublicKeyCredential.prototype.toJSON;
  };
  await page.evaluate(disableJsonHelpers);
  await page.fill('#passkey-label', 'Second key');
  await page.click('#passkey-add');
  await page.waitForFunction(() => document.querySelectorAll('.passkey-remove').length === 2);
  await page.locator('.passkey-remove').first().click();
  await page.waitForFunction(() => document.querySelectorAll('.passkey-remove').length === 1);
  assert.match(await page.textContent('.formcontent'), /Second key/);
  console.log('OK Removing one of two passkeys keeps the other');
  const receiver = http.createServer((request, response) => response.end('OK'));
  await new Promise(resolve => receiver.listen(0, '127.0.0.1', resolve));
  receiver.unref();
  const redirect = 'http://127.0.0.1:' + receiver.address().port + '/callback';
  const client = await fetch(origin + '/oauth/register', {
    method: 'POST', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({redirect_uris: [redirect], client_name: 'Passkey agent'})
  });
  const verifier = crypto.randomBytes(32).toString('base64url');
  const oauth = {
    response_type: 'code', client_id: (await client.json()).client_id, redirect_uri: redirect,
    code_challenge_method: 'S256', scope: 'mail.read', state: 'test',
    code_challenge: crypto.createHash('sha256').update(verifier).digest('base64url')
  };
  async function pair(scope = oauth.scope) {
    const response = await fetch(origin + '/oauth/authorize?' + new URLSearchParams({...oauth, scope}), {redirect: 'manual'});
    return new URL(response.headers.get('location')).search;
  }
  const link = '/' + await pair();
  assert.equal((await context.request.get(origin + link)).status(), 403);
  await login(link);
  await page.waitForSelector('#passkey-login');
  assert.match(await page.textContent('#passkey-login'), /Use a passkey|Użyj klucza dostępu/);
  assert.equal(await page.locator('[name=_code_2FA]').count(), 0);
  const post = (operation, fields = {}) => page.evaluate(async ({endpoint, operation, fields}) => {
    const response = await fetch(endpoint, {method: 'POST', body: new URLSearchParams({
      _token: rcmail.env.request_token, operation, ...fields
    })});
    return {status: response.status, data: await response.json().catch(() => null)};
  }, {endpoint, operation, fields});
  assert.equal((await post('create')).status, 403);
  assert.equal((await post('remove')).status, 403);
  await page.goto(origin + '/');
  await page.waitForSelector('#passkey-login');
  assert.match(await page.innerText('.factor-hint'), /telefonie/);
  assert.equal(await page.locator('#messagelist').count(), 0);
  assert.equal((await context.request.get(origin + '/?_task=mail&_action=list&_remote=1')).status(), 403);
  console.log('OK Returning to webmail restores the challenge without mailbox access');
  assert.equal((await context.request.get(origin + link)).status(), 403);
  const options = (await post('get')).data;
  assert.equal(options.userVerification, 'required');
  const credential = await page.evaluate(async options => JSON.stringify(await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options)
  })), options);
  const invalid = JSON.parse(credential);
  invalid.response.signature = 'AA';
  assert.equal((await post('verify', {credential: JSON.stringify(invalid)})).status, 400);
  assert.equal((await post('verify', {credential})).status, 400);
  assert.equal((await context.request.get(origin + link)).status(), 403);
  console.log('OK Pending login blocks mailbox, enrollment, removal, consent and replay');
  await page.click('#passkey-login');
  await page.waitForSelector('button[value=approve]');
  assert.equal(await page.innerText('button[value=approve]'), 'Zezwól');
  assert.match(await page.innerText('#layout-content'), /Odczyt folderów i wiadomości/);
  assert.ok(await page.locator('.mcp-brand img').evaluate(image => image.naturalWidth > 0));
  assert.equal(await page.innerText('.mcp-read'), 'Tylko odczyt');
  assert.match(await page.innerText('.mcp-parties'), /Passkey agent/);
  assert.match(await page.innerText('.mcp-return'), /wrócisz do aplikacji/);
  assert.equal(await page.inputValue('[name=_months]:checked'), '1');
  assert.deepEqual(await page.locator('[name=_months]').evaluateAll(nodes => nodes.map(n => n.value)), ['1', '3', '6']);
  await page.locator('.mcp-terms label').nth(1).click();
  assert.equal(await page.inputValue('[name=_months]:checked'), '3');
  await Promise.all([page.waitForURL(redirect + '**'), page.click('button[value=approve]')]);
  receiver.close();
  const callback = new URL(page.url());
  assert.equal(callback.origin + callback.pathname, redirect);
  assert.equal(callback.searchParams.get('state'), oauth.state);
  assert.equal(callback.searchParams.get('iss'), 'https://mail.example.test');
  const exchange = await fetch(origin + '/oauth/token', {method: 'POST', body: new URLSearchParams({
    grant_type: 'authorization_code', client_id: oauth.client_id, redirect_uri: redirect,
    code: callback.searchParams.get('code'), code_verifier: verifier
  })});
  const token = (await exchange.json()).access_token;
  assert.ok(token);
  const rpc = () => fetch(origin + '/mcp', {
    method: 'POST', headers: {Authorization: 'Bearer ' + token, 'Content-Type': 'application/json'},
    body: JSON.stringify({jsonrpc: '2.0', id: 1, method: 'tools/list'})
  });
  assert.equal((await rpc()).status, 200);
  console.log('OK Passkey-only sign-in resumes consent, OAuth and MCP');
  await page.goto(origin + '/?_task=settings&_action=plugin.mcpcube-agents');
  assert.match(await page.innerText('.mcp-scroll'), /Aktywne/);
  assert.doesNotMatch(await page.innerText('.mcp-footer'), /Tylko odczyt/);
  await page.click('.mcp-edit summary');
  assert.equal(await page.inputValue('[name=_months]'), '3');
  await page.selectOption('[name=_months]', '6');
  await Promise.all([page.waitForNavigation(), page.click('.mcp-edit button')]);
  assert.equal(await page.inputValue('[name=_months]'), '6');
  assert.equal((await rpc()).status, 200);
  console.log('OK Consent duration, active grant change and continued access');
  await page.click('.mcp-extra summary');
  assert.match(await page.innerText('.mcp-extra code'), /mail.write,contacts.write,settings.write,mail.delete,contacts.delete,settings.delete/);
  assert.match(await page.innerText('.mcp-scroll'), /Odczyt folderów i wiadomości/);
  assert.doesNotMatch(await page.innerText('.mcp-scroll'), /usuwanie/);
  await page.setViewportSize({width: 390, height: 844});
  await page.reload();
  await page.waitForSelector('.mcp-action button');
  await page.click('.mcp-edit summary');
  assert.ok(await page.locator('.mcp-scroll').evaluate(node => node.scrollWidth <= node.clientWidth));
  await page.setViewportSize({width: 1280, height: 800});
  await page.goto(origin + '/' + await pair('mail.read mail.write contacts.delete'));
  assert.equal(await page.locator('.mcp-read').count(), 0);
  assert.equal(await page.locator('.mcp-permissions li').count(), 3);
  assert.match(await page.innerText('.mcp-caution'), /w Twoim imieniu/);
  assert.match(await page.innerText('.mcp-caution'), /sam potwierdzić usunięcie/);
  await page.setViewportSize({width: 360, height: 740});
  await page.reload();
  await page.evaluate(() => document.documentElement.classList.add('dark-mode'));
  assert.ok(await page.locator('.mcp-consent').evaluate(node => node.scrollWidth <= node.clientWidth));
  await page.click('[value=deny]');
  await page.waitForSelector('.mcp-sheet a');
  assert.match(await page.innerText('.mcp-sheet'), /Odmówiono dostępu/);
  await page.setViewportSize({width: 1280, height: 800});
  console.log('OK Mobile permissions, warning and denial');
  await page.goto(settings);
  async function captureQr() {
    await page.evaluate(() => {
      const original = QRCode.prototype.makeCode;
      QRCode.prototype.makeCode = function (text) {
        const uri = new URL(text);
        window.qrLabel = [decodeURIComponent(uri.pathname.slice(1)), uri.searchParams.get('issuer')];
        return original.call(this, text);
      };
    });
  }
  async function checkQr() {
    const account = await page.getAttribute('#twofactor_gauthenticator-form', 'data-account');
    assert.deepEqual(await page.evaluate(() => window.qrLabel), ['Abeon Mail:' + account, 'Abeon Mail']);
  }
  await captureQr();
  await page.click('[id="2FA_setup_fields"]');
  await page.waitForSelector('#factor-qr img:visible, #factor-qr canvas:visible');
  await checkQr();
  const recovery = await page.locator('[name="2FA_recovery_codes[]"]').first().inputValue();
  const secret = await page.inputValue('[id="2FA_secret"]');
  function totp() {
    const bits = [...secret].map(ch => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(ch).toString(2).padStart(5, '0')).join('');
    const key = Buffer.from(bits.match(/.{8}/g).map(byte => parseInt(byte, 2)));
    const time = Buffer.alloc(8);
    time.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
    const mac = crypto.createHmac('sha1', key).update(time).digest();
    return String((mac.readUInt32BE(mac[19] & 15) & 0x7fffffff) % 1000000).padStart(6, '0');
  }
  await page.fill('[id="2FA_code_to_check"]', totp());
  await page.click('[id="2FA_check_code"]');
  await Promise.all([page.waitForNavigation(), page.click('#factor-save')]);
  await page.waitForSelector('[id="2FA_change_secret"]');
  assert.ok(await page.isChecked('[id="2FA_activate"]'));
  await captureQr();
  await page.click('[id="2FA_change_qr_code"]');
  await checkQr();
  assert.equal(await page.inputValue('[id="2FA_secret"]'), secret);
  console.log('OK Abeon Mail QR label on enrollment and re-display');
  await login();
  await page.waitForSelector('#passkey-login');
  await page.evaluate(disableJsonHelpers);
  await page.click('#passkey-login');
  await page.waitForSelector('#messagelist', {state: 'attached'});
  console.log('OK Passkey sign-in without native JSON helpers alongside TOTP');
  await login('/' + await pair());
  await page.waitForSelector('#passkey-login');
  await page.goto(origin + '/');
  await page.waitForSelector('#passkey-login');
  await page.evaluate(() => {
    Object.defineProperty(navigator.credentials, 'get', {value: async () => { throw new DOMException('No key', 'NotAllowedError'); }});
  });
  await page.click('#passkey-login');
  await page.waitForSelector('#passkey-error:not(:empty)');
  assert.match(await page.innerText('.factor-hint'), /Google Authenticator/);
  assert.equal(await page.getAttribute('[name=_code_2FA]', 'placeholder'), 'Kod z aplikacji lub kod odzyskiwania');
  await page.fill('[name=_code_2FA]', totp());
  await page.press('[name=_code_2FA]', 'Enter');
  await page.waitForSelector('button[value=approve]');
  console.log('OK TOTP alternative resumes MCP consent');
  await login();
  await page.fill('[name=_code_2FA]', recovery);
  await page.press('[name=_code_2FA]', 'Enter');
  await page.waitForSelector('#messagelist', {state: 'attached'});
  await page.goto(settings);
  assert.ok(!(await page.locator('[name="2FA_recovery_codes[]"]').evaluateAll(inputs => inputs.map(i => i.value))).includes(recovery));
  console.log('OK Recovery code consumed');
  await page.setViewportSize({width: 390, height: 844});
  await page.reload();
  await page.waitForSelector('.factor-wrap');
  assert.ok(await page.locator('.factor-wrap').evaluate(node => node.scrollWidth <= node.clientWidth));
  await page.setViewportSize({width: 1280, height: 800});
  await page.reload();
  await page.uncheck('[id="2FA_activate"]');
  await Promise.all([page.waitForNavigation(), page.click('#factor-save')]);
  await page.waitForSelector('.passkey-remove');
  assert.equal(await page.isChecked('[id="2FA_activate"]'), false);
  await page.check('[id="2FA_activate"]');
  await page.waitForSelector('#factor-qr img:visible, #factor-qr canvas:visible');
  await page.click('.factor-actions [type=reset]');
  assert.equal(await page.isChecked('[id="2FA_activate"]'), false);
  assert.equal((await rpc()).status, 200);
  await page.click('.passkey-remove');
  await page.waitForSelector('.passkey-remove', {state: 'detached'});
  assert.equal((await rpc()).status, 401);
  console.log('OK Removing the final factor suspends MCP');
  assert.deepEqual(errors, []);
}

(async () => {
  const browser = await chromium.launch({executablePath: process.env.BROWSER_PATH || '/usr/bin/google-chrome'});
  try {
    await test(browser);
  } finally {
    await browser.close();
  }
})().catch(error => { console.error(error); process.exitCode = 1; });

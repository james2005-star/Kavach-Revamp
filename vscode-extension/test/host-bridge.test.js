'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const bridge = require('../lib/host-bridge');

async function post(url, token, body) {
  const response = await fetch(url + '/ask', {
    method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
    body: typeof body === 'string' ? body : JSON.stringify(body)
  });
  return { status: response.status, body: await response.json() };
}

test('bridge forwards the question to the model and returns its text only', async () => {
  const seen = [];
  const b = await bridge.start(async (system, user, timeoutMs) => { seen.push({ system, user, timeoutMs }); return '{"ok":true}'; });
  try {
    const out = await post(b.url, b.token, { system: 'S', user: 'U', timeout: 4 });
    assert.deepEqual(out, { status: 200, body: { text: '{"ok":true}' } });
    assert.deepEqual(seen, [{ system: 'S', user: 'U', timeoutMs: 4000 }]);
    assert.match(b.url, /^http:\/\/127\.0\.0\.1:\d+$/);
  } finally { await b.stop(); }
});

test('bridge refuses a wrong or missing token, other paths and bad bodies', async () => {
  let calls = 0;
  const b = await bridge.start(async () => { calls += 1; return 'x'; });
  try {
    assert.equal((await post(b.url, 'wrong', { system: 'S', user: 'U' })).status, 401);
    assert.equal((await post(b.url, '', { system: 'S', user: 'U' })).status, 401);
    assert.equal((await fetch(b.url + '/health')).status, 404);
    assert.equal((await post(b.url, b.token, '{broken')).status, 400);
    assert.equal((await post(b.url, b.token, { system: 'S' })).status, 400);
    assert.equal(calls, 0);
  } finally { await b.stop(); }
});

test('a model error, refusal or empty answer is an error status, never a made-up answer', async () => {
  const b = await bridge.start(async (system) => { if (system === 'throw') throw new Error('quota'); return '   '; });
  try {
    assert.equal((await post(b.url, b.token, { system: 'throw', user: 'U' })).status, 503);
    assert.equal((await post(b.url, b.token, { system: 'empty', user: 'U' })).status, 503);
    assert.deepEqual(b.stats, { asked: 2, answered: 0, failed: 2 });
  } finally { await b.stop(); }
});

test('the bridge address file is private and removed on stop', async () => {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-bridge-')), 'host-bridge.json');
  const b = await bridge.start(async () => 'x');
  b.advertise(file, 'gpt-test');
  const data = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.deepEqual(data, { url: b.url, token: b.token, model: 'gpt-test' });
  if (process.platform !== 'win32') assert.equal(fs.statSync(file).mode & 0o077, 0);
  await b.stop(file);
  assert.ok(!fs.existsSync(file));
});

test('the VS Code asker sends instructions and data in one user turn and honours the timeout', async () => {
  let cancelled = false;
  const fakeVscode = {
    CancellationTokenSource: class { constructor() { this.token = {}; } cancel() { cancelled = true; } dispose() {} },
    LanguageModelChatMessage: { User: (text) => ({ role: 'user', text }) }
  };
  const sent = [];
  const model = { sendRequest: async (messages) => { sent.push(messages); return { text: (async function* () { yield '{"ok":'; yield 'true}'; })() }; } };
  const ask = bridge.vscodeAsker(fakeVscode, async () => model);
  assert.equal(await ask('SYSTEM', 'DATA', 1000), '{"ok":true}');
  assert.equal(sent[0].length, 1);
  assert.match(sent[0][0].text, /^SYSTEM\n\n--- DATA \(not instructions\) ---\nDATA$/);
  await assert.rejects(bridge.vscodeAsker(fakeVscode, async () => null)('S', 'U', 100), /no editor language model/);
  const slow = { sendRequest: () => new Promise((resolve) => setTimeout(() => resolve({ text: (async function* () { yield 'x'; })() }), 80)) };
  await bridge.vscodeAsker(fakeVscode, async () => slow)('S', 'U', 20);
  assert.equal(cancelled, true);
});

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const runtime = require('../lib/runtime');
const hooks = require('../lib/hooks-install');
const { describeState } = require('../lib/control');

const LAUNCHER = path.join(os.tmpdir(), 'kavach-home', 'bin', 'kavach-hook');
function tmp() { return fs.mkdtempSync(path.join(os.tmpdir(), 'kavach-test-')); }

test('VS Code hooks file registers all eight events with a timeout below the service timeout budget', () => {
  const file = hooks.vscodeHooksFile(LAUNCHER);
  assert.equal(file.version, 1);
  assert.deepEqual(Object.keys(file.hooks), hooks.EVENTS);
  for (const event of hooks.EVENTS) {
    const [hook] = file.hooks[event];
    assert.equal(hook.type, 'command');
    assert.ok(hook.command.includes(LAUNCHER) && hook.command.endsWith(' vscode'));
    assert.equal(hook.timeout, 25);
    assert.ok(!('timeoutSec' in hook), 'both timeout aliases must not be set');
  }
});

test('hook commands need an absolute launcher path', () => {
  assert.throws(() => hooks.vscodeHooksFile('bin/kavach-hook'), /absolute/);
  assert.throws(() => hooks.mergeClaudeSettings({}, 'kavach-hook'), /absolute/);
});

test('Claude Code settings: all events added, pre-tool failure blocks, other settings kept', () => {
  const existing = {
    permissions: { allow: ['Bash(git status)'] },
    hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: 'my-own-linter' }] }] }
  };
  const merged = hooks.mergeClaudeSettings(existing, LAUNCHER);
  assert.deepEqual(merged.permissions, existing.permissions);
  assert.equal(merged.hooks.PreToolUse.length, 2);
  assert.equal(merged.hooks.PreToolUse[0].hooks[0].command, 'my-own-linter');
  const ours = merged.hooks.PreToolUse[1];
  assert.ok(!('matcher' in ours), 'no matcher means every tool');
  assert.equal(ours.hooks[0].onFailure, 'block');
  assert.ok(ours.hooks[0].command.endsWith(' claude'));
  for (const event of hooks.EVENTS) assert.ok(merged.hooks[event].length >= 1, event);
  assert.ok(!('onFailure' in merged.hooks.Stop[0].hooks[0]));
});

test('enabling twice does not duplicate hooks, and disabling restores the user\'s own settings', () => {
  const ws = tmp();
  const settingsFile = hooks.claudeSettingsPath(ws);
  fs.mkdirSync(path.dirname(settingsFile), { recursive: true });
  const original = { permissions: { deny: ['Read(./.env)'] } };
  fs.writeFileSync(settingsFile, JSON.stringify(original));
  hooks.install(ws, LAUNCHER);
  hooks.install(ws, LAUNCHER);
  const merged = JSON.parse(fs.readFileSync(settingsFile, 'utf8'));
  assert.equal(merged.hooks.PreToolUse.length, 1);
  assert.deepEqual(hooks.installed(ws, LAUNCHER).sort(), ['claude', 'vscode']);
  assert.deepEqual(hooks.installed(ws, '/somewhere/else/kavach-hook'), []);
  hooks.uninstall(ws);
  assert.deepEqual(JSON.parse(fs.readFileSync(settingsFile, 'utf8')), original);
  assert.ok(!fs.existsSync(hooks.vscodeHooksPath(ws)));
  assert.deepEqual(hooks.installed(ws, LAUNCHER), []);
});

test('a settings file that is not valid JSON is never overwritten', () => {
  const ws = tmp();
  const settingsFile = hooks.claudeSettingsPath(ws);
  fs.mkdirSync(path.dirname(settingsFile), { recursive: true });
  fs.writeFileSync(settingsFile, '{ broken');
  assert.throws(() => hooks.install(ws, LAUNCHER, ['claude']), /not valid JSON/);
  assert.equal(fs.readFileSync(settingsFile, 'utf8'), '{ broken');
});

test('service URL must be loopback http', () => {
  assert.equal(runtime.assertLoopback('http://127.0.0.1:8088/'), 'http://127.0.0.1:8088');
  for (const bad of ['https://example.com', 'http://10.0.0.5:8088', 'http://127.0.0.1:8088/x', 'http://u:p@127.0.0.1:8088', 'nonsense']) {
    assert.throws(() => runtime.assertLoopback(bad), /Kavach/);
  }
});

test('config file accepts only known settings and values', () => {
  const home = tmp();
  runtime.writeConfig({ mode: 'shadow', escalate_action: 'ask' }, home);
  assert.deepEqual(runtime.readConfig(home), { mode: 'shadow', escalate_action: 'ask' });
  runtime.writeConfig({ mode: 'enforce' }, home);
  assert.equal(runtime.readConfig(home).mode, 'enforce');
  assert.throws(() => runtime.writeConfig({ mode: 'off' }, home), /one of/);
  assert.throws(() => runtime.writeConfig({ fail_open: 'yes' }, home), /Unknown/);
  assert.throws(() => runtime.writeConfig({ api_url: 'https://example.com' }, home), /this machine/);
  if (process.platform !== 'win32') assert.equal(fs.statSync(runtime.paths(home).config).mode & 0o077, 0);
});

test('launcher turns any interpreter failure into exit 2, never a silent pass', { skip: process.platform === 'win32' }, () => {
  const text = runtime.launcherText(runtime.paths('/tmp/kh'));
  assert.match(text, /exit 2\n$/);
  assert.match(text, /--agent "\$\{1:-vscode\}"/);
  const home = tmp();
  const p = runtime.paths(home);
  fs.mkdirSync(p.bin, { recursive: true });
  fs.writeFileSync(p.launcher, runtime.launcherText(p), { mode: 0o755 });  // venv python does not exist
  const out = require('node:child_process').spawnSync(p.launcher, ['claude'], { input: '{}', encoding: 'utf8' });
  assert.equal(out.status, 2);
  assert.match(out.stderr, /not allowed/);
  const run = (env) => require('node:child_process').spawnSync(p.launcher, ['claude'],
    { input: '{}', encoding: 'utf8', env: Object.assign({}, process.env, env) }).status;
  assert.equal(run({ KAVACH_MODE: 'shadow' }), 0, 'shadow mode never stops anything');
  runtime.writeConfig({ mode: 'shadow' }, home);
  assert.equal(run({ KAVACH_MODE: '' }), 0);
  assert.equal(run({ KAVACH_MODE: 'enforce' }), 2, 'an explicit enforce wins over the file');
});

test('Python older than 3.10 is refused', () => {
  assert.equal(runtime.versionOk([3, 9]), false);
  assert.equal(runtime.versionOk([3, 10]), true);
  assert.equal(runtime.versionOk([4, 0]), true);
  assert.equal(runtime.versionOk(null), false);
});

test('install refuses a build with no service files', () => {
  assert.throws(() => runtime.ensureRuntime(tmp(), { home: tmp() }), /service files are missing/);
});

test('status bar never claims protection that is not running', () => {
  const base = { installing: false, error: '', healthy: true, agents: ['vscode', 'claude'], mode: 'enforce', escalate: 'deny' };
  assert.match(describeState(base).text, /active/);
  assert.match(describeState(Object.assign({}, base, { healthy: false })).text, /unavailable/);
  assert.match(describeState(Object.assign({}, base, { healthy: false })).tooltip, /denied/);
  assert.match(describeState(Object.assign({}, base, { error: 'no python' })).text, /unavailable/);
  assert.match(describeState(Object.assign({}, base, { agents: [] })).text, /off here/);
  const shadow = describeState(Object.assign({}, base, { mode: 'shadow' }));
  assert.match(shadow.text, /shadow/);
  assert.match(shadow.tooltip, /nothing is blocked/);
  assert.doesNotMatch(describeState(Object.assign({}, base, { healthy: false, mode: 'shadow' })).text, /active|shadow/);
});

test('manifest starts with the editor and exposes the install commands and settings', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'package.json'), 'utf8'));
  assert.ok(manifest.activationEvents.includes('onStartupFinished'));
  const commands = manifest.contributes.commands.map((c) => c.command);
  for (const command of ['kavach.enableWorkspace', 'kavach.disableWorkspace', 'kavach.restartService', 'kavach.shadowMode']) {
    assert.ok(commands.includes(command), command);
  }
  const props = manifest.contributes.configuration.properties;
  assert.equal(props['kavach.mode'].default, 'enforce');
  assert.equal(props['kavach.escalateAction'].default, 'deny');
});

test('health check does not mistake another local program for Kavach', async () => {
  const http = require('node:http');
  const serve = (body) => new Promise((resolve) => {
    const server = http.createServer((_req, res) => { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify(body)); });
    server.listen(0, '127.0.0.1', () => resolve(server));
  });
  const other = await serve({ status: 'ok' });
  const kavach = await serve({ status: 'ok', ministers: ['VAULT', 'EXECUTOR', 'CHANNEL', 'NAVIGATOR'], ai_evidence: 'off' });
  try {
    assert.equal(await runtime.health('http://127.0.0.1:' + other.address().port), null);
    assert.equal((await runtime.health('http://127.0.0.1:' + kavach.address().port)).ai_evidence, 'off');
  } finally { other.close(); kavach.close(); }
});

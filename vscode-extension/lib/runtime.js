'use strict';
// Installs and runs the local Kavach service. No dependency on the vscode
// module, so the same code serves the extension, the CLI and the tests.

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawn, spawnSync } = require('node:child_process');

const DEFAULT_PORT = 8088;
const MIN_PYTHON = [3, 10];
const IS_WINDOWS = process.platform === 'win32';

function kavachHome() {
  return process.env.KAVACH_HOME || path.join(os.homedir(), '.kavach');
}

function paths(home = kavachHome()) {
  const venv = path.join(home, 'venv');
  const bin = path.join(home, 'bin');
  return {
    home, venv, bin,
    python: IS_WINDOWS ? path.join(venv, 'Scripts', 'python.exe') : path.join(venv, 'bin', 'python'),
    runtime: path.join(home, 'runtime'),
    hookScript: path.join(home, 'runtime', 'kavach_vscode_hook.py'),
    launcher: path.join(bin, IS_WINDOWS ? 'kavach-hook.cmd' : 'kavach-hook'),
    config: path.join(home, 'config.json'),
    pidFile: path.join(home, 'service.pid'),
    logFile: path.join(home, 'service.log'),
    stamp: path.join(home, 'runtime', '.stamp'),
    depsStamp: path.join(venv, '.kavach-deps')
  };
}

function apiUrl(config) {
  const value = config && typeof config.api_url === 'string' ? config.api_url : '';
  return assertLoopback(value || 'http://127.0.0.1:' + DEFAULT_PORT);
}

function assertLoopback(value) {
  let parsed;
  try { parsed = new URL(String(value).trim()); }
  catch (_e) { throw new Error('Kavach API URL is invalid.'); }
  const host = parsed.hostname.toLowerCase();
  const loopback = host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '[::1]';
  if (!loopback || parsed.protocol !== 'http:' || parsed.username || parsed.password || parsed.search ||
      parsed.hash || (parsed.pathname !== '' && parsed.pathname !== '/')) {
    throw new Error('Kavach only talks to a service on this machine (http://127.0.0.1:<port>).');
  }
  return parsed.origin;
}

// ---- settings file read by the hook -------------------------------------------

const CONFIG_KEYS = { mode: ['enforce', 'shadow'], escalate_action: ['deny', 'ask'], allow_action: ['allow', 'defer'] };

function readConfig(home = kavachHome()) {
  try {
    const data = JSON.parse(fs.readFileSync(paths(home).config, 'utf8'));
    return data && typeof data === 'object' && !Array.isArray(data) ? data : {};
  } catch (_e) { return {}; }
}

function writeConfig(update, home = kavachHome()) {
  const next = Object.assign({}, readConfig(home));
  for (const [key, value] of Object.entries(update)) {
    if (key === 'api_url') { next.api_url = assertLoopback(value); continue; }
    if (!(key in CONFIG_KEYS)) throw new Error('Unknown Kavach setting: ' + key);
    if (value === null || value === undefined || value === '') { delete next[key]; continue; }
    if (!CONFIG_KEYS[key].includes(value)) throw new Error(key + ' must be one of ' + CONFIG_KEYS[key].join(', '));
    next[key] = value;
  }
  const p = paths(home);
  fs.mkdirSync(p.home, { recursive: true, mode: 0o700 });
  const tmp = p.config + '.tmp-' + process.pid;
  fs.writeFileSync(tmp, JSON.stringify(next, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, p.config);
  return next;
}

// ---- Python -------------------------------------------------------------------

function pythonVersion(command) {
  const out = spawnSync(command, ['-c', 'import sys;print("%d.%d" % sys.version_info[:2])'],
    { encoding: 'utf8', timeout: 10000 });
  if (out.status !== 0 || !out.stdout) return null;
  const parts = out.stdout.trim().split('.').map(Number);
  return parts.length === 2 && parts.every(Number.isInteger) ? parts : null;
}

function versionOk(v) {
  return !!v && (v[0] > MIN_PYTHON[0] || (v[0] === MIN_PYTHON[0] && v[1] >= MIN_PYTHON[1]));
}

function findPython(preferred) {
  const names = IS_WINDOWS ? ['py', 'python', 'python3']
    : ['python3.12', 'python3.13', 'python3.11', 'python3.10', 'python3', 'python'];
  // An editor started from the Dock may not have the shell's PATH.
  const dirs = IS_WINDOWS ? [] : ['/opt/homebrew/bin', '/usr/local/bin', '/usr/bin'];
  const candidates = [];
  if (preferred) candidates.push(preferred);
  candidates.push(...names);
  for (const dir of dirs) for (const name of names) candidates.push(path.join(dir, name));
  for (const candidate of candidates) {
    const version = pythonVersion(candidate);
    if (versionOk(version)) return { command: candidate, version: version.join('.') };
  }
  throw new Error('Kavach needs Python ' + MIN_PYTHON.join('.') + ' or newer and found none. ' +
    'Install it (for example from python.org) or set kavach.pythonPath.');
}

// ---- install ------------------------------------------------------------------

function hashTree(dir) {
  const hash = crypto.createHash('sha256');
  const walk = (current) => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      if (entry.name === '__pycache__' || entry.name === '.stamp') continue;
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) walk(full);
      else { hash.update(path.relative(dir, full)); hash.update(fs.readFileSync(full)); }
    }
  };
  walk(dir);
  return hash.digest('hex');
}

function run(command, args, options, log) {
  const out = spawnSync(command, args, Object.assign({ encoding: 'utf8', timeout: 15 * 60 * 1000 }, options));
  if (out.status !== 0) {
    const detail = ((out.stderr || '') + (out.stdout || '')).trim().split('\n').slice(-12).join('\n');
    if (log) log(detail);
    throw new Error('Command failed: ' + path.basename(command) + ' ' + args.slice(0, 3).join(' ') +
      (out.error ? ' (' + out.error.message + ')' : '') + '\n' + detail);
  }
  return out.stdout || '';
}

function launcherText(p) {
  if (IS_WINDOWS) {
    return '@echo off\r\n"' + p.python + '" "' + p.hookScript + '" --agent %1\r\nif errorlevel 1 exit /b 2\r\n';
  }
  // If the interpreter cannot even start, exit 2: both hosts treat that as a
  // refusal for a pre-tool hook, where any other failure code would let the
  // tool run.
  return ['#!/bin/sh',
    '# Written by the Kavach installer. Runs the hook with Kavach\'s own Python.',
    'KAVACH_HOME="' + p.home + '"; export KAVACH_HOME',
    '"' + p.python + '" "' + p.hookScript + '" --agent "${1:-vscode}"',
    'rc=$?',
    '[ "$rc" -eq 0 ] && exit 0',
    '# Shadow mode must never stop anything, even when the hook itself is broken.',
    'case "${KAVACH_MODE:-}" in shadow) exit 0;; esac',
    '[ -z "${KAVACH_MODE:-}" ] && grep -q \'"mode": *"shadow"\' "$KAVACH_HOME/config.json" 2>/dev/null && exit 0',
    'echo "Kavach hook could not run (exit $rc); the action was not allowed." >&2',
    'exit 2', ''].join('\n');
}

/**
 * Copy the bundled service into KAVACH_HOME, create its virtual environment and
 * install its dependencies. Does nothing that is already done.
 * serverDir holds kavach/, kavach_vscode_hook.py and requirements.txt.
 */
function ensureRuntime(serverDir, options = {}) {
  const log = options.log || (() => {});
  const p = paths(options.home);
  for (const required of ['kavach', 'kavach_vscode_hook.py', 'requirements.txt']) {
    if (!fs.existsSync(path.join(serverDir, required))) {
      throw new Error('The Kavach service files are missing from this build (' + required + ').');
    }
  }
  fs.mkdirSync(p.home, { recursive: true, mode: 0o700 });
  const wanted = hashTree(serverDir);
  let have = '';
  try { have = fs.readFileSync(p.stamp, 'utf8').trim(); } catch (_e) { /* first install */ }
  let changed = false;
  if (have !== wanted) {
    log('Installing the Kavach service files…');
    fs.rmSync(p.runtime, { recursive: true, force: true });
    fs.cpSync(serverDir, p.runtime, { recursive: true, filter: (src) => path.basename(src) !== '__pycache__' });
    fs.writeFileSync(p.stamp, wanted + '\n');
    changed = true;
  }
  if (!fs.existsSync(p.python)) {
    const python = findPython(options.pythonPath);
    log('Creating a private Python environment with Python ' + python.version + '…');
    const args = python.command === 'py' ? ['-3', '-m', 'venv', p.venv] : ['-m', 'venv', p.venv];
    run(python.command, args, {}, log);
  }
  const requirements = path.join(p.runtime, 'requirements.txt');
  const depsHash = crypto.createHash('sha256').update(fs.readFileSync(requirements)).digest('hex');
  let depsHave = '';
  try { depsHave = fs.readFileSync(p.depsStamp, 'utf8').trim(); } catch (_e) { /* not installed */ }
  if (depsHave !== depsHash) {
    log('Installing Python packages (first run only; this can take a few minutes)…');
    run(p.python, ['-m', 'pip', 'install', '--disable-pip-version-check', '-q', '-r', requirements], {}, log);
    fs.writeFileSync(p.depsStamp, depsHash + '\n');
    changed = true;
  }
  fs.mkdirSync(p.bin, { recursive: true, mode: 0o700 });
  const text = launcherText(p);
  let current = '';
  try { current = fs.readFileSync(p.launcher, 'utf8'); } catch (_e) { /* new */ }
  if (current !== text) fs.writeFileSync(p.launcher, text, { mode: 0o755 });
  if (!IS_WINDOWS) fs.chmodSync(p.launcher, 0o755);
  return { paths: p, changed };
}

// ---- service ------------------------------------------------------------------

async function health(url, timeoutMs = 1500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(assertLoopback(url) + '/health', { signal: controller.signal, redirect: 'error' });
    if (!response.ok) return null;
    const data = await response.json();
    // Another program may be listening on the port: only Kavach lists its ministers.
    return data && data.status === 'ok' && Array.isArray(data.ministers) && data.ministers.length === 4 ? data : null;
  } catch (_e) {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function readPid(p) {
  try {
    const pid = Number(fs.readFileSync(p.pidFile, 'utf8').trim());
    return Number.isInteger(pid) && pid > 1 ? pid : null;
  } catch (_e) { return null; }
}

function alive(pid) {
  try { process.kill(pid, 0); return true; } catch (_e) { return false; }
}

function serviceEnv(extra) {
  const env = Object.assign({}, process.env, extra || {});
  if (!env.KAVACH_TERMINAL_DIALECT && /zsh$/.test(process.env.SHELL || '')) env.KAVACH_TERMINAL_DIALECT = 'zsh';
  return env;
}

/** Start the service unless one already answers. Resolves to {started, url, health}. */
async function startService(options = {}) {
  const p = paths(options.home);
  const url = apiUrl(readConfig(p.home));
  const existing = await health(url);
  if (existing) return { started: false, url, health: existing };
  if (!fs.existsSync(p.python) || !fs.existsSync(path.join(p.runtime, 'kavach'))) {
    throw new Error('The Kavach service is not installed yet.');
  }
  const port = new URL(url).port || '80';
  const out = fs.openSync(p.logFile, 'a', 0o600);
  const child = spawn(p.python, ['-m', 'uvicorn', 'kavach.api:app', '--host', '127.0.0.1', '--port', port,
    '--log-level', 'warning'], {
    cwd: p.runtime, env: serviceEnv(options.env), detached: true, stdio: ['ignore', out, out], windowsHide: true
  });
  child.unref();
  fs.closeSync(out);
  fs.writeFileSync(p.pidFile, String(child.pid) + '\n', { mode: 0o600 });
  const deadline = Date.now() + (options.waitMs || 60000);
  while (Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 400));
    const ok = await health(url);
    if (ok) return { started: true, url, health: ok, pid: child.pid };
    if (!alive(child.pid)) break;
  }
  let tail = '';
  try { tail = fs.readFileSync(p.logFile, 'utf8').trim().split('\n').slice(-8).join('\n'); } catch (_e) { /* none */ }
  throw new Error('The Kavach service did not start.\n' + tail);
}

async function stopService(options = {}) {
  const p = paths(options.home);
  const pid = readPid(p);
  if (!pid || !alive(pid)) { fs.rmSync(p.pidFile, { force: true }); return false; }
  try { process.kill(pid, 'SIGTERM'); } catch (_e) { /* already gone */ }
  const deadline = Date.now() + 5000;
  while (alive(pid) && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 100));
  if (alive(pid)) { try { process.kill(pid, 'SIGKILL'); } catch (_e) { /* gone */ } }
  fs.rmSync(p.pidFile, { force: true });
  return true;
}

module.exports = {
  DEFAULT_PORT, kavachHome, paths, apiUrl, assertLoopback, readConfig, writeConfig, findPython, versionOk,
  ensureRuntime, launcherText, health, startService, stopService
};

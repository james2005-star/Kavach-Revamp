'use strict';
// Writes and removes the hook registrations for each supported agent.
// Formats follow the hosts' documentation as read on 2026-11-24:
//   VS Code:     https://code.visualstudio.com/docs/agent-customization/hooks
//                https://docs.github.com/en/copilot/reference/hooks-reference
//   Claude Code: https://code.claude.com/docs/en/hooks

const fs = require('node:fs');
const path = require('node:path');

const EVENTS = ['SessionStart', 'UserPromptSubmit', 'PreToolUse', 'PostToolUse', 'SubagentStart', 'SubagentStop',
  'PreCompact', 'Stop'];
const AGENTS = ['vscode', 'claude'];
// The service answers within KAVACH_HOOK_API_TIMEOUT (20 s) and the hook then
// denies by itself, so the host's own timeout (which lets the tool run in both
// hosts) is never the one that fires.
const TIMEOUT_SECONDS = 25;
const MARK = 'kavach-hook';

function quote(value) {
  return '"' + String(value).replace(/(["\\$`])/g, '\\$1') + '"';
}

function command(launcher, agent) {
  if (!path.isAbsolute(launcher)) throw new Error('The hook launcher path must be absolute.');
  return quote(launcher) + ' ' + agent;
}

// ---- VS Code (Copilot harness and the older Local harness) ----------------------

function vscodeHooksFile(launcher) {
  const cmd = command(launcher, 'vscode');
  const hooks = {};
  // PascalCase event names are accepted by both harnesses and select the
  // snake_case payload the hook script reads.
  for (const event of EVENTS) hooks[event] = [{ type: 'command', command: cmd, timeout: TIMEOUT_SECONDS }];
  return { version: 1, hooks };
}

function vscodeHooksPath(workspace) {
  return path.join(workspace, '.github', 'hooks', 'kavach.json');
}

// ---- Claude Code ----------------------------------------------------------------

function claudeSettingsPath(workspace) {
  // settings.local.json is personal to this machine, which suits an absolute
  // launcher path; Claude Code keeps it out of version control.
  return path.join(workspace, '.claude', 'settings.local.json');
}

function isOurs(group) {
  return !!group && Array.isArray(group.hooks) &&
    group.hooks.some((h) => h && typeof h.command === 'string' && h.command.includes(MARK));
}

function withoutKavach(settings) {
  const next = Object.assign({}, settings);
  if (!next.hooks || typeof next.hooks !== 'object' || Array.isArray(next.hooks)) return next;
  const hooks = {};
  for (const [event, groups] of Object.entries(next.hooks)) {
    const kept = Array.isArray(groups) ? groups.filter((g) => !isOurs(g)) : groups;
    if (!Array.isArray(kept) || kept.length) hooks[event] = kept;
  }
  if (Object.keys(hooks).length) next.hooks = hooks; else delete next.hooks;
  return next;
}

/** Add Kavach's hooks to a Claude Code settings object, leaving everything else as it was. */
function mergeClaudeSettings(existing, launcher) {
  const cmd = command(launcher, 'claude');
  const next = withoutKavach(existing && typeof existing === 'object' && !Array.isArray(existing) ? existing : {});
  const hooks = Object.assign({}, next.hooks || {});
  for (const event of EVENTS) {
    const handler = { type: 'command', command: cmd, timeout: TIMEOUT_SECONDS };
    // A hook that crashes or times out normally lets the tool run. For the
    // pre-tool check, ask Claude Code to refuse instead.
    if (event === 'PreToolUse') handler.onFailure = 'block';
    hooks[event] = (Array.isArray(hooks[event]) ? hooks[event] : []).concat([{ hooks: [handler] }]);
  }
  next.hooks = hooks;
  return next;
}

// ---- files ----------------------------------------------------------------------

function readJson(file) {
  let text;
  try { text = fs.readFileSync(file, 'utf8'); } catch (_e) { return undefined; }
  try { return JSON.parse(text); }
  catch (_e) { throw new Error(file + ' is not valid JSON; fix or remove it and try again.'); }
}

function writeJson(file, data) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = file + '.tmp-' + process.pid;
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2) + '\n');
  fs.renameSync(tmp, file);
}

function install(workspace, launcher, agents = AGENTS) {
  const written = [];
  for (const agent of agents) {
    if (!AGENTS.includes(agent)) throw new Error('Unknown agent: ' + agent);
    if (agent === 'vscode') {
      const file = vscodeHooksPath(workspace);
      writeJson(file, vscodeHooksFile(launcher));
      written.push(file);
    } else {
      const file = claudeSettingsPath(workspace);
      writeJson(file, mergeClaudeSettings(readJson(file), launcher));
      written.push(file);
    }
  }
  return written;
}

function uninstall(workspace, agents = AGENTS) {
  const removed = [];
  if (agents.includes('vscode')) {
    const file = vscodeHooksPath(workspace);
    if (fs.existsSync(file)) { fs.rmSync(file); removed.push(file); }
  }
  if (agents.includes('claude')) {
    const file = claudeSettingsPath(workspace);
    const existing = readJson(file);
    if (existing !== undefined) {
      const next = withoutKavach(existing);
      if (Object.keys(next).length) writeJson(file, next); else fs.rmSync(file);
      removed.push(file);
    }
  }
  return removed;
}

/** Which agents have Kavach's hooks registered in this workspace, pointing at this launcher. */
function installed(workspace, launcher) {
  const found = [];
  try {
    const vs = readJson(vscodeHooksPath(workspace));
    const pre = vs && vs.hooks && vs.hooks.PreToolUse;
    if (Array.isArray(pre) && pre.some((h) => h && typeof h.command === 'string' &&
        h.command.includes(MARK) && (!launcher || h.command.includes(launcher)))) found.push('vscode');
  } catch (_e) { /* unreadable counts as not installed */ }
  try {
    const cl = readJson(claudeSettingsPath(workspace));
    const pre = cl && cl.hooks && cl.hooks.PreToolUse;
    if (Array.isArray(pre) && pre.some((g) => isOurs(g) &&
        (!launcher || g.hooks.some((h) => String(h.command).includes(launcher))))) found.push('claude');
  } catch (_e) { /* same */ }
  return found;
}

module.exports = {
  EVENTS, AGENTS, TIMEOUT_SECONDS, vscodeHooksFile, vscodeHooksPath, claudeSettingsPath, mergeClaudeSettings,
  withoutKavach, install, uninstall, installed
};

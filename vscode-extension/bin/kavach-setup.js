#!/usr/bin/env node
'use strict';
// Command-line twin of the extension's buttons, for Claude Code users and scripts.
//   kavach-setup install                      install the service and start it
//   kavach-setup enable  [dir] [--agents vscode,claude]
//   kavach-setup disable [dir] [--agents ...]
//   kavach-setup start | stop | status [dir]
//   kavach-setup mode enforce|shadow
//   kavach-setup escalate deny|ask
const path = require('node:path');
const runtime = require('../lib/runtime');
const hooks = require('../lib/hooks-install');

function serverDir() {
  const bundled = path.resolve(__dirname, '..', 'server');
  return require('node:fs').existsSync(bundled) ? bundled : runtime.paths().runtime;
}

function agentsFrom(args) {
  const at = args.indexOf('--agents');
  if (at < 0) return hooks.AGENTS;
  return String(args[at + 1] || '').split(',').map((a) => a.trim()).filter(Boolean);
}

function workspaceFrom(args) {
  const positional = args.filter((a, i) => !a.startsWith('--') && args[i - 1] !== '--agents');
  return path.resolve(positional[0] || process.cwd());
}

async function main(argv) {
  const [verb, ...args] = argv;
  const log = (line) => console.log(line);
  const p = runtime.paths();
  switch (verb) {
    case 'install': {
      runtime.ensureRuntime(serverDir(), { log });
      const started = await runtime.startService();
      log('Kavach service ' + (started.started ? 'started' : 'already running') + ' at ' + started.url);
      return 0;
    }
    case 'enable': {
      runtime.ensureRuntime(serverDir(), { log });
      await runtime.startService();
      for (const file of hooks.install(workspaceFrom(args), p.launcher, agentsFrom(args))) log('wrote ' + file);
      return 0;
    }
    case 'disable':
      for (const file of hooks.uninstall(workspaceFrom(args), agentsFrom(args))) log('updated ' + file);
      return 0;
    case 'start': {
      const started = await runtime.startService();
      log('Kavach service ' + (started.started ? 'started' : 'already running') + ' at ' + started.url);
      return 0;
    }
    case 'stop':
      log((await runtime.stopService()) ? 'Kavach service stopped.' : 'No Kavach service started by this installer is running.');
      return 0;
    case 'status': {
      const config = runtime.readConfig();
      const ok = await runtime.health(runtime.apiUrl(config));
      log('service: ' + (ok ? 'running (' + runtime.apiUrl(config) + ', AI evidence ' + ok.ai_evidence + ')' : 'NOT running'));
      log('mode: ' + (config.mode || 'enforce') + '; on ESCALATE: ' + (config.escalate_action || 'deny'));
      log('hooks in ' + workspaceFrom(args) + ': ' + (hooks.installed(workspaceFrom(args), p.launcher).join(', ') || 'none'));
      return ok ? 0 : 1;
    }
    case 'mode':
      runtime.writeConfig({ mode: args[0] });
      log('mode: ' + args[0]);
      return 0;
    case 'escalate':
      runtime.writeConfig({ escalate_action: args[0] });
      log('on ESCALATE: ' + args[0]);
      return 0;
    default:
      console.error('usage: kavach-setup install | enable [dir] [--agents vscode,claude] | disable [dir] | start | stop | status [dir] | mode enforce|shadow | escalate deny|ask');
      return 2;
  }
}

main(process.argv.slice(2)).then((code) => process.exit(code), (error) => {
  console.error(String(error && error.message ? error.message : error));
  process.exit(1);
});

'use strict';
// The live-install side of the extension: installs and starts the local
// service, registers the hooks in the open workspace, and shows the state in
// the status bar. The status never says "active" unless the service answered.

const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const runtime = require('./runtime');
const hooks = require('./hooks-install');
const hostBridge = require('./host-bridge');

const POLL_MS = 5000;
const DISMISSED_KEY = 'kavach.enablePromptDismissed';

/** Pure: what the status bar should say. Exported for tests. */
function describeState(state) {
  if (state.installing) {
    return { text: '$(sync~spin) KAVACH', tooltip: 'Kavach is installing its local service…', severity: 'info' };
  }
  if (state.error) {
    return { text: '$(shield) KAVACH: unavailable', severity: 'error',
      tooltip: 'Kavach is not protecting this workspace.\n' + state.error };
  }
  if (!state.healthy) {
    const consequence = state.agents.length && state.mode !== 'shadow'
      ? 'Every agent tool call in this workspace is being denied until it is back.'
      : 'No agent tool call is being checked.';
    return { text: '$(shield) KAVACH: unavailable', severity: 'error',
      tooltip: 'The local Kavach service is not running. ' + consequence };
  }
  if (!state.agents.length) {
    return { text: '$(shield) KAVACH: off here', severity: 'warning',
      tooltip: 'The Kavach service is running, but this workspace has no Kavach hooks. Click to enable.' };
  }
  const who = state.agents.map((a) => (a === 'vscode' ? 'VS Code agent' : 'Claude Code')).join(' + ');
  if (state.mode === 'shadow') {
    return { text: '$(eye) KAVACH: shadow', severity: 'warning',
      tooltip: 'Shadow mode: verdicts are logged for ' + who + ', and nothing is blocked.' };
  }
  return { text: '$(shield) KAVACH: active', severity: 'ok',
    tooltip: 'Checking every tool call from ' + who + ' before it runs. ESCALATE is ' +
      (state.escalate === 'ask' ? 'handed to you as a prompt.' : 'denied.') +
      (state.ai && state.ai !== 'off' ? ' AI evidence: on (the editor\'s model; it can only add caution).' : '') };
}

function activate(vscode, context) {
  const output = vscode.window.createOutputChannel('Kavach');
  const item = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  item.command = 'kavach.menu';
  item.name = 'Kavach';
  item.show();
  context.subscriptions.push(output, item);

  const state = { installing: false, error: '', healthy: false, agents: [], mode: 'enforce', escalate: 'deny', ai: 'off' };
  let bridge = null;
  let model = null;
  const bridgeFile = path.join(runtime.kavachHome(), 'host-bridge.json');
  const log = (line) => output.appendLine('[' + new Date().toISOString() + '] ' + line);
  const serverDir = path.join(context.extensionPath, 'server');
  const settings = () => vscode.workspace.getConfiguration('kavach');
  const workspace = () => {
    const folders = vscode.workspace.workspaceFolders;
    return folders && folders.length && folders[0].uri.scheme === 'file' ? folders[0].uri.fsPath : null;
  };

  function render() {
    const view = describeState(state);
    item.text = view.text;
    item.tooltip = view.tooltip;
    item.backgroundColor = view.severity === 'error' ? new vscode.ThemeColor('statusBarItem.errorBackground')
      : view.severity === 'warning' ? new vscode.ThemeColor('statusBarItem.warningBackground') : undefined;
  }

  function syncConfig() {
    const mode = settings().get('mode', 'enforce');
    const escalate = settings().get('escalateAction', 'deny');
    try {
      runtime.writeConfig({ mode, escalate_action: escalate, api_url: settings().get('apiBaseUrl', 'http://127.0.0.1:8088') });
      state.mode = mode; state.escalate = escalate; state.error = '';
    } catch (error) {
      state.error = String(error.message || error);
    }
  }

  async function refresh() {
    const ws = workspace();
    try {
      state.agents = ws ? hooks.installed(ws, runtime.paths().launcher) : [];
      const health = await runtime.health(runtime.apiUrl(runtime.readConfig()));
      state.healthy = !!health;
      state.ai = health ? String(health.ai_evidence || 'off') : 'off';
    } catch (error) {
      state.healthy = false;
      state.error = String(error.message || error);
    }
    render();
  }

  const wantsAi = () => settings().get('aiEvidence', 'off') === 'host';

  async function startBridge() {
    if (bridge) return;
    if (!vscode.lm || typeof vscode.lm.selectChatModels !== 'function') {
      throw new Error('This editor has no Language Model API.');
    }
    const family = settings().get('aiModelFamily', '');
    const models = await vscode.lm.selectChatModels(family ? { vendor: 'copilot', family } : { vendor: 'copilot' });
    model = models && models.length ? models[0] : null;
    if (!model) throw new Error('No editor language model is available. Sign in to GitHub Copilot and try again.');
    bridge = await hostBridge.start(hostBridge.vscodeAsker(vscode, async () => model), { log });
    bridge.advertise(bridgeFile, model.family || model.id || 'editor');
    log('AI evidence bridge listening on ' + bridge.url + ' using model ' + (model.family || model.id));
  }

  async function stopBridge() {
    if (!bridge) return;
    const current = bridge;
    bridge = null;
    await current.stop(bridgeFile);
  }

  function aiEnv() {
    if (!wantsAi() || !bridge) return { KAVACH_AI: 'off' };
    return {
      KAVACH_AI: 'live', KAVACH_AI_PROVIDER: 'host', KAVACH_AI_TIMEOUT: '5',
      KAVACH_AI_RECORD: path.join(runtime.kavachHome(), 'ai-record.jsonl'),
      KAVACH_AI_INTENT: settings().get('aiIntentChecks', false) ? 'on' : 'off'
    };
  }

  async function setAiEvidence(on) {
    if (on) {
      // Called from a command, so the editor may show its model-consent dialog here.
      try { await startBridge(); }
      catch (error) { vscode.window.showErrorMessage('Kavach AI evidence: ' + String(error.message || error)); return; }
    }
    await settings().update('aiEvidence', on ? 'host' : 'off', vscode.ConfigurationTarget.Global);
    if (!on) await stopBridge();
    await ensureService(true);
    vscode.window.showInformationMessage(on
      ? 'Kavach AI evidence is on. Redacted questions go to your editor\'s model; answers can only add caution.'
      : 'Kavach AI evidence is off.');
  }

  async function ensureService(forceRestart) {
    state.installing = true; state.error = ''; render();
    try {
      // Blocking work (venv, pip) happens once; keep the UI informed.
      await vscode.window.withProgress(
        { location: vscode.ProgressLocation.Window, title: 'Kavach: preparing the local service' },
        async () => {
          await new Promise((resolve) => setTimeout(resolve, 10));
          const result = runtime.ensureRuntime(serverDir, { log, pythonPath: settings().get('pythonPath', '') || undefined });
          if (wantsAi()) {
            // Without the bridge the service simply runs on rules alone.
            try { await startBridge(); } catch (error) { log('AI evidence not available: ' + String(error.message || error)); }
          }
          const env = aiEnv();
          const running = await runtime.health(runtime.apiUrl(runtime.readConfig()));
          const aiMismatch = running && (String(running.ai_evidence || 'off') === 'off') !== (env.KAVACH_AI === 'off');
          if (forceRestart || result.changed || aiMismatch) await runtime.stopService();
          const started = await runtime.startService({ env });
          log('Service ' + (started.started ? 'started' : 'already running') + ' at ' + started.url);
        });
    } catch (error) {
      state.error = String(error.message || error);
      log('ERROR ' + state.error);
    } finally {
      state.installing = false;
      await refresh();
    }
  }

  async function enable() {
    const ws = workspace();
    if (!ws) { vscode.window.showWarningMessage('Kavach: open a folder first.'); return; }
    if (!vscode.workspace.isTrusted) { vscode.window.showWarningMessage('Kavach: trust this workspace first.'); return; }
    await ensureService(false);
    if (state.error) { vscode.window.showErrorMessage('Kavach could not start: ' + state.error.split('\n')[0]); return; }
    try {
      const agents = settings().get('agents', hooks.AGENTS).filter((a) => hooks.AGENTS.includes(a));
      const written = hooks.install(ws, runtime.paths().launcher, agents);
      written.forEach((file) => log('Wrote ' + file));
      await refresh();
      vscode.window.showInformationMessage('Kavach is enabled in this workspace (' + agents.join(', ') +
        '). Start a new agent session for the hooks to load.');
    } catch (error) {
      vscode.window.showErrorMessage('Kavach could not write its hooks: ' + String(error.message || error));
    }
  }

  async function disable() {
    const ws = workspace();
    if (!ws) return;
    try { hooks.uninstall(ws).forEach((file) => log('Updated ' + file)); }
    catch (error) { vscode.window.showErrorMessage('Kavach: ' + String(error.message || error)); }
    await refresh();
  }

  async function setMode(mode) {
    await settings().update('mode', mode, vscode.ConfigurationTarget.Global);
    syncConfig();
    await refresh();
  }

  async function menu() {
    const enabled = state.agents.length > 0;
    const picks = [
      enabled ? { label: '$(circle-slash) Disable Kavach in this workspace', run: disable }
        : { label: '$(shield) Enable Kavach in this workspace', run: enable },
      state.mode === 'shadow'
        ? { label: '$(shield) Switch to enforce mode', description: 'deny what Kavach blocks', run: () => setMode('enforce') }
        : { label: '$(eye) Switch to shadow mode', description: 'log verdicts, block nothing', run: () => setMode('shadow') },
      wantsAi()
        ? { label: '$(sparkle) Turn off AI evidence', run: () => setAiEvidence(false) }
        : { label: '$(sparkle) Turn on AI evidence', description: 'uses the editor\'s model, no API key', run: () => setAiEvidence(true) },
      { label: '$(debug-restart) Restart the Kavach service', run: () => ensureService(true) },
      { label: '$(debug-stop) Stop the Kavach service', run: async () => { await runtime.stopService(); await refresh(); } },
      { label: '$(list-unordered) Open the audit log', run: openAudit },
      { label: '$(output) Show Kavach output', run: () => output.show() }
    ];
    const choice = await vscode.window.showQuickPick(picks, { title: describeState(state).tooltip.split('\n')[0] });
    if (choice) await choice.run();
  }

  async function openAudit() {
    const file = path.join(process.env.KAVACH_VSCODE_HOME || path.join(os.homedir(), '.kavach-vscode'), 'events.jsonl');
    if (!fs.existsSync(file)) { vscode.window.showInformationMessage('Kavach has not logged anything yet.'); return; }
    await vscode.window.showTextDocument(vscode.Uri.file(file), { preview: true });
  }

  context.subscriptions.push(
    vscode.commands.registerCommand('kavach.menu', menu),
    vscode.commands.registerCommand('kavach.enableWorkspace', enable),
    vscode.commands.registerCommand('kavach.disableWorkspace', disable),
    vscode.commands.registerCommand('kavach.restartService', () => ensureService(true)),
    vscode.commands.registerCommand('kavach.shadowMode', () => setMode('shadow')),
    vscode.commands.registerCommand('kavach.enforceMode', () => setMode('enforce')),
    vscode.commands.registerCommand('kavach.enableAiEvidence', () => setAiEvidence(true)),
    vscode.commands.registerCommand('kavach.disableAiEvidence', () => setAiEvidence(false)),
    { dispose: () => { stopBridge(); } },
    vscode.workspace.onDidChangeConfiguration((event) => {
      if (event.affectsConfiguration('kavach')) { syncConfig(); refresh(); }
    })
  );
  const timer = setInterval(refresh, POLL_MS);
  context.subscriptions.push({ dispose: () => clearInterval(timer) });

  syncConfig();
  render();
  (async () => {
    if (settings().get('autoStartService', true)) await ensureService(false); else await refresh();
    const ws = workspace();
    // Do not offer this in Kavach's own source tree: an agent developing Kavach
    // there would have its edits to the hook script refused. The command still works.
    const isKavachSource = ws && fs.existsSync(path.join(ws, 'kavach', 'coordinator.py')) &&
      fs.existsSync(path.join(ws, 'scripts', 'kavach_vscode_hook.py'));
    if (ws && !isKavachSource && !state.agents.length && !state.error && !context.workspaceState.get(DISMISSED_KEY)) {
      const answer = await vscode.window.showInformationMessage(
        'Kavach is installed. Check every AI agent tool call in this workspace before it runs?',
        'Enable in this workspace', 'Not now');
      if (answer === 'Enable in this workspace') await enable();
      else if (answer === 'Not now') await context.workspaceState.update(DISMISSED_KEY, true);
    }
  })();
  return { refresh, state };
}

module.exports = { activate, describeState };

'use strict';
// Copies the Python service into vscode-extension/server so it ships inside the .vsix.
const fs = require('node:fs');
const path = require('node:path');

const root = path.resolve(__dirname, '..', '..');
const out = path.resolve(__dirname, '..', 'server');
const skip = new Set(['__pycache__', '.DS_Store']);

fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out, { recursive: true });
fs.cpSync(path.join(root, 'kavach'), path.join(out, 'kavach'), {
  recursive: true, filter: (src) => !skip.has(path.basename(src)) && !src.endsWith('.pyc')
});
fs.copyFileSync(path.join(root, 'scripts', 'kavach_vscode_hook.py'), path.join(out, 'kavach_vscode_hook.py'));
// Runtime packages only: the test tools are not needed on a user's machine.
const requirements = fs.readFileSync(path.join(root, 'requirements.txt'), 'utf8').split('\n')
  .filter((line) => !/^\s*pytest\b/.test(line) && !/^#\s*Tests\.?\s*$/.test(line));
fs.writeFileSync(path.join(out, 'requirements.txt'), requirements.join('\n'));
console.log('server/ built from ' + root);

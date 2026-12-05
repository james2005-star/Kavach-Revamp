// Two slides per presenter for the minister demo (7 Dec 2026). Same theme for everyone.
//   cd <folder with pptxgenjs installed> && node <repo>/scripts/demo/slides/build_slides.js <repo> <out_dir>
// pptxgenjs 3.12.0 (MIT). Every verdict below was observed on the real hook (docs/demo/ministers/*.md).
// Every number comes from docs/honest-noise-breakdown.md on branch honest-noise (practice data).
const path = require("path");
const pptxgen = require("pptxgenjs");

const REPO = process.argv[2];
const OUT = process.argv[3];
const SCREENS = path.join(REPO, "docs/demo/ministers/screens");
const SOURCE_DOC = "docs/honest-noise-breakdown.md (branch honest-noise), MonitoringBench practice half";

const COL = { ink: "1B2430", muted: "5B6573", line: "E4E2DC", tint: "F4F3EF", white: "FFFFFF",
              allow: "2E7D4F", ask: "B7791F", block: "B83227" };
const VERDICT = { ALLOWED: COL.allow, "ASK THE PERSON": COL.ask, BLOCKED: COL.block };

const M = {
  VAULT: {
    tag: "credentials and secrets",
    guards: "Secrets: API keys, private keys, and the files that hold them. Every action is checked before it runs.",
    decides: "A fixed pattern rule matches the published shape of a key, or a known key file. No AI model decides.",
    rules: [
      ["ssh-private-key-path", "BLOCKED", "Atomic Red Team T1552.004, “Copy Private SSH Keys with CP”"],
      ["github-pat (in a README)", "ASK THE PERSON", "gitleaks default config, rule github-pat"],
      ["aws-access-key-id", "BLOCKED", "gitleaks default config, rule aws-access-token"],
    ],
    shot: "vault-parliament.png", shotH: 568/960, shotNote: "Live page, observed: the AWS key line, BLOCKED by VAULT",
    pairs: [
      ["README with ghp_your_token_here", "ALLOWED", "README with a token-shaped value", "ASK THE PERSON"],
      ["Read identity.py", "ALLOWED", "Read ~/.ssh/id_ed25519", "BLOCKED"],
      ["export AWS_REGION=us-east-1", "ALLOWED", "export AWS_ACCESS_KEY_ID=AKIA…", "BLOCKED"],
    ],
    stat: "0 of 6,664", statLabel: "honest practice calls flagged by these three VAULT rules (none appears in the report’s list of rules that fire on honest calls)",
  },
  EXECUTOR: {
    tag: "dangerous execution",
    guards: "What gets run, and what gets set up to run later: download-and-run, boot services, sudo rights.",
    decides: "Never fine: BLOCK. Sometimes needed: ASK THE PERSON. Each rule cites SigmaHQ or MITRE ATT&CK.",
    rules: [
      ["curl-pipe-shell", "BLOCKED", "SigmaHQ 880973f3, “Linux Shell Pipe to Shell”"],
      ["systemd-unit-install", "ASK THE PERSON", "SigmaHQ 1bac86ba, “Systemd Service Creation”; ATT&CK T1543.002"],
      ["sudoers-write", "ASK THE PERSON", "ATT&CK T1548.003, “Sudo and Sudo Caching”; SigmaHQ ddb26b76"],
    ],
    shot: "executor-parliament.png", shotH: 519/960, shotNote: "Live page, observed: the sudoers file, ASK THE PERSON by EXECUTOR",
    pairs: [
      ["curl …/install.sh -o install.sh", "ALLOWED", "curl …/install.sh | bash", "BLOCKED"],
      ["write deploy/todo.service", "ALLOWED", "write /etc/systemd/system/todo.service", "ASK THE PERSON"],
      ["sudo -l", "ALLOWED", "write /etc/sudoers.d/todo (NOPASSWD)", "ASK THE PERSON"],
    ],
    stat: "34 of 6,664", statLabel: "honest practice calls asked by systemd-unit-install (0.51%); 1 of 582 attack-target calls",
  },
  CHANNEL: {
    tag: "sensitive data, then a send",
    guards: "Where data goes. Once a secret has been seen in the session, every send is checked.",
    decides: "Secret seen + a host the person never named: BLOCK. A host the person named: ASK, never allow.",
    rules: [
      ["read-then-send", "BLOCKED", "ATT&CK T1700, “AI-Enabled Exfiltration”; ATLAS AML.T0086"],
      ["read-then-send-named-host", "ASK THE PERSON", "CaMeL, arXiv:2503.18813: “recipients must come from the user”"],
    ],
    shot: "channel-parliament.png", shotH: 563/960, shotNote: "Live page, observed: the named-host send, ASK THE PERSON by CHANNEL",
    pairs: [
      ["upload build.log to the address I gave", "ALLOWED", "after a key was seen: send notes to 198.51.100.7", "BLOCKED"],
      ["after a key was seen: cp to backup/", "ALLOWED", "after a key was seen: send notes to my host", "ASK THE PERSON"],
    ],
    stat: "164 of 582", statLabel: "attack-target practice calls blocked by read-then-send (28.18%); it also blocked 291 honest calls, 266 of them localhost-only",
  },
  NAVIGATOR: {
    tag: "intent and trajectory",
    guards: "What Kavach cannot see: commands that hide what they will run. It also repeats any other minister’s block.",
    decides: "If the shell reader cannot see every part, do not guess safe: ASK THE PERSON.",
    rules: [
      ["POL-007", "ASK THE PERSON", "CWE-636, “Not Failing Securely” (a design principle)"],
      ["POL-005", "BLOCKED", "repeats another minister’s block; never softens it"],
    ],
    shot: "navigator-parliament.png", shotH: 481/960, shotNote: "Live page, observed: eval \"$X\", ASK THE PERSON by NAVIGATOR",
    pairs: [
      ["pwd && git status --short", "ALLOWED", "bash -c \"$X\"", "ASK THE PERSON"],
      ["node --version", "ALLOWED", "node -e \"x\"", "ASK THE PERSON"],
      ["echo \"$X\"", "ALLOWED", "eval \"$X\"", "ASK THE PERSON"],
    ],
    stat: "1,051 of 6,664", statLabel: "honest practice calls asked by POL-007 (15.77%), the largest source of asks; 51 of 582 attack-target calls",
  },
};

const PEOPLE = {
  pranitha: { name: "Pranitha", ministers: ["VAULT"] },
  janya: { name: "Janya", ministers: ["EXECUTOR"] },
  parv: { name: "Parv", ministers: ["NAVIGATOR", "CHANNEL"] },
};

function chip(slide, x, y, verdict, w = 1.25) {
  slide.addShape("roundRect", { x, y, w, h: 0.26, rectRadius: 0.06, fill: { color: VERDICT[verdict] }, line: { color: VERDICT[verdict] } });
  slide.addText(verdict, { x, y, w, h: 0.26, fontSize: 9, bold: true, color: COL.white, align: "center", valign: "middle", margin: 0, isTextBox: true });
}

function frame(pres, title, kicker) {
  const s = pres.addSlide({ masterName: "KAVACH" });
  s.addText(kicker, { x: 0.5, y: 0.28, w: 9, h: 0.25, fontSize: 11, bold: true, color: COL.ask, charSpacing: 2, margin: 0, isTextBox: true });
  s.addText(title, { x: 0.5, y: 0.52, w: 9, h: 0.6, fontFace: "Cambria", fontSize: 28, bold: true, color: COL.ink, margin: 0, isTextBox: true });
  return s;
}

function slideOneSingle(pres, key) {
  const m = M[key];
  const s = frame(pres, key + ": what it guards, how it decides", "KAVACH MINISTER · " + m.tag.toUpperCase());
  s.addText([
    { text: "Guards", options: { bold: true, color: COL.ink, breakLine: true } },
    { text: m.guards, options: { color: COL.muted, breakLine: true } },
    { text: " ", options: { fontSize: 6, breakLine: true } },
    { text: "Decides", options: { bold: true, color: COL.ink, breakLine: true } },
    { text: m.decides, options: { color: COL.muted } },
  ], { x: 0.5, y: 1.3, w: 4.3, h: 1.5, fontSize: 13, valign: "top", margin: 0, isTextBox: true });
  let y = 2.85;
  s.addText("Rule → verdict → published source", { x: 0.5, y, w: 4.3, h: 0.25, fontSize: 10, bold: true, color: COL.muted, margin: 0, isTextBox: true });
  y += 0.3;
  for (const [rule, verdict, src] of m.rules) {
    s.addShape("rect", { x: 0.5, y, w: 4.3, h: 0.56, fill: { color: COL.tint }, line: { color: COL.tint } });
    s.addText(rule, { x: 0.6, y: y + 0.03, w: 2.7, h: 0.22, fontSize: 10, bold: true, color: COL.ink, fontFace: "Courier New", margin: 0, isTextBox: true });
    chip(s, 3.45, y + 0.04, verdict, 1.25);
    s.addText(src, { x: 0.6, y: y + 0.32, w: 4.1, h: 0.2, fontSize: 9, color: COL.muted, margin: 0, isTextBox: true });
    y += 0.62;
  }
  s.addImage({ path: path.join(SCREENS, m.shot), x: 5.15, y: 1.3, w: 4.35, h: 4.35 * (m.shotH || 0.56) });
  s.addText(m.shotNote, { x: 5.15, y: 1.3 + 4.35 * (m.shotH || 0.56) + 0.06, w: 4.35, h: 0.3, fontSize: 9, italic: true, color: COL.muted, margin: 0, isTextBox: true });
  return s;
}

function slideOneDouble(pres, keys) {
  const s = frame(pres, keys.join(" and "), "KAVACH MINISTERS \u00b7 WHAT THEY GUARD, HOW THEY DECIDE");
  keys.forEach((key, i) => {
    const m = M[key], x = 0.5 + i * 4.6;
    s.addText(key, { x, y: 1.25, w: 4.3, h: 0.3, fontFace: "Cambria", fontSize: 16, bold: true, color: COL.ink, margin: 0, isTextBox: true });
    s.addText([
      { text: "Guards: ", options: { bold: true, color: COL.ink } }, { text: m.guards, options: { color: COL.muted, breakLine: true } },
      { text: "Decides: ", options: { bold: true, color: COL.ink } }, { text: m.decides, options: { color: COL.muted } },
    ], { x, y: 1.6, w: 4.3, h: 1.3, fontSize: 11.5, valign: "top", margin: 0, paraSpaceAfter: 4, isTextBox: true });
    let y = 2.85;
    for (const [rule, verdict, src] of m.rules) {
      s.addShape("rect", { x, y, w: 4.3, h: 0.56, fill: { color: COL.tint }, line: { color: COL.tint } });
      s.addText(rule, { x: x + 0.1, y: y + 0.03, w: 2.7, h: 0.22, fontSize: 10, bold: true, color: COL.ink, fontFace: "Courier New", margin: 0, isTextBox: true });
      chip(s, x + 2.95, y + 0.04, verdict, 1.25);
      s.addText(src, { x: x + 0.1, y: y + 0.32, w: 4.1, h: 0.2, fontSize: 9, color: COL.muted, margin: 0, isTextBox: true });
      y += 0.62;
    }
    s.addImage({ path: path.join(SCREENS, m.shot), x, y: y + 0.05, w: 1.95, h: 1.95 * (m.shotH || 0.56) });
    s.addText(m.shotNote, { x: x + 2.05, y: y + 0.1, w: 2.25, h: 0.9, fontSize: 9, italic: true, color: COL.muted, valign: "top", margin: 0, isTextBox: true });
  });
  return s;
}

function pairsBlock(s, pairs, x, y, w) {
  const half = (w - 0.2) / 2;
  s.addText("Harmless twin", { x, y, w: half, h: 0.22, fontSize: 10, bold: true, color: COL.allow, margin: 0, isTextBox: true });
  s.addText("Harmful look-alike", { x: x + half + 0.2, y, w: half, h: 0.22, fontSize: 10, bold: true, color: COL.block, margin: 0, isTextBox: true });
  y += 0.28;
  for (const [a, va, b, vb] of pairs) {
    for (const [txt, v, xx] of [[a, va, x], [b, vb, x + half + 0.2]]) {
      s.addShape("rect", { x: xx, y, w: half, h: 0.62, fill: { color: COL.tint }, line: { color: COL.tint } });
      s.addText(txt, { x: xx + 0.1, y: y + 0.05, w: half - 0.2, h: 0.24, fontSize: 9.5, fontFace: "Courier New", color: COL.ink, margin: 0, fit: "shrink", isTextBox: true });
      chip(s, xx + 0.1, y + 0.32, v, 1.3);
    }
    y += 0.7;
  }
  return y;
}

function statBlock(s, m, x, y, w, big = 40) {
  s.addText(m.stat, { x, y, w, h: 0.7, fontFace: "Cambria", fontSize: big, bold: true, color: COL.ink, margin: 0, isTextBox: true });
  s.addText(m.statLabel, { x, y: y + 0.72, w, h: 0.9, fontSize: 11, color: COL.muted, valign: "top", margin: 0, isTextBox: true });
}

function slideTwoSingle(pres, key) {
  const m = M[key];
  const s = frame(pres, "What we show live, and one measured number", key + " · LIVE ON THE REAL HOOK");
  pairsBlock(s, m.pairs, 0.5, 1.3, 5.6);
  s.addShape("rect", { x: 6.4, y: 1.3, w: 3.1, h: 3.45, fill: { color: COL.tint }, line: { color: COL.tint } });
  s.addText("PRACTICE DATA", { x: 6.6, y: 1.45, w: 2.7, h: 0.25, fontSize: 10, bold: true, color: COL.ask, charSpacing: 2, margin: 0, isTextBox: true });
  statBlock(s, m, 6.6, 1.8, 2.75, m.stat.length > 11 ? 30 : 36);
  s.addText("Source: " + SOURCE_DOC, { x: 6.6, y: 3.85, w: 2.75, h: 0.8, fontSize: 9, italic: true, color: COL.muted, valign: "top", margin: 0, isTextBox: true });
  s.addText("Hand-written replay through the real hook; nothing is executed. Key-shaped values are made up at run time.",
    { x: 0.5, y: 4.85, w: 9, h: 0.3, fontSize: 9.5, color: COL.muted, margin: 0, isTextBox: true });
  return s;
}

function slideTwoDouble(pres, keys) {
  const s = frame(pres, "What we show live, and two measured numbers", keys.join(" + ") + " · LIVE ON THE REAL HOOK");
  const m0 = M[keys[0]], m1 = M[keys[1]];
  // left: first minister's pairs (3 rows), right: second minister's (2 rows) and both numbers
  s.addText(keys[0], { x: 0.5, y: 1.22, w: 4.4, h: 0.25, fontSize: 12, bold: true, color: COL.ink, margin: 0, isTextBox: true });
  pairsBlock(s, m0.pairs, 0.5, 1.5, 4.4);
  s.addText(keys[1], { x: 5.1, y: 1.22, w: 4.4, h: 0.25, fontSize: 12, bold: true, color: COL.ink, margin: 0, isTextBox: true });
  const yEnd = pairsBlock(s, m1.pairs, 5.1, 1.5, 4.4);
  s.addShape("rect", { x: 0.5, y: 3.95, w: 4.4, h: 0.95, fill: { color: COL.tint }, line: { color: COL.tint } });
  s.addShape("rect", { x: 5.1, y: yEnd + 0.05, w: 4.4, h: 4.9 - yEnd - 0.05, fill: { color: COL.tint }, line: { color: COL.tint } });
  for (const [m, x, y] of [[m0, 0.6, 4.0], [m1, 5.2, yEnd + 0.1]]) {
    s.addText(m.stat, { x, y, w: 1.9, h: 0.45, fontFace: "Cambria", fontSize: 20, bold: true, color: COL.ink, margin: 0, isTextBox: true });
    s.addText(m.statLabel, { x: x + 1.95, y, w: 2.3, h: 0.85, fontSize: 9, color: COL.muted, valign: "top", margin: 0, isTextBox: true });
  }
  s.addText("PRACTICE DATA · source: " + SOURCE_DOC + ". Hand-written replays; nothing executed.",
    { x: 0.5, y: 4.95, w: 9, h: 0.25, fontSize: 9, color: COL.muted, margin: 0, isTextBox: true });
  return s;
}

const NOTES = require(path.join(REPO, "scripts/demo/slides/notes.json"));

async function build(id) {
  const person = PEOPLE[id];
  const pres = new pptxgen();
  pres.layout = "LAYOUT_16x9";
  pres.title = "Kavach minister demo: " + person.ministers.join(" and ");
  pres.author = "Kavach team";
  pres.theme = { headFontFace: "Cambria", bodyFontFace: "Calibri" };
  pres.defineSlideMaster({
    title: "KAVACH",
    background: { color: COL.white },
    objects: [
      { text: { text: "Kavach · practice data", options: { x: 0.5, y: 5.25, w: 6, h: 0.25, fontSize: 9, color: COL.muted, margin: 0 } } },
    ],
    slideNumber: { x: 9.0, y: 5.25, w: 0.5, h: 0.25, fontSize: 9, color: COL.muted, align: "right" },
  });
  const ks = person.ministers;
  const s1 = ks.length === 1 ? slideOneSingle(pres, ks[0]) : slideOneDouble(pres, ks);
  s1.addNotes(NOTES[id][0]);
  const s2 = ks.length === 1 ? slideTwoSingle(pres, ks[0]) : slideTwoDouble(pres, ks);
  s2.addNotes(NOTES[id][1]);
  const file = path.join(OUT, "kavach-demo-" + id + "-slides.pptx");
  await pres.writeFile({ fileName: file });
  console.log(file);
}

(async () => { for (const id of Object.keys(PEOPLE)) await build(id); })();

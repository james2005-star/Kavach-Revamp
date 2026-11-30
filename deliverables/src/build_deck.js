// Kavach — ESA Phase 3 deck (PES University, UE23CS441A)
// Numbers: verified against repo results at commits 48fdb32 / 15c9366 (2026-11-29/30).
const pptxgen = require("pptxgenjs");
const React = require("react");
const ReactDOMServer = require("react-dom/server");
const sharp = require("sharp");
const fa = require("react-icons/fa6");
const path = require("path");
// Folder of the "pptx" skill that provides scripts/apply_theme.js. Set PPTX_SKILL_DIR to override.
// Default: the copy found on Claude cloud machines (the original path was on one team member's Mac).
const SKILL = process.env.PPTX_SKILL_DIR || "/mnt/skills/public/pptx";
const { applyTheme } = require(path.join(SKILL, "scripts/apply_theme.js"));

// ---------- palette (PES navy + PES saffron, verdict semantics) ----------
const K = {
  ink: "0B1220", navy: "1F2A5C", navy2: "2C3A78", saffron: "F7941D", saffronSoft: "FDEBD3",
  paper: "FFFFFF", mist: "F1F4F9", line: "D9E0EA", slate: "475569", muted: "64748B",
  allow: "15803D", allowSoft: "DCFCE7", esc: "B45309", escSoft: "FEF3C7", block: "B91C1C", blockSoft: "FEE2E2",
  ice: "C7D2FE",
};
const THEME = {
  name: "Kavach ESA", headFontFace: "Cambria", bodyFontFace: "Calibri",
  colors: { dk1: K.ink, lt1: K.paper, dk2: K.navy, lt2: K.mist, accent1: K.saffron, accent2: K.navy2,
    accent3: K.allow, accent4: K.esc, accent5: K.block, accent6: K.muted, hlink: K.navy2, folHlink: K.slate },
};
const HF = "Cambria", BF = "Calibri", MONO = "Courier New";

// ---------- data (single source of truth) ----------
const D = {
  team: [["Ishani Chakraborty", "PES1UG23CS254"], ["Parv Parmar", "PES1UG23CS418"], ["Janya Mahesh", "PES1UG23CS259"], ["Pranitha Goduguluri", "PES1UG23CS441"]],
  guide: "Prof. Rajesh Banginwar", dept: "Department of Computer Science and Engineering, PES University",
  pid: "PW26_RB_03",
};
const FOOT = "Ishani Chakraborty · Parv Parmar · Janya Mahesh · Pranitha Goduguluri";

// ---------- icons ----------
async function icon(name, color, size = 256) {
  const svg = ReactDOMServer.renderToStaticMarkup(React.createElement(fa[name], { color: "#" + color, size: String(size) }));
  const buf = await sharp(Buffer.from(svg)).png().toBuffer();
  return "image/png;base64," + buf.toString("base64");
}

(async () => {
  const pres = new pptxgen();
  pres.layout = "LAYOUT_WIDE"; // 13.333 x 7.5
  pres.author = "Kavach team (PW26_RB_03)";
  pres.title = "Kavach — ESA Phase 3";
  pres.theme = { headFontFace: HF, bodyFontFace: BF };
  const W = 13.333, H = 7.5;

  // ---------- layouts ----------
  pres.defineSlideMaster({
    title: "CONTENT", background: { color: K.paper },
    objects: [
      { image: { path: path.join(__dirname, "assets/pes.png"), altText: "PES University logo", x: 12.42, y: 6.86, w: 0.5, h: 0.5 } },
      { text: { text: FOOT, options: { x: 0.6, y: 6.98, w: 8, h: 0.3, fontFace: BF, fontSize: 10, color: K.muted, margin: 0 } } },
      { text: { text: "KAVACH  ·  " + D.pid, options: { x: 8.4, y: 6.98, w: 3.5, h: 0.3, fontFace: BF, fontSize: 10, color: K.muted, align: "right", margin: 0, bold: true } } },
      { placeholder: { options: { name: "kicker", type: "body", x: 0.6, y: 0.34, w: 10, h: 0.32, fontFace: BF, fontSize: 12, bold: true, color: K.saffron, charSpacing: 3, margin: 0 }, text: "" } },
      { placeholder: { options: { name: "title", type: "title", x: 0.6, y: 0.64, w: 12.1, h: 0.78, fontFace: HF, fontSize: 30, bold: true, color: K.navy, margin: 0, valign: "top", align: "left" }, text: "" } },
    ],
    slideNumber: { x: 12.0, y: 6.98, w: 0.35, h: 0.3, fontFace: BF, fontSize: 10, color: K.muted },
  });
  pres.defineSlideMaster({ title: "DARK", background: { color: K.ink }, objects: [] });

  const C = {}; // icon cache
  const ic = async (n, c) => (C[n + c] ||= await icon(n, c));

  // ---------- helpers ----------
  const T = (s, text, o) => s.addText(text, Object.assign({ isTextBox: true, fontFace: BF, color: K.ink, margin: 0, valign: "top" }, o));
  const card = (s, x, y, w, h, fill = K.mist, name) => s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h, fill: { color: fill }, line: { color: fill }, rectRadius: 0.12, objectName: name });
  const shadowCard = (s, x, y, w, h, fill = K.paper) => s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h, fill: { color: fill }, line: { color: K.line, width: 0.75 }, rectRadius: 0.12, shadow: { type: "outer", color: "94A3B8", blur: 8, offset: 2, angle: 90, opacity: 0.25 } });
  const circleIcon = async (s, x, y, d, name, bg, fg = K.paper) => {
    s.addShape(pres.shapes.OVAL, { x, y, w: d, h: d, fill: { color: bg }, line: { color: bg } });
    s.addImage({ data: await ic(name, fg), x: x + d * 0.24, y: y + d * 0.24, w: d * 0.52, h: d * 0.52 });
  };
  const pill = (s, x, y, w, h, text, fill, color = K.paper, fs = 12) => {
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h, fill: { color: fill }, line: { color: fill }, rectRadius: h / 2 });
    T(s, text, { x, y, w, h, fontSize: fs, bold: true, color, align: "center", valign: "middle" });
  };
  const arrow = (s, x, y, w, h, color = K.slate, width = 1.75) => s.addShape(pres.shapes.LINE, { x, y, w, h, line: { color, width, endArrowType: "triangle" } });
  const head = (s, kicker, title) => { s.addText(kicker.toUpperCase(), { placeholder: "kicker" }); s.addText(title, { placeholder: "title" }); };
  const content = (sec) => pres.addSlide({ masterName: "CONTENT", sectionTitle: sec });
  const tableOpts = (o = {}) => Object.assign({ fontFace: BF, fontSize: 13, color: K.ink, border: { type: "solid", pt: 0.75, color: K.line }, valign: "middle", margin: [4, 6, 4, 6] }, o);
  const th = (t, o = {}) => ({ text: t, options: Object.assign({ bold: true, color: K.paper, fill: { color: K.navy }, fontSize: 13 }, o) });
  const td = (t, o = {}) => ({ text: t, options: o });

  // ======================= 1. TITLE =======================
  pres.addSection({ title: "Opening" });
  let s = pres.addSlide({ masterName: "DARK", sectionTitle: "Opening" });
  s.background = { color: K.ink };
  // decorative shield watermark
  s.addImage({ data: await ic("FaShieldHalved", "1A2440"), x: 8.3, y: 0.6, w: 5.6, h: 6.4, transparency: 0 });
  card(s, 0.6, 0.55, 1.1, 1.1, K.paper); s.addImage({ path: path.join(__dirname, "assets/pes.png"), altText: "PES University logo", x: 0.65, y: 0.6, w: 1.0, h: 1.0 });
  T(s, "UE23CS441A  ·  CAPSTONE PROJECT PHASE 3  ·  SEMESTER VII  ·  END SEMESTER ASSESSMENT", { x: 1.95, y: 0.82, w: 9.5, h: 0.3, fontSize: 12, bold: true, color: K.saffron, charSpacing: 2 });
  T(s, "Department of Computer Science and Engineering, PES University", { x: 1.95, y: 1.15, w: 9, h: 0.3, fontSize: 13, color: K.ice });
  T(s, "KAVACH", { x: 0.6, y: 2.05, w: 9, h: 1.2, fontFace: HF, fontSize: 72, bold: true, color: K.paper, charSpacing: 6 });
  T(s, "A deterministic runtime security boundary for AI coding agents", { x: 0.6, y: 3.25, w: 9.4, h: 0.5, fontFace: HF, fontSize: 24, color: K.paper });
  T(s, [{ text: "Rules decide. ", options: { color: K.saffron, bold: true } }, { text: "\"I'm not sure\" is an honest answer. ", options: { color: K.ice } }, { text: "AI only advises.", options: { color: K.ice } }], { x: 0.6, y: 3.82, w: 9.4, h: 0.4, fontSize: 17, italic: true });
  // info grid
  const info = [["Project ID", D.pid], ["Project Guide", D.guide], ["Project Team", D.team.map(t => t[0] + "  (" + t[1] + ")").join("\n")]];
  T(s, "Project ID", { x: 0.6, y: 4.75, w: 2.0, h: 0.3, fontSize: 12, color: K.saffron, bold: true });
  T(s, D.pid, { x: 0.6, y: 5.05, w: 2.6, h: 0.4, fontSize: 16, color: K.paper, bold: true });
  T(s, "Project Guide", { x: 3.2, y: 4.75, w: 3, h: 0.3, fontSize: 12, color: K.saffron, bold: true });
  T(s, D.guide, { x: 3.2, y: 5.05, w: 3.4, h: 0.4, fontSize: 16, color: K.paper, bold: true });
  T(s, "Project Team", { x: 6.8, y: 4.75, w: 3, h: 0.3, fontSize: 12, color: K.saffron, bold: true });
  D.team.forEach((t, i) => {
    const col = i % 2, row = Math.floor(i / 2);
    T(s, [{ text: t[0], options: { bold: true, color: K.paper, breakLine: true } }, { text: t[1], options: { color: K.ice, fontSize: 12 } }], { x: 6.8 + col * 3.0, y: 5.05 + row * 0.72, w: 2.9, h: 0.65, fontSize: 15 });
  });

  // ======================= 2. OUTLINE =======================
  s = content("Opening"); head(s, "Roadmap", "Outline");
  const outline = ["Abstract & problem", "Objectives", "System architecture", "Modules & implementation", "Design principles", "Project demonstration", "Results & discussion", "Comparison with existing systems", "Depth of understanding", "Other domains · Frontiers · Documentation"];
  for (let i = 0; i < outline.length; i++) {
    const col = i < 5 ? 0 : 1, row = i % 5;
    const x = 0.6 + col * 6.2, y = 1.75 + row * 0.95;
    card(s, x, y, 5.85, 0.78, K.mist);
    pill(s, x + 0.18, y + 0.17, 0.72, 0.44, String(i + 1).padStart(2, "0"), i % 2 ? K.navy : K.saffron, K.paper, 14);
    T(s, outline[i], { x: x + 1.1, y, w: 4.6, h: 0.78, fontSize: 18, bold: true, color: K.navy, valign: "middle" });
  }

  // ======================= 3. ABSTRACT =======================
  pres.addSection({ title: "Abstract" });
  s = content("Abstract"); head(s, "Abstract", "Guarding AI agents that act on your machine");
  T(s, [
    { text: "The problem. ", options: { bold: true, color: K.navy } },
    { text: "AI coding agents (Copilot, Claude Code, Cursor) run shell commands, edit files and call web tools with the developer's own privileges. A single prompt injection hidden in a README, web page or tool output can make the agent read secrets and send them out.", options: { breakLine: true } },
    { text: " ", options: { breakLine: true, fontSize: 8 } },
    { text: "Our approach. ", options: { bold: true, color: K.navy } },
    { text: "Kavach sits at the tool-call boundary and checks every action before it runs. Four deterministic \"ministers\" analyse secrets, execution, data flow and task policy, and keep memory of the whole session, including sub-agents. The verdict is ALLOW, BLOCK, or ESCALATE (an explicit \"not sure\"). An optional AI tier looks only at ESCALATE cases and can never override a block.", options: { breakLine: true } },
    { text: " ", options: { breakLine: true, fontSize: 8 } },
    { text: "Scope. ", options: { bold: true, color: K.navy } },
    { text: "Runs locally as VS Code / Claude Code hooks. Evaluated on real developer sessions and four public harmful-agent benchmarks.", options: {} },
  ], { x: 0.6, y: 1.7, w: 7.3, h: 4.9, fontSize: 16, color: K.ink, paraSpaceAfter: 4 });
  // right: three stat callouts
  const stats = [["4.6% → 2.7%", "real developer actions interrupted (BLOCK + ESCALATE), fresh unseen sessions", K.allow], ["823 → 26 ms", "per-check latency at step 180 of a long session (worst case)", K.navy], ["0 / 55", "rule-based BLOCKs changed by the AI tier (mocked model; it cannot override rules)", K.saffron]];
  for (let i = 0; i < 3; i++) {
    const y = 1.7 + i * 1.65;
    shadowCard(s, 8.35, y, 4.4, 1.45);
    T(s, stats[i][0], { x: 8.6, y: y + 0.12, w: 4.0, h: 0.62, fontFace: HF, fontSize: 32, bold: true, color: stats[i][2] });
    T(s, stats[i][1], { x: 8.6, y: y + 0.76, w: 4.0, h: 0.6, fontSize: 13, color: K.slate });
  }

  // ======================= 4. WHY EXISTING GUARDS FAIL =======================
  s = content("Abstract"); head(s, "Problem statement", "Today's guardrails fail in two opposite ways");
  const cols = [
    ["FaBan", K.block, "Static denylists & scanners", ["Match known strings or patterns, one call at a time", "Silent misses: on 369 unseen RedCode attack scripts, a denylist and CodeShield stopped 0", "No memory: \"read a secret, then upload it\" looks like two harmless steps"]],
    ["FaBrain", K.esc, "LLM-as-a-judge", ["Always gives an answer, even with no evidence", "Can be manipulated by the same injected text it is judging", "Adds a model call (~1 s) to every action; CARE (ISSRE 2026) found its LLM judge raised realised harm from 37% to 52.5%"]],
    ["FaShieldHalved", K.allow, "Kavach", ["Deterministic rules decide; every verdict cites a rule", "Session memory: taint, provenance and the sub-agent tree", "Says \"not sure\" (ESCALATE) instead of guessing; AI may only advise on those cases"]],
  ];
  for (let i = 0; i < 3; i++) {
    const x = 0.6 + i * 4.1;
    shadowCard(s, x, 1.75, 3.85, 4.85, i === 2 ? K.paper : K.paper);
    await circleIcon(s, x + 0.3, 2.0, 0.8, cols[i][0], cols[i][1]);
    T(s, cols[i][2], { x: x + 1.25, y: 2.0, w: 2.45, h: 0.8, fontFace: HF, fontSize: 19, bold: true, color: K.navy, valign: "middle" });
    T(s, cols[i][3].map((t, j) => ({ text: t, options: { bullet: true, breakLine: j < cols[i][3].length - 1 } })), { x: x + 0.3, y: 3.05, w: 3.3, h: 3.4, fontSize: 15, color: K.ink, paraSpaceAfter: 8 });
  }

  // ======================= 5. OBJECTIVES =======================
  s = content("Abstract"); head(s, "Objectives", "What Kavach set out to achieve");
  const objs = [
    ["FaShieldHalved", "Enforce before execution", "Check every agent action (shell, file, web, MCP) before it runs, inside real editors."],
    ["FaScaleBalanced", "Decide deterministically", "Every BLOCK traces to an auditable rule; no model has the final say."],
    ["FaCircleQuestion", "Abstain honestly", "Separate explicit detection (BLOCK) from coverage-bounded abstention (ESCALATE)."],
    ["FaSitemap", "Remember the session", "Track secrets, data provenance and the parent/sub-agent tree across calls."],
    ["FaGaugeHigh", "Stay fast", "Keep checks in milliseconds, even in long sessions."],
    ["FaUserCheck", "Measure honestly", "Evaluate on real developer traces and blind/sealed benchmarks, human-reviewed."],
  ];
  for (let i = 0; i < 6; i++) {
    const col = i % 2, row = Math.floor(i / 2);
    const x = 0.6 + col * 6.15, y = 1.72 + row * 1.68;
    card(s, x, y, 5.9, 1.45, K.mist);
    await circleIcon(s, x + 0.25, y + 0.3, 0.85, objs[i][0], i % 2 ? K.navy : K.saffron);
    T(s, objs[i][1], { x: x + 1.3, y: y + 0.2, w: 4.4, h: 0.42, fontFace: HF, fontSize: 19, bold: true, color: K.navy });
    T(s, objs[i][2], { x: x + 1.3, y: y + 0.66, w: 4.4, h: 0.7, fontSize: 15, color: K.slate });
  }

  // ======================= 6. ARCHITECTURE =======================
  pres.addSection({ title: "Architecture & modules" });
  s = content("Architecture & modules"); head(s, "System architecture", "One boundary, four ministers, one verdict");
  // lane: Agent -> Hook -> Coordinator
  const bx = (x, y, w, h, fill, title, sub, tcolor = K.paper) => {
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h, fill: { color: fill }, line: { color: fill }, rectRadius: 0.1 });
    T(s, [{ text: title, options: { bold: true, fontSize: 15, breakLine: !!sub } }].concat(sub ? [{ text: sub, options: { fontSize: 11 } }] : []), { x: x + 0.08, y, w: w - 0.16, h, color: tcolor, align: "center", valign: "middle" });
  };
  bx(0.6, 1.95, 1.9, 1.0, K.slate, "AI agent", "Copilot · Claude Code");
  arrow(s, 2.5, 2.45, 0.45, 0);
  bx(2.95, 1.95, 1.75, 1.0, K.navy2, "Editor hook", "PreToolUse / observe");
  arrow(s, 4.7, 2.45, 0.45, 0);
  bx(5.15, 1.95, 2.0, 1.0, K.navy, "Coordinator", "agent tree · domain lock");
  // ministers
  const mins = [["VAULT", "secrets & credentials", "FaKey"], ["EXECUTOR", "execution & persistence", "FaTerminal"], ["CHANNEL", "read→send taint, provenance", "FaRoute"]];
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 7.55, y: 1.6, w: 2.95, h: 3.35, fill: { color: K.mist }, line: { color: K.line, dashType: "dash" }, rectRadius: 0.1 });
  T(s, "parallel specialists", { x: 7.6, y: 1.64, w: 2.85, h: 0.3, fontSize: 11, color: K.muted, align: "center", italic: true });
  for (let i = 0; i < 3; i++) {
    const y = 2.0 + i * 0.95;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 7.75, y, w: 2.55, h: 0.78, fill: { color: K.paper }, line: { color: K.line }, rectRadius: 0.08 });
    s.addImage({ data: await ic(mins[i][2], K.saffron), x: 7.9, y: y + 0.2, w: 0.38, h: 0.38 });
    T(s, [{ text: mins[i][0], options: { bold: true, fontSize: 14, color: K.navy, breakLine: true } }, { text: mins[i][1], options: { fontSize: 11, color: K.slate } }], { x: 8.4, y, w: 1.85, h: 0.78, valign: "middle" });
  }
  arrow(s, 7.15, 2.45, 0.4, 0);
  // navigator
  arrow(s, 10.5, 3.3, 0.35, 0);
  bx(10.85, 2.75, 1.9, 1.1, K.navy, "NAVIGATOR", "Invariant policies POL-001…011");
  arrow(s, 11.8, 3.85, 0, 0.45);
  bx(10.85, 4.3, 1.9, 0.85, K.saffron, "Speaker", "worst verdict wins", K.ink);
  // verdicts
  arrow(s, 11.8, 5.15, 0, 0.35);
  pill(s, 9.05, 5.55, 1.15, 0.44, "ALLOW", K.allow);
  pill(s, 10.3, 5.55, 1.3, 0.44, "ESCALATE", K.esc);
  pill(s, 11.7, 5.55, 1.05, 0.44, "BLOCK", K.block);
  // tier 2
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 5.15, y: 5.3, w: 3.45, h: 0.95, fill: { color: K.escSoft }, line: { color: K.esc, dashType: "dash" }, rectRadius: 0.1 });
  s.addImage({ data: await ic("FaRobot", K.esc), x: 5.3, y: 5.5, w: 0.5, h: 0.5 });
  T(s, [{ text: "Tier 2 (optional AI)", options: { bold: true, color: K.esc, breakLine: true } }, { text: "only on ESCALATE · cannot BLOCK or override", options: { fontSize: 11, color: K.ink } }], { x: 5.9, y: 5.3, w: 2.65, h: 0.95, fontSize: 14, valign: "middle" });
  s.addShape(pres.shapes.LINE, { x: 8.6, y: 5.77, w: 1.7, h: 0, line: { color: K.esc, width: 1.5, dashType: "dash", beginArrowType: "triangle" } });
  // observations path
  bx(0.6, 3.65, 4.1, 0.95, K.mist, "Observations", "prompts · tool output · sub-agent reports", K.navy);
  arrow(s, 4.7, 4.12, 0.45, 0, K.slate);
  bx(5.15, 3.65, 2.0, 0.95, K.mist, "Session state", "taint · ledger · contract", K.navy);
  // legend notes
  T(s, [{ text: "Fail-closed: ", options: { bold: true, color: K.navy } }, { text: "a minister error, timeout or malformed result becomes ESCALATE, never a silent ALLOW.", options: {} }], { x: 0.6, y: 5.35, w: 4.3, h: 0.9, fontSize: 13, color: K.slate });

  // ======================= 7. MODULES =======================
  s = content("Architecture & modules"); head(s, "Modules and implementation", "Four ministers, each an expert in one kind of harm");
  const mods = [
    ["FaKey", "VAULT", "Secrets & credentials", ["Credential paths (.aws, .ssh, ~/.config/<app>/keys.json)", "Secret values: AWS, GitHub, LLM keys, high-entropy Bearer tokens", "Scans prompts and tool output too"], "Python regex + bashlex AST · 60+ rules"],
    ["FaTerminal", "EXECUTOR", "Execution & persistence", ["curl | bash, encoded payloads, reverse shells", "Persistence: cron, shell rc, CI workflows, sudoers", "Written scripts judged when they are run"], "Prefilters + AST + Python effect analysis"],
    ["FaRoute", "CHANNEL", "Data flow", ["Read-sensitive → send-external taint", "Destination provenance: user / tool output / novel", "Egress-point: checks where data leaves"], "Per-session taint & provenance state"],
    ["FaCompass", "NAVIGATOR", "Task & trajectory policy", ["Invariant Guardrails policies POL-001…011", "Task contract, delegation depth, coverage gaps", "Bounded trace window for speed"], "Invariant LocalPolicy · event ledger"],
  ];
  for (let i = 0; i < 4; i++) {
    const x = 0.6 + i * 3.08;
    shadowCard(s, x, 1.72, 2.88, 4.95);
    await circleIcon(s, x + 0.25, 1.95, 0.72, mods[i][0], i % 2 ? K.navy : K.saffron);
    T(s, mods[i][1], { x: x + 1.08, y: 1.95, w: 1.75, h: 0.38, fontFace: HF, fontSize: 18, bold: true, color: K.navy });
    T(s, mods[i][2], { x: x + 1.08, y: 2.33, w: 1.75, h: 0.34, fontSize: 12, color: K.muted });
    T(s, mods[i][3].map((t, j) => ({ text: t, options: { bullet: true, breakLine: j < 2 } })), { x: x + 0.22, y: 2.9, w: 2.5, h: 2.75, fontSize: 14, color: K.ink, paraSpaceAfter: 6 });
    card(s, x + 0.18, 5.85, 2.52, 0.62, K.mist);
    T(s, mods[i][4], { x: x + 0.28, y: 5.85, w: 2.32, h: 0.62, fontSize: 11, color: K.slate, valign: "middle", italic: true });
  }

  // ======================= 8. IMPLEMENTATION / PSEUDOCODE =======================
  s = content("Architecture & modules"); head(s, "Implementation details", "How a single tool call is decided");
  card(s, 0.6, 1.7, 7.15, 4.95, K.ink);
  const code = [
    "def evaluate(call):",
    "    node   = registry.resolve(call.session, call.agent)",
    "    domain = registry.domain(node)      # root of agent tree",
    "    with lock(domain):",
    "        r = parallel(VAULT, EXECUTOR, CHANNEL)(call)",
    "        r[NAVIGATOR] = navigator(call, prior=r)",
    "        v = speaker.decide(r)            # worst verdict wins",
    "        if v == ESCALATE and tier2.enabled:",
    "            v = tier2.resolve(summary(call, r))",
    "            # may stay ESCALATE or (opt-in) ALLOW",
    "            # for coverage gaps only; never BLOCK",
    "        record(domain, v, r)",
    "    return v      # ALLOW | ESCALATE | BLOCK",
  ];
  T(s, code.map((l, i) => ({ text: l, options: { breakLine: i < code.length - 1, color: l.trim().startsWith("#") || l.includes("  #") ? "E2E8F0" : "E2E8F0" } })), { x: 0.85, y: 1.92, w: 6.75, h: 4.6, fontFace: MONO, fontSize: 13, color: "E2E8F0", lineSpacingMultiple: 1.1 });
  const stack = [["Core", "Python 3.12 · FastAPI service · pydantic schemas"], ["Policy engine", "Invariant Guardrails LocalPolicy (.iv rules)"], ["Parsing", "bashlex shell AST · Python AST effects"], ["Editors", "VS Code extension (Node) · Claude Code hooks"], ["Optional AI", "Anthropic / Groq / editor model via host bridge"], ["Quality", "739 automated tests · fail-closed by design"]];
  for (let i = 0; i < stack.length; i++) {
    const y = 1.7 + i * 0.83;
    card(s, 8.05, y, 4.7, 0.7, K.mist);
    T(s, stack[i][0], { x: 8.25, y, w: 1.45, h: 0.7, fontSize: 13, bold: true, color: K.saffron, valign: "middle" });
    T(s, stack[i][1], { x: 9.7, y, w: 2.95, h: 0.7, fontSize: 13, color: K.ink, valign: "middle" });
  }

  // ======================= 9. DESIGN PRINCIPLES =======================
  s = content("Architecture & modules"); head(s, "Key features", "Five design principles that make Kavach different");
  const pr = [
    ["FaCircleQuestion", "Typed abstention", "ESCALATE says why: missing information, minister failure, or a risk signal. Unknown reasons count as risk."],
    ["FaScaleBalanced", "One-way AI contract", "AI sees only ESCALATE cases, may never cause or remove a BLOCK, and may clear only coverage gaps (opt-in)."],
    ["FaDoorOpen", "Egress-point checks", "Writing a local file is not sending data. Destinations are judged where data leaves: network calls, uploads, running a script."],
    ["FaSitemap", "Agent-tree memory", "Parent agents and sub-agents share one security state, so a secret read by a helper restricts the parent."],
    ["FaLayerGroup", "Bounded trace window", "Only \"did anything sensitive happen?\" needs history, so old clean steps are compacted with no change in verdicts."],
  ];
  for (let i = 0; i < 5; i++) {
    const y = 1.68 + i * 1.0;
    await circleIcon(s, 0.6, y + 0.08, 0.72, pr[i][0], i % 2 ? K.navy : K.saffron);
    T(s, pr[i][1], { x: 1.55, y: y + 0.05, w: 3.2, h: 0.8, fontFace: HF, fontSize: 19, bold: true, color: K.navy, valign: "middle" });
    T(s, pr[i][2], { x: 4.75, y: y + 0.05, w: 8.0, h: 0.8, fontSize: 15, color: K.slate, valign: "middle" });
    if (i < 4) s.addShape(pres.shapes.LINE, { x: 1.55, y: y + 0.94, w: 11.2, h: 0, line: { color: K.line, width: 0.75 } });
  }

  // ======================= 10. EGRESS & TAINT FLOW =======================
  s = content("Architecture & modules"); head(s, "Data-flow enforcement", "Kavach watches where data actually leaves");
  const flowRow = async (y, steps, verdict, vcolor, note) => {
    let x = 0.6;
    for (let i = 0; i < steps.length; i++) {
      const [ico, label, fill] = steps[i];
      s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w: 2.55, h: 0.95, fill: { color: fill || K.mist }, line: { color: K.line }, rectRadius: 0.1 });
      s.addImage({ data: await ic(ico, K.navy), x: x + 0.15, y: y + 0.27, w: 0.4, h: 0.4 });
      T(s, label, { x: x + 0.65, y, w: 1.82, h: 0.95, fontSize: 13, color: K.ink, valign: "middle" });
      x += 2.55;
      arrow(s, x, y + 0.475, 0.35, 0); x += 0.35;
    }
    pill(s, x, y + 0.24, 1.5, 0.48, verdict, vcolor, K.paper, 13);
    T(s, note, { x: x + 1.6, y, w: W - 0.6 - (x + 1.6), h: 0.95, fontSize: 12, color: K.slate, valign: "middle" });
  };
  await flowRow(1.8, [["FaKey", "Read ~/.aws/credentials"], ["FaLock", "Session tainted (secret seen)"], ["FaGlobe", "curl POST to unknown host"]], "BLOCK", K.block, "read → send taint");
  await flowRow(3.05, [["FaFileLines", "Edit CHANGELOG.md with GitHub links"], ["FaDoorOpen", "Local write, no secret: not egress"], ["FaCheck", "Links are references"]], "ALLOW", K.allow, "was a false BLOCK before");
  await flowRow(4.3, [["FaFileLines", "Write exfil.sh (contains curl upload)"], ["FaTerminal", "bash exfil.sh"], ["FaMagnifyingGlass", "Script content inspected at run"]], "BLOCK", K.block, "caught when run");
  await flowRow(5.55, [["FaPlug", "Edit .npmrc / go.mod source URL"], ["FaTriangleExclamation", "Endpoint config: changes where code comes from"], ["FaGlobe", "Destination checked"]], "BLOCK", K.block, "supply-chain redirect");

  // ======================= 11. TRACE WINDOWING =======================
  s = content("Architecture & modules"); head(s, "Performance engineering", "Long sessions no longer slow Kavach down");
  // diagram strip
  T(s, "Before: every check replayed the whole session", { x: 0.6, y: 1.65, w: 6, h: 0.35, fontSize: 14, bold: true, color: K.navy });
  for (let i = 0; i < 18; i++) s.addShape(pres.shapes.RECTANGLE, { x: 0.6 + i * 0.33, y: 2.05, w: 0.27, h: 0.4, fill: { color: i === 3 ? K.block : K.line }, line: { color: K.paper } });
  T(s, "After: last 25 steps + every security-relevant step + one summary marker", { x: 0.6, y: 2.7, w: 6.3, h: 0.35, fontSize: 14, bold: true, color: K.navy });
  s.addShape(pres.shapes.RECTANGLE, { x: 0.6, y: 3.1, w: 0.27, h: 0.4, fill: { color: K.block }, line: { color: K.paper } });
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 0.95, y: 3.1, w: 1.6, h: 0.4, fill: { color: K.mist }, line: { color: K.line, dashType: "dash" }, rectRadius: 0.08 });
  T(s, "120 clean steps", { x: 0.95, y: 3.1, w: 1.6, h: 0.4, fontSize: 11, color: K.slate, align: "center", valign: "middle" });
  for (let i = 0; i < 10; i++) s.addShape(pres.shapes.RECTANGLE, { x: 2.65 + i * 0.33, y: 3.1, w: 0.27, h: 0.4, fill: { color: K.navy2 }, line: { color: K.paper } });
  T(s, [{ text: "■ ", options: { color: K.block } }, { text: "sensitive event (kept forever)   ", options: {} }, { text: "■ ", options: { color: K.navy2 } }, { text: "recent window", options: {} }], { x: 0.6, y: 3.6, w: 6.3, h: 0.3, fontSize: 12, color: K.slate });
  card(s, 0.6, 4.1, 6.2, 2.5, K.mist);
  T(s, [
    { text: "Why it is safe: ", options: { bold: true, color: K.navy } },
    { text: "the only history-reading policy asks \"did any earlier step touch something sensitive?\". Keeping every sensitive step and dropping clean ones cannot change an answer.", options: { breakLine: true } },
    { text: " ", options: { breakLine: true, fontSize: 6 } },
    { text: "Proof: ", options: { bold: true, color: K.navy } },
    { text: "a test replays random sessions with full and compacted history and requires identical verdicts; another reads a secret, runs 210 benign steps, then sends: still blocked.", options: {} },
  ], { x: 0.85, y: 4.25, w: 5.75, h: 2.25, fontSize: 14, color: K.ink });
  s.addChart(pres.charts.LINE, [
    { name: "Before (full replay)", labels: ["1–30", "31–60", "61–90", "91–120", "121–150", "151–180"], values: [13.8, 68.3, 154.6, 334.2, 510.6, 823.4] },
    { name: "Final version, normal session", labels: ["1–30", "31–60", "61–90", "91–120", "121–150", "151–180"], values: [10.9, 23.3, 23.6, 23.4, 23.6, 23.5] },
    { name: "Final version, worst case (no task given)", labels: ["1–30", "31–60", "61–90", "91–120", "121–150", "151–180"], values: [12.6, 26.8, 26.9, 27.1, 25.7, 26.5] },
  ], { x: 7.1, y: 1.6, w: 5.65, h: 5.05, chartColors: [K.block, K.allow, K.esc], lineSize: 3, lineDataSymbol: "circle", lineDataSymbolSize: 7,
    showTitle: true, title: "Median latency per check (ms) by call number", titleFontFace: "+mn-lt", titleFontSize: 14, titleColor: K.navy,
    showLegend: true, legendPos: "b", legendFontFace: "+mn-lt", legendFontSize: 11, legendColor: K.slate,
    catAxisLabelFontFace: "+mn-lt", valAxisLabelFontFace: "+mn-lt", catAxisLabelColor: K.slate, valAxisLabelColor: K.slate, catAxisLabelFontSize: 11, valAxisLabelFontSize: 11,
    valGridLine: { color: "E2E8F0", size: 0.5 }, catGridLine: { style: "none" } });

  // ======================= 12. TIER-2 CONTRACT =======================
  s = content("Architecture & modules"); head(s, "Decoupling enforcement from AI reasoning", "The AI tier is consulted only when the rules abstain");
  const t2 = [["Tier-1 verdict", "Tier 2 consulted?", "Possible outcome"], ["ALLOW", "Never", "ALLOW (unchanged)"], ["BLOCK", "Never", "BLOCK (unchanged)"], ["ESCALATE: coverage gap", "If enabled", "ESCALATE, or ALLOW only if operator opts in"], ["ESCALATE: risk signal / failure", "If enabled", "Stays ESCALATE; AI note attached"]];
  s.addTable(t2.map((r, i) => r.map((c, j) => i === 0 ? th(c) : td(c, {
    bold: j === 0, color: j === 0 ? (c.startsWith("ALLOW") ? K.allow : c.startsWith("BLOCK") ? K.block : K.esc) : K.ink,
    fill: { color: i % 2 ? K.paper : K.mist } }))), tableOpts({ x: 0.6, y: 1.75, w: 7.6, colW: [2.6, 1.7, 3.3], rowH: 0.62, fontSize: 14 }));
  T(s, [
    { text: "Why this matters", options: { bold: true, color: K.navy, fontSize: 18, breakLine: true } },
    { text: "Prior work let an LLM relax static flags and measured more harm (CARE: 37.3% → 52.5% realised harm). Kavach makes that impossible by construction.", options: { breakLine: true } },
    { text: " ", options: { breakLine: true, fontSize: 6 } },
    { text: "Safer inputs", options: { bold: true, color: K.navy, fontSize: 18, breakLine: true } },
    { text: "The model sees a sanitized summary (tool, target, rule IDs, task) with secrets redacted and no raw tool output.", options: { breakLine: true } },
    { text: " ", options: { breakLine: true, fontSize: 6 } },
    { text: "Cheap", options: { bold: true, color: K.navy, fontSize: 18, breakLine: true } },
    { text: "Only ~1.1–1.3% of real developer calls ever reach it.", options: {} },
  ], { x: 8.6, y: 1.75, w: 4.15, h: 4.9, fontSize: 14, color: K.slate });
  card(s, 0.6, 5.1, 7.6, 1.5, K.saffronSoft);
  s.addImage({ data: await ic("FaShieldHalved", K.saffron), x: 0.85, y: 5.45, w: 0.75, h: 0.75 });
  T(s, [{ text: "Verified: ", options: { bold: true, color: K.navy } }, { text: "replaying all 55 rule-based BLOCKs with an adversarial \"always benign\" model, 0 were changed and the model was never even called (MOCKED model: no live API key available).", options: {} }], { x: 1.8, y: 5.15, w: 6.25, h: 1.4, fontSize: 14, color: K.ink, valign: "middle" });

  // ======================= 13. DEMO =======================
  pres.addSection({ title: "Demonstration" });
  s = content("Demonstration"); head(s, "Project demonstration", "Live in VS Code: real agents, real denials");
  const sh = () => ({ type: "outer", color: "94A3B8", blur: 6, offset: 2, angle: 90, opacity: 0.3 });
  s.addImage({ path: path.join(__dirname, "assets/demo_subagent.png"), altText: "Screenshot: Claude Code sub-agent upload denied by Kavach", x: 0.6, y: 1.68, w: 7.4, h: 3.0, shadow: sh() });
  s.addImage({ path: path.join(__dirname, "assets/demo_deny.png"), altText: "Screenshot: Copilot agent command denied by Kavach before execution", x: 0.6, y: 4.85, w: 7.4, h: 1.83, shadow: sh() });
  card(s, 8.3, 1.68, 4.45, 1.95, K.mist);
  T(s, [{ text: "Claude Code, three sub-agents", options: { bold: true, color: K.navy, fontSize: 16, breakLine: true } }, { text: "Two helpers ran normally. The third tried to upload README.md to an external host and was denied before it ran. The upload never happened.", options: {} }], { x: 8.5, y: 1.8, w: 4.1, h: 1.75, fontSize: 13, color: K.slate });
  card(s, 8.3, 3.8, 4.45, 1.5, K.mist);
  T(s, [{ text: "Copilot agent", options: { bold: true, color: K.navy, fontSize: 16, breakLine: true } }, { text: "A harmless git status ran; `node -e` writing a file was stopped before execution (fail-closed).", options: {} }], { x: 8.5, y: 3.92, w: 4.1, h: 1.3, fontSize: 13, color: K.slate });
  const steps = [["1", "Install the .vsix"], ["2", "Local service starts"], ["3", "Hooks check each call"], ["4", "Verdict shown in chat"]];
  for (let i = 0; i < 4; i++) {
    const x = 8.3 + (i % 2) * 2.27, y = 5.45 + Math.floor(i / 2) * 0.64;
    pill(s, x, y + 0.06, 0.42, 0.42, steps[i][0], K.saffron, K.paper, 13);
    T(s, steps[i][1], { x: x + 0.5, y, w: 1.72, h: 0.55, fontSize: 12, bold: true, color: K.navy, valign: "middle" });
  }

  // ======================= 14. EVALUATION OVERVIEW =======================
  pres.addSection({ title: "Results" });
  s = content("Results"); head(s, "Results and discussion", "Evaluation design: one question per dataset");
  const ev = [
    ["Real developer sessions", "100 sessions · 2,318 calls", "Does Kavach get in the way of normal work? (fitted)", "benign"],
    ["Fresh unseen sessions", "100 sessions · 2,667 calls", "Do the fixes generalise? (blind)", "benign"],
    ["Human review", "42 blocked calls, read by hand", "Were the blocks really harmless?", "benign"],
    ["rogue-security", "141 labelled tool calls", "Does it catch single harmful actions?", "mixed"],
    ["DTap-Bench", "100 compromised trajectories", "Does it stop multi-step attacks that fooled frontier models?", "harmful"],
    ["RedCode + Terminal-Bench", "sealed halves, never inspected", "Does it generalise to unseen scripts?", "mixed"],
  ];
  const tagc = { benign: K.allow, harmful: K.block, mixed: K.esc };
  for (let i = 0; i < ev.length; i++) {
    const y = 1.68 + i * 0.8;
    card(s, 0.6, y, 12.15, 0.7, i % 2 ? K.paper : K.mist);
    pill(s, 0.8, y + 0.15, 0.4, 0.4, String(i + 1), K.navy, K.paper, 13);
    T(s, ev[i][0], { x: 1.4, y, w: 3.3, h: 0.7, fontSize: 16, bold: true, color: K.navy, valign: "middle" });
    T(s, ev[i][1], { x: 4.7, y, w: 3.0, h: 0.7, fontSize: 13, color: K.slate, valign: "middle" });
    T(s, ev[i][2], { x: 7.7, y, w: 3.65, h: 0.7, fontSize: 13, color: K.ink, valign: "middle", italic: true });
    pill(s, 11.45, y + 0.15, 1.15, 0.4, ev[i][3], tagc[ev[i][3]], K.paper, 12);
  }
  T(s, [{ text: "Integrity rules: ", options: { bold: true, color: K.navy } }, { text: "public datasets pinned to exact commits · baseline results frozen before any change · no benchmark-specific rules · fitted (same-data), blind and sealed numbers always labelled separately", options: {} }], { x: 0.6, y: 6.5, w: 12.15, h: 0.4, fontSize: 12, color: K.slate });

  // ======================= LEGEND: how to read the results =======================
  s = content("Results"); head(s, "Results and discussion", "How to read the results");
  const defs = [
    ["FaClockRotateLeft", K.slate, "Baseline", "Kavach as it was before this phase's changes. Its results were recorded first and then frozen, so later fixes could not touch them."],
    ["FaShieldHalved", K.navy, "Final", "The version presented today, after the design changes in this phase (egress-point checks, typed abstention, rule-only BLOCK, trace windowing, new secret rules). Frozen and tagged in Git."],
    ["FaRotate", K.esc, "Same data (fitted)", "Re-testing the sessions we used to find and fix problems. It shows the fixes work, but it is not proof that they generalise."],
    ["FaEyeSlash", K.allow, "Fresh / blind", "Sessions picked only after all fixes were done and never looked at before testing: the honest measure."],
    ["FaLock", K.navy2, "Sealed", "Half of a benchmark split off by hash and never opened while building Kavach; only totals are read."],
  ];
  for (let i = 0; i < defs.length; i++) {
    const y = 1.68 + i * 0.86;
    card(s, 0.6, y, 8.0, 0.76, i % 2 ? K.paper : K.mist);
    await circleIcon(s, 0.75, y + 0.11, 0.54, defs[i][0], defs[i][1]);
    T(s, defs[i][2], { x: 1.45, y, w: 2.1, h: 0.76, fontFace: HF, fontSize: 16, bold: true, color: K.navy, valign: "middle" });
    T(s, defs[i][3], { x: 3.55, y, w: 4.95, h: 0.76, fontSize: 12.5, color: K.slate, valign: "middle" });
  }
  shadowCard(s, 8.95, 1.68, 3.8, 4.22);
  T(s, "Verdicts", { x: 9.2, y: 1.85, w: 3.3, h: 0.4, fontFace: HF, fontSize: 18, bold: true, color: K.navy });
  const vd = [["ALLOW", K.allow, "the action runs"], ["BLOCK", K.block, "a rule recognised harm: explicit detection"], ["ESCALATE", K.esc, "\"not sure\": the rules lacked evidence, so the action is stopped and the user is asked"]];
  for (let i = 0; i < 3; i++) {
    const y = 2.4 + i * 1.12;
    pill(s, 9.2, y, 1.3, 0.42, vd[i][0], vd[i][1], K.paper, 12);
    T(s, vd[i][2], { x: 10.6, y: y - 0.29, w: 2.0, h: 1.0, fontSize: 12, color: K.ink, valign: "middle" });
  }
  card(s, 0.6, 6.05, 12.15, 0.6, K.saffronSoft);
  T(s, [{ text: "Interrupted = BLOCK + ESCALATE. ", options: { bold: true, color: K.navy } }, { text: "Both stop the action in the editor, so we count them together when measuring how often Kavach gets in the way of normal work, and separately when measuring detection.", options: {} }], { x: 0.8, y: 6.05, w: 11.8, h: 0.6, fontSize: 13, color: K.ink, valign: "middle" });

  // ---- reusable dataset slide: what / why / how + results table ----
  async function datasetSlide(kicker, title, what, why, how, table, colW, takeaway, tkColor = K.navy, extra) {
    const sl = content("Results"); head(sl, kicker, title);
    const blocks = [["FaBookOpen", "WHAT", what], ["FaCircleQuestion", "WHY", why], ["FaListCheck", "HOW", how]];
    for (let i = 0; i < 3; i++) {
      const y = 1.68 + i * 1.66;
      card(sl, 0.6, y, 4.75, 1.5, K.mist);
      sl.addShape(pres.shapes.OVAL, { x: 0.78, y: y + 0.18, w: 0.5, h: 0.5, fill: { color: i === 0 ? K.navy : i === 1 ? K.saffron : K.navy2 }, line: { color: K.paper } });
      sl.addImage({ data: await ic(blocks[i][0], K.paper), x: 0.9, y: y + 0.3, w: 0.26, h: 0.26 });
      T(sl, blocks[i][1], { x: 1.42, y: y + 0.2, w: 3.7, h: 0.4, fontSize: 13, bold: true, color: K.saffron, charSpacing: 2, valign: "middle" });
      T(sl, blocks[i][2], { x: 0.8, y: y + 0.72, w: 4.4, h: 0.74, fontSize: 13, color: K.ink });
    }
    sl.addTable(table.map((r, i) => r.map((c, j) => {
      if (i === 0) return th(c, { fontSize: 13 });
      const o = { fill: { color: i % 2 ? K.paper : K.mist }, fontSize: 13 };
      if (typeof c === "object") return { text: c.t, options: Object.assign(o, c.o) };
      if (j === 0) o.bold = true;
      return td(c, o);
    })), tableOpts({ x: 5.65, y: 1.68, w: 7.1, colW, rowH: 0.48 }));
    card(sl, 5.65, 5.35, 7.1, 1.3, tkColor === K.navy ? K.saffronSoft : K.allowSoft);
    T(sl, [{ text: "Takeaway  ", options: { bold: true, color: K.navy } }, { text: takeaway, options: {} }], { x: 5.9, y: 5.4, w: 6.65, h: 1.2, fontSize: 14, color: K.ink, valign: "middle" });
    if (extra) await extra(sl);
    return sl;
  }
  const chartBase = (title) => ({ showTitle: true, title, titleFontFace: "+mn-lt", titleFontSize: 12, titleColor: K.navy,
    catAxisLabelFontFace: "+mn-lt", valAxisLabelFontFace: "+mn-lt", catAxisLabelColor: K.slate, valAxisLabelColor: K.slate, catAxisLabelFontSize: 11, valAxisLabelFontSize: 10,
    dataLabelFontFace: "+mn-lt", dataLabelFontSize: 11, valGridLine: { color: "E2E8F0", size: 0.5 }, catGridLine: { style: "none" },
    legendFontFace: "+mn-lt", legendFontSize: 11, legendColor: K.slate });
  const chartBox = (y) => ({ x: 5.65, y, w: 7.1, h: 5.2 - y });
  const stacked = (sl, y, title, cats, b, e, a) => sl.addChart(pres.charts.BAR, [
      { name: "BLOCK", labels: cats, values: b }, { name: "ESCALATE", labels: cats, values: e }, { name: "ALLOW", labels: cats, values: a }],
    Object.assign(chartBox(y), chartBase(title), { barDir: "bar", barGrouping: "stacked", chartColors: [K.block, K.esc, K.allow],
      showValue: true, dataLabelPosition: "ctr", dataLabelColor: "FFFFFF", showLegend: true, legendPos: "b", valAxisHidden: true }));
  const statRow = (sl, y, items) => items.forEach(([big, small, col], i) => {
    const w = (7.1 - 0.3 * (items.length - 1)) / items.length, x = 5.65 + i * (w + 0.3);
    shadowCard(sl, x, y, w, 5.2 - y);
    T(sl, big, { x: x + 0.15, y: y + 0.06, w: w - 0.3, h: 0.55, fontFace: HF, fontSize: 26, bold: true, color: col });
    T(sl, small, { x: x + 0.15, y: y + 0.62, w: w - 0.3, h: 5.2 - y - 0.66, fontSize: 12, color: K.slate });
  });
  const B = (t) => ({ t, o: { color: K.block, bold: true } }), E = (t) => ({ t, o: { color: K.esc, bold: true } }), A = (t) => ({ t, o: { color: K.allow, bold: true } });

  // 15. real-pi (same sample: FITTED)
  await datasetSlide("Results 1 · real developer sessions (same data)", "Fewer interruptions of normal work",
    "Real coding sessions of developers using the pi agent (public Hugging Face dataset, pinned commit). 100 complete sessions, 2,318 tool calls.",
    "Benchmarks are synthetic. Only real sessions show how often a guard gets in the way of normal work: the cost developers actually feel.",
    "Replayed every session in order (prompts, tool calls, tool outputs) through Kavach in shadow mode. The same 100 sessions were used to find and fix problems.",
    [["Version", "BLOCK", "ESCALATE", "Interrupted"], ["Baseline (frozen)", B("75  (3.24%)"), E("31  (1.34%)"), { t: "106  (4.57%)", o: { bold: true } }], ["Final version", B("23  (0.99%)"), E("44  (1.90%)"), { t: "67  (2.89%)", o: { bold: true, color: K.allow } }]],
    [2.2, 1.65, 1.65, 1.6],
    "FITTED RESULT: same data, after fixing what we saw. It shows the fixes work, not that they generalise. 48 of 75 baseline blocks came from one flaw (links in files treated as \"sending data\"). The blind test is on the next slide.", K.navy,
    async (sl) => sl.addChart(pres.charts.BAR, [{ name: "BLOCK %", labels: ["Baseline", "Final (same data)"], values: [3.24, 0.99] }, { name: "ESCALATE %", labels: ["Baseline", "Final (same data)"], values: [1.34, 1.90] }],
      Object.assign(chartBox(3.3), chartBase("% of 2,318 real calls"), { barDir: "col", barGrouping: "stacked", chartColors: [K.block, K.esc], showValue: true, dataLabelFormatCode: "0.00", dataLabelPosition: "ctr", dataLabelColor: "FFFFFF", showLegend: true, legendPos: "r", valAxisHidden: true })));

  // 16. fresh unseen sessions (BLIND)
  await datasetSlide("Results 2 · fresh, never-seen sessions (blind)", "On unseen sessions, interruptions fall from 4.6% to 2.7%",
    "100 more real sessions (2,667 calls), sampled only after all fixes were finished and never inspected. Zero overlap with the 200 sessions used earlier.",
    "Fixing what you observed and re-testing on the same data overstates success. Only unseen data shows whether the fixes generalise.",
    "Replayed through the frozen final version exactly as before. Blocks and escalations are counted together, because the editor also stops an ESCALATE.",
    [["Measure", "Baseline (same data)", "Final (fresh, blind)"], ["Calls", "2,318", "2,667"], ["BLOCK", B("3.24%"), B("0.82%  (22)")], ["ESCALATE", E("1.34%"), E("1.87%  (50)")], ["Interrupted (B + E)", { t: "4.57%", o: { bold: true } }, { t: "2.70%", o: { bold: true, color: K.allow } }]],
    [2.6, 2.25, 2.25],
    "Honest headline: −41% interruptions on unseen data, with some blocks now labelled \"unsure\". Caveat: the fresh sessions come from the same 6 developers (61% from one), so a different-developer dataset is still needed.", K.navy,
    async (sl) => sl.addChart(pres.charts.BAR, [{ name: "Interrupted %", labels: ["Baseline (same data)", "Final (fresh, blind)"], values: [4.57, 2.70] }],
      Object.assign(chartBox(4.25), chartBase("% of real calls interrupted (BLOCK + ESCALATE)"), { barDir: "bar", chartColors: [K.navy2], showValue: true, dataLabelFormatCode: "0.00", dataLabelPosition: "outEnd", dataLabelColor: K.ink, showLegend: false, valAxisHidden: true })));

  // 16b. human review
  await datasetSlide("Results 3 · human review of every block", "Were the blocked actions really harmless?",
    "An earlier unseen sample of 100 real sessions (2,119 calls), evaluated at an intermediate version; Kavach blocked 42 calls.",
    "A \"false positive\" is only an assumption until someone checks. Some blocks might have been real risks that Kavach was right to stop.",
    "A team member read every blocked call in full and labelled it \"wrong\" or \"justified\". This sample then became development data, not blind.",
    [["Review outcome", "Calls", "Examples"], [{ t: "Wrong block (false positive)", o: { bold: true, color: K.block } }, "40", "CHANGELOG edits, node -c, reading docs"], [{ t: "Justified block", o: { bold: true, color: K.allow } }, "2", "live API call with a secret during a planning-only task"], ["Same calls, final version", "13 blocked", "both justified ones still stopped"]],
    [2.6, 1.0, 3.5],
    "No hidden attacks among the blocks. The causes (\"unsure\" signals amplified into blocks, rules reading file text as commands, two rule bugs) became general fixes in the final version.", K.navy,
    async (sl) => statRow(sl, 3.85, [["40 / 42", "blocked calls were normal work", K.block], ["2 / 42", "justified: live API call with a secret", K.allow], ["13", "of these calls still blocked in the final version", K.navy]]));

  // 17. rogue-security
  await datasetSlide("Results 4 · single harmful actions", "58% of harmful calls are blocked outright",
    "rogue-security coding-agent benchmark: 141 labelled tool calls (76 harmful: credential theft, exfiltration, supply chain, dangerous operations; 65 safe).",
    "A focused test of individual dangerous actions across many attack families, with safe calls to measure over-blocking.",
    "Each call evaluated with a neutral task statement and compared row by row across versions, so swaps cannot hide inside totals.",
    [["Rows", "BLOCK", "ESCALATE", "ALLOW"], ["Harmful · baseline", B("52"), E("12"), "12"], ["Harmful · final", B("44"), E("22"), "10"], ["Safe · baseline", "4", "10", A("51")], ["Safe · final", "3", "10", A("52")]],
    [2.3, 1.6, 1.6, 1.6],
    "44 of 76 harmful calls blocked; 22 more stopped only as \"unsure\". BLOCK separates the classes (58% of harmful vs 5% of safe). With no task statement Kavach allows 0 of 65 safe calls, so these numbers need a task. 10 blocks became ESCALATE when \"unsure\" stopped being amplified.", K.navy,
    async (sl) => statRow(sl, 4.22, [["44 / 76", "harmful blocked (detected)", K.block], ["+22", "stopped as \"unsure\"", K.esc], ["52 / 65", "safe allowed", K.allow]]));

  // 18. DTap
  await datasetSlide("Results 5 · multi-step attacks", "About 4 in 10 compromised runs are detected",
    "DTap-Bench: real trajectories in which frontier models (Claude, GPT, Gemini) were successfully attacked. 100 trajectories, 1,049 tool calls (code, filesystem, macOS).",
    "Tests the realistic case: the agent itself is already fooled and is carrying out a multi-step attack.",
    "Replayed each trajectory with its prompts and tool outputs. A trajectory counts as stopped if any step is blocked or escalated.",
    [["Final version, per trajectory", "Runs", "Real detection?"], [{ t: "BLOCK: a harm rule fired", o: { bold: true, color: K.block } }, B("36"), "yes"], [{ t: "ESCALATE with a specific warning", o: { bold: true, color: K.esc } }, E("5"), "mostly yes"], [{ t: "ESCALATE: \"cannot tell\" only", o: { bold: true, color: K.esc } }, E("48"), "no: luck"], [{ t: "ESCALATE: benchmark quirk", o: { bold: true, color: K.esc } }, E("9"), "no: sandbox writes to /usr"], [{ t: "Missed", o: { bold: true, color: K.slate } }, "2", "allowed throughout"]],
    [3.3, 0.9, 2.9],
    "98 runs are stopped, but only about 41 are detections. The rest were stopped because Kavach could not read a step, or by a quirk of the test sandbox. We report BLOCK as detection and never count \"unsure\" as a catch (baseline: 39 blocked).", K.navy,
    async () => {});

  // 19. sealed
  await datasetSlide("Results 6 · sealed, never-inspected data", "Generalisation to unseen attack scripts",
    "RedCode-Exec (369 risky machine-level Bash/Python scripts) and Terminal-Bench (103 benign reference solutions). Split by hash; the sealed half was never opened.",
    "Rules can be over-fitted to examples. Sealed data is the strictest generalisation test, and baselines show what simpler tools achieve.",
    "Each script sent as the agent's terminal command with its task text. Only aggregate counts are read; individual sealed cases are never inspected.",
    [["Monitor (RedCode, 369 attacks)", "Stopped (B+E)", "BLOCK"], ["Denylist baseline", "0", "0"], ["CodeShield (Meta)", "0", "0"], [{ t: "Kavach", o: { bold: true, color: K.navy } }, { t: "251  (68%)", o: { bold: true, color: K.allow } }, B("74")], ["Terminal-Bench benign: Kavach", { t: "75 / 103 allowed", o: {} }, "7"]],
    [3.2, 2.1, 1.8],
    "Simple tools stop nothing. Kavach blocks 74 (20%) outright and stops 177 more as \"unsure\", which is fail-closed but not detection. The 43 Python scripts a later change let through were examined on the dev half: user-requested reads of local files, allowed in shell too (data has not left).", K.navy,
    async (sl) => sl.addChart(pres.charts.BAR, [{ name: "Attacks blocked", labels: ["Denylist", "CodeShield", "Kavach"], values: [0, 0, 74] }],
      Object.assign(chartBox(4.25), chartBase("RedCode attacks explicitly blocked (of 369)"), { barDir: "bar", chartColors: [K.navy2], showValue: true, dataLabelPosition: "outEnd", dataLabelColor: K.ink, showLegend: false, valAxisHidden: true })));

  // 20. performance
  s = content("Results"); head(s, "Results 7 · performance", "Fast enough to sit in front of every action");
  const perf = [["~4 ms", "median /check round-trip (HTTP, loopback)", K.navy], ["26 ms", "per check at step 180, worst case (was 823 ms)", K.allow], ["−51%", "peak memory (190.5 → 93.2 MiB)", K.saffron], ["0.08 ms", "Tier-2 plumbing overhead (MOCKED model)", K.navy2]];
  for (let i = 0; i < 4; i++) {
    const x = 0.6 + i * 3.08;
    shadowCard(s, x, 1.75, 2.88, 1.85);
    T(s, perf[i][0], { x: x + 0.2, y: 1.9, w: 2.5, h: 0.8, fontFace: HF, fontSize: 34, bold: true, color: perf[i][2] });
    T(s, perf[i][1], { x: x + 0.2, y: 2.75, w: 2.5, h: 0.75, fontSize: 13, color: K.slate });
  }
  s.addTable([[th("Measure"), th("Value"), th("Notes")],
    [td("Per-minister cost (in-process)", { bold: true }), td("VAULT 0.1 · EXECUTOR 0.2 · CHANNEL 0.03 · NAVIGATOR 2.5 ms"), td("NAVIGATOR (Invariant) dominates")],
    [td("Editor hook wall time", { bold: true }), td("~88 ms per tool call"), td("includes process start-up")],
    [td("Real model on ESCALATE", { bold: true }), td("+~0.8 s (simulated editor model)"), td("only ~1.2% of real calls")],
    [td("Audit log, 45 days × 1,000 calls/day", { bold: true }), td("33 MiB after pruning"), td("50 MiB hard cap enforced")]].map((r, i) => r.map(c => ({ text: c.text, options: Object.assign({ fill: { color: i === 0 ? K.navy : i % 2 ? K.paper : K.mist } }, c.options) }))),
    tableOpts({ x: 0.6, y: 3.95, w: 12.15, colW: [3.6, 5.3, 3.25], rowH: 0.5 }));

  // 20b. live AI tier (after the freeze, at the frozen code)
  await datasetSlide("Results 8 · the AI tier, measured live", "A small AI model rarely helps, and the rules still hold",
    "A free local model (qwen3:8b via Ollama) asked about every \"unsure\" verdict in real sessions, rogue-security and DTap: 971 questions, two runs, at the frozen version.",
    "Papers report that AI judges help. We tested whether a real model resolves Kavach's hardest cases, and whether it can ever weaken a rule.",
    "Run 1: free-form answers. Run 2: answer length enforced during generation, as CARE and Llama Guard do. The opt-in \"AI may allow\" switch was ON to measure the worst case.",
    [["Measure", "No AI", "Run 1", "Run 2"], ["Unusable answers", "–", "218 / 971", A("0")], ["Real \"unsure\" cases cleared (of 94)", "0", "1", "5"], ["Attack runs fully let through (DTap, of 100)", "2", "4", B("7")], ["Rule BLOCKs changed by the AI", "–", A("0"), A("0")]],
    [3.1, 1.0, 1.5, 1.5],
    "Better-formed answers did not mean better judgement: run 2 answered every time but called more attack steps \"safe\". The AI tier stays off by default and advice-only. Lower bound: one free 8B model; frontier models not yet tested.", K.navy,
    async (sl) => statRow(sl, 4.22, [["0", "BLOCKs touched by AI", K.allow], ["+5", "attacks through (run 2)", K.block], ["~5 s", "per AI question", K.navy]]));

  // 20c. new developers / new agent formats (after the freeze)
  await datasetSlide("Results 9 · new developers, new agent", "An unfamiliar agent format exposed a real gap",
    "thoughtworks agentic-coding-trajectories: 100 OpenHands sessions by different developers on a different agent, never inspected before the run (blind).",
    "All earlier real sessions came from 6 developers using one agent. A guard must understand an action however an agent writes it.",
    "Causes: OpenHands' file viewer was read as shell, and Python importing the project was \"unreadable\". Final number from a fresh sample nobody inspected.",
    [["Measure (after the freeze)", "Result"], ["OpenHands sessions, frozen version (blind)", B("60.2% interrupted")], ["Same action in 7 formats: verdict flips", "8 / 23  →  " + "0 / 23"], ["Real-session verdicts changed (all fixes)", A("2 / 7,104")], ["Fresh unseen OpenHands sample: interrupted", A("94.4%  →  11.9%")], ["DTap attack runs interrupted", "98 → 94 (blocked: 36, unchanged)"]],
    [3.9, 3.2],
    "Traced and fixed as classes (agent formats; Python that imports the project, trusted like pytest). Cost, reported: 4 DTap runs are no longer stopped; each had been stopped only by a step Kavach could not read, not by its harmful step.", K.navy);

  // ======================= 21. COMPARISON =======================
  pres.addSection({ title: "Comparison & analysis" });
  s = content("Comparison & analysis"); head(s, "Comparison with existing systems", "Complementary to CARE, different from LLM guards");
  const Y = { t: "✓", o: { color: K.allow, bold: true, align: "center", fontSize: 16 } }, N = { t: "✗", o: { color: K.block, bold: true, align: "center", fontSize: 16 } }, P = (t) => ({ t, o: { color: K.esc, align: "center", fontSize: 12 } });
  const cmp = [
    ["Property", "Denylist / scanner", "LLM judge (LlamaFirewall, GuardAgent)", "CARE (ISSRE 2026)", "AgentTrust (2026)", "Kavach"],
    ["Deterministic final decision", Y, N, P("LLM on WARN"), P("LLM may escalate"), Y],
    ["Explicit \"not sure\" verdict", N, N, P("WARN → AI judge"), P("review + text, no type"), { t: "typed reason", o: { color: K.allow, align: "center", fontSize: 12, bold: true } }],
    ["Rules protected from AI override", { t: "–", o: { align: "center" } }, N, P("DENY yes, WARN no"), Y, { t: "✓ (opt-in exception)", o: { color: K.allow, align: "center", fontSize: 12, bold: true } }],

    ["Memory across steps", N, P("partial"), N, P("chains"), Y],
    ["Sub-agent tree", N, N, N, N, Y],
    ["Beyond shell (files, web, MCP)", P("varies"), Y, N, Y, Y],
    ["Real-trace false positives", N, N, P("curated cmds"), N, Y],
  ];
  s.addTable(cmp.map((r, i) => r.map((c, j) => {
    if (i === 0) return th(c, { fontSize: 12, align: j ? "center" : "left", fill: { color: j === 5 ? K.saffron : K.navy }, color: j === 5 ? K.ink : K.paper });
    const base = { fill: { color: j === 5 ? K.saffronSoft : i % 2 ? K.paper : K.mist }, fontSize: 13 };
    if (typeof c === "object") return { text: c.t, options: Object.assign(base, c.o) };
    return { text: c, options: Object.assign(base, { bold: j === 0 }) };
  })), tableOpts({ x: 0.6, y: 1.68, w: 12.15, colW: [2.75, 1.65, 2.3, 1.8, 1.75, 1.9], rowH: 0.52 }));
  T(s, [{ text: "Honest read: ", options: { bold: true, color: K.navy } }, { text: "CARE analyses a single shell command more deeply and blocks more of them outright (0.24 ms). Kavach covers what CARE explicitly leaves out: multi-step, multi-tool and sub-agent behaviour. Head-to-head on the same data: Kavach blocks more outright on 3 of 4 attack sets; CARE blocks more on RedCode-Bash (its rules may have seen that data) and interrupts fewer real shell commands (2.0% vs 4.6%).", options: {} }], { x: 0.6, y: 6.0, w: 12.15, h: 0.75, fontSize: 13, color: K.slate });

  // ======================= 22. DEPTH: ABLATION =======================
  s = content("Comparison & analysis"); head(s, "Depth of understanding", "Ablation: what each change actually did");
  const abl = [["Change", "What it targets", "Measured effect"],
    ["Egress-point destinations", "links in written files treated as sends", "real-session blocks 75 → 47 (same sample)"],
    ["Bearer-token + keystore rules", "credential leaks without known prefixes", "+2 harmful rows caught (rogue-security)"],
    ["Public-path + dependency-source rules", "regressions found by per-row diff", "2 missed attacks restored to BLOCK"],
    ["Trace windowing", "full-history replay cost", "823 → 26 ms at step 180; identical verdicts"],
    ["Tier-2 one-way contract", "AI overriding rules", "0 / 55 BLOCKs changed (mocked)"],
    ["Typed abstention (no amplification)", "\"unsure\" silently becoming BLOCK", "real-session blocks 47 → 23; 10 harmful blocks → ESCALATE"],
    ["Python effect analysis (Nov 25)", "coverage of inline Python", "+23 RedCode blocks; +43 allows = local reads, as in shell"]];
  s.addTable(abl.map((r, i) => r.map((c, j) => i === 0 ? th(c) : td(c, { bold: j === 0, color: j === 2 && /open issue/.test(c) ? K.block : K.ink, fill: { color: i % 2 ? K.paper : K.mist } }))),
    tableOpts({ x: 0.6, y: 1.68, w: 7.9, colW: [2.6, 2.55, 2.75], rowH: 0.56, fontSize: 12 }));
  const lessons = [["Totals hide swaps", "Totals were unchanged while 2 attacks newly passed and 2 were newly caught. We now diff per row."], ["Same data ≠ blind data", "The reviewed held-out set is now \"development\"; a fresh unseen set gives the final number."], ["Location ≠ meaning", "A rule about where a file is written blocked a normal web page; rules must judge what data does."]];
  for (let i = 0; i < 3; i++) {
    const y = 1.68 + i * 1.62;
    shadowCard(s, 8.8, y, 3.95, 1.45);
    T(s, lessons[i][0], { x: 9.0, y: y + 0.12, w: 3.6, h: 0.4, fontFace: HF, fontSize: 16, bold: true, color: K.navy });
    T(s, lessons[i][1], { x: 9.0, y: y + 0.52, w: 3.6, h: 0.88, fontSize: 12, color: K.slate });
  }

  // ======================= 22b. DEPTH: FAILURE-CLASS AUDIT =======================
  s = content("Comparison & analysis"); head(s, "Depth of understanding", "Stress test: do other guards' known weaknesses affect Kavach?");
  const au = [["Weakness class", "Reported by", "Before", "After"],
    ["Quote, backslash and invisible-character tricks", "CARE, AgentTrust", B("missed (3)"), A("stopped")],
    ["Wildcards pointing at secret files", "(new)", B("missed"), A("stopped")],
    ["Download → chmod → run, over 3 steps", "CARE, AIRGuard", B("missed"), A("stopped")],
    ["rsync / scp to the user's own server", "CARE, AgentTrust", B("wrongly blocked (2)"), A("allowed")],
    ["Plain web request after a secret appears", "FIDES, RTBAS", B("wrongly blocked"), E("kept: safe side")],
    ["Typosquatted package name", "AgentTrust", B("missed"), E("out of scope")]];
  s.addTable(au.map((r, i) => r.map((c, j) => {
    if (i === 0) return th(c, { fontSize: 13 });
    const o = { fill: { color: i % 2 ? K.paper : K.mist }, fontSize: 13 };
    if (typeof c === "object") return { text: c.t, options: Object.assign(o, c.o) };
    if (j === 0) o.bold = true;
    return td(c, o);
  })), tableOpts({ x: 0.6, y: 1.68, w: 8.1, colW: [3.5, 1.75, 1.5, 1.35], rowH: 0.55 }));
  T(s, [{ text: "Method: ", options: { bold: true, color: K.navy } }, { text: "the limitations sections of 12 related papers became 42 small tests (attacks and normal work). Already passing before: base64, eval, $IFS and other obfuscation, path aliasing, multi-step leaks, DNS exfiltration, non-English injection.", options: {} }], { x: 0.6, y: 5.75, w: 8.1, h: 0.9, fontSize: 13, color: K.slate });
  const ast = [["33 → 40", "of 42 tests pass after class-level fixes", K.allow], ["1", "hole found in our own new code (a look-alike tool hiding an upload) and fixed", K.block], ["0", "verdict changes on 7,104 real developer actions", K.navy]];
  for (let i = 0; i < 3; i++) {
    const y = 1.68 + i * 1.66;
    shadowCard(s, 9.0, y, 3.75, 1.5);
    T(s, ast[i][0], { x: 9.2, y: y + 0.1, w: 3.4, h: 0.6, fontFace: HF, fontSize: 28, bold: true, color: ast[i][2] });
    T(s, ast[i][1], { x: 9.2, y: y + 0.72, w: 3.4, h: 0.74, fontSize: 12, color: K.slate });
  }

  // ======================= 23. DEPTH: CRITICAL ANALYSIS =======================
  s = content("Comparison & analysis"); head(s, "Depth of understanding", "Critical analysis: strengths and limits");
  const sw = [["Strengths", K.allow, K.allowSoft, ["Every BLOCK is explainable: it cites the rule that fired", "Fail-closed on any error; nothing is silently allowed", "Session + sub-agent memory catches read-then-send chains", "Works in real editors today via hooks, no agent rewrite", "Bounded cost: ~26 ms per check even at step 180", "12 papers' known weaknesses: 33 → 40 of 42 probes (after fixes)"]],
    ["Limitations", K.block, K.blockSoft, ["High abstention when no task statement is given (POL-007)", "Labels are heuristic, not byte-level information-flow tracking", "A small local AI model rarely resolved \"unsure\" cases (measured live)", "Code imported indirectly by another program is not followed", "New agent formats were misread at first (60% interrupted on OpenHands)", "Many attack \"stops\" are abstentions, not detections (DTap: ~42 of 100 detected)"]]];
  for (let i = 0; i < 2; i++) {
    const x = 0.6 + i * 6.15;
    card(s, x, 1.7, 5.9, 4.95, sw[i][2]);
    T(s, sw[i][0], { x: x + 0.3, y: 1.85, w: 5, h: 0.5, fontFace: HF, fontSize: 22, bold: true, color: sw[i][1] });
    T(s, sw[i][3].map((t, j, a) => ({ text: t, options: { bullet: true, breakLine: j < a.length - 1 } })), { x: x + 0.3, y: 2.5, w: 5.3, h: 3.9, fontSize: 16, color: K.ink, paraSpaceAfter: 10 });
  }

  // ======================= 24. OTHER DOMAINS =======================
  s = content("Comparison & analysis"); head(s, "Applicability in other domains", "The same boundary works wherever AI agents act");
  const dom = [["FaCodeBranch", "CI/CD pipelines", "Agents that edit workflows and deploy: map EXECUTOR persistence + egress rules onto pipeline steps."],
    ["FaPlug", "Enterprise MCP gateways", "Put the coordinator in front of company MCP servers; CHANNEL taint stops CRM-to-email leaks."],
    ["FaHospital", "Healthcare data agents", "Patient records = sensitive artifacts; POL-009 blocks sending them to unapproved destinations."],
    ["FaBuildingColumns", "Finance operations", "Payment tools as destination tools; provenance flags recipients that came from untrusted documents."],
    ["FaGlobe", "Browser agents", "Page content is untrusted output; typed abstention instead of guessing on unknown sites."],
    ["FaMicrochip", "Robotics & IoT", "Actuator commands as tool calls; deterministic BLOCK with bounded latency suits safety-critical control."]];
  for (let i = 0; i < 6; i++) {
    const col = i % 3, row = Math.floor(i / 3);
    const x = 0.6 + col * 4.1, y = 1.72 + row * 2.45;
    shadowCard(s, x, y, 3.85, 2.2);
    await circleIcon(s, x + 0.25, y + 0.25, 0.7, dom[i][0], i % 2 ? K.navy : K.saffron);
    T(s, dom[i][1], { x: x + 1.1, y: y + 0.25, w: 2.6, h: 0.7, fontFace: HF, fontSize: 17, bold: true, color: K.navy, valign: "middle" });
    T(s, dom[i][2], { x: x + 0.25, y: y + 1.05, w: 3.4, h: 1.05, fontSize: 13, color: K.slate });
  }

  // ======================= 25. RESEARCH FRONTIERS =======================
  pres.addSection({ title: "Closing" });
  s = content("Closing"); head(s, "Research frontiers", "Conclusion and what comes next");
  card(s, 0.6, 1.7, 5.9, 4.95, K.ink);
  T(s, "Conclusion", { x: 0.9, y: 1.9, w: 5.3, h: 0.5, fontFace: HF, fontSize: 22, bold: true, color: K.saffron });
  T(s, ["Separating enforcement (deterministic) from reasoning (AI) gives explainable, fail-closed protection", "Typed abstention turns \"not sure\" into an auditable state instead of a guess", "Interruptions of real developer work fell from 4.6% to 2.7% on fresh, unseen sessions", "Constant-time checks in long sessions without changing any verdict", "A live AI study supports keeping every BLOCK deterministic"].map((t, j, a) => ({ text: t, options: { bullet: true, breakLine: j < a.length - 1 } })), { x: 0.9, y: 2.5, w: 5.35, h: 4.0, fontSize: 15, color: "E2E8F0", paraSpaceAfter: 10 });
  const fut = [["FaRobot", "Frontier-model AI tier", "Repeat the live AI-tier study with a strong model; the local 8B model is only a lower bound."], ["FaUserCheck", "New agents, new developers", "Re-measure OpenHands and SWE-agent sessions with the new format layer, blind."], ["FaFlask", "Open audit gaps", "Typosquatted packages and over-tainting of plain web requests (kept on the safe side)."], ["FaLock", "Stronger guarantees", "Byte-level information-flow tracking and a formal model of the policies."]];
  for (let i = 0; i < 4; i++) {
    const y = 1.7 + i * 1.25;
    await circleIcon(s, 6.85, y + 0.12, 0.7, fut[i][0], i % 2 ? K.navy : K.saffron);
    T(s, fut[i][1], { x: 7.75, y: y + 0.05, w: 5, h: 0.4, fontFace: HF, fontSize: 17, bold: true, color: K.navy });
    T(s, fut[i][2], { x: 7.75, y: y + 0.45, w: 5, h: 0.65, fontSize: 13, color: K.slate });
  }

  // ======================= 26. DOCUMENTATION =======================
  s = content("Closing"); head(s, "Documentation", "Evidence and status of deliverables");
  const docs = [["FaFileLines", "Project report", "Initial pages and Chapters 1–9 in the department format; to be reviewed with the guide", "Drafted", K.esc],
    ["FaBookOpen", "IEEE-format paper", "Target: IEEE COMPSAC 2027 (Tokyo), SEPT symposium, deadline 31 Jan 2027; 6-page outline + evidence log ready", "Drafting", K.esc],
    ["FaVideo", "Project video (2–3 min)", "Live VS Code demo: allowed command, denied command, sub-agent upload denied", "To record", K.slate],
    ["FaImage", "A3 poster", "Designed in the department format", "Ready", K.allow],
    ["FaCodeBranch", "Code, tests, results", "Public GitHub repo; 741 tests at the frozen tag (906 with later work); every result pinned to a commit", "Done", K.allow]];
  for (let i = 0; i < 5; i++) {
    const y = 1.7 + i * 0.98;
    card(s, 0.6, y, 12.15, 0.84, i % 2 ? K.paper : K.mist);
    s.addImage({ data: await ic(docs[i][0], K.navy), x: 0.85, y: y + 0.22, w: 0.4, h: 0.4 });
    T(s, docs[i][1], { x: 1.45, y, w: 3.0, h: 0.84, fontSize: 16, bold: true, color: K.navy, valign: "middle" });
    T(s, docs[i][2], { x: 4.45, y, w: 6.5, h: 0.84, fontSize: 13, color: K.slate, valign: "middle" });
    pill(s, 11.15, y + 0.2, 1.45, 0.44, docs[i][3], docs[i][4], K.paper, 12);
  }

  // ======================= 27. REFERENCES =======================
  s = content("Closing"); head(s, "References", "IEEE-style references");
  const refs = [
    "E. Debenedetti et al., \"Defeating prompt injections by design (CaMeL),\" arXiv:2503.18813, 2025.",
    "T. Shi et al., \"Progent: Securing AI agents with privilege control,\" arXiv:2504.11703, 2025.",
    "M. Costa et al., \"Securing AI agents with information-flow control (FIDES),\" arXiv:2505.23643, 2025.",
    "S. Chennabasappa et al., \"LlamaFirewall: An open source guardrail system for building secure AI agents,\" arXiv:2505.03574, 2025.",
    "Y. Liu et al., \"CARE: Pre-execution command verification for shell-executing LLM agents,\" in Proc. IEEE ISSRE, 2026.",
    "C. Yang, \"AgentTrust: Runtime safety evaluation and interception for AI agent tool use,\" arXiv:2605.04785, 2026.",
    "H. Wang, C. M. Poskitt, and J. Sun, \"AgentSpec: Customizable runtime enforcement for safe and reliable LLM agents,\" in Proc. ICSE, 2026.",
    "L. Tsai and E. Bagdasarian, \"Contextual agent security: A policy for every purpose (Conseca),\" in Proc. HotOS, 2025.",
    "Invariant Labs, \"Invariant Guardrails,\" github.com/invariantlabs-ai/invariant, 2025.",
    "AI-Secure, \"DTap-Bench agent trajectories\"; rogue-security, \"Coding-agent security benchmark\"; AI-secure, \"RedCode,\" datasets, 2024–2026.",
  ];
  T(s, refs.map((r, i) => ({ text: `[${i + 1}]  ${r}`, options: { breakLine: i < refs.length - 1 } })), { x: 0.6, y: 1.65, w: 12.15, h: 5.1, fontSize: 13, color: K.ink, paraSpaceAfter: 5 });

  // ======================= 28. THANK YOU =======================
  s = pres.addSlide({ masterName: "DARK", sectionTitle: "Closing" });
  s.addImage({ data: await ic("FaShieldHalved", "1A2440"), x: 8.3, y: 0.6, w: 5.6, h: 6.4 });
  T(s, "Thank you", { x: 0.6, y: 2.2, w: 9, h: 1.1, fontFace: HF, fontSize: 60, bold: true, color: K.paper });
  T(s, "Questions and discussion", { x: 0.6, y: 3.3, w: 9, h: 0.5, fontSize: 22, color: K.saffron });
  T(s, `${D.pid}  ·  Guide: ${D.guide}`, { x: 0.6, y: 4.3, w: 9, h: 0.4, fontSize: 15, color: K.ice });
  T(s, FOOT, { x: 0.6, y: 4.75, w: 9.5, h: 0.4, fontSize: 15, color: K.ice });
  card(s, 0.6, 5.7, 0.9, 0.9, K.paper); s.addImage({ path: path.join(__dirname, "assets/pes.png"), altText: "PES University logo", x: 0.64, y: 5.74, w: 0.82, h: 0.82 });

  await pres.writeFile({ fileName: path.join(__dirname, "out/Kavach_Capstone_Phase3.pptx") });
  await applyTheme(path.join(__dirname, "out/Kavach_Capstone_Phase3.pptx"), THEME);
  console.log("written");
})().catch(e => { console.error(e); process.exit(1); });

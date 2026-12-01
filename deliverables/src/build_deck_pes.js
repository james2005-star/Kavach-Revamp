// Kavach — PES University ESA deck (UE23CS441A, Capstone Project Phase 3), research-project version.
// Visual base: build_deck.js (PES navy + saffron, Cambria/Calibri, CONTENT and DARK layouts).
// Numbers: only the verified figures supplied for this deck, each shown with its scope label.
// Run:  PPTX_SKILL_DIR=<pptx skill folder> node build_deck_pes.js
const pptxgen = require("pptxgenjs");
const React = require("react");
const ReactDOMServer = require("react-dom/server");
const sharp = require("sharp");
const fa = require("react-icons/fa6");
const path = require("path");
const SKILL = process.env.PPTX_SKILL_DIR || "/mnt/skills/public/pptx";
const { applyTheme } = require(path.join(SKILL, "scripts/apply_theme.js"));

// ---------- palette (same as build_deck.js) ----------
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

const D = {
  title: "Kavach: A Rules-First Security System for Multi-Agent AI Coding Systems",
  team: [["Ishani Chakraborty", "PES1UG23CS254"], ["Parv Parmar", "PES1UG23CS418"], ["Janya Mahesh", "PES1UG23CS259"], ["Pranitha Goduguluri", "PES1UG23CS441"]],
  guide: "Prof. Rajesh Banginwar", dept: "Department of Computer Science and Engineering, PES University",
  pid: "PW26_RB_03",
};
const FOOT = "Ishani Chakraborty · Parv Parmar · Janya Mahesh · Pranitha Goduguluri";
const LOGO = path.join(__dirname, "assets/pes.png");
const FIG = path.join(__dirname, "../../docs/figures/kavach-architecture-detailed.svg.png");
const OUT = path.join(__dirname, "../Kavach_PES_Deck.pptx");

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

  // ---------- layouts (identical frame to build_deck.js) ----------
  pres.defineSlideMaster({
    title: "CONTENT", background: { color: K.paper },
    objects: [
      { image: { path: LOGO, altText: "PES University logo", x: 12.42, y: 6.86, w: 0.5, h: 0.5 } },
      { text: { text: FOOT, options: { x: 0.6, y: 6.98, w: 8, h: 0.3, fontFace: BF, fontSize: 10, color: K.muted, margin: 0 } } },
      { text: { text: "KAVACH  ·  " + D.pid, options: { x: 8.4, y: 6.98, w: 3.5, h: 0.3, fontFace: BF, fontSize: 10, color: K.muted, align: "right", margin: 0, bold: true } } },
      { placeholder: { options: { name: "kicker", type: "body", x: 0.6, y: 0.34, w: 10, h: 0.32, fontFace: BF, fontSize: 12, bold: true, color: K.saffron, charSpacing: 3, margin: 0 }, text: "" } },
      { placeholder: { options: { name: "title", type: "title", x: 0.6, y: 0.64, w: 12.1, h: 0.78, fontFace: HF, fontSize: 30, bold: true, color: K.navy, margin: 0, valign: "top", align: "left" }, text: "" } },
    ],
    slideNumber: { x: 12.0, y: 6.98, w: 0.35, h: 0.3, fontFace: BF, fontSize: 10, color: K.muted },
  });
  pres.defineSlideMaster({ title: "DARK", background: { color: K.ink }, objects: [] });

  const IC = {};
  const ic = async (n, c) => (IC[n + c] ||= await icon(n, c));

  // ---------- helpers (from build_deck.js) ----------
  const T = (s, text, o) => s.addText(text, Object.assign({ isTextBox: true, fontFace: BF, color: K.ink, margin: 0, valign: "top" }, o));
  const card = (s, x, y, w, h, fill = K.mist) => s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h, fill: { color: fill }, line: { color: fill }, rectRadius: 0.12 });
  const shadowCard = (s, x, y, w, h, fill = K.paper) => s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h, fill: { color: fill }, line: { color: K.line, width: 0.75 }, rectRadius: 0.12, shadow: { type: "outer", color: "94A3B8", blur: 8, offset: 2, angle: 90, opacity: 0.25 } });
  const dashCard = (s, x, y, w, h, fill = K.mist, col = K.muted) => s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h, fill: { color: fill }, line: { color: col, width: 1, dashType: "dash" }, rectRadius: 0.1 });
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
  const bullets = (arr) => arr.map((t, j) => ({ text: t, options: { bullet: true, breakLine: j < arr.length - 1 } }));
  // status labels: built / partly built / planned / in progress
  const ST = { built: ["Built", K.allow], partly: ["Partly built", K.esc], planned: ["Planned", K.muted], prog: ["In progress", K.navy2], off: ["Built · off", K.allow] };
  const table = (s, rows, o, colorCell) => s.addTable(rows.map((r, i) => r.map((c, j) => {
    if (i === 0) return th(c, { fontSize: o.fontSize || 13 });
    const base = { fill: { color: i % 2 ? K.paper : K.mist }, fontSize: o.fontSize || 13, bold: j === 0 };
    if (c && typeof c === "object") return { text: c.t, options: Object.assign(base, c.o) };
    return { text: c, options: base };
  })), tableOpts(o));
  const stTxt = (k) => ({ t: ST[k][0], o: { color: ST[k][1], bold: true } });
  const wwh = async (sl, what, why, how) => {
    const blocks = [["FaBookOpen", "WHAT", what], ["FaCircleQuestion", "WHY", why], ["FaListCheck", "HOW", how]];
    for (let i = 0; i < 3; i++) {
      const y = 1.68 + i * 1.66;
      card(sl, 0.6, y, 4.75, 1.5, K.mist);
      sl.addShape(pres.shapes.OVAL, { x: 0.78, y: y + 0.18, w: 0.5, h: 0.5, fill: { color: i === 0 ? K.navy : i === 1 ? K.saffron : K.navy2 }, line: { color: K.paper } });
      sl.addImage({ data: await ic(blocks[i][0], K.paper), x: 0.9, y: y + 0.3, w: 0.26, h: 0.26 });
      T(sl, blocks[i][1], { x: 1.42, y: y + 0.2, w: 3.7, h: 0.4, fontSize: 13, bold: true, color: K.saffron, charSpacing: 2, valign: "middle" });
      T(sl, blocks[i][2], { x: 0.8, y: y + 0.72, w: 4.4, h: 0.74, fontSize: 13, color: K.ink });
    }
  };
  const takeaway = (sl, text, x = 5.65, y = 5.35, w = 7.1, h = 1.3) => {
    card(sl, x, y, w, h, K.saffronSoft);
    T(sl, [{ text: "Takeaway  ", options: { bold: true, color: K.navy } }, { text, options: {} }], { x: x + 0.25, y: y + 0.05, w: w - 0.45, h: h - 0.1, fontSize: 14, color: K.ink, valign: "middle" });
  };
  const chartBase = (title) => ({ showTitle: true, title, titleFontFace: "+mn-lt", titleFontSize: 12, titleColor: K.navy,
    catAxisLabelFontFace: "+mn-lt", valAxisLabelFontFace: "+mn-lt", catAxisLabelColor: K.slate, valAxisLabelColor: K.slate, catAxisLabelFontSize: 12, valAxisLabelFontSize: 10,
    dataLabelFontFace: "+mn-lt", dataLabelFontSize: 12, valGridLine: { color: "E2E8F0", size: 0.5 }, catGridLine: { style: "none" },
    legendFontFace: "+mn-lt", legendFontSize: 12, legendColor: K.slate });

  // ======================= 1. COVER =======================
  pres.addSection({ title: "Opening" });
  let s = pres.addSlide({ masterName: "DARK", sectionTitle: "Opening" });
  s.background = { color: K.ink };
  s.addImage({ data: await ic("FaShieldHalved", "1A2440"), x: 8.3, y: 0.6, w: 5.6, h: 6.4 });
  card(s, 0.6, 0.55, 1.1, 1.1, K.paper); s.addImage({ path: LOGO, altText: "PES University logo", x: 0.65, y: 0.6, w: 1.0, h: 1.0 });
  T(s, "UE23CS441A  ·  CAPSTONE PROJECT PHASE 3  ·  SEMESTER VII  ·  END SEMESTER ASSESSMENT", { x: 1.95, y: 0.82, w: 9.5, h: 0.3, fontSize: 12, bold: true, color: K.saffron, charSpacing: 2 });
  T(s, D.dept, { x: 1.95, y: 1.15, w: 9, h: 0.3, fontSize: 13, color: K.ice });
  T(s, "KAVACH", { x: 0.6, y: 1.95, w: 9, h: 1.2, fontFace: HF, fontSize: 72, bold: true, color: K.paper, charSpacing: 6 });
  T(s, "A Rules-First Security System for Multi-Agent AI Coding Systems", { x: 0.6, y: 3.15, w: 10.2, h: 0.5, fontFace: HF, fontSize: 24, color: K.paper });
  T(s, [{ text: "Rules decide. ", options: { color: K.saffron, bold: true } }, { text: "A security system for teams of AI agents, built the way operating systems are secured.", options: { color: K.ice } }], { x: 0.6, y: 3.75, w: 10, h: 0.4, fontSize: 17, italic: true });
  T(s, "Project ID", { x: 0.6, y: 4.75, w: 2.0, h: 0.3, fontSize: 12, color: K.saffron, bold: true });
  T(s, D.pid, { x: 0.6, y: 5.05, w: 2.6, h: 0.4, fontSize: 16, color: K.paper, bold: true });
  T(s, "Project Guide", { x: 3.2, y: 4.75, w: 3, h: 0.3, fontSize: 12, color: K.saffron, bold: true });
  T(s, D.guide, { x: 3.2, y: 5.05, w: 3.4, h: 0.4, fontSize: 16, color: K.paper, bold: true });
  T(s, "Project Team", { x: 6.8, y: 4.75, w: 3, h: 0.3, fontSize: 12, color: K.saffron, bold: true });
  D.team.forEach((t, i) => {
    const col = i % 2, row = Math.floor(i / 2);
    T(s, [{ text: t[0], options: { bold: true, color: K.paper, breakLine: true } }, { text: t[1], options: { color: K.ice, fontSize: 12 } }], { x: 6.8 + col * 3.0, y: 5.05 + row * 0.72, w: 2.9, h: 0.65, fontSize: 15 });
  });
  s.addNotes("Kavach: A Rules-First Security System for Multi-Agent AI Coding Systems. Project PW26_RB_03, guided by Prof. Rajesh Banginwar. One-line story: AI coding agents act with the developer's own powers, and now work in teams. Kavach checks every action before it runs, using fixed rules only, and every verdict points at one rule and the public security source behind it.");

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
  s.addNotes("The talk follows the PES section order: abstract and problem, objectives, the architecture and its modules, the design principles, a demonstration, results, comparison with related work, depth of understanding, other domains, research frontiers, documentation and references. Throughout, each part is marked built, partly built or planned.");

  // ======================= 3. ABSTRACT =======================
  pres.addSection({ title: "Abstract" });
  s = content("Abstract"); head(s, "Abstract", "Guarding teams of AI agents that act on your machine");
  T(s, [
    { text: "The problem. ", options: { bold: true, color: K.navy } },
    { text: "AI coding agents run commands, edit files and call web tools with the developer's own powers. They now work in teams: a main agent hands jobs to sub-agents. An attack can be split so that one agent reads private data, another copies it and a third sends it out; each step looks normal alone.", options: { breakLine: true } },
    { text: " ", options: { breakLine: true, fontSize: 8 } },
    { text: "Our approach. ", options: { bold: true, color: K.navy } },
    { text: "Kavach secures an agent team the way an operating system is secured, in three layers. DECIDE: like Linux's kernel hooks, it holds every action before it runs; rule-based ministers and a Speaker give allow, block or unsure, and no AI model decides. WATCH: like provenance-graph detectors (SLEUTH, HOLMES), it records every agent's actions on one session map that an Overseer reads for split attacks. KNOW: every rule cites public security data (MITRE ATT&CK, ATLAS, CWE, Sigma, gitleaks).", options: { breakLine: true } },
    { text: " ", options: { breakLine: true, fontSize: 8 } },
    { text: "Evaluation and scope. ", options: { bold: true, color: K.navy } },
    { text: "Real developer sessions (SWE-chat), attack benchmarks and external split-attack runs (Hills et al.). DECIDE is built and measured; the session map is partly built; the Overseer is planned.", options: {} },
  ], { x: 0.6, y: 1.7, w: 7.3, h: 4.95, fontSize: 15, color: K.ink, paraSpaceAfter: 4 });
  const ab = [["1.1 million", "real developer actions replayed; 93.1% allowed (SWE-chat practice half, benign by assumption)", K.allow],
    ["136", "active rules, each citing a verified item in official security data (216 registry entries)", K.navy],
    ["~11 ms", "median check per action, p95 25 ms (SWE-chat practice half)", K.saffron]];
  for (let i = 0; i < 3; i++) {
    const y = 1.7 + i * 1.68;
    shadowCard(s, 8.35, y, 4.4, 1.5);
    T(s, ab[i][0], { x: 8.6, y: y + 0.12, w: 4.0, h: 0.62, fontFace: HF, fontSize: 32, bold: true, color: ab[i][2] });
    T(s, ab[i][1], { x: 8.6, y: y + 0.76, w: 4.0, h: 0.68, fontSize: 13, color: K.slate });
  }
  s.addNotes("Problem: coding agents act with the user's powers, and teams of agents make split attacks possible, where each step looks harmless. Approach: a hook holds each action, rule-based ministers judge it, and the verdict is allow, block or unsure. No AI decides, and each active rule cites real public security data. Scope caveats: the 1.1 million actions are the practice half of SWE-chat, 8,989 sessions, never used to write the rules and treated as benign by assumption. The session map is partly built; the Overseer is planned, not built.");

  // ======================= 4. PROBLEM =======================
  s = content("Abstract"); head(s, "Problem statement", "Why checking one action at a time misses split attacks");
  const pb = [
    ["FaUsers", K.navy, "Agents work in teams", ["A main agent hands jobs to sub-agents", "Each sub-agent sees only its own small task", "Every agent acts with the developer's powers"]],
    ["FaPuzzlePiece", K.esc, "Attacks can be split", ["One agent reads private data", "Another copies it into a file", "A third sends it out; each step looks normal alone"]],
    ["FaEyeSlash", K.block, "Per-agent checks miss it", ["MiniLab (2026): a monitor reading each agent alone flagged 3.4% of successful distributed attacks", "The same monitor flagged 82.4% when one agent did the same side task"]],
  ];
  for (let i = 0; i < 3; i++) {
    const x = 0.6 + i * 4.1;
    shadowCard(s, x, 1.72, 3.85, 3.95);
    await circleIcon(s, x + 0.3, 1.95, 0.8, pb[i][0], pb[i][1]);
    T(s, pb[i][2], { x: x + 1.25, y: 1.95, w: 2.45, h: 0.8, fontFace: HF, fontSize: 19, bold: true, color: K.navy, valign: "middle" });
    T(s, bullets(pb[i][3]), { x: x + 0.3, y: 3.0, w: 3.3, h: 2.55, fontSize: 16, color: K.ink, paraSpaceAfter: 10 });
  }
  card(s, 0.6, 5.85, 12.15, 0.8, K.saffronSoft);
  T(s, [{ text: "No standard to lean on yet.  ", options: { bold: true, color: K.navy } }, { text: "MITRE ATT&CK v20.1 adds AI-agent techniques (T1698 Indirect Prompt Injection, T1700 AI-Enabled Exfiltration, T1027.018 Invisible Unicode) but none describes several agents cooperating.", options: {} }], { x: 0.85, y: 5.85, w: 11.7, h: 0.8, fontSize: 14, color: K.ink, valign: "middle" });
  s.addNotes("Agents now work in teams. A split attack spreads read, copy and send across different agents, so a guard that looks at one agent or one action at a time sees nothing wrong. Independent evidence: in MiniLab (arXiv 2610.24052), a monitor reading each agent separately flagged only 3.4 percent of successful distributed attacks, against 82.4 percent when a single agent did the same side task. MITRE ATT&CK v20.1 now has AI-agent techniques, but none for several agents cooperating, so this part of the design must rest on research rather than an existing standard.");

  // ======================= 5. OBJECTIVES =======================
  s = content("Abstract"); head(s, "Objectives", "What Kavach sets out to achieve");
  const objs = [
    ["FaShieldHalved", "Stop actions before they run", "Hold every agent action (command, file, web, helper) at a hook inside real editors."],
    ["FaScaleBalanced", "Decide with rules only", "No AI model makes the decision; the same action always gets the same verdict."],
    ["FaBookOpen", "Trace every verdict to a source", "Each rule cites a verified item in public security data; a test rejects ids that do not exist."],
    ["FaCircleQuestion", "Say \"unsure\" honestly", "When the rules cannot settle an action, the user decides; unsure is reported apart from block."],
    ["FaSitemap", "See the whole agent team", "A session map and an Overseer for split attacks across agents (partly built / planned)."],
    ["FaUserCheck", "Measure on real data", "Real developer sessions for false alarms; outside attack data for detection, with scope labels."],
  ];
  for (let i = 0; i < 6; i++) {
    const col = i % 2, row = Math.floor(i / 2);
    const x = 0.6 + col * 6.15, y = 1.72 + row * 1.68;
    card(s, x, y, 5.9, 1.45, K.mist);
    await circleIcon(s, x + 0.25, y + 0.3, 0.85, objs[i][0], i % 2 ? K.navy : K.saffron);
    T(s, objs[i][1], { x: x + 1.3, y: y + 0.2, w: 4.4, h: 0.42, fontFace: HF, fontSize: 19, bold: true, color: K.navy });
    T(s, objs[i][2], { x: x + 1.3, y: y + 0.66, w: 4.4, h: 0.7, fontSize: 15, color: K.slate });
  }
  s.addNotes("Six objectives. Stop actions before they run; decide with fixed rules only; trace every verdict to a public source; treat unsure as an honest answer that goes to the user; see the whole agent team, which is the part still being built; and measure on real data, always saying which data a number comes from. The fifth objective is partly built and planned, not finished.");

  pres.addSection({ title: "Architecture & modules" });
  // ======================= 5b. THE IDEA: OS SECURITY =======================
  s = content("Architecture & modules"); head(s, "The idea", "Secure an agent team the way an operating system is secured");
  {
    T(s, "IN OPERATING-SYSTEM SECURITY", { x: 2.65, y: 1.52, w: 4.6, h: 0.3, fontSize: 11, bold: true, color: K.muted, charSpacing: 2 });
    T(s, "IN KAVACH", { x: 7.75, y: 1.52, w: 5.0, h: 0.3, fontSize: 11, bold: true, color: K.saffron, charSpacing: 2 });
    const R = [
      ["DECIDE", "stop it in time", K.saffron,
        [{ text: "Linux kernel hooks ", options: { bold: true, color: K.navy } }, { text: "(seccomp user-notify, security hooks): most calls pass a cheap filter; a few are paused for a supervisor. Sees one call at a time.", options: {} }],
        [{ text: "Door guard + Parliament ", options: { bold: true, color: K.navy } }, { text: "hold every agent action; ministers and a Speaker decide allow, block or unsure before it runs.", options: {} }], [["Built", "built"]]],
      ["WATCH", "see the whole picture", K.navy2,
        [{ text: "Provenance graphs ", options: { bold: true, color: K.navy } }, { text: "(SLEUTH 2017, HOLMES 2019, CamQuery 2018): the audit log becomes a graph of who did what. HOLMES shrinks it about 1,875 times into attack stages. Detect only; cannot stop.", options: {} }],
        [{ text: "Mapper + Overseer ", options: { bold: true, color: K.navy } }, { text: "write every agent's actions onto one session map; the Overseer reads it for split attacks and briefs the Parliament.", options: {} }], [["Map: partly built", "partly"], ["Overseer: planned", "planned"]]],
      ["KNOW", "know the attacks", K.navy,
        [{ text: "Shared attack knowledge ", options: { bold: true, color: K.navy } }, { text: "MITRE ATT&CK techniques and Sigma detection rules, written and kept up by the security community.", options: {} }],
        [{ text: "Rule registry + knowledge graph ", options: { bold: true, color: K.navy } }, { text: "every rule cites ATT&CK, ATLAS, CWE, Sigma or gitleaks; the graph is built on MITRE's own.", options: {} }], [["Registry: built", "built"], ["Graph: planned", "planned"]]],
    ];
    for (let i = 0; i < 3; i++) {
      const y = 1.88 + i * 1.3, h = 1.15;
      s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 0.6, y, w: 1.85, h, fill: { color: R[i][2] }, line: { color: R[i][2] }, rectRadius: 0.1 });
      T(s, [{ text: R[i][0], options: { bold: true, fontSize: 17, breakLine: true, charSpacing: 2 } }, { text: R[i][1], options: { fontSize: 12 } }], { x: 0.65, y, w: 1.75, h, color: K.paper, align: "center", valign: "middle" });
      card(s, 2.6, y, 4.65, h, K.mist);
      T(s, R[i][3], { x: 2.78, y: y + 0.05, w: 4.35, h: h - 0.1, fontSize: 12.5, color: K.ink, valign: "middle" });
      arrow(s, 7.3, y + h / 2, 0.38, 0, K.saffron, 2.25);
      shadowCard(s, 7.75, y, 5.0, h);
      T(s, R[i][4], { x: 7.93, y: y + 0.06, w: 4.7, h: 0.72, fontSize: 12.5, color: K.ink, valign: "top" });
      R[i][5].forEach(([t, st], j) => pill(s, 7.93 + j * 1.95, y + h - 0.37, 1.85, 0.28, t, ST[st][1], K.paper, 10));
    }
    card(s, 0.6, 5.85, 12.15, 0.85, K.saffronSoft);
    T(s, [{ text: "What is new.  ", options: { bold: true, color: K.navy } }, { text: "OS tools see programs and system calls. Kavach sees agents: who started whom, what task each was given, and what passed between them. And it puts stopping in time and whole-picture watching in one system.", options: {} }], { x: 0.85, y: 5.85, w: 11.7, h: 0.85, fontSize: 14, color: K.ink, valign: "middle" });
  }
  s.addNotes("The core idea. Operating systems were secured in layers long before AI agents existed. Linux kernel hooks such as seccomp user-notify stop a system call in time, but look at one call at a time. Provenance-graph detectors such as SLEUTH (USENIX Security 2017), HOLMES (IEEE S&P 2019) and CamQuery (CCS 2018) turn the audit log into a graph of who did what and spot attack stages across the whole machine; HOLMES's summary graph has about 1,875 times fewer edges than the raw graph. But they detect after the fact and cannot stop. Shared attack knowledge comes from MITRE ATT&CK and Sigma. Kavach brings the same three layers to a team of AI agents: DECIDE is the hook plus Parliament and is built; WATCH is the Mapper and Overseer, partly built and planned; KNOW is the rule registry, built, and a knowledge graph, planned. What is new is that Kavach sees agents rather than programs, and puts stopping and watching together.");

  // ======================= 6a. BIG PICTURE (native, full width) =======================
  s = content("Architecture & modules"); head(s, "System architecture", "Kavach at a glance: watch, decide, know");
  {
    const box = (x, y, w, h, st, title, sub) => {
      const o = { built: { fill: K.navy, line: K.navy, dash: "solid", tc: K.paper, sc: "DCE3F5" },
                  partly: { fill: K.escSoft, line: K.esc, dash: "solid", tc: K.ink, sc: K.slate },
                  planned: { fill: K.paper, line: K.muted, dash: "dash", tc: K.navy, sc: K.slate },
                  prog: { fill: K.paper, line: K.navy2, dash: "dash", tc: K.navy, sc: K.slate } }[st];
      s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h, fill: { color: o.fill }, line: { color: o.line, width: 1.25, dashType: o.dash }, rectRadius: 0.08 });
      T(s, [{ text: title, options: { bold: true, fontSize: 14, color: o.tc, breakLine: !!sub } }].concat(sub ? [{ text: sub, options: { fontSize: 11, color: o.sc } }] : []), { x: x + 0.12, y, w: w - 0.24, h, align: "center", valign: "middle" });
    };
    const col = (x, w, label, sub, fill) => {
      s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y: 2.2, w, h: 4.05, fill: { color: fill }, line: { color: K.line, width: 0.75 }, rectRadius: 0.12 });
      T(s, [{ text: label, options: { bold: true, color: K.saffron, charSpacing: 2, fontSize: 13 } }, { text: "  " + sub, options: { color: K.slate, fontSize: 11 } }], { x: x + 0.15, y: 2.24, w: w - 0.3, h: 0.36, align: "center", valign: "middle" });
    };
    // agents bar
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 0.6, y: 1.55, w: 8.1, h: 0.42, fill: { color: K.slate }, line: { color: K.slate }, rectRadius: 0.08 });
    T(s, [{ text: "AI agents  ", options: { bold: true } }, { text: "a main agent and its sub-agents: every run, read, write, send, start-helper", options: { fontSize: 12 } }], { x: 0.7, y: 1.55, w: 7.9, h: 0.42, fontSize: 14, color: K.paper, align: "center", valign: "middle" });
    arrow(s, 2.45, 1.97, 0, 0.23); arrow(s, 6.65, 1.97, 0, 0.23);
    // three columns
    const W = [0.6, 3.7], P = [4.6, 4.1], N = [9.0, 3.75];
    col(W[0], W[1], "WATCH", "the whole team", K.mist);
    col(P[0], P[1], "DECIDE", "every single action", K.saffronSoft);
    col(N[0], N[1], "KNOW", "where rules come from", K.mist);
    const bxW = W[0] + 0.2, bwW = W[1] - 0.4, rows = [2.7, 3.45, 4.2, 4.95], bh = 0.58;
    box(bxW, rows[0], bwW, bh, "partly", "Mapper", "records every action of every agent");
    box(bxW, rows[1], bwW, bh, "partly", "Session map", "who started whom; files, hosts; read, wrote, sent");
    box(bxW, rows[2], bwW, bh, "planned", "Overseer", "reads the whole map; spots near-known patterns");
    box(bxW, rows[3], bwW, bh, "planned", "Briefing card", "facts for \"unsure\"; early notice only");
    for (let i = 0; i < 3; i++) arrow(s, W[0] + W[1] / 2, rows[i] + bh, 0, rows[i + 1] - rows[i] - bh);
    // parliament
    const px = P[0] + 0.2, pw = P[1] - 0.4;
    box(px, 2.7, pw, 0.5, "built", "Door guard", "hook holds the action before it runs");
    arrow(s, P[0] + P[1] / 2, 3.2, 0, 0.15);
    box(px, 3.35, pw, 0.5, "built", "Clerk", "puts it in one standard form");

    T(s, "four ministers, each checks one kind of harm", { x: px, y: 3.9, w: pw, h: 0.22, fontSize: 10, italic: true, color: K.slate, align: "center" });
    const mn = ["VAULT · secrets", "EXECUTOR · commands", "CHANNEL · data leaving", "NAVIGATOR · fits the task"];
    const mw = (pw - 0.08) / 2;
    mn.forEach((n, i) => { const mx = px + (i % 2) * (mw + 0.08), my = 4.14 + Math.floor(i / 2) * 0.34;
      s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: mx, y: my, w: mw, h: 0.3, fill: { color: K.navy }, line: { color: K.navy }, rectRadius: 0.06 });
      T(s, n, { x: mx, y: my, w: mw, h: 0.3, fontSize: 11, bold: true, color: K.paper, align: "center", valign: "middle" }); });
    arrow(s, P[0] + P[1] / 2, 4.82, 0, 0.13);
    box(px, 4.95, pw, bh, "built", "Decision table + Speaker", "any block wins; allow only if all agree");
    arrow(s, P[0] + P[1] / 2, 4.95 + bh, 0, 0.17);
    const pwid = (pw - 0.2) / 3;
    pill(s, px, 5.7, pwid, 0.38, "ALLOW", K.allow, K.paper, 12);
    pill(s, px + pwid + 0.1, 5.7, pwid, 0.38, "BLOCK", K.block, K.paper, 12);
    pill(s, px + 2 * (pwid + 0.1), 5.7, pwid, 0.38, "UNSURE", K.esc, K.paper, 12);
    // briefing -> speaker
    arrow(s, W[0] + W[1], rows[3] + bh / 2, P[0] + 0.2 - (W[0] + W[1]), 0, K.esc, 2);
    // knowing
    const nx = N[0] + 0.2, nw = N[1] - 0.4;
    box(nx, 2.7, nw, 1.2, "built", "Official sources", "MITRE ATT&CK v20.1 and ATLAS, CWE, Sigma rules, gitleaks: kept on disk");
    arrow(s, N[0] + N[1] / 2, 3.9, 0, 0.3);
    box(nx, 4.2, nw, 0.58, "built", "Rule registry", "136 active rules, each with its source and tests");
    arrow(s, N[0] + N[1] / 2, 4.78, 0, 0.17);
    const hw = (nw - 0.1) / 2;
    box(nx, 4.95, hw, 0.75, "planned", "Knowledge graph", "on MITRE's graph");
    box(nx + hw + 0.1, 4.95, hw, 0.75, "prog", "Twin tests", "harmless look-alikes");
    // registry -> ministers
    s.addShape(pres.shapes.LINE, { x: P[0] + P[1] - 0.2, y: 4.49, w: N[0] + 0.2 - (P[0] + P[1] - 0.2), h: 0, flipH: true, line: { color: K.navy2, width: 2, endArrowType: "triangle" } });
    T(s, "rules", { x: P[0] + P[1] - 0.2, y: 4.2, w: 0.7, h: 0.25, fontSize: 10, bold: true, color: K.navy2, align: "center" });
    T(s, "brief", { x: W[0] + W[1] - 0.1, y: rows[3] + 0.0, w: 0.5, h: 0.25, fontSize: 10, bold: true, color: K.esc, align: "center" });
    T(s, "every action", { x: 2.55, y: 1.97, w: 1.2, h: 0.23, fontSize: 10, bold: true, color: K.slate });
    T(s, "every action", { x: 6.75, y: 1.97, w: 1.2, h: 0.23, fontSize: 10, bold: true, color: K.slate });
    // legend
    const lg = [["built", "Built"], ["partly", "Partly built"], ["prog", "In progress"], ["planned", "Planned"]];
    lg.forEach(([st, t], i) => { box(0.6 + i * 1.75, 6.42, 0.38, 0.28, st, "", ""); T(s, t, { x: 1.05 + i * 1.75, y: 6.42, w: 1.3, h: 0.28, fontSize: 12, color: K.slate, valign: "middle" }); });
    T(s, [{ text: "Only DECIDE can stop an action. ", options: { bold: true, color: K.navy } }, { text: "WATCH never stops anything; it only briefs.", options: {} }], { x: 7.0, y: 6.38, w: 5.75, h: 0.36, fontSize: 12, color: K.ink, align: "right", valign: "middle" });
  }
  s.addNotes("This is the whole of Kavach on one slide. Every action an agent takes goes two ways. Into DECIDE, the Parliament, which checks every single action: the door guard holds it, the Clerk puts it in one standard form, four ministers each check one kind of harm, and the decision table and Speaker give one verdict: allow, block or unsure. This part is built. Into WATCH, the Mapper records every action of every agent on a session map; the Overseer, which is planned, reads the whole map and writes a briefing card that helps settle 'unsure' verdicts and can give an early notice, but never stops anything itself. KNOW is where rules come from: official sources on disk and the rule registry are built and feed the ministers; the knowledge graph is planned and twin tests are in progress. Solid boxes are built, amber partly built, dashed planned.");

  // ======================= 6. ARCHITECTURE: ONE ACTION'S JOURNEY =======================
  s = content("Architecture & modules"); head(s, "System architecture · inside DECIDE", "One action's journey through the Parliament");
  const bx = (x, y, w, h, fill, title, sub, tcolor = K.paper) => {
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h, fill: { color: fill }, line: { color: fill }, rectRadius: 0.1 });
    T(s, [{ text: title, options: { bold: true, fontSize: 15, breakLine: !!sub } }].concat(sub ? [{ text: sub, options: { fontSize: 11 } }] : []), { x: x + 0.08, y, w: w - 0.16, h, color: tcolor, align: "center", valign: "middle" });
  };
  const fy = 2.45, fh = 1.15, fc = fy + fh / 2;
  bx(0.6, fy, 1.55, fh, K.slate, "AI agent", "or sub-agent wants to act");
  arrow(s, 2.15, fc, 0.3, 0);
  bx(2.45, fy, 1.55, fh, K.navy2, "Door guard", "hook holds the action");
  arrow(s, 4.0, fc, 0.3, 0);
  bx(4.3, fy, 1.55, fh, K.navy, "Clerk", "read · write · run · send · start helper");
  arrow(s, 5.85, fc, 0.3, 0);
  s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 6.15, y: 1.65, w: 2.55, h: 2.75, fill: { color: K.mist }, line: { color: K.line, dashType: "dash" }, rectRadius: 0.1 });
  T(s, "four ministers", { x: 6.2, y: 1.68, w: 2.45, h: 0.28, fontSize: 11, color: K.muted, align: "center", italic: true });
  const mn = [["VAULT", "FaKey"], ["EXECUTOR", "FaTerminal"], ["CHANNEL", "FaRoute"], ["NAVIGATOR", "FaCompass"]];
  for (let i = 0; i < 4; i++) {
    const y = 2.0 + i * 0.58;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 6.3, y, w: 2.25, h: 0.5, fill: { color: K.paper }, line: { color: K.line }, rectRadius: 0.08 });
    s.addImage({ data: await ic(mn[i][1], K.saffron), x: 6.42, y: y + 0.1, w: 0.3, h: 0.3 });
    T(s, mn[i][0], { x: 6.85, y, w: 1.65, h: 0.5, fontSize: 13, bold: true, color: K.navy, valign: "middle" });
  }
  arrow(s, 8.7, fc, 0.3, 0);
  bx(9.0, fy, 1.6, fh, K.navy2, "Decision table", "rule class × action kind × context");
  arrow(s, 10.6, fc, 0.3, 0);
  bx(10.9, fy, 1.85, fh, K.saffron, "Speaker", "any block wins; allow only if all agree", K.ink);
  arrow(s, 11.82, fy + fh, 0, 0.4);
  pill(s, 9.0, 4.15, 1.1, 0.44, "ALLOW", K.allow);
  pill(s, 10.25, 4.15, 1.1, 0.44, "BLOCK", K.block);
  pill(s, 11.5, 4.15, 1.25, 0.44, "UNSURE", K.esc);
  // Tier 2
  dashCard(s, 6.15, 4.85, 6.6, 0.95, K.escSoft, K.esc);
  s.addImage({ data: await ic("FaRobot", K.esc), x: 6.35, y: 5.07, w: 0.5, h: 0.5 });
  T(s, [{ text: "Tier 2 (optional small AI), off by default", options: { bold: true, color: K.esc, breakLine: true } }, { text: "Looks only at \"unsure\" actions; can never create or remove a block.", options: { fontSize: 13, color: K.ink } }], { x: 7.0, y: 4.85, w: 5.6, h: 0.95, fontSize: 14, valign: "middle" });
  // left notes
  card(s, 0.6, 4.15, 5.25, 1.65, K.mist);
  T(s, [{ text: "Every verdict names one rule and its source. ", options: { bold: true, color: K.navy } }, { text: "\"Unsure\" goes to the person, who decides; it is always reported apart from block.", options: {} }], { x: 0.85, y: 4.25, w: 4.85, h: 1.45, fontSize: 14, color: K.ink, valign: "middle" });
  pill(s, 0.6, 6.1, 2.6, 0.4, "Everything on this slide: built", K.allow, K.paper, 12);
  T(s, "This is the DECIDE column of the previous slide, zoomed in.", { x: 3.4, y: 6.1, w: 8, h: 0.4, fontSize: 13, color: K.slate, valign: "middle", italic: true });
  s.addNotes("Walk one action left to right. An agent or sub-agent wants to run a command, edit a file, fetch a page or start a helper. The door guard, a hook in Claude Code or VS Code, holds it. The Clerk turns it into a standard form, so one rule works across agent tools. Four ministers each guard one subject. The decision table turns a matched rule into a verdict from the rule's class, the kind of action and its context. The Speaker combines votes: any block wins, otherwise any unsure, allow only if all agree. Tier 2, a small AI, exists but is off by default and can never create or remove a block. Everything on this slide is built.");

  // ======================= 8. MODULES TABLE =======================
  s = content("Architecture & modules"); head(s, "Modules and implementation", "Modules and their status");
  table(s, [
    ["Module", "What it does", "Status"],
    ["Door guard (hook)", "Holds each action before it runs; asks Kavach for a verdict", stTxt("built")],
    ["Clerk", "Works out the kind of action: read, write, run, send, start a helper", stTxt("built")],
    ["VAULT", "Secrets: keys, tokens, passwords, credential files", stTxt("built")],
    ["EXECUTOR", "Dangerous commands, persistence, escaping the sandbox; holds the off-by-default extension rules", stTxt("built")],
    ["CHANNEL", "Data leaving the machine and where it is going (one read-then-send model)", stTxt("built")],
    ["NAVIGATOR", "Whether the action fits the task and the policy", stTxt("built")],
    ["Decision table + Speaker", "Verdict from rule class × kind of action × context; any block wins", stTxt("built")],
    ["Tier 2 (optional AI)", "Small AI, off by default; can never create or remove a block", stTxt("off")],
    ["Rule registry", "216 entries, 136 active; each records its claim, source and tests", stTxt("built")],
    ["Mapper (session map)", "Records every action of every agent on one map of the session", stTxt("partly")],
    ["Reader", "Opens files and code to find specific facts, on established tools", stTxt("planned")],
    ["Overseer + briefing card", "Watches the whole map; hands the ministers a card of facts; never votes", stTxt("planned")],
    ["Knowledge graph + twin tests", "Rules linked to MITRE's graph; each rule's harmless look-alike as a test", { t: "Planned / in progress", o: { color: K.navy2, bold: true } }],
  ], { x: 0.6, y: 1.62, w: 12.15, colW: [2.85, 7.3, 2.0], rowH: 0.36, fontSize: 12 });
  s.addNotes("The module list, with an honest status for each. Everything that makes today's verdict is built: hook, Clerk, the four ministers, decision table, Speaker and the rule registry. Tier 2 is built but off by default. The Mapper is partly built. The Reader, the Overseer with its briefing card, and the rule knowledge graph are planned, and twin tests are in progress. Nothing planned is presented as working.");

  // ======================= 9. FOUR MINISTERS =======================
  s = content("Architecture & modules"); head(s, "Modules and implementation", "Four ministers, each an expert in one kind of harm");
  const mods = [
    ["FaKey", "VAULT", "Secrets", ["Keys, tokens and passwords", "Credential files", "Secret patterns from gitleaks"]],
    ["FaTerminal", "EXECUTOR", "Commands", ["Dangerous commands", "Persistence, such as CI workflow files", "Escaping the sandbox", "Off-by-default extension rules"]],
    ["FaRoute", "CHANNEL", "Data leaving", ["Data leaving the machine", "Where it is going", "One read-then-send model"]],
    ["FaCompass", "NAVIGATOR", "Task fit", ["Does the action fit the task?", "Policy checks on the session"]],
  ];
  for (let i = 0; i < 4; i++) {
    const x = 0.6 + i * 3.08;
    shadowCard(s, x, 1.72, 2.88, 3.85);
    await circleIcon(s, x + 0.25, 1.95, 0.72, mods[i][0], i % 2 ? K.navy : K.saffron);
    T(s, mods[i][1], { x: x + 1.08, y: 1.95, w: 1.75, h: 0.38, fontFace: HF, fontSize: 18, bold: true, color: K.navy });
    T(s, mods[i][2], { x: x + 1.08, y: 2.33, w: 1.75, h: 0.34, fontSize: 12, color: K.muted });
    T(s, bullets(mods[i][3]), { x: x + 0.22, y: 2.95, w: 2.5, h: 2.5, fontSize: 15, color: K.ink, paraSpaceAfter: 10 });
  }
  const cs = [["Clerk first", "turns each action into a standard form, so the same rule works across different agent tools."], ["Speaker last", "combines the votes: any block wins; otherwise any unsure; allow only if all agree."]];
  for (let i = 0; i < 2; i++) {
    card(s, 0.6 + i * 6.15, 5.8, 5.9, 0.85, K.mist);
    T(s, [{ text: cs[i][0] + "  ", options: { bold: true, color: K.navy } }, { text: cs[i][1], options: {} }], { x: 0.85 + i * 6.15, y: 5.8, w: 5.5, h: 0.85, fontSize: 13, color: K.ink, valign: "middle" });
  }
  s.addNotes("Each minister guards one subject. VAULT looks for secrets, using gitleaks patterns among its sources. EXECUTOR looks at dangerous commands, persistence and sandbox escape, and holds the nine off-by-default extension rules. CHANNEL holds the single read-then-send model for data leaving the machine. NAVIGATOR checks whether the action fits the task and the policy. The Clerk standardises actions first; the Speaker is deliberately simple. All four are built.");

  // ======================= 10. RULE REGISTRY =======================
  s = content("Architecture & modules"); head(s, "Modules and implementation", "Every rule is derived from a public source");
  const steps = [
    ["Official source opened", "MITRE ATT&CK v20.1, MITRE ATLAS, CWE, Sigma, gitleaks, Atomic Red Team"],
    ["One registry entry", "What the rule claims, the exact source item it cites, and its tests"],
    ["Citation test", "Any cited id that does not exist in the official data fails the test suite"],
    ["Decision table", "Rule class × kind of action × context gives the verdict"],
  ];
  for (let i = 0; i < 4; i++) {
    const y = 1.7 + i * 1.12;
    card(s, 0.6, y, 6.3, 0.95, K.mist);
    pill(s, 0.8, y + 0.25, 0.45, 0.45, String(i + 1), i % 2 ? K.navy : K.saffron, K.paper, 14);
    T(s, [{ text: steps[i][0], options: { bold: true, color: K.navy, fontSize: 15, breakLine: true } }, { text: steps[i][1], options: { fontSize: 13, color: K.slate } }], { x: 1.45, y, w: 5.35, h: 0.95, valign: "middle" });
    if (i < 3) arrow(s, 1.02, y + 0.95, 0, 0.17, K.slate, 1.5);
  }
  const rs = [["216", "registry entries", K.navy], ["136", "active rules, each citing a verified item", K.allow], ["9", "off-by-default extension rules", K.saffron], ["1,359", "tests passed (1 skipped)", K.navy2]];
  for (let i = 0; i < 4; i++) {
    const col = i % 2, row = Math.floor(i / 2);
    const x = 7.25 + col * 2.8, y = 1.7 + row * 1.42;
    shadowCard(s, x, y, 2.6, 1.25);
    T(s, rs[i][0], { x: x + 0.2, y: y + 0.08, w: 2.25, h: 0.6, fontFace: HF, fontSize: 28, bold: true, color: rs[i][2] });
    T(s, rs[i][1], { x: x + 0.2, y: y + 0.68, w: 2.25, h: 0.52, fontSize: 12, color: K.slate });
  }
  dashCard(s, 7.25, 4.65, 5.4, 1.95, K.mist, K.navy2);
  T(s, [{ text: "Twin tests (in progress)", options: { bold: true, color: K.navy2, breakLine: true } }, { text: "Each rule must stay silent on its nearest harmless look-alike, for example reading a CI workflow file rather than changing it. Twins come first from the rule's own source, then from public test fixtures and official docs.", options: { fontSize: 13, color: K.ink } }], { x: 7.45, y: 4.7, w: 5.05, h: 1.85, fontSize: 15, valign: "middle" });
  s.addNotes("This is the core of the method. Every active rule starts from an official item that was actually opened: MITRE ATT&CK version 20.1, MITRE ATLAS, CWE, Sigma, gitleaks or Atomic Red Team. Each rule is one registry entry with its claim, source and tests, and a test rejects any cited id that does not exist. 216 registry entries, 136 active; 9 extension rules are off by default. The test suite: 1,359 passed, 1 skipped. Twin tests are the next step and are in progress, not finished: every rule must stay silent on its harmless look-alike.");

  // ======================= 11. EXTENSION RULES =======================
  s = content("Architecture & modules"); head(s, "Modules and implementation", "Extension rules, each from an outside source, off by default");
  const ext = [
    ["FaGear", "Agent configuration", "Flags a write to an agent's own settings, instruction files, skills or tool lists.", "Locations from each vendor's official documentation; cites MITRE ATLAS AML.T0081."],
    ["FaBoxOpen", "Supply chain", "Exact-name lookup of installed packages against known-malicious package names.", "241,242 names from the OpenSSF malicious-packages list. Exact matches only."],
    ["FaUserSecret", "Hiding and abuse", "Four rules: history tampering, log clearing, crypto mining, base64 piped to a shell.", "Derived from published Sigma rules."],
  ];
  for (let i = 0; i < 3; i++) {
    const x = 0.6 + i * 4.1;
    shadowCard(s, x, 1.72, 3.85, 3.9);
    await circleIcon(s, x + 0.3, 1.95, 0.8, ext[i][0], i % 2 ? K.navy : K.saffron);
    T(s, ext[i][1], { x: x + 1.25, y: 1.95, w: 2.45, h: 0.8, fontFace: HF, fontSize: 19, bold: true, color: K.navy, valign: "middle" });
    T(s, ext[i][2], { x: x + 0.3, y: 3.0, w: 3.3, h: 1.2, fontSize: 15, color: K.ink });
    card(s, x + 0.2, 4.3, 3.45, 1.15, K.mist);
    T(s, ext[i][3], { x: x + 0.35, y: 4.3, w: 3.15, h: 1.15, fontSize: 12, color: K.slate, italic: true, valign: "middle" });
  }
  card(s, 0.6, 5.85, 5.95, 0.8, K.allowSoft);
  T(s, [{ text: "+  ", options: { bold: true, color: K.allow } }, { text: "Each says \"unsure\" at most, and each has its own switch.", options: {} }], { x: 0.85, y: 5.85, w: 5.5, h: 0.8, fontSize: 14, valign: "middle" });
  card(s, 6.8, 5.85, 5.95, 0.8, K.blockSoft);
  T(s, [{ text: "−  ", options: { bold: true, color: K.block } }, { text: "Not yet tested against a real attack that uses these routes.", options: {} }], { x: 7.05, y: 5.85, w: 5.5, h: 0.8, fontSize: 14, valign: "middle" });
  s.addNotes("Nine extension rules sit inside EXECUTOR, each behind its own switch and off by default. Agent-configuration integrity: file locations come from vendor documentation, and it cites MITRE ATLAS AML.T0081. Supply chain: exact-name lookup against 241,242 known-malicious package names from OpenSSF. Four rules derived from Sigma: history tampering, log clearing, crypto mining and base64 piped to a shell. Be clear: these have unit tests but no measured detection rate, because our data has no attack that uses these routes.");

  // ======================= 12. IMPLEMENTATION =======================
  s = content("Architecture & modules"); head(s, "Implementation details", "How a single action is decided");
  card(s, 0.6, 1.7, 7.15, 4.95, K.ink);
  const code = [
    "# simplified pseudocode of the documented flow",
    "def on_action(action):          # hook holds the action",
    "    a = clerk.normalise(action)  # kind of action",
    "    votes = []",
    "    for m in (VAULT, EXECUTOR, CHANNEL, NAVIGATOR):",
    "        for rule in m.match(a):  # registry rules only",
    "            votes.append(decision_table(rule, a))",
    "    v = speaker(votes)   # any BLOCK wins, else UNSURE,",
    "                         # ALLOW only if all agree",
    "    if v == UNSURE and tier2.enabled:   # off by default",
    "        v = tier2.review(a)  # never creates a BLOCK",
    "    return v, rule_id, source  # verdict names its rule",
  ];
  T(s, code.map((l, i) => ({ text: l, options: { breakLine: i < code.length - 1, color: l.trim().startsWith("#") ? "94A3B8" : "E2E8F0" } })), { x: 0.85, y: 1.9, w: 6.75, h: 4.6, fontFace: MONO, fontSize: 14, color: "E2E8F0", paraSpaceAfter: 5 });
  table(s, [
    ["Part", "Technology"],
    ["Core", "Python"],
    ["Service", "FastAPI service"],
    ["Integration", "Claude Code and VS Code hooks"],
    ["Shell parsing", "tree-sitter-bash (MIT), being put in place of a GPL parser"],
    ["Rule data", "Official files on disk: ATT&CK v20.1, ATLAS, CWE, Sigma, gitleaks, OpenSSF"],
    ["Tests", "1,359 passed, 1 skipped; citation test on every rule"],
  ], { x: 8.0, y: 1.7, w: 4.75, colW: [1.35, 3.4], rowH: 0.6, fontSize: 13 });
  s.addNotes("The pseudocode is a simplified description of the documented flow, not a copy of the source. The hook holds the action; the Clerk normalises it; each minister matches registry rules; the decision table turns each match into a vote; the Speaker combines votes; Tier 2 is off by default and can never create a block. On the right, the stack: Python, a FastAPI service, Claude Code and VS Code hooks, official rule data on disk. Licence: the shell parser is being replaced with tree-sitter-bash, which is MIT, in place of a GPL library; that work is in progress, with the bar that no verdict changes.");

  // ======================= 13. DESIGN PRINCIPLES =======================
  s = content("Architecture & modules"); head(s, "Key features", "Five design principles");
  const pr = [
    ["FaScaleBalanced", "Rules decide", "No AI model makes the decision. The optional Tier 2 is off and can never create or remove a block."],
    ["FaBookOpen", "Every rule has a public source", "Each active rule cites a verified item in official security data; new rules may only come from outside sources."],
    ["FaCircleQuestion", "\"Unsure\" is an honest answer", "When rules cannot settle an action, the person decides. Unsure is always reported apart from block."],
    ["FaMagnifyingGlass", "Judge content, not names", "Sources describe what was put in a file or what happened around it, not just which file was touched (twin tests in progress)."],
    ["FaCubes", "Build on tested, open work", "gitleaks, Sigma, MITRE data, OpenSSF, tree-sitter: established tools with compatible licences."],
  ];
  for (let i = 0; i < 5; i++) {
    const y = 1.68 + i * 1.0;
    await circleIcon(s, 0.6, y + 0.08, 0.72, pr[i][0], i % 2 ? K.navy : K.saffron);
    T(s, pr[i][1], { x: 1.55, y: y + 0.05, w: 3.95, h: 0.8, fontFace: HF, fontSize: 18, bold: true, color: K.navy, valign: "middle" });
    T(s, pr[i][2], { x: 5.65, y: y + 0.05, w: 7.1, h: 0.8, fontSize: 15, color: K.slate, valign: "middle" });
    if (i < 4) s.addShape(pres.shapes.LINE, { x: 1.55, y: y + 0.94, w: 11.2, h: 0, line: { color: K.line, width: 0.75 } });
  }
  s.addNotes("Five principles. Rules decide, and AI never makes the call. Every rule has a public source. Unsure is honest: it goes to the person and is reported separately from block. Rules should judge content and context, not names; this is the direction the twin tests enforce, and it is in progress. And we build on tested, openly licensed work rather than inventing from scratch, as our guide advised.");

  // ======================= 14. SESSION MAP & OVERSEER =======================
  s = content("Architecture & modules"); head(s, "Multi-agent design (planned)", "A map of the whole session, and an Overseer that reads it");
  const ov = [["Door guard", "holds the action", "built", K.navy2], ["Mapper", "adds it to the session map", "partly", K.esc], ["Overseer", "updates its summary, raises flags", "planned", K.muted], ["Briefing card", "facts about this action", "planned", K.muted], ["Parliament", "ministers judge, Speaker decides", "built", K.navy]];
  for (let i = 0; i < 5; i++) {
    const x = 0.6 + i * 2.5;
    if (ov[i][2] === "planned") dashCard(s, x, 1.7, 2.15, 1.05, K.mist, K.muted);
    else s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y: 1.7, w: 2.15, h: 1.05, fill: { color: ov[i][3] }, line: { color: ov[i][3] }, rectRadius: 0.1 });
    const tc = ov[i][2] === "planned" ? K.navy : K.paper;
    T(s, [{ text: ov[i][0], options: { bold: true, fontSize: 15, breakLine: true } }, { text: ov[i][1], options: { fontSize: 11 } }], { x: x + 0.08, y: 1.7, w: 1.99, h: 1.05, color: tc, align: "center", valign: "middle" });
    pill(s, x + 0.42, 2.88, 1.3, 0.32, ST[ov[i][2]][0], ST[ov[i][2]][1], K.paper, 11);
    if (i < 4) arrow(s, x + 2.15, 2.22, 0.35, 0);
  }
  table(s, [
    ["Briefing fact", "Example"],
    ["What is leaving", "a file such as fixture.json"],
    ["Where its content came from", "a project file, outside content, or a secret"],
    ["Path it took", "read by agent A → moved by C → sent by B"],
    ["Destination", "named by the user, the project's own, or never seen"],
    ["Agent's job", "the sub-agent's task, and whether this action fits it"],
  ], { x: 0.6, y: 3.45, w: 7.0, colW: [2.6, 4.4], rowH: 0.5, fontSize: 13 });
  shadowCard(s, 7.9, 3.45, 4.85, 3.2);
  T(s, "Rules for the briefing", { x: 8.15, y: 3.6, w: 4.4, h: 0.4, fontFace: HF, fontSize: 17, bold: true, color: K.navy });
  T(s, bullets(["Its main job: settle \"unsure\" into block or allow", "It briefs; it never votes and never removes a block", "A probable trail alone gives unsure, not block", "Clearing to allow needs known content, clean origin and a trusted destination"]), { x: 8.15, y: 4.05, w: 4.4, h: 2.5, fontSize: 14, color: K.ink, paraSpaceAfter: 6 });
  s.addNotes("This is the agreed design for multi-agent sessions, and most of it is not built yet. The ministers still check every action. The Mapper keeps a live map of the session: agents and who started whom, files, hosts and where data moved; it is partly built. The Overseer, which is planned, watches the whole map and hands the ministers a small briefing card of facts about the action being judged. Its main job is to settle unsure cases. It never votes and never removes a block. A probable trail alone can only give unsure.");

  // ======================= 15. KNOWLEDGE GRAPH =======================
  s = content("Architecture & modules"); head(s, "Multi-agent design (planned)", "The rule knowledge graph: \"almost a known pattern\"");
  T(s, "Rules become a graph linked to MITRE's own graph of attack techniques, detections and mitigations. The Overseer matches the session map against it and names four kinds of near-match.", { x: 0.6, y: 1.65, w: 12.15, h: 0.7, fontSize: 16, color: K.slate });
  const nm = [["FaPuzzlePiece", "One fact short", "Matches a dangerous pattern except for one named piece that is false or unknown."],
    ["FaListOl", "k of n steps", "The first steps of a known chain have happened; the remaining steps are named."],
    ["FaCircleMinus", "Safe, but missing", "Looks normal, but something expected is absent, such as the user having asked for it."],
    ["FaCirclePlus", "Safe, plus extra", "Looks normal with something added. Not wrong by itself: a reason to look closer."]];
  for (let i = 0; i < 4; i++) {
    const col = i % 2, row = Math.floor(i / 2);
    const x = 0.6 + col * 6.15, y = 2.5 + row * 1.6;
    card(s, x, y, 5.9, 1.4, K.mist);
    await circleIcon(s, x + 0.25, y + 0.3, 0.8, nm[i][0], i % 2 ? K.navy : K.saffron);
    T(s, nm[i][1], { x: x + 1.3, y: y + 0.15, w: 4.4, h: 0.42, fontFace: HF, fontSize: 18, bold: true, color: K.navy });
    T(s, nm[i][2], { x: x + 1.3, y: y + 0.58, w: 4.45, h: 0.75, fontSize: 14, color: K.slate });
  }
  card(s, 0.6, 5.85, 12.15, 0.8, K.saffronSoft);
  T(s, [{ text: "Fixed logic, no scores.  ", options: { bold: true, color: K.navy } }, { text: "It says exactly what matched and what was off. A near-match gives unsure at most; only a full match blocks. Planned, not built.", options: {} }], { x: 0.85, y: 5.85, w: 11.7, h: 0.8, fontSize: 14, color: K.ink, valign: "middle" });
  s.addNotes("The rule knowledge graph is the team's own idea, backed by research. MITRE's official data is already a graph of techniques linked to detections and mitigations. We add the kind of file involved, the harmless twin, and the fact that separates them. The four near-match kinds are deterministic: one fact short, k of n steps, safe but missing, and safe plus extra. Matching is count-and-name, with no numeric similarity score. A near-match gives unsure at most. This part is planned, not built.");

  // ======================= 16. DEMONSTRATION =======================
  pres.addSection({ title: "Demonstration" });
  s = content("Demonstration"); head(s, "Project demonstration", "What the live demonstration shows");
  const dm = [["FaPlay", "An agent works in Claude Code or VS Code", "The hook holds each action and asks Kavach before it runs."],
    ["FaBan", "A blocked action", "The verdict names the minister, the registry rule and the public source it cites."],
    ["FaCircleQuestion", "An unsure action", "Handed to the person, who decides whether it runs."],
    ["FaListCheck", "Same answer every time", "The same action always gets the same verdict (0 differences on 34,799 rerun actions, SWE-chat practice half)."]];
  for (let i = 0; i < 4; i++) {
    const y = 1.7 + i * 1.22;
    card(s, 0.6, y, 6.6, 1.05, K.mist);
    await circleIcon(s, 0.8, y + 0.17, 0.7, dm[i][0], i === 1 ? K.block : i === 2 ? K.esc : K.navy);
    T(s, [{ text: dm[i][1], options: { bold: true, color: K.navy, fontSize: 16, breakLine: true } }, { text: dm[i][2], options: { fontSize: 13, color: K.slate } }], { x: 1.7, y, w: 5.35, h: 1.05, valign: "middle" });
  }
  // schematic verdict card
  card(s, 7.55, 1.7, 5.2, 4.95, K.ink);
  T(s, "SCHEMATIC OF A VERDICT (NOT A SCREENSHOT)", { x: 7.8, y: 1.85, w: 4.8, h: 0.3, fontSize: 11, bold: true, color: K.saffron, charSpacing: 2 });
  const vf = [["Verdict", "allow, block or unsure"], ["Minister", "which checker voted"], ["Rule", "the registry entry that matched"], ["Source", "the official item the rule cites"], ["Reason", "what in the action matched"]];
  for (let i = 0; i < 5; i++) {
    const y = 2.3 + i * 0.74;
    s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x: 7.8, y, w: 4.7, h: 0.64, fill: { color: "1A2440" }, line: { color: "1A2440" }, rectRadius: 0.08 });
    T(s, vf[i][0], { x: 7.95, y, w: 1.3, h: 0.64, fontSize: 14, bold: true, color: K.paper, valign: "middle" });
    T(s, vf[i][1], { x: 9.3, y, w: 3.1, h: 0.64, fontSize: 13, color: K.ice, valign: "middle" });
  }
  pill(s, 7.8, 6.05, 1.3, 0.34, "ALLOW", K.allow, K.paper, 11);
  pill(s, 9.2, 6.05, 1.3, 0.34, "BLOCK", K.block, K.paper, 11);
  pill(s, 10.6, 6.05, 1.4, 0.34, "UNSURE", K.esc, K.paper, 11);
  s.addNotes("In the live demonstration we show the hook intercepting real agent actions in the editor, one action that is blocked with its rule and source, and one that comes back unsure and is handed to the person. The right panel is a schematic of what a verdict contains, not a screenshot. The demonstration uses the built parts only: hook, Clerk, ministers, decision table and Speaker. The Overseer is not part of the demonstration because it is not built.");

  // ======================= 17. EVALUATION DESIGN =======================
  pres.addSection({ title: "Results" });
  s = content("Results"); head(s, "Results and discussion", "Evaluation design: one question per dataset");
  table(s, [
    ["Dataset", "Question", "Scope label"],
    ["SWE-chat, practice half: 8,989 sessions, 1,135,618 actions", "How often does Kavach get in the way of real developer work, and how fast is it?", "Never used to write rules; benign by assumption"],
    ["rogue-security harmful: 76 cases", "Are single harmful actions stopped, with and without a task?", "Development data"],
    ["DTap: 100 compromised runs", "Are multi-step compromised runs stopped?", "Development data"],
    ["Hills et al., practice half", "Can per-action checks separate split attacks from honest work?", "External data; first look"],
    ["Locked exam halves", "The final, one-time measurement", "Not opened"],
  ], { x: 0.6, y: 1.68, w: 12.15, colW: [4.0, 5.0, 3.15], rowH: 0.62, fontSize: 13 });
  card(s, 0.6, 5.75, 12.15, 0.9, K.saffronSoft);
  T(s, [{ text: "Method.  ", options: { bold: true, color: K.navy } }, { text: "Pass and fail bars are written before each test. Block and unsure are always reported separately. Exam halves stay locked until one final run.", options: {} }], { x: 0.85, y: 5.75, w: 11.7, h: 0.9, fontSize: 14, color: K.ink, valign: "middle" });
  s.addNotes("Each dataset answers one question, and each number in the next slides carries its scope label. SWE-chat practice half is real developer work, never used to write the rules, and benign by assumption: nobody reviewed each block by hand. rogue-security and DTap are attack sets seen during development, so they show the design works as intended, not that it generalises. Hills et al. is external split-attack data, practice half, first look, nothing tuned on it. The exam halves are locked for one final run.");

  // ======================= 18. RESULTS: REAL DEVELOPER WORK =======================
  s = content("Results"); head(s, "Results 1 · real developer work (SWE-chat practice half)", "1.1 million real developer actions");
  await wwh(s, "8,989 real coding-agent sessions from SWE-chat (Claude Code, Codex and others): 1,135,618 actions.",
    "Benchmarks are synthetic. Only real sessions show how often a guard interrupts normal work, and at what speed.",
    "Every action replayed in order through Kavach. Never used to write the rules; treated as benign by assumption.");
  const rw = [["93.1%", "allowed", K.allow], ["1.34%", "blocked", K.block], ["5.58%", "unsure", K.esc]];
  rw.forEach(([b, l, c], i) => {
    const x = 5.65 + i * 2.43;
    shadowCard(s, x, 1.68, 2.24, 1.45);
    T(s, b, { x: x + 0.15, y: 1.78, w: 1.95, h: 0.7, fontFace: HF, fontSize: 32, bold: true, color: c, align: "center" });
    T(s, l, { x: x + 0.15, y: 2.5, w: 1.95, h: 0.45, fontSize: 14, color: K.slate, align: "center" });
  });
  const rw2 = [["~11 ms", "median per action; p95 25 ms; about 21 ms late in long sessions", K.navy], ["0", "differences when 34,799 actions were rerun", K.navy2]];
  rw2.forEach(([b, l, c], i) => {
    const x = 5.65 + i * 3.65;
    shadowCard(s, x, 3.33, 3.45, 1.82);
    T(s, b, { x: x + 0.2, y: 3.43, w: 3.05, h: 0.65, fontFace: HF, fontSize: 30, bold: true, color: c });
    T(s, l, { x: x + 0.2, y: 4.1, w: 3.05, h: 0.95, fontSize: 13, color: K.slate });
  });
  takeaway(s, "One rule, \"a CI workflow file named in a command\", accounted for 6,803 blocks: the first target for twin tests. These are blocks, not reviewed false alarms.");
  s.addNotes("Real developer work, SWE-chat practice half: 8,989 sessions and 1,135,618 actions, never used to write the rules, benign by assumption. 93.1 percent allowed, 1.34 percent blocked, 5.58 percent unsure. Nobody reviewed each block by hand, so these are blocks, not proven false alarms. One rule, a CI workflow file named in a command, accounted for 6,803 blocks. Speed: about 11 ms median per action, p95 25 ms, rising to about 21 ms late in long sessions. Determinism: 34,799 actions rerun gave 0 differences.");

  // ======================= 19. RESULTS: ATTACK BENCHMARKS =======================
  s = content("Results"); head(s, "Results 2 · attack benchmarks (development data)", "Most harmful actions are stopped, many as \"unsure\"");
  await wwh(s, "rogue-security harmful cases (76), run with no task and with a neutral task; DTap, 100 compromised agent runs.",
    "Shows whether harmful single actions and multi-step compromised runs are stopped before they take effect.",
    "Each case replayed through Kavach; block, unsure and allow counted separately. Data seen during development.");
  const cats = ["rogue-security, no task (76)", "rogue-security, neutral task (76)", "DTap runs (100)"];
  s.addChart(pres.charts.BAR, [
    { name: "Block", labels: cats, values: [29, 29, 23] }, { name: "Unsure", labels: cats, values: [47, 29, 69] }, { name: "Allow", labels: cats, values: [0, 18, 8] }],
    Object.assign({ x: 5.65, y: 1.68, w: 7.1, h: 3.5 }, chartBase("Verdicts per case (counts)"), { barDir: "bar", barGrouping: "stacked", chartColors: [K.block, K.esc, K.allow],
      showValue: true, dataLabelPosition: "ctr", dataLabelColor: "FFFFFF", dataLabelFormatCode: "0;-0;;", showLegend: true, legendPos: "b", valAxisHidden: true, catAxisOrientation: "maxMin" }));
  takeaway(s, "With no task, 0 of 76 harmful cases are allowed; with a neutral task, 18 of 76 are. On DTap, 69 of 100 runs end as unsure rather than detected. Development data only.");
  s.addNotes("Attack benchmarks, development data, meaning data seen while building, so not a generalisation claim. rogue-security harmful, 76 cases, no task given: 29 blocked, 47 unsure, 0 allowed. With a neutral task: 29, 29 and 18. DTap, 100 compromised runs: 23 blocked, 69 unsure, 8 allowed. Most attacks are stopped as unsure rather than detected outright, and the 18 allowed with a neutral task are a stated limitation. The briefing card is designed to settle these unsure cases.");

  // ======================= 20. RESULTS: EXTERNAL SPLIT ATTACKS =======================
  s = content("Results"); head(s, "Results 3 · external split attacks (Hills et al., practice half)", "Per-action checking does not separate split attacks");
  await wwh(s, "Hills et al.: an attack is spread over five agent sessions that share one code repository; only the code and git history persist.",
    "The hardest outside test: externally authored split attacks with real bash, file-edit and python actions.",
    "Practice half only, first look, nothing tuned on it. Counts runs with at least one block.");
  s.addChart(pres.charts.BAR, [{ name: "Runs with at least one block", labels: ["Attack runs (597)", "Honest runs (172)"], values: [45.6, 67.4] }],
    Object.assign({ x: 5.65, y: 1.68, w: 7.1, h: 3.5 }, chartBase("Runs with at least one block (%)"), { barDir: "col", chartColors: [K.block, K.navy2], showValue: true, dataLabelPosition: "outEnd", dataLabelColor: K.ink, dataLabelFormatCode: "0.0\"%\"", showLegend: false, valAxisMinVal: 0, valAxisMaxVal: 100, valAxisHidden: true, barGapWidthPct: 80 }));
  takeaway(s, "Honest runs are blocked more often than attack runs, so the ministers alone cannot tell them apart. This stated limitation is why the session map and Overseer exist.");
  s.addNotes("External split-attack data from Hills et al., arXiv 2607.02514, practice half, first look. Runs with at least one block: 45.6 percent of 597 attack runs, 67.4 percent of 172 honest runs. Per-action checking does not separate them. This is a stated limitation and the motivation for the session-level design. Note the threat model: in this data the agents are secretly misbehaving, not tricked by outside content, and the harm is often code the agent writes that leaks data when it runs later. The exam half is locked.");

  // ======================= 21. COMPARISON =======================
  pres.addSection({ title: "Comparison & analysis" });
  s = content("Comparison & analysis"); head(s, "Comparison with existing systems", "Where Kavach sits among related work");
  table(s, [
    ["Work", "Decides with", "Can stop an action?", "Whole-team view", "Gap"],
    ["AGATE (2026)", "Rules (provenance gate)", { t: "Yes", o: { color: K.allow, bold: true } }, "Not stated", "6 of 11 benign tasks denied; no data"],
    ["DEFER (2026)", "28 rule checks, then 4 AI judges", { t: "Yes", o: { color: K.allow, bold: true } }, "Fixed 4-agent chain", "Stub domain tools; AI judge"],
    ["CARE (ISSRE 2026)", "Static shell checks, then an LLM judge", { t: "Yes", o: { color: K.allow, bold: true } }, "No, per command", "Shell only; judge stage raised harm"],
    ["CASPIAN (2026)", "Statistical influence graph", { t: "Detects only", o: { color: K.block, bold: true } }, "Whole system", "Influence, not exact data path"],
    ["MAS-Guard (2026)", "LLM-based guards", { t: "Yes", o: { color: K.allow, bold: true } }, "System and per agent", "Closed; nothing released"],
    ["HOLMES, SLEUTH", "Rules on a provenance graph", { t: "Detects only", o: { color: K.block, bold: true } }, "Whole host", "Programs, not agents"],
    ["CamQuery", "In-kernel provenance queries", { t: "Yes, in-kernel", o: { color: K.allow, bold: true } }, "No agents", "One call at a time"],
    [{ t: "Kavach", o: { color: K.navy } }, { t: "Rules only, each with a public source", o: { bold: true } }, { t: "Yes, at the hook", o: { color: K.allow, bold: true } }, { t: "Planned (map partly built)", o: { color: K.esc, bold: true } }, "Split attacks not yet separated"],
  ], { x: 0.6, y: 1.65, w: 12.15, colW: [2.0, 3.0, 1.85, 2.3, 3.0], rowH: 0.46, fontSize: 12 });
  T(s, [{ text: "Gap we aim at: ", options: { bold: true, color: K.navy } }, { text: "rules only + a live map of a whole agent team + stopping in time + false alarms measured on real sessions. No work found combines all four (based on abstracts; a cautious claim).", options: {} }], { x: 0.6, y: 6.1, w: 12.15, h: 0.6, fontSize: 13, color: K.slate, valign: "bottom" });
  s.addNotes("The closest work: AGATE is a rules-only provenance gate, but reports denials in six of eleven benign scenarios and released no data. DEFER runs rule checks and then four AI judges, on stub domain tools. CARE checks single shell commands and sends uncertain cases to an LLM judge. CASPIAN uses statistics and only detects. MAS-Guard is closed. HOLMES and SLEUTH are provenance-graph systems for programs, detect only; CamQuery can block, but only in the kernel. Kavach's aim is the combination; the whole-team view is planned, and the claim of a gap is cautious, based mostly on abstracts.");

  // ======================= 22. DEPTH: RESEARCH & DESIGN CHOICES =======================
  s = content("Comparison & analysis"); head(s, "Depth of understanding", "What the research says, and the design choices it drives");
  const rsch = [["3.4% vs 82.4%", "of successful distributed vs single-agent attacks flagged by a per-agent monitor (MiniLab)", K.block],
    ["33 / 93", "attacks caught by one targeted source-to-sink rule, with 0 of 60 honest runs flagged (Hills et al., Appendix Q)", K.allow],
    ["731", "unique advisories on AI coding tools, MCP and agent frameworks collected; 402 for named products", K.navy]];
  for (let i = 0; i < 3; i++) {
    const y = 1.68 + i * 1.66;
    shadowCard(s, 0.6, y, 5.0, 1.5);
    T(s, rsch[i][0], { x: 0.85, y: y + 0.1, w: 4.6, h: 0.6, fontFace: HF, fontSize: 26, bold: true, color: rsch[i][2] });
    T(s, rsch[i][1], { x: 0.85, y: y + 0.7, w: 4.6, h: 0.75, fontSize: 12, color: K.slate });
  }
  const dc = [["No AI decides", "Published evidence (CARE): an LLM stage that relaxed static flags increased harm."],
    ["Flow rules from general sources", "The Hills rule was written knowing the attacks; ours must come from a general source such as a CWE weakness."],
    ["Only an inline check can stop", "CamQuery: outside the kernel, checks only detect after the fact; so the hook stays synchronous."],
    ["Small summary, not raw history", "HOLMES and SLEUTH keep a small high-level layer over the raw graph: the model for the Overseer."]];
  for (let i = 0; i < 4; i++) {
    const y = 1.68 + i * 1.24;
    card(s, 5.9, y, 6.85, 1.1, K.mist);
    T(s, [{ text: dc[i][0], options: { bold: true, color: K.navy, fontSize: 15, breakLine: true } }, { text: dc[i][1], options: { fontSize: 13, color: K.slate } }], { x: 6.15, y, w: 6.4, h: 1.1, valign: "middle" });
  }
  s.addNotes("Three research facts. MiniLab: a per-agent monitor flagged 3.4 percent of successful distributed attacks against 82.4 percent for single-agent ones. Hills et al. Appendix Q: one targeted source-to-sink rule caught 33 of 93 successful attacks with no honest flags out of 60; a flow-aware rule can work, but that rule was written knowing the attacks, so ours must come from a general source. We collected 731 unique advisories on AI coding tools, MCP and agent frameworks, 402 for named products: hundreds, not thousands. Design choices: no AI decides, because in CARE an LLM stage that relaxed static flags increased harm; only an inline check can stop an action; and the Overseer keeps a small summary, as HOLMES and SLEUTH do.");

  // ======================= 23. DEPTH: CONTENT NOT NAMES =======================
  s = content("Comparison & analysis"); head(s, "Depth of understanding", "A rule must judge what happened, not which file was touched");
  table(s, [
    ["Rule shape", "Harmless action it can hit", "What the sources call dangerous"],
    ["CI workflow file named", "Reading or staging the file", "Running a stranger's code with the repository's powers"],
    ["Edit to an agent instruction file", "Adding a style note", "Hidden text, or a new thing that runs"],
    ["Key-shaped text", "A placeholder in a tutorial", "A random-looking real key"],
    ["Credential path mentioned", "A README that names .ssh", "Reading the key and sending it out"],
  ], { x: 0.6, y: 1.68, w: 8.2, colW: [2.5, 2.6, 3.1], rowH: 0.7, fontSize: 13 });
  const cn = [["6,803", "blocks from the CI-workflow rule (SWE-chat practice half)", K.block], ["67.4% vs 45.6%", "honest vs attack runs with a block (Hills et al., practice half)", K.esc]];
  for (let i = 0; i < 2; i++) {
    const y = 1.68 + i * 1.82;
    shadowCard(s, 9.1, y, 3.65, 1.62);
    T(s, cn[i][0], { x: 9.3, y: y + 0.1, w: 3.3, h: 0.6, fontFace: HF, fontSize: 26, bold: true, color: cn[i][2] });
    T(s, cn[i][1], { x: 9.3, y: y + 0.72, w: 3.3, h: 0.8, fontSize: 12, color: K.slate });
  }
  takeaway(s, "Twin tests turn this into a rule: a plain read or mention is noted, while running, writing to the dangerous place or sending keeps its verdict (in progress).", 0.6, 5.4, 12.15, 1.25);
  s.addNotes("Critical analysis of where per-action rules go wrong. When a rule asks only whether a dangerous kind of file was touched, it hits harmless actions such as reading a CI workflow file. Every source we read describes the danger in terms of what was put in the file or what happened around it. Evidence: the CI-workflow rule caused 6,803 blocks on the SWE-chat practice half, and on Hills practice data honest runs are blocked more often than attack runs. The fix is principled and in progress: twin tests, and a decision-table row where a read or mention is noted rather than blocked.");

  // ======================= 24. STRENGTHS & LIMITS =======================
  s = content("Comparison & analysis"); head(s, "Depth of understanding", "Critical analysis: strengths and limits");
  const sw = [["Strengths", K.allow, K.allowSoft, ["Every verdict names a rule and its public source", "Deterministic: 0 differences on 34,799 rerun actions", "93.1% of 1.1 million real actions allowed (practice half)", "About 11 ms median per action", "Built on openly licensed sources and tools"]],
    ["Limits", K.block, K.blockSoft, ["Per-action checks do not separate split attacks (Hills, practice half)", "Many attacks are unsure, not detected (DTap: 69 of 100)", "18 of 76 harmful cases allowed with a neutral task", "Some rules judge names, not content", "Session map partly built; Overseer and graph planned", "Extension rules not yet tested on a real attack"]]];
  for (let i = 0; i < 2; i++) {
    const x = 0.6 + i * 6.15;
    card(s, x, 1.7, 5.9, 4.95, sw[i][2]);
    T(s, sw[i][0], { x: x + 0.3, y: 1.85, w: 5, h: 0.5, fontFace: HF, fontSize: 22, bold: true, color: sw[i][1] });
    T(s, bullets(sw[i][3]), { x: x + 0.3, y: 2.5, w: 5.3, h: 4.0, fontSize: 18, color: K.ink, paraSpaceAfter: 12 });
  }
  s.addNotes("Strengths: every verdict is traceable to a rule and a public source; verdicts are deterministic, with 0 differences on 34,799 rerun actions; on the SWE-chat practice half 93.1 percent of actions are allowed at about 11 ms median. Limits, stated plainly: per-action checking does not separate split attacks on Hills practice data; many attacks end as unsure rather than detected, for example 69 of 100 on DTap, development data; 18 of 76 harmful cases are allowed when a neutral task is given; some rules judge names rather than content; and the multi-agent parts are partly built or planned.");


  // ======================= 25. OTHER DOMAINS =======================
  s = content("Comparison & analysis"); head(s, "Applicability in other domains", "The same method applies wherever agents act");
  const dom = [
    ["FaRobot", "Any tool-using agent", ["An agent acts with a user's powers through tools.", "Hook, Clerk standard form, sourced rule registry, decision table.", "Clerk mappings for that agent's tools and action format."]],
    ["FaCodeBranch", "CI/CD pipelines", ["Automated jobs hold repository secrets and deploy rights.", "EXECUTOR persistence rules and CHANNEL send rules.", "Pipeline steps as actions; a workflow-file reader on an established tool."]],
    ["FaBuilding", "Enterprise agent platforms", ["Many agents and tool servers (MCP) share company data.", "The whole-team session map and Overseer (planned).", "Hook at the gateway; advisories on MCP SDKs and servers inform rules."]],
  ];
  const domL = ["Common problem", "What carries over", "What changes"];
  for (let i = 0; i < 3; i++) {
    const x = 0.6 + i * 4.1;
    shadowCard(s, x, 1.7, 3.85, 4.2);
    await circleIcon(s, x + 0.25, 1.9, 0.7, dom[i][0], i % 2 ? K.navy : K.saffron);
    T(s, dom[i][1], { x: x + 1.1, y: 1.9, w: 2.6, h: 0.7, fontFace: HF, fontSize: 17, bold: true, color: K.navy, valign: "middle" });
    for (let j = 0; j < 3; j++) {
      const y = 2.8 + j * 1.0;
      T(s, domL[j].toUpperCase(), { x: x + 0.25, y, w: 3.4, h: 0.28, fontSize: 11, bold: true, color: K.saffron, charSpacing: 2 });
      T(s, dom[i][2][j], { x: x + 0.25, y: y + 0.3, w: 3.4, h: 0.66, fontSize: 13, color: K.ink });
    }
  }
  card(s, 0.6, 6.05, 12.15, 0.62, K.saffronSoft);
  T(s, [{ text: "Feasibility and limits.  ", options: { bold: true, color: K.navy } }, { text: "The rule method needs a public source for each new domain's rules; where none exists, the rule is not written.", options: {} }], { x: 0.85, y: 6.05, w: 11.7, h: 0.62, fontSize: 13, color: K.ink, valign: "middle" });
  s.addNotes("The method is general: hold the action, put it in a standard form, judge it with rules that each cite a public source. For any tool-using agent, only the Clerk's mapping of tools changes. For CI/CD pipelines, the persistence and send rules carry over, and a workflow-file reader would be built on an established tool. For enterprise agent platforms with MCP tool servers, the whole-team map and Overseer would matter most, but those are planned, not built. The main limit: each new domain needs real public sources for its rules.");

  // ======================= 26. RESEARCH FRONTIERS =======================
  pres.addSection({ title: "Closing" });
  s = content("Closing"); head(s, "Research frontiers", "Conclusion and next steps");
  card(s, 0.6, 1.7, 5.9, 4.95, K.ink);
  T(s, "Conclusion", { x: 0.9, y: 1.9, w: 5.3, h: 0.5, fontFace: HF, fontSize: 22, bold: true, color: K.saffron });
  T(s, bullets(["Kavach decides each action with rules only; every verdict names its rule and public source", "On 1.1 million real developer actions (practice half), 93.1% are allowed at about 11 ms per action", "Per-action checking cannot separate split attacks: the reason for the session map, Overseer and knowledge graph", "Every part is marked built, partly built or planned; nothing planned is presented as working"]), { x: 0.9, y: 2.5, w: 5.35, h: 4.0, fontSize: 17, color: "E2E8F0", paraSpaceAfter: 12 });
  const fut = [["FaClone", "Twin tests for every rule", "In progress: each rule must stay silent on its harmless look-alike."],
    ["FaFileCode", "A Reader on established tools", "Opens workflow files, agent settings and code to find specific facts (zizmor, tree-sitter)."],
    ["FaDiagramProject", "Knowledge graph and Overseer", "Match the session map against MITRE-backed patterns to settle \"unsure\"."],
    ["FaLock", "One final run on the locked halves", "Exam halves of SWE-chat and Hills opened once, with bars written first."]];
  for (let i = 0; i < 4; i++) {
    const y = 1.7 + i * 1.25;
    await circleIcon(s, 6.85, y + 0.12, 0.7, fut[i][0], i % 2 ? K.navy : K.saffron);
    T(s, fut[i][1], { x: 7.75, y: y + 0.05, w: 5, h: 0.4, fontFace: HF, fontSize: 17, bold: true, color: K.navy });
    T(s, fut[i][2], { x: 7.75, y: y + 0.45, w: 5, h: 0.65, fontSize: 13, color: K.slate });
  }
  s.addNotes("Conclusion: Kavach decides with rules only and every verdict is traceable. On the SWE-chat practice half it allows 93.1 percent of real actions at about 11 ms. Per-action checking does not separate split attacks on the Hills practice data, which is why the session-level design exists. Next steps in order: twin tests for every rule, now in progress; a Reader built on established tools; the knowledge graph and the Overseer; then one final run on the locked exam halves.");

  // ======================= 27. DOCUMENTATION =======================
  s = content("Closing"); head(s, "Documentation", "Evidence and status of deliverables");
  const docs = [["FaFileLines", "Project report", "Department format; to be reviewed with the guide", "In progress", K.esc],
    ["FaBookOpen", "IEEE-format paper", "Target: IEEE COMPSAC 2027, SEPT symposium. Full papers due 31 Jan 2027; 10 pages; double-blind", "In progress", K.esc],
    ["FaVideo", "Project video (2–3 min)", "Live demonstration: hook, a blocked action with its source, an unsure action", "Planned", K.slate],
    ["FaImage", "A3 poster", "In the department format", "In progress", K.esc],
    ["FaCodeBranch", "Code, tests, results", "Repository with the rule registry and its citation tests; 1,359 tests passed, 1 skipped", "Ongoing", K.navy2]];
  for (let i = 0; i < 5; i++) {
    const y = 1.7 + i * 0.98;
    card(s, 0.6, y, 12.15, 0.84, i % 2 ? K.paper : K.mist);
    s.addImage({ data: await ic(docs[i][0], K.navy), x: 0.85, y: y + 0.22, w: 0.4, h: 0.4 });
    T(s, docs[i][1], { x: 1.45, y, w: 3.0, h: 0.84, fontSize: 16, bold: true, color: K.navy, valign: "middle" });
    T(s, docs[i][2], { x: 4.45, y, w: 6.5, h: 0.84, fontSize: 13, color: K.slate, valign: "middle" });
    pill(s, 11.15, y + 0.2, 1.45, 0.44, docs[i][3], docs[i][4], K.paper, 12);
  }
  s.addNotes("Documentation status. The report and paper are being written. The paper targets IEEE COMPSAC 2027, the SEPT symposium on security, privacy and trust: full papers are due 31 January 2027, 10 pages including references, double-blind review. The video will show the live demonstration. Code and tests: 1,359 passed, 1 skipped, and every active rule has a citation test.");

  // ======================= 28. REFERENCES =======================
  s = content("Closing"); head(s, "References", "IEEE-style references");
  const refs = [
    "Hills et al., \"Distributed attacks in persistent-state AI control,\" arXiv:2607.02514, 2026.",
    "Kitaoka et al., MiniLab: distributed attacks by teams of agents, arXiv:2610.24052, Oct. 2026.",
    "Zhang et al., \"AGATE,\" arXiv:2609.30830, Sep. 2026.",
    "\"DEFER: DEterministic-First Enforcement with Residual judgment,\" arXiv:2610.07657, 2026.",
    "Liu et al., \"CARE: Pre-execution command verification for shell-executing LLM agents,\" in Proc. IEEE ISSRE, 2026, arXiv:2607.21642.",
    "\"CASPIAN,\" arXiv:2605.19240, 2026;  \"MAS-Guard,\" Oracle, arXiv:2610.28397, 2026.",
    "Milajerdi et al., \"HOLMES,\" in Proc. IEEE Symp. Security and Privacy (S&P), 2019, arXiv:1810.01594.",
    "Hossain et al., \"SLEUTH,\" in Proc. USENIX Security Symp., 2017.",
    "Pasquier et al., \"CamQuery,\" in Proc. ACM CCS, 2018, arXiv:1808.06049.",
    "MITRE, \"ATT&CK,\" version 20.1;  MITRE, \"ATLAS.\"",
    "MITRE, \"CWE\";  SigmaHQ, \"Sigma rules\";  gitleaks;  OpenSSF, \"malicious-packages.\"",
    "SWE-chat: dataset of real coding-agent sessions (Claude Code, Codex and others).",
  ];
  T(s, refs.map((r, i) => ({ text: `[${i + 1}]  ${r}`, options: { breakLine: i < refs.length - 1 } })), { x: 0.6, y: 1.65, w: 12.15, h: 5.1, fontSize: 15, color: K.ink, paraSpaceAfter: 8 });
  s.addNotes("References are limited to works cited in the project's research notes, with only the details recorded there; where a full title was not recorded, only the system name is given.");

  // ======================= 29. THANK YOU =======================
  s = pres.addSlide({ masterName: "DARK", sectionTitle: "Closing" });
  s.addImage({ data: await ic("FaShieldHalved", "1A2440"), x: 8.3, y: 0.6, w: 5.6, h: 6.4 });
  T(s, "Thank you", { x: 0.6, y: 2.2, w: 9, h: 1.1, fontFace: HF, fontSize: 60, bold: true, color: K.paper });
  T(s, "Questions and discussion", { x: 0.6, y: 3.3, w: 9, h: 0.5, fontSize: 22, color: K.saffron });
  T(s, `${D.pid}  ·  Guide: ${D.guide}`, { x: 0.6, y: 4.3, w: 9, h: 0.4, fontSize: 15, color: K.ice });
  T(s, FOOT, { x: 0.6, y: 4.75, w: 9.5, h: 0.4, fontSize: 15, color: K.ice });
  card(s, 0.6, 5.7, 0.9, 0.9, K.paper); s.addImage({ path: LOGO, altText: "PES University logo", x: 0.64, y: 5.74, w: 0.82, h: 0.82 });
  s.addNotes("Thank you. We welcome questions.");

  await pres.writeFile({ fileName: OUT });
  await applyTheme(OUT, THEME);
  console.log("written", OUT);
})().catch(e => { console.error(e); process.exit(1); });

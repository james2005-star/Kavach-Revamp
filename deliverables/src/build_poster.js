// Kavach — A3 landscape poster in the PES department layout (3 columns).
const pptxgen = require("pptxgenjs");
const React = require("react");
const ReactDOMServer = require("react-dom/server");
const sharp = require("sharp");
const fa = require("react-icons/fa6");
const path = require("path");

const K = { ink: "0B1220", navy: "1F2A5C", navy2: "2C3A78", saffron: "F7941D", saffronSoft: "FDEBD3", paper: "FFFFFF",
  mist: "F1F4F9", line: "D9E0EA", slate: "475569", muted: "64748B", allow: "15803D", allowSoft: "DCFCE7",
  esc: "B45309", escSoft: "FEF3C7", block: "B91C1C", blockSoft: "FEE2E2", ice: "C7D2FE" };
const HF = "Cambria", BF = "Calibri";
const TEAM = [["Ishani Chakraborty", "PES1UG23CS254"], ["Parv Parmar", "PES1UG23CS418"], ["Janya Mahesh", "PES1UG23CS259"], ["Pranitha Goduguluri", "PES1UG23CS441"]];

async function icon(name, color) {
  const svg = ReactDOMServer.renderToStaticMarkup(React.createElement(fa[name], { color: "#" + color, size: "256" }));
  return "image/png;base64," + (await sharp(Buffer.from(svg)).png().toBuffer()).toString("base64");
}

(async () => {
  const pres = new pptxgen();
  pres.defineLayout({ name: "A3L", width: 16.54, height: 11.69 });
  pres.layout = "A3L";
  pres.title = "Kavach — A3 Poster";
  pres.theme = { headFontFace: HF, bodyFontFace: BF };
  const s = pres.addSlide();
  s.background = { color: K.paper };
  const T = (text, o) => s.addText(text, Object.assign({ isTextBox: true, fontFace: BF, color: K.ink, margin: 0, valign: "top" }, o));
  const rr = (x, y, w, h, fill, line) => s.addShape(pres.shapes.ROUNDED_RECTANGLE, { x, y, w, h, fill: { color: fill }, line: { color: line || fill, width: 0.75 }, rectRadius: 0.1 });
  const ic = async (n, c) => icon(n, c);
  const header = async (x, y, w, label, iconName, color) => {
    rr(x, y, w, 0.5, color);
    s.addImage({ data: await ic(iconName, K.paper), x: x + 0.16, y: y + 0.1, w: 0.3, h: 0.3 });
    T(label, { x: x + 0.56, y, w: w - 0.7, h: 0.5, fontFace: HF, fontSize: 18, bold: true, color: K.paper, valign: "middle", charSpacing: 1 });
  };
  const bullets = (items, o) => T(items.map((t, i) => {
    const runs = Array.isArray(t) ? t : [[t, false]];
    return runs.map(([txt, b], j) => ({ text: txt, options: { bold: b, breakLine: j === runs.length - 1 && i < items.length - 1 } }));
  }).flat(), Object.assign({ fontSize: 13.5, paraSpaceAfter: 5 }, o));

  // ---------------- header band
  s.addShape(pres.shapes.RECTANGLE, { x: 0, y: 0, w: 16.54, h: 1.55, fill: { color: K.navy }, line: { color: K.navy } });
  rr(0.35, 0.18, 1.2, 1.2, K.paper); s.addImage({ path: path.join(__dirname, "assets/pes.png"), altText: "PES University logo", x: 0.4, y: 0.23, w: 1.1, h: 1.1 });
  T("KAVACH: A Deterministic Runtime Security Boundary for AI Coding Agents", { x: 1.8, y: 0.2, w: 12.9, h: 0.62, fontFace: HF, fontSize: 25, bold: true, color: K.paper, align: "center", valign: "middle" });
  T("Department of Computer Science and Engineering", { x: 1.8, y: 0.82, w: 12.9, h: 0.32, fontSize: 16, bold: true, color: K.ice, align: "center" });
  T("PES University, RR Campus, Bengaluru - 560085   ·   UE23CS441A Capstone Project Phase 3   ·   PW26_RB_03", { x: 1.8, y: 1.12, w: 12.9, h: 0.3, fontSize: 13, color: K.ice, align: "center" });
  s.addImage({ data: await ic("FaShieldHalved", K.saffron), x: 15.2, y: 0.33, w: 0.9, h: 0.9 });

  const colW = 5.1, gap = 0.27, x1 = 0.35, x2 = x1 + colW + gap, x3 = x2 + colW + gap, top = 1.8;

  // ---------------- column 1
  await header(x1, top, colW, "PROBLEM STATEMENT", "FaTriangleExclamation", "2B8FB5");
  bullets([
    [["Agents act with your privileges: ", true], ["AI coding agents (Copilot, Claude Code, Cursor) run shell commands, edit files and call web/MCP tools as the developer.", false]],
    [["One injection is enough: ", true], ["text hidden in a README, web page or tool output can make the agent read secrets and send them out, over several harmless-looking steps or via a sub-agent.", false]],
    [["Today's guards fail two ways: ", true], ["denylists silently miss what they have not seen; LLM judges always answer, can be manipulated, and add latency to every action.", false]],
  ], { x: x1 + 0.1, y: top + 0.62, w: colW - 0.2, h: 2.3 });

  await header(x1, top + 3.05, colW, "KEY FEATURES", "FaStar", "2B8FB5");
  const feats = [["FaCircleQuestion", "Typed abstention", "ESCALATE records why the rules could not decide"],
    ["FaScaleBalanced", "One-way AI contract", "AI only advises on ESCALATE; never causes or removes a BLOCK"],
    ["FaDoorOpen", "Egress-point checks", "destinations judged where data actually leaves"],
    ["FaSitemap", "Agent-tree memory", "taint shared by parent agents and sub-agents"],
    ["FaLayerGroup", "Bounded trace window", "same verdicts, constant cost in long sessions"]];
  for (let i = 0; i < feats.length; i++) {
    const y = top + 3.68 + i * 0.6;
    s.addShape(pres.shapes.OVAL, { x: x1 + 0.1, y: y + 0.04, w: 0.44, h: 0.44, fill: { color: i % 2 ? K.navy : K.saffron }, line: { color: K.paper } });
    s.addImage({ data: await ic(feats[i][0], K.paper), x: x1 + 0.2, y: y + 0.14, w: 0.24, h: 0.24 });
    T([{ text: feats[i][1] + ": ", options: { bold: true, color: K.navy } }, { text: feats[i][2], options: {} }], { x: x1 + 0.65, y, w: colW - 0.75, h: 0.55, fontSize: 13, valign: "middle" });
  }

  await header(x1, top + 6.85, colW, "RESULTS AND DISCUSSION", "FaChartColumn", "2B8FB5");
  const res = [["Real sessions interrupted (fresh, unseen)", "4.6% → 2.7%"], ["Harmful tool calls stopped (rogue-security)", "66/76 (44 B + 22 E)"],
    ["Compromised trajectories (DTap-Bench)", "36 B + 62 E of 100"], ["Blocked calls reviewed by hand", "40/42 harmless → fixed"],
    ["Latency at step 180", "823 → 26 ms"], ["Weakness audit (12 papers)", "33 → 40 of 42 tests"], ["Live AI tier (local 8B)", "0 BLOCKs changed"]];
  s.addTable([[{ text: "Measure", options: { bold: true, color: K.paper, fill: { color: K.navy } } }, { text: "Result", options: { bold: true, color: K.paper, fill: { color: K.navy } } }]]
    .concat(res.map((r, i) => [{ text: r[0], options: { fill: { color: i % 2 ? K.paper : K.mist } } }, { text: r[1], options: { bold: true, color: K.navy, fill: { color: i % 2 ? K.paper : K.mist } } }])),
    { x: x1 + 0.05, y: top + 7.4, w: colW - 0.1, colW: [3.05, 1.95], rowH: 0.245, fontFace: BF, fontSize: 11.5, border: { type: "solid", pt: 0.5, color: K.line }, margin: [2, 5, 2, 5], valign: "middle" });
  T("Baseline = Kavach before this phase's changes; final = the released version. B = BLOCK (explicit detection) · E = ESCALATE (fail-closed \"not sure\").", { x: x1 + 0.05, y: top + 9.42, w: colW - 0.1, h: 0.4, fontSize: 9.5, italic: true, color: K.muted });

  // ---------------- column 2
  await header(x2, top, colW, "OBJECTIVES", "FaBullseye", "6BA539");
  bullets([
    [["Enforce before execution: ", true], ["check every agent action inside real editors.", false]],
    [["Decide deterministically: ", true], ["every BLOCK cites an auditable rule.", false]],
    [["Abstain honestly: ", true], ["separate detection (BLOCK) from abstention (ESCALATE).", false]],
    [["Remember the session: ", true], ["secrets, provenance, sub-agent tree.", false]],
    [["Stay fast and measure honestly: ", true], ["milliseconds per check; blind, sealed and human-reviewed evaluation.", false]],
  ], { x: x2 + 0.1, y: top + 0.62, w: colW - 0.2, h: 2.3 });

  await header(x2, top + 3.05, colW, "PROPOSED METHODOLOGY", "FaGears", "6BA539");
  const steps = [["Intercept", "VS Code / Claude Code hook sends each proposed tool call to the local Kavach service."],
    ["Analyse", "VAULT, EXECUTOR and CHANNEL run in parallel; NAVIGATOR applies Invariant policies over the session."],
    ["Remember", "taint, provenance and an event ledger per agent tree, with a bounded trace window."],
    ["Decide", "the Speaker returns ALLOW, BLOCK or a typed ESCALATE; errors fail closed."],
    ["Advise (optional)", "a sanitized summary of an ESCALATE goes to an AI model that cannot override any rule."]];
  for (let i = 0; i < steps.length; i++) {
    const y = top + 3.68 + i * 0.74;
    s.addShape(pres.shapes.OVAL, { x: x2 + 0.1, y: y + 0.04, w: 0.46, h: 0.46, fill: { color: K.saffron }, line: { color: K.saffron } });
    T(String(i + 1), { x: x2 + 0.1, y: y + 0.04, w: 0.46, h: 0.46, fontSize: 15, bold: true, color: K.paper, align: "center", valign: "middle" });
    T([{ text: steps[i][0] + ". ", options: { bold: true, color: K.navy } }, { text: steps[i][1], options: {} }], { x: x2 + 0.68, y, w: colW - 0.78, h: 0.7, fontSize: 12.5 });
  }
  rr(x2 + 0.05, top + 7.45, colW - 0.1, 0.62, K.mist);
  T([{ text: "Tools: ", options: { bold: true, color: K.navy } }, { text: "Python 3.12 · FastAPI · Invariant Guardrails · bashlex AST · Node VS Code extension · 741 automated tests", options: {} }], { x: x2 + 0.2, y: top + 7.45, w: colW - 0.4, h: 0.62, fontSize: 12, valign: "middle" });

  // authors
  T("Authors:", { x: x2, y: top + 8.25, w: 2, h: 0.32, fontFace: HF, fontSize: 15, bold: true, color: K.navy });
  const people = TEAM.map(t => [t[0], t[1]]).concat([["Prof. Rajesh Banginwar", "Project Guide"]]);
  const pw = (colW) / 5;
  for (let i = 0; i < people.length; i++) {
    const cx = x2 + i * pw;
    s.addShape(pres.shapes.OVAL, { x: cx + (pw - 0.72) / 2, y: top + 8.62, w: 0.72, h: 0.72, fill: { color: K.mist }, line: { color: i === 4 ? K.saffron : K.navy2, width: 1.5, dashType: "dash" } });
    T("photo", { x: cx + (pw - 0.72) / 2, y: top + 8.62, w: 0.72, h: 0.72, fontSize: 9, color: K.muted, align: "center", valign: "middle", italic: true });
    T([{ text: people[i][0], options: { bold: true, breakLine: true } }, { text: people[i][1], options: { color: K.muted, fontSize: 8.5 } }], { x: cx, y: top + 9.38, w: pw, h: 0.55, fontSize: 9.5, align: "center", color: K.navy });
  }

  // ---------------- column 3
  await header(x3, top, colW, "SYSTEM ARCHITECTURE", "FaSitemap", "8E6CC0");
  const box = (x, y, w, h, fill, title, sub, col = K.paper) => {
    rr(x, y, w, h, fill);
    T([{ text: title, options: { bold: true, fontSize: 12.5, breakLine: !!sub } }].concat(sub ? [{ text: sub, options: { fontSize: 9.5 } }] : []), { x, y, w, h, align: "center", valign: "middle", color: col });
  };
  const arr = (x, y, w, h, c = K.slate) => s.addShape(pres.shapes.LINE, { x, y, w, h, line: { color: c, width: 1.5, endArrowType: "triangle" } });
  const ax = x3 + 0.1, ay = top + 0.75;
  box(ax, ay, 1.45, 0.75, K.slate, "AI agent", "Copilot · Claude");
  arr(ax + 1.45, ay + 0.375, 0.3, 0);
  box(ax + 1.75, ay, 1.4, 0.75, K.navy2, "Editor hook", "PreToolUse");
  arr(ax + 3.15, ay + 0.375, 0.3, 0);
  box(ax + 3.45, ay, 1.45, 0.75, K.navy, "Coordinator", "agent tree");
  arr(x3 + colW / 2, ay + 0.75, 0, 0.3);
  rr(ax, ay + 1.1, 4.9, 1.0, K.mist, K.line);
  const mins = [["FaKey", "VAULT"], ["FaTerminal", "EXECUTOR"], ["FaRoute", "CHANNEL"]];
  for (let i = 0; i < 3; i++) {
    const bx = ax + 0.15 + i * 1.6;
    rr(bx, ay + 1.22, 1.45, 0.76, K.paper, K.line);
    s.addImage({ data: await ic(mins[i][0], K.saffron), x: bx + 0.1, y: ay + 1.42, w: 0.34, h: 0.34 });
    T(mins[i][1], { x: bx + 0.48, y: ay + 1.22, w: 0.95, h: 0.76, fontSize: 11.5, bold: true, color: K.navy, valign: "middle" });
  }
  arr(x3 + colW / 2, ay + 2.1, 0, 0.3);
  box(ax + 0.9, ay + 2.4, 3.1, 0.7, K.navy, "NAVIGATOR", "Invariant policies POL-001…011 + session ledger");
  arr(x3 + colW / 2, ay + 3.1, 0, 0.3);
  box(ax + 1.4, ay + 3.4, 2.1, 0.6, K.saffron, "Speaker", "worst verdict wins", K.ink);
  arr(x3 + colW / 2, ay + 4.0, 0, 0.25);
  const pills = [["ALLOW", K.allow], ["ESCALATE", K.esc], ["BLOCK", K.block]];
  for (let i = 0; i < 3; i++) { rr(ax + 0.3 + i * 1.5, ay + 4.3, 1.35, 0.42, pills[i][1]); T(pills[i][0], { x: ax + 0.3 + i * 1.5, y: ay + 4.3, w: 1.35, h: 0.42, fontSize: 12, bold: true, color: K.paper, align: "center", valign: "middle" }); }
  rr(ax + 0.3, ay + 4.9, 4.3, 0.55, K.escSoft, K.esc);
  T([{ text: "Tier 2 (optional AI): ", options: { bold: true, color: K.esc } }, { text: "only on ESCALATE · cannot BLOCK or override", options: {} }], { x: ax + 0.4, y: ay + 4.9, w: 4.1, h: 0.55, fontSize: 11.5, valign: "middle", align: "center" });

  await header(x3, top + 6.55, colW, "CONCLUSION AND FUTURE WORK", "FaFlagCheckered", "8E6CC0");
  bullets([
    [["Key point: ", true], ["separating deterministic enforcement from AI reasoning gives explainable, fail-closed protection at the tool-call boundary.", false]],
    [["Honest trade-off: ", true], ["Kavach blocks more attacks than CARE on 3 of 4 tests and abstains instead of guessing, at the cost of more \"are you sure?\" prompts.", false]],
    [["Future work: ", true], ["the AI tier with a frontier model (a small local model rarely helped), re-measuring new agents with the format layer, byte-level information-flow tracking.", false]],
    [["Applications: ", true], ["CI/CD agents, enterprise MCP gateways, healthcare and finance data agents, browser agents.", false]],
  ], { x: x3 + 0.1, y: top + 7.15, w: colW - 0.2, h: 2.75, fontSize: 12.5 });

  await pres.writeFile({ fileName: path.join(__dirname, "out/Kavach_A3_Poster.pptx") });
  console.log("written");
})().catch(e => { console.error(e); process.exit(1); });

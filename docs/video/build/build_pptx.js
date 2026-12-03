// Builds docs/video/build/kavach-explainer-frames.pptx: one frame per slide, as a full-slide image,
// in story order, with the narration in the speaker notes.  Run:  node docs/video/build/build_pptx.js
const path = require("path");
const fs = require("fs");
const pptxgen = require(path.join(__dirname, "../../../deliverables/src/node_modules/pptxgenjs"));
const scenes = JSON.parse(fs.readFileSync(path.join(__dirname, "scenes.json"), "utf8"));
const pptx = new pptxgen();
pptx.layout = "LAYOUT_16x9"; // 10 x 5.625 in
pptx.title = "Kavach: a security system for teams of AI coding agents (explainer frames)";
for (const s of scenes) {
  const img = path.join(__dirname, "frames", s.frame + ".png");
  if (!fs.existsSync(img)) throw new Error("missing frame " + img);
  const slide = pptx.addSlide();
  slide.background = { color: "FBFAF7" };
  slide.addImage({ path: img, x: 0, y: 0, w: 10, h: 5.625 });
  const head = s.scene === "deck" ? "Resources slide (deck only)." : "Scene " + s.scene.slice(1).replace(/^0/, "") + ": " + s.title + ".";
  slide.addNotes(head + "\nNarration: " + s.narration + "\nAll figures are on practice data.");
}
pptx.writeFile({ fileName: path.join(__dirname, "kavach-explainer-frames.pptx") }).then((f) => console.log("wrote", f, scenes.length, "slides"));

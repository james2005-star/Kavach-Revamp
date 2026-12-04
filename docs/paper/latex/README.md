# Paper LaTeX: how to put it into Overleaf

The paper is split into one main file and one file per drafted section.

```
docs/paper/latex/main.tex            main file (IEEE conference template, IEEEtran)
docs/paper/latex/sections/threat.tex Section 2, Threat model and scope
docs/paper/latex/sections/design.tex Section 3, Design (DECIDE, WATCH, KNOW; Fig. 1 placeholder)
docs/paper/latex/sections/related.tex Section 7, Related work
docs/paper/references.bib            bibliography (one folder up)
```

Introduction, Evaluation, What did not work, Limitations and Conclusion are still `\todo` in `main.tex`;
they wait for the final locked-half results.

## Steps in Overleaf

1. Open the Overleaf project (the one created from the IEEE Conference Template).
2. Replace the project's `main.tex` with `docs/paper/latex/main.tex` (copy and paste the whole file).
   It now has two extra commands near the top (`\claimD`, `\claimM`) and three `\input{sections/...}` lines.
3. In the Overleaf file tree, create a folder named exactly `sections` next to `main.tex`.
4. Upload `threat.tex`, `design.tex` and `related.tex` into that `sections` folder
   (or create each file there and paste its contents). The names must match the `\input` lines.
5. Upload `docs/paper/references.bib` to the project root, next to `main.tex`, named `references.bib`.
   `main.tex` reads it with `\bibliography{references}`.
6. Make sure `IEEEtran.cls` is in the project (the Overleaf IEEE template includes it). Compile with pdfLaTeX.

The final tree in Overleaf:

```
main.tex
references.bib
IEEEtran.cls          (from the template)
sections/threat.tex
sections/design.tex
sections/related.tex
```

## What you will see in the PDF

- Red `[TODO: ...]` marks: places where a number, a citation, a status check or an owner decision is still
  missing. `\todo{cite: ...}` means the source is not yet in `references.bib`; `\todo{number: ...}` means the
  number must be re-counted at the frozen commit. Nothing was filled in from memory.
- Small `[design]` and `[measured]` labels after claims. `[design]` = design analysis (true by construction
  under the conditions in Section 2, not measured). `[measured]` = measured; the number, file and commit are in a
  `% source:` comment next to it in the `.tex` file. To hide the labels later, change the two
  `\newcommand` lines for `\claimD` and `\claimM` in `main.tex` to print nothing.
- BibTeX warns "need author or key" for many entries. This is expected: author fields were left out of
  `references.bib` on purpose until they are checked at the publisher page.

## Double-blind

The PDF has no names, no affiliation and no repository links. The `.tex` files contain `% source:` comments
with branch names and commit ids; comments do not appear in the PDF. If the source files themselves are ever
uploaded anywhere reviewers can see them (for example arXiv), strip the comments first.

## Checked locally

`IEEEtran.cls` is not installed on this Mac, so the files were test-compiled with the `article` class in a
scratch copy: no LaTeX errors and no undefined references. Page count and layout must be checked in Overleaf
with the real template.

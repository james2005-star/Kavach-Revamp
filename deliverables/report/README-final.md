# ESA report: the final file

**Submit `Kavach_ESA_Report_Final.pdf` (45 pages).** It is put together as follows:

1. `Kavach_Report_Page_1-2.pdf`: cover and certificate (2 pages)
2. `Kavach_Report_Page_3-8.pdf`: declaration, acknowledgement, abstract, contents, list of figures, list of tables (6 pages)
3. `Kavach_Report_Chapters_1-9.pdf`: chapters 1–9 and references (37 pages, numbered 1–37 as in the contents)

Left out on purpose:

- `Kavach_Report_Page_9.docx` is a "CHAPTER-1 INTRODUCTION" divider page.
- `Kavach_Report_Page_10_Chapter1.docx` holds the first pages of chapter 1.

Chapters 1–9 already begin with the chapter 1 heading and the full introduction, so adding either of these files
repeats the introduction.

Fixes of 7 Dec 2026 (in `src/fill_report.py`, pages 1–2):

- **PES logo cut off on the cover.** The template sets 0.83 line spacing on the logo's line, and Word and LibreOffice
  cut an inline picture to the line height. Logo lines now use single spacing.
- **PES logo missing on the certificate.** The script dropped "blank" lines by position, and the logo's line has no
  text, so it was dropped too. Lines that hold a picture are now kept.
- **Cover spilling onto page 2.** "Pranitha Goduguluri" wrapped, which pushed the address line onto the certificate
  page, and the address then appeared twice there. The name column is wider, the certificate starts on its own page,
  and two spare blank lines were removed.

Pages 3–8 and the chapters are unchanged. A re-run of the script gives the same text in every other part.

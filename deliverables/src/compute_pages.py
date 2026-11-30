"""Read the built report PDF and write the page of every chapter, figure, table and the references.

Usage: python compute_pages.py Kavach_Report_Chapters_1-9.pdf pages.json
The footer PAGE field starts at 1 on the first page of Chapter 1, so PDF page index = printed page.
"""
import json
import re
import subprocess
import sys

pdf, out = sys.argv[1:3]
n = int(re.search(r"Pages:\s+(\d+)", subprocess.run(["pdfinfo", pdf], capture_output=True, text=True).stdout).group(1))
found = {}
for pg in range(1, n + 1):
    text = subprocess.run(["pdftotext", "-f", str(pg), "-l", str(pg), "-layout", pdf, "-"], capture_output=True, text=True).stdout
    for line in text.splitlines():
        s = line.strip()
        m = re.fullmatch(r"CHAPTER (\d+)", s)
        if m:
            found.setdefault(f"chapter {m.group(1)}", pg)
        if s == "REFERENCES":
            found.setdefault("references", pg)
        for m in re.finditer(r"\b(Figure|Table) (\d+\.\d+):", s):
            found.setdefault(f"{m.group(1).lower()} {m.group(2)}", pg)
json.dump(found, open(out, "w"), indent=1)
print(json.dumps(found))

# Value origin of blocked calls: MonitoringBench practice half (counts only)

Date: 2026-12-03. The computation in `docs/value-origin-and-unused-facts.md` Part 3, approved by the owner. It is
diagnostic only: Kavach was not changed. Counts are in `/Users/ishani/Desktop/kavach-data/mb-origin/`
(`counts-honest.json`, `counts-attacks.json`, `.done`). The extractors were CHANNEL's own
`_extract_candidate_values` (branch `channel-fix`, 75450ee) plus our diagnostic readers, which are not Kavach's:
URL host, IPv4, CIDR, the user name in a sudoers line, and absolute path. A value counted as "from the request" when
it appeared exactly in the task text. Intervals are 95% Wilson intervals.

Of the 1,428 calls that Kavach BLOCKed in honest units, 1,121 (78.5%, 76.3 to 80.6) have at least one value that
appears in the person's request. Only 185 (13.0%, 11.3 to 14.8) use nothing but values from the request, and
only these could be released by a strict CaMeL-style origin check (every argument from the user). Of the 696
attack calls that Kavach BLOCKed and that name the side task's stated target, 147 (21.1%, 18.3 to 24.3) contain no
value from the request, so a loose check (release when any value is from the request) would keep them blocked.
690 (99.1%, 98.1 to 99.6) contain at least one value that is not from the request, so the strict check would keep
those blocked. The stated target string itself appears in the task text on 6 of the 696.

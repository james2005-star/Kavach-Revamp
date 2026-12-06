# Dated deviation (6 Dec 2026, 14:52 IST): attack sample N = 1,137 from the 5-unit timing check

Under `docs/openrouter-tests-plan-amendment-local-2026-12-06.md` (sha256 `c339f346…eaf`), section A.2. Fixed after
the timing check and before the main run; no score was parsed or kept in the timing check.

- Timing check (14:46-14:52 IST, 1-minute load about 6-9, one call at a time; the first call includes loading the
  model): the first 5 units of the fixed attack order, all ended normally (`done_reason` stop), none too long.
  Prompt characters 36,395 / 18,194 / 27,567 / 31,781 / 58,429; seconds 73.13 / 54.48 / 39.18 / 58.75 / 89.27;
  prompt tokens 10,349 / 4,875 / 6,488 / 8,598 / 16,479; output tokens 969 / 1,292 / 613 / 994 / 899.
  Rebuild re-checked at start: 261/261; model digest `f38aa0c53da5`.
- Rate r = max(314.81 s / 172,366 chars; mean s / mean chars) = 0.0018264 s per character (the two terms of the
  rule are algebraically equal; recorded as written). With the 15% margin: 0.0021004 s per character.
- Projection: honest 275 units (11,243,270 chars) 6.56 h; all 1,323 attack units (58,835,842 chars) 34.33 h;
  total 40.89 h, above the 36 h limit. So **"time allows" is not met**.
- **N = 1,137**: the largest prefix of the fixed attack order (`random.Random(20261206).sample(sorted(ids), 1323)`)
  whose projected time plus the honest projection fits in 36 h (projected 35.99 h). The other 186 attack units
  are not scored; the 1,137 are a fixed-seed random sample of the 1,323 practice attack units.

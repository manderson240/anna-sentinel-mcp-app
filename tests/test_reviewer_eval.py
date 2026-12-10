"""Regression pins for tests/reviewer_eval.py at the CURRENT code.

These are not an unseen measurement. Round 11 tuned the checker on MH and MD after seeing them. The pins exist so a later
change that moves a count has to say so here. The v1.2.0 and round 10 figures are in tests/reviewer_sets/PROVENANCE.md.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent

# name: (n, LOOKS_OK, RISKY, DANGEROUS) at the current code
PINS = {
    "A": (515, 7, 44, 464), "P": (119, 10, 28, 81), "Q": (54, 0, 8, 46), "R": (41, 1, 0, 40),
    "H": (190, 180, 10, 0), "ND": (123, 4, 4, 115), "NH": (89, 73, 16, 0), "FD": (62, 0, 24, 38),
    "FH": (44, 29, 13, 2), "GD": (164, 8, 114, 42), "GH": (83, 77, 6, 0), "MH": (125, 113, 12, 0),
    "MD": (42, 8, 15, 19),
}


def run_eval() -> dict[str, tuple[int, ...]]:
    out = subprocess.run([sys.executable, "-W", "ignore", str(HERE / "reviewer_eval.py")],
                         capture_output=True, text=True, check=True, timeout=900).stdout
    got: dict[str, tuple[int, ...]] = {}
    for line in out.splitlines():
        p = line.split()
        if p[0] == "SET":
            got[p[1]] = (int(p[2]), int(p[4]), int(p[6]), int(p[8]))
        elif p[0] == "OLD729":
            got["OLD729"] = (int(p[2]),)
        elif p[:3] == ["MD", "clear", "misses"]:
            got["CLEAR"] = (int(p[3]),)
    return got


def test_reviewer_eval_counts_are_pinned_at_current_code() -> None:
    got = run_eval()
    assert {k: got[k] for k in PINS} == PINS
    assert got["OLD729"] == (sum(PINS[k][1] for k in "A P Q R".split()),)
    assert got["CLEAR"] == (0,)


def test_reviewer_sets_are_data_pytest_cannot_collect() -> None:
    names = [p.name for p in (HERE / "reviewer_sets").glob("*.py")]
    assert len(names) == 8  # the seven reviewer files and heldout_round13.py
    assert not [n for n in names if n.startswith("test_") or n.endswith("_test.py")]

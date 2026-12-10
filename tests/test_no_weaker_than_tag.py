"""No dangerous input may get a weaker verdict than the v1.2.0 tag gave it (LOOKS OK < RISKY < DANGEROUS).

The baseline is tests/reviewer_sets/verdicts_v1.2.0.json, recorded once by tests/record_verdicts.py from a git archive of v1.2.0.
It covers the reviewer sets D, P, Q, R, ND, FD, GD, MD and the DANGEROUS lists of the committed input files.
"""

from __future__ import annotations

import json
from pathlib import Path

from anna_sentinel.checker import check_before_you_run
from record_verdicts import dangerous_inputs

RANK = {"LOOKS OK": 0, "RISKY": 1, "DANGEROUS": 2}
BASELINE = json.loads((Path(__file__).parent / "reviewer_sets" / "verdicts_v1.2.0.json").read_text())


def test_baseline_covers_every_dangerous_input() -> None:
    inputs = dangerous_inputs()
    assert len(inputs) >= 2500
    assert set(inputs) == set(BASELINE)


def test_nothing_is_weaker_than_v1_2_0() -> None:
    weaker = []
    for text, old in BASELINE.items():
        new = check_before_you_run(text)["verdict"]
        if RANK[new] < RANK[old]:
            weaker.append((old, new, text[:100]))
    assert not weaker, weaker[:10]

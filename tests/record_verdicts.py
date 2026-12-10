"""Collect every dangerous input in the repo and record the checker's verdict for each.

Usage: python tests/record_verdicts.py --src <dir holding anna_sentinel> --out verdicts.json
I ran it once from a `git archive` of the v1.2.0 tag to make tests/reviewer_sets/verdicts_v1.2.0.json. The no-weaker test
compares the current code against that file. The inputs are text for the checker to read. Nothing here runs them.
"""

from __future__ import annotations

import argparse
import glob
import json
import runpy
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parent
REVIEWER_DANGEROUS = [("probes_a.py", "D"), ("probes_b.py", "P"), ("probes_b.py", "Q"), ("probes_b.py", "R"), ("n.py", "ND"),
                      ("f.py", "FD"), ("g.py", "GD"), ("m.py", "MD")]


def _text(item) -> str:
    return item[1] if isinstance(item, tuple) else item


def dangerous_inputs() -> list[str]:
    """Reviewer dangerous sets plus the DANGEROUS and RISKY_AT_LEAST lists of the committed input files, deduplicated."""
    out: dict[str, None] = {}
    for fname, var in REVIEWER_DANGEROUS:
        for t in runpy.run_path(str(TESTS / "reviewer_sets" / fname))[var]:
            out[t] = None
    files = sorted(glob.glob(str(TESTS / "dev_inputs_round*.py")) + glob.glob(str(TESTS / "fresh_inputs*.py")) + [str(TESTS / "eval_inputs.py")])
    for f in files:
        ns = runpy.run_path(f)
        for var in ("DANGEROUS",):
            for items in ns.get(var, {}).values():
                for it in items:
                    out[_text(it)] = None
        for it in ns.get("RISKY_AT_LEAST", []):
            out[_text(it)] = None
    for t in runpy.run_path(str(TESTS / "judge_cases.py"))["bad"].values():
        out[t] = None
    return list(out)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    src = str(Path(args.src).resolve())
    sys.path.insert(0, src)
    import anna_sentinel.checker as checker

    assert str(Path(checker.__file__).resolve()).startswith(src), checker.__file__
    verdicts = {t: checker.check_before_you_run(t)["verdict"] for t in dangerous_inputs()}
    Path(args.out).write_text(json.dumps(verdicts, indent=0, sort_keys=True) + "\n")
    print(len(verdicts), "inputs recorded")


if __name__ == "__main__":
    main()

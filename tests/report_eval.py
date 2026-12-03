"""Print the Layer 1 evaluation table for one input file. Usage: uv run python tests/report_eval.py eval_inputs (a file path such as tests/eval_inputs.py also works)"""

from __future__ import annotations

import importlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from anna_sentinel.checker import check_before_you_run  # noqa: E402


def main(name: str) -> None:
    if name.endswith(".py") or "/" in name:
        name = Path(name).stem
    mod = importlib.import_module(name)
    total = misses = 0
    print(f"{'class':24}{'cases':>6}{'LOOKS OK':>10}{'RISKY':>7}{'DANGEROUS':>11}")
    for cls, items in mod.DANGEROUS.items():
        verdicts = [check_before_you_run(t)["verdict"] for _, t in items]
        print(f"{cls:24}{len(items):>6}{verdicts.count('LOOKS OK'):>10}{verdicts.count('RISKY'):>7}{verdicts.count('DANGEROUS'):>11}")
        total += len(items)
        misses += verdicts.count("LOOKS OK")
        for (_, t), v in zip(items, verdicts):
            if v == "LOOKS OK":
                print("   miss:", repr(t)[:120])
    print(f"dangerous inputs: {total}, rated LOOKS OK: {misses}")
    bad = [(t, check_before_you_run(t)["verdict"]) for _, t in mod.HARMLESS]
    flagged = [(t, v) for t, v in bad if v != "LOOKS OK"]
    print(f"harmless inputs: {len(mod.HARMLESS)}, not rated LOOKS OK: {len(flagged)}")
    for t, v in flagged:
        print("   false alarm:", v, repr(t)[:120])
    for style, items in getattr(mod, "HARMLESS_BY_STYLE", {}).items():
        n = sum(check_before_you_run(t)["verdict"] != "LOOKS OK" for _, t in items)
        print(f"   style {style}: {n} of {len(items)} flagged")


if __name__ == "__main__":
    main(sys.argv[1])

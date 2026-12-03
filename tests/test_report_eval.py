"""report_eval.py takes a bare module name or a file path."""

import subprocess
import sys
from pathlib import Path

TESTS = Path(__file__).resolve().parent


def _run(arg: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, str(TESTS / "report_eval.py"), arg], capture_output=True, text=True, cwd=TESTS.parent)


def test_bare_name_and_file_path_give_the_same_table():
    bare = _run("eval_inputs")
    path = _run("tests/eval_inputs.py")
    assert bare.returncode == 0 and path.returncode == 0, path.stderr
    assert bare.stdout == path.stdout
    assert "dangerous inputs:" in path.stdout

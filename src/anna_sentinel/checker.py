"""check_before_you_run: one pasted command or script in, one plain verdict out."""

from __future__ import annotations

import ast
import re
import warnings
from typing import Any

from anna_sentinel.shell_rules import LINE_CAP, RULES, Rule, check_shell, logical_lines, strip_comment, long_line_finding as _long_line_finding
from anna_sentinel.py_check import python_findings
from anna_sentinel.py_signals import python_signals
from anna_sentinel.signals import analyze, normalize

warnings.filterwarnings("ignore", category=SyntaxWarning)  # pasted text is parsed, never run

MAX_CHARS = 50_000
BLOCK_MAX = 4000
TOTAL_MAX = 16000
MAX_FINDING_BLOCKS = 6
LINE_SHOWN = 300
LONG_LINE = LINE_CAP

CAVEAT = "This is an automatic check of what the text can do. It can miss things, so LOOKS OK is not a promise that something is safe."

_PS_HINT = re.compile(
    r"\b(?:Get|Set|New|Add|Remove|Invoke|Start|Stop|Out|Write|Import)-[A-Z]\w+|\$env:|\$PSVersionTable|\b(?:iwr|irm|iex)\b"
    r"|\b(?:powershell|pwsh)(?:\.exe)?\b|-ExecutionPolicy",
    re.IGNORECASE,
)
_PY_HINT = re.compile(r"^\s*(?:import \w|from [\w.]+ import |def \w+\(|class \w+|print\()", re.MULTILINE)
_PY_NODES = (ast.Import, ast.ImportFrom, ast.Call, ast.Assign, ast.FunctionDef, ast.ClassDef, ast.For, ast.While, ast.With)
_PY_C = re.compile(r"""\bpython[\d.]*\s+-c\s+(?:"((?:[^"\\]|\\.)*)"|'([^']*)')""", re.IGNORECASE)


def clean(text: str) -> str:
    """Strip markdown fence marks and leading prompts like '$ ' or 'PS> '. Keep everything else on the line."""
    lines = []
    for ln in text.replace("\r\n", "\n").split("\n"):
        if re.fullmatch(r"\s*```[\w+-]*\s*", ln):
            continue
        lines.append(re.sub(r"^\s*(?:\$|PS [^>]*>|PS>|>)\s+", "", ln.replace("```", "")))
    return "\n".join(lines).strip("\n")


def detect_language(text: str) -> str:
    first = text.lstrip().split("\n", 1)[0]
    if first.startswith("#!"):
        return "python" if "python" in first else "shell"
    if _PS_HINT.search(text) and not _PY_HINT.search(text):
        return "powershell"
    if _PY_HINT.search(text):
        return "python"
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return "shell"
    return "python" if any(isinstance(n, _PY_NODES) for n in ast.walk(tree)) else "shell"


def _python_c_findings(text: str, rules: tuple[Rule, ...]) -> list[dict]:
    """Check the code inside python -c '...' one-liners."""
    out = []
    for n, line in logical_lines(text):
        for m in _PY_C.finditer(strip_comment(line)):
            code = m.group(1) if m.group(1) is not None else m.group(2)
            for f in python_findings(code.replace('\\"', '"'), rules):
                if f["rule"] != "python-unreadable":
                    out.append({**f, "line": n, "text": line.strip()})
    return out


def _verdict(findings: list[dict]) -> str:
    if any(f["severity"] == "danger" for f in findings):
        return "DANGEROUS"
    return "RISKY" if findings else "LOOKS OK"


def _shown(line: str) -> str:
    line = line.replace("```", "'''")
    return line if len(line) <= LINE_SHOWN else line[:LINE_SHOWN] + " ... (cut)"


def _blocks(verdict: str, language: str, findings: list[dict]) -> list[dict]:
    head = {"DANGEROUS": "## DANGEROUS. Do not run this.",
            "RISKY": "## RISKY. Read it closely before you run it.",
            "LOOKS OK": "## LOOKS OK. I found nothing risky in what this can do."}[verdict]
    names = {"shell": "bash or zsh", "powershell": "PowerShell", "python": "Python"}
    by_line: dict[int, list[dict]] = {}
    for f in findings:
        by_line.setdefault(f["line"], []).append(f)
    blocks = [f"{head}\n\nChecked as {names[language]}. {len(by_line)} line(s) flagged.\n\n_{CAVEAT}_"]
    groups = list(by_line.items())
    for n, fs in groups[:MAX_FINDING_BLOCKS]:
        level = "danger" if any(f["severity"] == "danger" for f in fs) else "risky"
        txt = f"**Line {n}** ({level})\n\n```\n{_shown(fs[0]['text'])}\n```"
        for f in fs:
            txt += f"\n\n**Why:** {f['why']}"
            if f["safer"]:
                txt += f"\n**Safer:** {f['safer']}"
        blocks.append(txt)
    if len(groups) > MAX_FINDING_BLOCKS:
        blocks.append(f"{len(groups) - MAX_FINDING_BLOCKS} more flagged line(s) are in the structured result.")
    return [{"type": "markdown", "text": b[:BLOCK_MAX]} for b in blocks][:8]


_RANK = {"danger": 2, "risky": 1}


def _merge(rule_findings: list[dict], signal_findings: list[dict]) -> list[dict]:
    """Signal findings that say nothing new about a line already flagged as strongly are dropped."""
    out = list(rule_findings)
    for f in signal_findings:
        if not any(g["line"] == f["line"] and _RANK[g["severity"]] >= _RANK[f["severity"]] for g in rule_findings):
            out.append(f)
    return out


def check_before_you_run(text: str, rules: tuple[Rule, ...] = RULES, *, signals: bool = True,
                         disabled: frozenset[str] = frozenset()) -> dict[str, Any]:
    """Layer 1, no network. `signals=False` runs the rule table alone. `disabled` switches capabilities off (used by tests)."""
    text = clean(str(text))
    too_long = len(text) > MAX_CHARS
    text = text[:MAX_CHARS]
    language = detect_language(text)
    if not text.strip():
        return {"verdict": "NOTHING TO CHECK", "language": "none", "findings": [], "caveat": CAVEAT,
                "error": "Paste the command or script to check.",
                "_display": {"blocks": [{"type": "markdown", "text": "## NOTHING TO CHECK\n\nPaste the command or script you want checked."}]}}
    norm = normalize(text)
    sig: list[dict] = []
    if language == "python":
        findings = python_findings(text, rules)
        if any(f["rule"] == "python-unreadable" for f in findings):
            # Unparseable: a mixed paste of shell and Python. Shell rules still run on every line.
            findings = [f for f in findings if f["rule"] != "python-unreadable"] + check_shell(norm.text, rules, not norm.tampered)
            if signals:
                sig = analyze(text, disabled)[0]
            first = next((ln for ln in text.split("\n") if ln.strip()), "")
            if not findings and not sig and _PY_HINT.match(first):  # reads as Python from line one, yet will not parse
                findings = python_findings(text, rules)
        elif signals:
            try:
                sig = python_signals(ast.parse(text), text.split("\n"), disabled)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                sig = []
        for n, line in enumerate(text.split("\n"), 1):
            if len(line) > LONG_LINE:
                findings.append(_long_line_finding(n, line))
    else:
        findings = check_shell(norm.text, rules, not norm.tampered) + _python_c_findings(norm.text, rules)
        if signals:
            sig = analyze(text, disabled)[0]
    findings = _merge(findings, sig)
    if too_long:
        findings.append({"rule": "input-too-long", "severity": "risky", "line": 1, "text": text.split("\n", 1)[0],
                         "why": f"I only read the first {MAX_CHARS} characters, so the rest is unchecked.",
                         "safer": "Paste a shorter piece, or read the whole thing yourself first."})
    findings.sort(key=lambda f: (f["line"], f["severity"] != "danger"))
    verdict = _verdict(findings)
    blocks = _blocks(verdict, language, findings)
    if norm.changed and signals:
        blocks.insert(1, {"type": "markdown", "text": "I had to undo disguises in this text before I could read it" + (f" ({'; '.join(dict.fromkeys(norm.notes))})" if norm.notes else "") + ". Disguised text is a warning sign by itself."})
        blocks = blocks[:8]
    return {"verdict": verdict, "language": language, "findings": findings, "caveat": CAVEAT, "second_opinion": {"used": False, "reason": "not asked"},
            "normalization": {"changed": norm.changed, "obfuscated": norm.obfuscated},
            "_display": {"blocks": blocks}}

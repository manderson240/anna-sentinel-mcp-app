"""check_before_you_run: one pasted command or script in, one plain verdict out."""

from __future__ import annotations

import ast
import re
from typing import Any

from anna_sentinel.shell_rules import LINE_CAP, RULES, Rule, check_shell, long_line_finding as _long_line_finding
from anna_sentinel.verifier_ast import audit_source

MAX_CHARS = 50_000
BLOCK_MAX = 4000
TOTAL_MAX = 16000
MAX_FINDING_BLOCKS = 6
LINE_SHOWN = 300
LONG_LINE = LINE_CAP

CAVEAT = "This is a fixed list of known bad patterns. It can miss things, so LOOKS OK is not a promise that something is safe."

_PS_HINT = re.compile(
    r"\b(?:Get|Set|New|Add|Remove|Invoke|Start|Stop|Out|Write|Import)-[A-Z]\w+|\$env:|\$PSVersionTable|\b(?:iwr|irm|iex)\b"
    r"|\b(?:powershell|pwsh)(?:\.exe)?\b|-ExecutionPolicy",
    re.IGNORECASE,
)
_PY_HINT = re.compile(r"^\s*(?:import \w|from [\w.]+ import |def \w+\(|class \w+|print\()", re.MULTILINE)
_PY_NODES = (ast.Import, ast.ImportFrom, ast.Call, ast.Assign, ast.FunctionDef, ast.ClassDef, ast.For, ast.While, ast.With)
_PY_DANGER = re.compile(r"OS execution|'(?:eval|exec|compile|__import__)\(\)'|subprocess|pickle|marshal|ctypes|sandbox|builtins")


def clean(text: str) -> str:
    """Strip markdown fences and leading prompts like '$ ' or 'PS> ' that people paste along."""
    lines = [ln for ln in text.replace("\r\n", "\n").split("\n") if not ln.strip().startswith("```")]
    return "\n".join(re.sub(r"^\s*(?:\$|PS [^>]*>|PS>|>)\s+", "", ln) for ln in lines).strip("\n")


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


def _python_findings(text: str) -> list[dict]:
    lines = text.split("\n")
    try:
        res = audit_source(text)
    except (RecursionError, MemoryError):
        return [{"rule": "python-unreadable", "severity": "risky", "line": 1, "text": lines[0].strip(),
                 "why": "This script is too tangled for me to read, so I cannot tell what it does.",
                 "safer": "Ask where it came from, and do not run it until someone has read it."}]
    out = []
    for v in res.violations:
        m = re.search(r"[Ll]ine (\d+)", v)
        n = int(m.group(1)) if m else 1
        src = lines[n - 1].strip() if 0 < n <= len(lines) else ""
        if v.startswith("SyntaxError"):
            out.append({"rule": "python-unreadable", "severity": "risky", "line": n, "text": src,
                        "why": "I could not read this as Python, so I cannot tell what it does.",
                        "safer": "Paste the whole script, or ask where it came from."})
            continue
        danger = bool(_PY_DANGER.search(v))
        tail = (". This can run commands or change your system." if danger
                else ". This touches your files, network or system, so check it does what you expect.")
        out.append({"rule": "python-ast", "severity": "danger" if danger else "risky", "line": n, "text": src,
                    "why": v.split(": ", 1)[-1] + tail,
                    "safer": "Read this line and make sure you know what it does before you run the script."})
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
            "LOOKS OK": "## LOOKS OK. I found nothing on my list."}[verdict]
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


def check_before_you_run(text: str, rules: tuple[Rule, ...] = RULES) -> dict[str, Any]:
    text = clean(str(text))
    too_long = len(text) > MAX_CHARS
    text = text[:MAX_CHARS]
    language = detect_language(text)
    if not text.strip():
        return {"verdict": "NOTHING TO CHECK", "language": "none", "findings": [], "caveat": CAVEAT,
                "error": "Paste the command or script to check.",
                "_display": {"blocks": [{"type": "markdown", "text": "## NOTHING TO CHECK\n\nPaste the command or script you want checked."}]}}
    if language == "python":
        findings = _python_findings(text)
        if any(f["rule"] == "python-unreadable" for f in findings):
            # Unparseable: a mixed paste of shell and Python. Shell rules still run on every line.
            findings = [f for f in findings if f["rule"] != "python-unreadable"] + check_shell(text, rules)
            first = next((ln for ln in text.split("\n") if ln.strip()), "")
            if not findings and _PY_HINT.match(first):  # reads as Python from line one, yet will not parse
                findings = _python_findings(text)
        for n, line in enumerate(text.split("\n"), 1):
            if len(line) > LONG_LINE:
                findings.append(_long_line_finding(n, line))
    else:
        findings = check_shell(text, rules)
    if too_long:
        findings.append({"rule": "input-too-long", "severity": "risky", "line": 1, "text": text.split("\n", 1)[0],
                         "why": f"I only read the first {MAX_CHARS} characters, so the rest is unchecked.",
                         "safer": "Paste a shorter piece, or read the whole thing yourself first."})
    findings.sort(key=lambda f: (f["line"], f["severity"] != "danger"))
    verdict = _verdict(findings)
    return {"verdict": verdict, "language": language, "findings": findings, "caveat": CAVEAT,
            "_display": {"blocks": _blocks(verdict, language, findings)}}

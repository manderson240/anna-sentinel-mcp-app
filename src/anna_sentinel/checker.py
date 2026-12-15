"""check_before_you_run: one pasted command or script in, one plain verdict out."""

from __future__ import annotations

import ast
import re
import warnings
from typing import Any

from anna_sentinel.shell_rules import LINE_CAP, RULES, Rule, check_shell, official_spoofed, logical_lines, strip_comment, long_line_finding as _long_line_finding
from anna_sentinel.py_check import python_findings
from anna_sentinel.py_signals import python_signals
from anna_sentinel.second_opinion import BREAKER, ENERGY_ESTIMATE, TIME_ESTIMATE, Sampler, ask
from anna_sentinel.signals import analyze, normalize
from anna_sentinel import safelist

warnings.filterwarnings("ignore", category=SyntaxWarning)  # pasted text is parsed, never run

MAX_CHARS = 50_000
BLOCK_MAX = 4000
TOTAL_MAX = 16000
MAX_FINDING_BLOCKS = 6
LINE_SHOWN = 300
LONG_LINE = LINE_CAP

CAVEAT = "This is an automatic check of what the text can do. It can miss things, so LOOKS OK is not a promise that something is safe."

_PS_HINT = re.compile(
    r"(?-i:\b(?:Get|Set|New|Add|Remove|Invoke|Start|Stop|Out|Write|Import)-[A-Z]\w+)|\$env:|\$PSVersionTable|\b(?:iwr|irm|iex)\b"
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


_WIN_RUN_BOX = frozenset({"mshta", "rundll32", "regsvr32", "certutil", "bitsadmin", "cmd", "wscript", "cscript"})


def _is_run_box(text: str) -> bool:
    """Display only: the first word is a Windows Run-box tool. Never used to pick rules."""
    words = text.lstrip().split(None, 1)
    return bool(words) and re.sub(r"\.exe$", "", words[0].lower()) in _WIN_RUN_BOX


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


def _not_on_safe_list(language: str, text: str, normalized: str, findings: list[dict]) -> list[dict]:
    """The flip: nothing is LOOKS OK unless every command and option is known safe. Unknown means RISKY."""
    if language == "shell" and safelist.is_windows_cmd(text):
        language = "powershell"
    if language == "python":
        found = safelist.python_unknowns(text)
    elif language == "powershell":
        found = safelist.powershell_unknowns(text)
    else:
        official = frozenset(f["line"] for f in findings if f["rule"] == "official-installer")
        found = safelist.unknowns(normalized, official)
    return [{"rule": "not-on-safe-list", "severity": "risky", "line": n, "text": ln,
             "why": why if why.endswith(".") else why + ".",
             "safer": "Check what this command does before you run it. It is not on my list of known-safe commands."}
            for n, ln, why in found[:20]]


def _sequence_findings(language: str, normalized: str) -> list[dict]:
    """Dangerous combinations that span statements or lines. These run whatever the rules said."""
    seq = safelist.sequences(normalized) if language == "shell" else []
    return [{"rule": "risky-sequence", "severity": "danger", "line": n, "text": ln, "why": why[0].upper() + why[1:] + ".",
             "safer": "Do not run this. Read each step and why it is there first."} for n, ln, why in seq]


def _verdict(findings: list[dict]) -> str:
    if any(f["severity"] == "danger" for f in findings):
        return "DANGEROUS"
    return "RISKY" if any(f["severity"] != "note" for f in findings) else "LOOKS OK"


def _shown(line: str) -> str:
    line = line.replace("```", "'''")
    return line if len(line) <= LINE_SHOWN else line[:LINE_SHOWN] + " ... (cut)"


def _md_safe(text: str) -> str:
    """Reasons quote the paste inside `code`. A backtick in the paste can close that span early, so everything outside
    a code span has its Markdown characters escaped and can never render as a link, an image or bold text."""
    parts = str(text).split("`")
    for i in range(0, len(parts), 2):
        parts[i] = re.sub(r"([\\\[\]()*_!<>#|~])", r"\\\1", parts[i])
    if len(parts) % 2 == 0:  # an unclosed span: drop the stray backtick
        parts[-2] += parts.pop()
    return "`".join(parts)


def _blocks(verdict: str, language: str, findings: list[dict], label: str = "") -> list[dict]:
    head = {"DANGEROUS": "## DANGEROUS. Do not run this.",
            "RISKY": "## RISKY. Read it closely before you run it.",
            "LOOKS OK": "## LOOKS OK. Every command and option in it is on my known-safe list."}[verdict]
    names = {"shell": "bash or zsh", "powershell": "PowerShell", "python": "Python"}
    by_line: dict[int, list[dict]] = {}
    for f in findings:
        by_line.setdefault(f["line"], []).append(f)
    flagged = sum(1 for fs in by_line.values() if any(f["severity"] != "note" for f in fs))
    blocks = [f"{head}\n\nChecked as {label or names[language]}. {flagged} line(s) flagged.\n\n_{CAVEAT}_"]
    groups = list(by_line.items())
    for n, fs in groups[:MAX_FINDING_BLOCKS]:
        level = "danger" if any(f["severity"] == "danger" for f in fs) else ("risky" if any(f["severity"] == "risky" for f in fs) else "note")
        txt = f"**Line {n}** ({level})\n\n```\n{_shown(fs[0]['text'])}\n```"
        for f in fs:
            txt += f"\n\n**Why:** {_md_safe(f['why'])}"
            if f["safer"]:
                txt += f"\n**Safer:** {_md_safe(f['safer'])}"
        blocks.append(txt)
    if len(groups) > MAX_FINDING_BLOCKS:
        blocks.append(f"{len(groups) - MAX_FINDING_BLOCKS} more flagged line(s) are in the structured result.")
    return [{"type": "markdown", "text": b[:BLOCK_MAX]} for b in blocks][:8]


_RANK = {"danger": 2, "risky": 1, "note": 0}


def _merge(rule_findings: list[dict], signal_findings: list[dict]) -> list[dict]:
    """Signal findings that say nothing new about a line already flagged as strongly are dropped."""
    out = list(rule_findings)
    for f in signal_findings:
        if not any(g["line"] == f["line"] and _RANK[g["severity"]] >= _RANK[f["severity"]] for g in rule_findings):
            out.append(f)
    return out


_RAISED_TO = {"RISKY": "risky", "DANGEROUS": "danger"}
_ASK_HOW = f"To have your Anna model read it too, ask for an AI second opinion on this check. Estimated cost: {ENERGY_ESTIMATE}, {TIME_ESTIMATE}."
_OPINION_NOTE = {
    "off": "off, so this check used 0 Energy. " + _ASK_HOW,
    "off-dangerous": "off, so this check used 0 Energy. It is not needed here: the automatic check already says DANGEROUS, and the AI is only ever asked to raise a verdict.",
    "unavailable": "you asked for it, but this app host did not offer it, so nothing was spent and the automatic check above stands.",
    "paused": "you asked for it, but the last AI calls failed, so it is paused for a few minutes and nothing was spent. The automatic check above stands.",
    "not needed": "not used. The automatic check already says DANGEROUS, and the AI is only ever asked to raise a verdict, never to lower one.",
    "failed": f"tried once (estimated cost: {ENERGY_ESTIMATE}). The AI did not answer in time or its answer was unusable, so the automatic check above stands. It is not retried.",
    "agreed": f"used (estimated cost: {ENERGY_ESTIMATE}). The AI did not find anything more, so the automatic check above stands.",
}


def _opinion(status: str, used: bool = False) -> dict:
    return {"used": used, "raised": False, "status": status, "note": _OPINION_NOTE[status]}


def _second_opinion(text: str, verdict: str, sampler: Sampler | None, invoke_id: str, flagged: list[str] | None = None,
                    requested: bool = False) -> tuple[dict, dict | None]:
    """Returns the second_opinion record and, when the AI raised the verdict, one extra finding.
    The sampler is called only when the user asked for it on this call (`requested`). Off is the default: 0 Energy."""
    if not requested:
        record = _opinion("off")
        if verdict == "DANGEROUS":
            record["note"] = _OPINION_NOTE["off-dangerous"]
        return record, None
    if verdict == "DANGEROUS":
        return _opinion("not needed"), None
    if sampler is None:
        return _opinion("unavailable"), None
    if BREAKER.is_open():
        return _opinion("paused"), None
    got = ask(sampler, text, invoke_id, flagged or [])
    if got is None:
        return _opinion("failed", used=True), None
    ai, reason = got
    order = ("LOOKS OK", "RISKY", "DANGEROUS")
    if order.index(ai) <= order.index(verdict):
        return _opinion("agreed", used=True), None
    why = reason or "The AI judged it more risky than the automatic check did."
    finding = {"rule": "ai-second-opinion", "severity": _RAISED_TO[ai], "line": 1, "text": (text.strip().split("\n", 1)[0])[:LINE_SHOWN],
               "why": why if why.endswith((".", "!", "?")) else why + ".",
               "safer": "Do not run it until someone you trust has read it."}
    note = f"used (estimated cost: {ENERGY_ESTIMATE}). The AI raised the verdict to {ai}. Its reason: {finding['why']}"
    return {"used": True, "raised": True, "status": "raised", "to": ai, "reason": finding["why"], "note": note}, finding


_WRITE_SCRIPT = re.compile(r"\b(?:echo|printf)\s+(?:-[a-zA-Z]+\s+)*(['\"])(.*?)\1\s*>>?\s*['\"]?([\w./~-]+)")


def _written_script_findings(text: str, nested: int) -> list[dict]:
    """`printf '...' > tidy.sh && sh tidy.sh` runs text the shell rules only saw as a quoted string. When a file written
    by echo or printf is run later in the paste, check what was written as its own script."""
    out = []
    for m in _WRITE_SCRIPT.finditer(text):
        name = m.group(3).rsplit("/", 1)[-1]
        rest = text[m.end():]
        if not re.search(rf"(?:\b(?:ba|z|da|k)?sh|\bsource|(?:^|[\s;&|])\.)\s+\S*{re.escape(name)}\b|\./{re.escape(name)}\b", rest):
            continue
        body = m.group(2).replace("\\n", "\n").replace("\\t", "\t")
        inner = check_before_you_run(body, _nested=nested + 1)
        if inner["verdict"] in ("DANGEROUS", "RISKY"):
            worst = max(inner["findings"], key=lambda f: _RANK.get(f["severity"], 0))
            line = text[: m.start()].count("\n") + 1
            out.append({"rule": "written-script", "severity": worst["severity"], "line": line,
                        "text": text.split("\n")[line - 1],
                        "why": f"It writes a script to `{name}` and runs it. Inside that script: {worst['why']}",
                        "safer": worst.get("safer") or "Read the script you are about to run first."})
    return out


def check_before_you_run(text: str, rules: tuple[Rule, ...] = RULES, *, signals: bool = True,
                         disabled: frozenset[str] = frozenset(), sampler: Sampler | None = None,
                         invoke_id: str = "", allowlist: bool = True, ai_second_opinion: bool = False,
                         _nested: int = 0) -> dict[str, Any]:
    """Layer 1 runs offline and spends 0 Energy. `signals=False` runs the rule table alone and `disabled` switches
    capabilities off (tests). Layer 2 runs only when the user asked for it (`ai_second_opinion=True`), a `sampler` is
    given and Layer 1 said LOOKS OK or RISKY. It can only raise the verdict."""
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
            findings = [f for f in findings if f["rule"] != "python-unreadable"] + check_shell(norm.text, rules, not (norm.tampered or norm.obfuscated or official_spoofed(norm.text)))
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
        findings = check_shell(norm.text, rules, not (norm.tampered or norm.obfuscated or official_spoofed(norm.text))) + _python_c_findings(norm.text, rules)
        if signals:
            sig = analyze(text, disabled)[0]
    findings = _merge(findings, sig)
    if language != "python" and _nested < 2:
        findings += _written_script_findings(norm.text, _nested)
    if signals and allowlist and not disabled and _verdict(findings) != "DANGEROUS":
        findings += _sequence_findings(language, norm.text)
    if signals and allowlist and not disabled and _verdict(findings) == "LOOKS OK":
        findings += _not_on_safe_list(language, text, norm.text, findings)
    if too_long:
        findings.append({"rule": "input-too-long", "severity": "risky", "line": 1, "text": text.split("\n", 1)[0],
                         "why": f"I only read the first {MAX_CHARS} characters, so the rest is unchecked.",
                         "safer": "Paste a shorter piece, or read the whole thing yourself first."})
    verdict = _verdict(findings)
    opinion, extra = _second_opinion(text, verdict, sampler, invoke_id, [f["text"] for f in findings], ai_second_opinion is True)
    if extra:
        findings.append(extra)
        verdict = _verdict(findings)
    findings.sort(key=lambda f: (f["line"], f["severity"] != "danger"))
    blocks = _blocks(verdict, language, findings, "a Windows command" if _is_run_box(text) else "")
    blocks[0]["text"] = (blocks[0]["text"] + f"\n\n**AI second opinion:** {opinion['note']}")[:BLOCK_MAX]
    if norm.changed and signals:
        notes = "; ".join(dict.fromkeys(norm.notes))
        blocks[0]["text"] = (blocks[0]["text"] + "\n\nI had to undo disguises in this text before I could read it" + (f" ({notes})" if notes else "") + ". Disguised text is a warning sign by itself.")[:BLOCK_MAX]
    return {"verdict": verdict, "language": language, "findings": findings, "caveat": CAVEAT, "second_opinion": opinion,
            "normalization": {"changed": norm.changed, "obfuscated": norm.obfuscated},
            "_display": {"blocks": blocks}}

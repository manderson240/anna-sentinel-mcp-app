"""Plain English Python check for pasted scripts. Stdlib only.

Ordinary imports and calls are fine. It flags code that runs other programs, runs text as code,
loads pickles, deletes files, or builds a reverse shell. audit_code (verifier_ast) keeps its stricter developer view.
"""

from __future__ import annotations

import ast
import re

from anna_sentinel.shell_rules import RULES, Rule, check_shell
from anna_sentinel.verifier_ast import audit_source

_NET_OR_DECODE = {"urlopen", "get", "post", "urlretrieve", "b64decode", "decode", "fromhex", "decompress", "read",
                  "text", "content", "recv", "unhexlify", "a85decode", "b32decode"}
_RUNNERS = {"os.system", "os.popen", "commands.getoutput"}
_SUBPROC = {"run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput"}
_RMS = {"shutil.rmtree": "rm -rf", "os.remove": "rm", "os.unlink": "rm", "os.rmdir": "rmdir", "os.removedirs": "rm -r"}


_PLAIN_TOOLS = {"ls", "pwd", "date", "whoami", "hostname", "uname", "echo", "cat", "df", "du", "git", "which", "id", "uptime"}


def _f(node: ast.AST, lines: list[str], severity: str, rule: str, why: str, safer: str) -> dict:
    n = getattr(node, "lineno", 1)
    src = lines[n - 1].strip() if 0 < n <= len(lines) else ""
    return {"rule": rule, "severity": severity, "line": n, "text": src, "why": why, "safer": safer}


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, (ast.List, ast.Tuple)) and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.elts):
        return " ".join(e.value for e in node.elts)  # type: ignore[attr-defined]
    return None


def _touches_net_or_decode(node: ast.AST) -> bool:
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            f = n.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", "")
            if name in _NET_OR_DECODE:
                return True
    return False


def python_findings(text: str, rules: tuple[Rule, ...] = RULES) -> list[dict]:
    lines = text.split("\n")
    try:
        res = audit_source(text)
        tree = ast.parse(text)
    except (RecursionError, MemoryError):
        return [{"rule": "python-unreadable", "severity": "risky", "line": 1, "text": lines[0].strip(),
                 "why": "This script is too tangled for me to read, so I cannot tell what it does.",
                 "safer": "Ask where it came from, and do not run it until someone has read it."}]
    except SyntaxError:
        n = next((int(v.split("line ")[1].split(",")[0]) for v in res.violations if v.startswith("SyntaxError")), 1)
        return [{"rule": "python-unreadable", "severity": "risky", "line": n,
                 "text": lines[n - 1].strip() if 0 < n <= len(lines) else "",
                 "why": "I could not read this as Python, so I cannot tell what it does.",
                 "safer": "Paste the whole script, or ask where it came from."}]

    alias: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                alias[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                alias[a.asname or a.name] = f"{node.module}.{a.name}"

    def dotted(f: ast.AST) -> str:
        parts = []
        while isinstance(f, ast.Attribute):
            parts.append(f.attr)
            f = f.value
        if isinstance(f, ast.Name):
            parts.append(alias.get(f.id, f.id))
        return ".".join(reversed(parts))

    out: list[dict] = []
    uses_socket = any(v.split(".")[0] == "socket" for v in alias.values())
    spawns = False
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = dotted(node.func)
        arg0 = node.args[0] if node.args else None
        text0 = _const_str(arg0)
        if name in ("eval", "exec", "compile", "builtins.eval", "builtins.exec"):
            bad = arg0 is not None and _touches_net_or_decode(arg0)
            out.append(_f(node, lines, "danger" if bad else "risky", "python-runs-text",
                          "It runs text as code, and the text comes from the internet or is decoded first." if bad
                          else "It runs a piece of text as code, so what it does depends on that text.",
                          "Print the text and read it first. For plain data use ast.literal_eval or json."))
        elif name in _RUNNERS or (name.startswith("subprocess.") and name.split(".")[-1] in _SUBPROC):
            spawns = True
            shell = any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value for k in node.keywords)
            if text0 is not None:
                inner = [x for x in check_shell(text0, rules)]
                if inner:
                    worst = "danger" if any(x["severity"] == "danger" for x in inner) else "risky"
                    out.append(_f(node, lines, worst, "python-runs-command",
                                  inner[0]["why"], inner[0]["safer"] or "Do not run it."))
                    continue
            if (
                isinstance(arg0, (ast.List, ast.Tuple))
                and arg0.elts
                and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in arg0.elts)
                and arg0.elts[0].value in _PLAIN_TOOLS
                and not shell
            ):
                continue  # a fixed list of words naming a plain read-only tool
            what = f" ({text0})" if text0 else ""
            out.append(_f(node, lines, "risky", "python-runs-command",
                          f"It starts another program on your computer{what}." + (" It goes through a shell, so quoting tricks can change what runs." if shell or name in _RUNNERS else ""),
                          "Check that the program and its arguments are what you expect. Avoid shell=True."))
        elif name in ("pickle.load", "pickle.loads", "marshal.loads", "marshal.load", "dill.loads", "cPickle.loads"):
            bad = arg0 is not None and _touches_net_or_decode(arg0)
            out.append(_f(node, lines, "danger" if bad else "risky", "python-loads-pickle",
                          "It loads data that can run code while loading, and the data comes from the internet." if bad
                          else "It loads data that can run code while loading, so only open files you made yourself.",
                          "Use json for data you did not make."))
        elif name in _RMS:
            target = text0 or ""
            if text0 and not re.match(r"^(?:/|~|\\|[A-Za-z]:|\$|\.\.)", text0) and ".." not in text0 and "*" not in text0 and text0 not in ("", "."):
                continue  # a plainly named file or folder in the current folder
            probe = f"{_RMS[name]} {target}" if target else ""
            hit = check_shell(probe, rules) if probe else []
            out.append(_f(node, lines, "danger" if any(h["severity"] == "danger" for h in hit) else "risky", "python-deletes",
                          hit[0]["why"] if hit else "It deletes files and folders for good.",
                          hit[0]["safer"] if hit else "Print the path first and make sure it is the one you mean."))
        elif name in ("os.dup2", "pty.spawn"):
            spawns = True
    if uses_socket and spawns:
        node = next((n for n in ast.walk(tree) if isinstance(n, ast.Call) and dotted(n.func) in ("os.dup2", "pty.spawn")
                     or isinstance(n, ast.Call) and dotted(n.func).startswith("subprocess.")), tree)
        out.append(_f(node, lines, "danger", "python-reverse-shell",
                      "It opens a network connection and hands a shell to it, which is how a reverse shell works.", "Do not run it."))
    for v in res.violations:
        if "sandbox" in v.lower():
            n = int(v.split(" ")[1].rstrip(":")) if v.startswith("Line ") else 1
            out.append({"rule": "python-internals", "severity": "danger", "line": n,
                        "text": lines[n - 1].strip() if 0 < n <= len(lines) else "",
                        "why": "It reaches into Python's internals, which is how code escapes the limits placed on it.",
                        "safer": "Ordinary scripts never need this. Do not run it."})
    return out

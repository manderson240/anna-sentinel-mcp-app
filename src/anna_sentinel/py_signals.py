"""Layer 1 capability signals for pasted Python. Reads the parse tree and asks the same questions as signals.py.

The judge is the same as for shell text, so one table of combinations decides both. Stdlib only.
"""

from __future__ import annotations

import ast
import re

from anna_sentinel.signals import _KIND_CAP, _SECRET_STRONG, _SECRET_WEAK, _finding, judge, line_kinds, normalize

_NET_PREFIX = ("urllib.request.", "urllib3.", "requests.", "httpx.", "http.client.", "aiohttp.", "ftplib.", "smtplib.", "telnetlib.", "paramiko.", "websocket", "websockets.")
_POST = {"post", "put", "patch"}
_SOCK_SEND = {"send", "sendall", "sendto", "storbinary", "storlines", "sendmail", "send_message", "sendfile", "put_file", "putfo"}
_DECODE = {"b64decode", "b32decode", "b16decode", "a85decode", "b85decode", "unhexlify", "fromhex", "decodebytes", "a2b_base64", "a2b_hex", "rot13"}
_PACK = {"decompress", "loads", "unpackb", "decodestring"}
_REMOVERS = {"rmtree", "remove", "unlink", "rmdir", "removedirs", "rename", "replace"}
_SHELLCODE = re.compile(r"VirtualAlloc|CreateRemoteThread|WriteProcessMemory|RtlMoveMemory|CreateThread|NtAllocate|VirtualProtect|mprotect|mmap\.PROT_EXEC")
_PERSIST_STR = re.compile(r"CurrentVersion\\+Run|LaunchAgents|LaunchDaemons|/etc/cron|/var/spool/cron|\.bashrc|\.zshrc|\.profile|authorized_keys|/etc/systemd|\.config/autostart|Start Menu\\+Programs\\+Startup|/etc/sudoers|/etc/rc\.local", re.IGNORECASE)
_DEFENSE_STR = re.compile(r"DisableAntiSpyware|DisableRealtimeMonitoring|EnableLUA|ConsentPromptBehaviorAdmin|DisableBehaviorMonitoring|Windows Defender", re.IGNORECASE)
_SINK_PREFIX = ("subprocess.", "os.system", "os.popen", "os.exec", "os.spawn", "pty.spawn", "commands.", "asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec")
_SKIP_CALLS = {"print", "input", "logging.info", "logging.debug", "logging.warning", "logging.error", "warnings.warn", "sys.stdout.write", "sys.stderr.write"}
_ROOTISH = re.compile(r"^(?:/|~|\\|[A-Za-z]:|\$HOME|\.\.|\*)")


def _const(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, (ast.List, ast.Tuple)) and node.elts and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in node.elts):
        return " ".join(e.value for e in node.elts)  # type: ignore[attr-defined]
    return None


def python_signals(tree: ast.AST, lines: list[str], disabled: frozenset[str] = frozenset()) -> list[dict]:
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
        elif isinstance(f, ast.Call):
            parts.append(dotted(f.func) + "()")
        return ".".join(reversed(parts))

    kinds: dict[str, int] = {}
    homevars = {
        t.id
        for n in ast.walk(tree)
        if isinstance(n, ast.Assign)
        for t in n.targets
        if isinstance(t, ast.Name) and re.search(r"home\(\)|expanduser|HOME|USERPROFILE", ast.unparse(n.value))
    }
    written_lits: set[str] = set()
    written_names: set[str] = set()
    flags = {"chmod_x": 0, "sink": 0}
    sink_calls: list[ast.Call] = []
    _CORE_SUB = {"documents", "desktop", "pictures", "music", "videos", "downloads", ".ssh", ".aws", ".config", "library", ".gnupg"}

    def _is_home_target(t: ast.AST | None) -> bool:
        if isinstance(t, ast.Name):
            return t.id in homevars
        if isinstance(t, ast.Call) and t.args and dotted(t.func).rsplit(".", 1)[-1] in ("join", "Path", "PurePath"):
            parts = t.args
            return any(isinstance(a, ast.Name) and a.id in homevars for a in parts) and all(
                (isinstance(a, ast.Name) and a.id in homevars) or (isinstance(a, ast.Constant) and isinstance(a.value, str) and a.value.lower().strip("/\\") in _CORE_SUB)
                for a in parts
            )
        return False

    def add(kind: str, node: ast.AST) -> None:
        if _KIND_CAP[kind] not in disabled:
            kinds.setdefault(kind, getattr(node, "lineno", 1))

    names = {dotted(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    has_sink = any(n.startswith(_SINK_PREFIX) or n in ("eval", "exec") for n in names)
    skip: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and dotted(node.func) in _SKIP_CALLS:
            skip.update(id(c) for a in node.args for c in ast.walk(a))
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            skip.add(id(node.value))  # docstrings and bare strings are text, not commands
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str) and id(node) not in skip:
            s = node.value
            if len(s) > 4000:
                continue
            if _SECRET_STRONG.search(s) and not s.endswith(".pub"):
                add("secret", node)
            elif _SECRET_WEAK.search(s):
                add("secret_weak", node)
            if _DEFENSE_STR.search(s):
                add("defense", node)
            if _SHELLCODE.search(s):
                add("inject", node)
            if _PERSIST_STR.search(s) and (has_sink or any("open" in n or "winreg" in n or "write" in n for n in names)):
                add("persist", node)
            if has_sink and " " in s:
                for ln in s.splitlines():
                    nl = normalize(ln)
                    for k in line_kinds(nl.text):
                        if k not in ("fetch_plain", "secret_weak", "launch") or k == "fetch_plain":
                            add(k, node)
                    if nl.obfuscated:
                        add("obf", node)
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            mods = [x.name for x in node.names] if isinstance(node, ast.Import) else [node.module or ""]
            if any(m.split(".")[0] in ("keyring", "browser_cookie3", "pycookiecheat", "secretstorage") for m in mods):
                add("secret", node)
        if isinstance(node, ast.Attribute) and _SHELLCODE.search(node.attr):
            add("inject", node)
        if isinstance(node, ast.Attribute) and node.attr in ("kernel32", "advapi32", "ntdll", "user32", "windll"):
            add("persist", node)
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice) and isinstance(node.slice.step, ast.UnaryOp) and isinstance(node.value, ast.Constant):
            add("obf", node)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Attribute) and node.value.attr == "environ" and node.attr in ("items", "copy", "values"):
            add("secret_weak", node)
        if isinstance(node, ast.Call):
            for a in list(node.args) + [k.value for k in node.keywords]:
                if isinstance(a, ast.Attribute) and a.attr == "environ":
                    add("secret_weak", node)
                if isinstance(a, ast.Call) and a.args and isinstance(a.args[0], ast.Attribute) and a.args[0].attr == "environ":
                    add("secret_weak", node)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = dotted(node.func)
        last = name.rsplit(".", 1)[-1]
        kw = {k.arg for k in node.keywords if k.arg}
        arg0 = node.args[0] if node.args else None
        if name.startswith(_NET_PREFIX) or last in ("urlopen", "urlretrieve", "create_connection"):
            if name.startswith(("smtplib.", "telnetlib.", "paramiko.", "ftplib.", "websocket")) or "create_connection" in name:
                add("fetch", node)
            else:
                add("fetch_plain", node)
            if last in _POST or "data" in kw and last in ("urlopen",) or name.endswith("urlopen") and len(node.args) > 1:
                add("send_post", node)
            if "files" in kw:
                add("send", node)
        if name.endswith(".connect") and any(v.split(".")[0] == "socket" for v in alias.values()):
            add("fetch", node)
        if last in _SOCK_SEND and last != "send" or (last == "send" and "socket" in alias.values()):
            add("send", node)
        if name in ("eval", "exec", "compile", "builtins.eval", "builtins.exec") and arg0 is not None and not isinstance(arg0, ast.Constant):
            add("exec", node)
            if any(isinstance(n, ast.Call) and (dotted(n.func).rsplit(".", 1)[-1] in _DECODE | _PACK or dotted(n.func) == "bytes.fromhex") for n in ast.walk(arg0)):
                add("decode", node)
        elif name in ("eval", "exec", "compile"):
            add("exec", node) if name != "compile" else None
        if name in ("__import__", "importlib.import_module", "importlib.__import__") and not (isinstance(arg0, ast.Constant) and name != "__import__"):
            add("exec", node)
            if arg0 is not None and not isinstance(arg0, ast.Constant):
                add("obf", node)
        if name.startswith(("runpy.", "os.exec", "os.spawn", "pty.", "ctypes.", "code.", "types.FunctionType", "types.CodeType")) or name in ("os.startfile",):
            add("exec", node)
        if name in ("pickle.loads", "pickle.load", "marshal.loads", "marshal.load", "dill.loads", "cPickle.loads", "shelve.open"):
            add("exec", node)
        if last in _DECODE or name == "bytes.fromhex" or (name == "codecs.decode" and len(node.args) > 1 and _const(node.args[1]) in ("rot13", "rot_13", "hex", "base64", "base64_codec", "hex_codec")):
            add("decode", node)
        if last == "getattr" or name == "getattr":
            second = node.args[1] if len(node.args) > 1 else None
            if second is not None and not isinstance(second, ast.Constant):
                add("obf", node)
        if name == "str.join" or last == "join":
            if sum(1 for n in ast.walk(node) if isinstance(n, ast.Call) and dotted(n.func) == "chr") >= 1 and any(isinstance(n, (ast.GeneratorExp, ast.ListComp)) for n in ast.walk(node)):
                add("obf", node)
                add("decode", node)
        if name.startswith(("ctypes.windll", "ctypes.cdll", "ctypes.CDLL", "ctypes.WinDLL", "windll", "cdll")) or last in ("LoadLibrary", "CDLL", "WinDLL"):
            add("persist", node)
        if name in ("os.setuid", "os.setgid", "os.seteuid", "os.setegid", "os.chroot"):
            add("persist", node)
        if name in ("os.chmod", "os.fchmod", "os.lchmod") and len(node.args) > 1 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, int):
            m = node.args[1].value
            if m & 0o7000 or m & 0o002:
                add("persist", node)
            if m & 0o4000:
                add("priv", node)
        if last in ("SetValueEx", "SetValue", "CreateKey", "CreateKeyEx") and name.startswith("winreg"):
            add("persist", node)
        if last in _REMOVERS and (name.startswith(("shutil.", "os.", "pathlib.")) or last in ("unlink", "rmdir") or name.startswith("shutil")):
            if last in ("rename", "replace") and not (arg0 is not None and False):
                continue
            target = arg0
            lit = _const(target)
            if lit is not None and not _ROOTISH.match(lit) and ".." not in lit and "*" not in lit and lit not in ("", "."):
                continue
            src = ast.unparse(target) if target is not None else ""
            if lit is not None or _is_home_target(target) or re.search(r"home\(\)|expanduser|HOME|USERPROFILE|os\.sep|getcwd\(\)\.root|Path\(['\"]/['\"]\)|anchor", src):
                add("destroy", node)
            elif last == "rmtree" or "walk" in src or target is None:
                add("destroy_weak", node)
        if name.startswith(_SINK_PREFIX) or name in ("os.startfile",):
            sink_calls.append(node)
        if name in ("os.chmod", "os.fchmod") and len(node.args) > 1 and isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, int) and node.args[1].value & 0o111:
            flags["chmod_x"] = 1
        if last == "urlretrieve" and len(node.args) > 1:
            lit2 = _const(node.args[1])
            if lit2:
                written_lits.add(lit2)
            elif isinstance(node.args[1], ast.Name):
                written_names.add(node.args[1].id)
        if last == "open" or name == "open":
            path = _const(arg0)
            mode = _const(node.args[1]) if len(node.args) > 1 else None
            if mode and re.search(r"[wax]", mode):
                if path:
                    written_lits.add(path)
                elif isinstance(arg0, ast.Name):
                    written_names.add(arg0.id)
            if path and re.match(r"^/dev/(?:sd|hd|nvme|vd|mmcblk|disk|rdisk)", path) and mode and re.search(r"[wa+]", mode):
                add("destroy", node)
            if path and re.match(r"^(?:/etc/|/boot/|/usr/|/bin/|/sbin/|[A-Za-z]:\\+Windows)", path) and mode and re.search(r"[wa+]", mode):
                add("persist", node)
    for call in sink_calls:
        for a in list(call.args) + [k.value for k in call.keywords]:
            for sub in ast.walk(a):
                if isinstance(sub, ast.Constant) and isinstance(sub.value, str) and len(sub.value) > 1 and any(sub.value == w or sub.value.endswith(w) or w.endswith(sub.value) for w in written_lits if w):
                    flags["sink"] = 1
                if isinstance(sub, ast.Name) and sub.id in written_names:
                    flags["sink"] = 1
    if (kinds.keys() & {"fetch_plain", "fetch", "decode"}) and (written_lits or written_names) and (flags["chmod_x"] or flags["sink"]) and "launch" not in kinds:
        add("launch", tree)
    level, used = judge({k: "" for k in kinds}, False)
    if not level:
        return []
    row = min(kinds[u] for u in used)
    row = kinds.get("exec", kinds.get(used[0], row)) if "exec" in used else row
    text = lines[row - 1] if 0 < row <= len(lines) else ""
    return [_finding(row, text, level, used, [])]

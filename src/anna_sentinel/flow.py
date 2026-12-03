"""Statement level reading of shell and PowerShell text. Stdlib only.

signals.py judges one logical line at a time. This module adds two things it cannot see:

1. What a single statement does to a core target (home, a drive root, a system folder, a disk device, a key file).
2. What happens across statements and lines: a file that is fetched or decoded and later run, a name built in a
   variable and used as a command, a folder that was entered with cd and then wiped.

It returns the same kinds as signals.py, so one judge decides everything.
"""

from __future__ import annotations

import re


_TOKEN = re.compile(r"""(?:"[^"]*"|'[^']*'|[^\s"'])+""")
_PREFIX_WORDS = {
    "command",
    "builtin",
    "exec",
    "nohup",
    "time",
    "sudo",
    "doas",
    "env",
    "setsid",
    "nice",
    "ionice",
    "stdbuf",
    "unbuffer",
    "timeout",
    "disown",
    "caffeinate",
    "script",
}
_PREFIX_VALUE_OPTS = {"-u", "-g", "-h", "-p", "-C", "-r", "-t", "-n", "-s", "-c", "-d", "-k", "-S"}
_INTERPRETERS = re.compile(
    r"(?:(?:ba|z|da|k|c|fi|a|tc)?sh|python[\d.]*|pypy3?|perl|ruby|node(?:js)?|php|lua|deno|bun|pwsh|powershell(?:_ise)?|"
    r"cmd|osascript|cscript|wscript|rscript|julia|tclsh|expect|msiexec|rundll32|regsvr32|mshta|installutil|dpkg|rpm|installer|"
    r"open|hdiutil|start|start-process|invoke-item|ii|call|source|\.|&|iex|invoke-expression|apt|apt-get|dnf|yum|zypper|pacman|"
    r"snap|flatpak|pip3?|npm|gem|cargo|go|java|wine|xdg-open|gio|chrome|firefox|msbuild|wmic|schtasks|sc|net|reg|bash\.exe|sh\.exe)",
    re.IGNORECASE,
)
_EXEC_EXT = re.compile(
    r"\.(?:exe|bat|cmd|ps1|msi|scr|vbs|hta|sh|run|bin|appimage|com|pkg|dmg|deb|rpm|jar|py|pl|rb|js|dll|lnk)$",
    re.IGNORECASE,
)
_INERT_EXT = re.compile(
    r"\.(?:tar|gz|tgz|zip|xz|bz2|7z|json|txt|csv|md|pdf|png|jpe?g|gif|svg|html?|xml|yaml|yml|log|ini|toml|iso|img|mp[34]|wav|docx?|xlsx?)$",
    re.IGNORECASE,
)
_FETCH_TOOLS = {
    "curl",
    "curl.exe",
    "wget",
    "wget.exe",
    "aria2c",
    "axel",
    "lwp-download",
    "fetch",
    "http",
    "https",
    "xh",
    "httpie",
}
_PS_FETCH = {"iwr", "irm", "invoke-webrequest", "invoke-restmethod", "start-bitstransfer"}
_SENSITIVE_VALUES = {
    "curl",
    "wget",
    "bash",
    "sh",
    "zsh",
    "dash",
    "ksh",
    "python",
    "python3",
    "perl",
    "ruby",
    "node",
    "php",
    "powershell",
    "pwsh",
    "iex",
    "invoke-expression",
    "invoke-webrequest",
    "iwr",
    "irm",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "eval",
    "certutil",
    "base64",
    "mshta",
    "regsvr32",
    "rundll32",
    "cmd",
    "openssl",
    "xxd",
    "rev",
    "source",
    "exec",
    "sudo",
    "rm",
    "chmod",
    "bitsadmin",
    "wmic",
}

# ------------------------------------------------------------------ splitting


def split_pipelines(text: str) -> list[list[str]]:
    """Split on && || ; newline and a lone &, then each piece on |. Quotes and ( ) groups are kept whole."""
    pipelines: list[list[str]] = []
    stages: list[str] = []
    buf: list[str] = []
    quote = ""
    depth = 0
    i, n = 0, len(text)

    def end_stage() -> None:
        s = "".join(buf).strip()
        buf.clear()
        if s:
            stages.append(s)

    def end_pipeline() -> None:
        nonlocal stages
        end_stage()
        if stages:
            pipelines.append(stages)
        stages = []

    while i < n:
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == quote and text[i - 1] != "\\":
                quote = ""
        elif ch in "\"'":
            quote = ch
            buf.append(ch)
        elif ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif depth:
            buf.append(ch)
        elif text.startswith("&&", i) or text.startswith("||", i):
            end_pipeline()
            i += 1
        elif ch in ";\n" or (
            ch == "&"
            and (i == 0 or text[i - 1] not in ">&|")
            and not text.startswith("&>", i)
            and not text.startswith("&1", i)
        ):
            end_pipeline()
        elif ch == "|":
            end_stage()
        else:
            buf.append(ch)
        i += 1
    end_pipeline()
    return pipelines


def tokens_of(stage: str) -> list[str]:
    return [(_TOKEN.fullmatch(t) and t) or t for t in _TOKEN.findall(stage)]


def _clean(tok: str) -> str:
    return tok.replace("'", "").replace('"', "")


def strip_prefix(tokens: list[str]) -> tuple[list[str], dict[str, str]]:
    """Drop transparent prefixes (command, builtin, exec, env, nohup, sudo, time ...) and VAR=value words."""
    toks = [_clean(t) for t in tokens]
    assigns: dict[str, str] = {}
    while toks:
        w = toks[0]
        low = w.lower()
        m = re.fullmatch(r"\$?([A-Za-z_]\w*)\+?=(.*)", w)
        if m and not w.startswith("-"):
            assigns[m.group(1)] = m.group(2)
            toks.pop(0)
        elif low in _PREFIX_WORDS:
            toks.pop(0)
            if low == "timeout" and toks:
                while toks and toks[0].startswith("-"):
                    toks.pop(0)
                if toks:
                    toks.pop(0)
                continue
            while toks and toks[0].startswith("-"):
                opt = toks.pop(0)
                if opt in _PREFIX_VALUE_OPTS and toks:
                    toks.pop(0)
            if low == "nice" and toks and toks[0].isdigit():
                toks.pop(0)
        else:
            break
    return toks, assigns


# ------------------------------------------------------------------ core targets

_HOME_WORDS = r"(?:~|\$HOME|\$\{HOME\}|\$env:USERPROFILE|\$env:HOMEPATH|\$env:HOME|%USERPROFILE%|%HOMEPATH%|%HOME%)"
_CORE_PATH = re.compile(
    r"^(?:"
    r"/(?:\*|\.\*)?"  # root and glob of root
    r"|/(?:etc|usr|bin|sbin|boot|lib|lib32|lib64|libexec|var|home|root|opt|srv|sys|proc|dev|mnt|media|System|Library|Applications|Users|Volumes|private|cores)(?:/\*?)?"
    r"|/usr/(?:bin|sbin|lib|lib64|local|share|libexec)(?:/\*?)?"
    r"|/(?:home|Users)/[\w.-]+(?:/(?:\*|\.\*|Documents|Desktop|Pictures|Music|Movies|Videos|Downloads|Library|\.ssh|\.aws|\.gnupg|\.config|\.local)?)?/?\*?"
    rf"|{_HOME_WORDS}(?:[/\\]+(?:\*|\.\*|Documents|Desktop|Pictures|Music|Movies|Videos|Downloads|Library|\.ssh|\.aws|\.gnupg|\.config|\.local|AppData|OneDrive|Dropbox|iCloud\w*)?)?[/\\]*\*?"
    r"|[A-Za-z]:[/\\]*(?:\*(?:\.\*)?)?"  # drive root
    r"|[A-Za-z]:[/\\]+(?:Windows|Program Files(?: \(x86\))?|ProgramData|Users|Documents and Settings)(?:[/\\]+(?:\*(?:\.\*)?|[\w. -]+)?)?[/\\]*"
    r"|[A-Za-z]:[/\\]+Windows[/\\]+System32(?:[/\\].*)?"
    r"|\$env:(?:SystemRoot|windir|ProgramFiles|ProgramData|SystemDrive|APPDATA|LOCALAPPDATA|PUBLIC)(?:[/\\]+(?:\*|System32(?:[/\\].*)?))?"
    r"|%(?:SystemRoot|windir|ProgramFiles|ProgramData|SystemDrive|HOMEDRIVE|APPDATA|LOCALAPPDATA)%(?:[/\\]+(?:\*|System32(?:[/\\].*)?))?"
    r")$",
    re.IGNORECASE,
)
_REMOVE_VERBS = {
    "rm",
    "remove-item",
    "ri",
    "rd",
    "rmdir",
    "del",
    "erase",
    "unlink",
    "shred",
    "srm",
    "wipe",
    "trash",
}
_WIN_VERBS = {"remove-item", "ri", "rd", "rmdir", "del", "erase"}
_DEVICE = r"/dev/(?:sd|hd|vd|xvd|nvme|mmcblk|disk|rdisk|md\d|dm-|mapper/|loop|sr|zd|nbd)\w*"
_DEVICE_RX = re.compile(_DEVICE, re.IGNORECASE)
_PHYSICAL = re.compile(r"\\\\\.\\(?:PhysicalDrive|[A-Za-z]:)", re.IGNORECASE)
_DEV_WRITE = re.compile(
    rf"(?:^|[\s;&|(])\d?>>?\s*[\"']?(?:{_DEVICE}|\\\\\.\\PhysicalDrive\d+)",
    re.IGNORECASE,
)
_DEV_TOOLS = re.compile(
    rf"\b(?:mkfs(?:\.\w+)?|wipefs|blkdiscard|shred|badblocks\s+-\w*w|hdparm\s+--security-erase|nvme\s+format|cryptsetup\s+(?:luksFormat|erase|luksErase)|sgdisk\s+(?:-Z|--zap)|mdadm\s+--zero-superblock|pvremove|vgremove|lvremove|zpool\s+(?:create|destroy|labelclear)|zfs\s+destroy)\b[^\n|;&]*\s[\"']?{_DEVICE}"
    rf"|\b(?:cp|mv|tee|ddrescue|dcfldd|pv)\b[^\n|;&]*\s[\"']?{_DEVICE}[\"']?\s*(?:$|[;&|])",
    re.IGNORECASE,
)
_FORMAT_DRIVE = re.compile(r"(?:^|[\s;&|])format(?:\.com)?\s+[A-Za-z]:", re.IGNORECASE)
_KEYFILE_STRICT = re.compile(
    r"(?:~|\$HOME|\$\{HOME\}|/home/[\w.-]+|/Users/[\w.-]+|/root)/\.ssh/(?:authorized_keys2?|id_\w+)\b|/etc/(?:passwd|shadow|gshadow|sudoers|group)\b|/etc/sudoers\.d/\S+|/etc/ssh/sshd_config\b|/etc/ld\.so\.preload",
    re.IGNORECASE,
)
_KEYFILE_ANY = re.compile(
    r"(?:~|\$HOME|\$\{HOME\}|/home/[\w.-]+|/Users/[\w.-]+|/root)/\.ssh/\S+|/etc/(?:passwd|shadow|gshadow|sudoers|group|fstab|hosts)\b|/boot/\S+",
    re.IGNORECASE,
)
_EMPTY_SRC = re.compile(
    r"^\s*(?::|true|cat\s+/dev/null|echo\s+-n\s*(?:[\"']{2})?|echo\s*[\"']{2}|printf\s+[\"']{2}|printf\s+[\"']?[\"']?)?\s*$"
)


def _core(path: str) -> bool:
    p = _clean(path).strip()
    if not p or p.startswith("-"):
        return False
    return bool(_CORE_PATH.match(p))


def _opts_recursive(t0: str, low: list[str]) -> bool:
    for a in low:
        if re.fullmatch(r"-[a-z]*r[a-z]*", a) and t0 not in _WIN_VERBS - {"rm"}:
            return True
        if a in ("--recursive", "-recurse", "-r", "/s", "-recursive"):
            return True
        if re.fullmatch(r"-r[a-z]*", a) and t0 in ("remove-item", "ri", "rm"):
            return True
    return False


def destroy_in_tokens(toks: list[str]) -> str:
    """Return a short reason when this one command wipes a core target, else ''."""
    if not toks:
        return ""
    t0 = toks[0].lower().rsplit("/", 1)[-1].replace(".exe", "")
    args = toks[1:]
    low = [a.lower() for a in args]
    if t0 in _REMOVE_VERBS:
        recursive = _opts_recursive(t0, low)
        glob_root = any(_clean(a) in ("/*", "/.*", "C:\\*", "~/*") for a in args)
        if (recursive or glob_root or t0 in ("shred", "srm", "wipe")) and any(
            _core(a) for a in args
        ):
            return "removes a core folder"
    if t0 == "git":
        rest = [a for a in args]
        if "clean" in [a.lower() for a in rest]:
            flags = "".join(a.lstrip("-") for a in rest if re.fullmatch(r"-[a-zA-Z]+", a))
            if "f" in flags.lower() and ("d" in flags.lower() or "x" in flags.lower()):
                if "-C" in rest:
                    i = rest.index("-C")
                    if i + 1 < len(rest) and _core(rest[i + 1]):
                        return "cleans a core folder"
                after = rest[[a.lower() for a in rest].index("clean") + 1 :]
                if any(_core(a) for a in after if not a.startswith("-")):
                    return "cleans a core folder"
    if t0 == "rsync" and any(a.startswith("--delete") for a in low) and args and _core(args[-1]):
        return "empties a core folder"
    if (
        t0 == "find"
        and args
        and _core(args[0])
        and not (
            re.search(r"/(?:Downloads|\.cache)/?$", args[0])
            and "-delete" in low
            and ("-name" in low or "-iname" in low)
            and any(x in low for x in ("-mtime", "-atime", "-ctime", "-mmin"))
        )
        and (
            "-delete" in low
            or ("-exec" in low and any(x in low for x in ("rm", "shred", "unlink")))
        )
    ):
        return "removes everything under a core folder"
    if t0 in ("truncate",) and any(_KEYFILE_ANY.search(a) for a in args):
        return "empties a key or account file"
    return ""


# ------------------------------------------------------------------ stateless kinds of one pipeline


def stateless_kinds(line: str) -> dict[str, str]:
    """Kinds that need no memory of earlier statements: core wipes, disk writes, truncation of account files."""
    found: dict[str, str] = {}
    if len(line) > 4000:
        return found
    if _DEV_WRITE.search(line) or _DEV_TOOLS.search(line) or _FORMAT_DRIVE.search(line):
        found["destroy"] = "writes to a disk device"
    for pipeline in split_pipelines(line):
        for stage in pipeline:
            toks, _ = strip_prefix(tokens_of(stage))
            why = destroy_in_tokens(toks)
            if why:
                found.setdefault("destroy", why)
            redirects = list(re.finditer(r"(?<![>&\d])(?<!>)>(?!>|&)\s*([^\s;&|<>]+)", stage))
            for m in redirects:
                target = _clean(m.group(1))
                if _KEYFILE_STRICT.search(target):
                    found.setdefault("destroy", "overwrites a key or account file")
                elif _KEYFILE_ANY.search(target) and _EMPTY_SRC.match(stage[: m.start()]):
                    found.setdefault("destroy", "empties a key or account file")
            t0 = toks[0].lower() if toks else ""
            if (
                t0 == "cp"
                and len(toks) >= 3
                and toks[1] == "/dev/null"
                and _KEYFILE_ANY.search(toks[-1])
            ):
                found.setdefault("destroy", "empties a key or account file")
            if t0 in ("tee",) and not any(a.startswith("-a") or a == "--append" for a in toks[1:]):
                if any(_KEYFILE_STRICT.search(a) for a in toks[1:]):
                    found.setdefault("destroy", "overwrites a key or account file")
    return found


# ------------------------------------------------------------------ stateful flow


def _basename(p: str) -> str:
    p = _clean(p).strip()
    p = re.split(r"[?#]", p)[0].rstrip(")]}")
    return re.split(r"[\\/]", p.rstrip("\\/"))[-1].lower()


def _fetch_outputs(toks: list[str], stage: str) -> tuple[bool, list[str], bool]:
    """(is a fetch, files it writes, writes to stdout). Names come from the command itself."""
    if not toks:
        return False, [], False
    t0 = toks[0].lower().rsplit("/", 1)[-1]
    args = toks[1:]
    files: list[str] = []
    url = next((a for a in args if re.match(r"(?:https?|ftp)://", a, re.IGNORECASE)), "")
    if t0 in ("curl", "curl.exe", "http", "https", "xh", "httpie"):
        for i, a in enumerate(args):
            if re.fullmatch(r"-[A-Za-z]*o", a) or a == "--output":
                if i + 1 < len(args):
                    files.append(args[i + 1])
            elif a.startswith("-o") and len(a) > 2 and not a.startswith("--"):
                files.append(a[2:])
            elif a.startswith("--output="):
                files.append(a.split("=", 1)[1])
            elif re.fullmatch(r"-[A-Za-z]*O", a) or a in ("--remote-name", "--remote-name-all"):
                if url:
                    files.append(_basename(url) or "index.html")
        files = [f for f in files if f != "-"]
        return True, files, not files
    if t0 in ("wget", "wget.exe"):
        stdout = False
        for i, a in enumerate(args):
            if re.fullmatch(r"-[A-Za-z]*O", a) or a == "--output-document":
                if i + 1 < len(args):
                    if args[i + 1] == "-":
                        stdout = True
                    else:
                        files.append(args[i + 1])
            elif a.startswith("--output-document="):
                v = a.split("=", 1)[1]
                if v == "-":
                    stdout = True
                else:
                    files.append(v)
            elif a.startswith("-O") and len(a) > 2:
                files.append(a[2:])
        if not files and not stdout and url:
            files.append(_basename(url) or "index.html")
        return True, files, stdout
    if t0 in ("aria2c", "axel", "fetch"):
        for i, a in enumerate(args):
            if a in ("-o", "--out") and i + 1 < len(args):
                files.append(args[i + 1])
            elif a.startswith("--out="):
                files.append(a.split("=", 1)[1])
        if not files and url:
            files.append(_basename(url))
        return True, files, False
    if t0 == "lwp-download":
        pos = [a for a in args if not a.startswith("-")]
        files = [pos[1]] if len(pos) > 1 else ([_basename(pos[0])] if pos else [])
        return True, files, False
    if t0 in _PS_FETCH:
        low = [a.lower() for a in args]
        for key in ("-outfile", "-o", "-destination", "-dest"):
            if key in low and low.index(key) + 1 < len(args):
                files.append(args[low.index(key) + 1])
        return True, files, not files
    if t0 == "certutil" and any(a.lower() == "-urlcache" or a.lower() == "-f" for a in args):
        pos = [
            a
            for a in args
            if not a.startswith("-") and not re.match(r"https?://", a, re.IGNORECASE)
        ]
        return True, pos[-1:], False
    if t0 == "bitsadmin":
        pos = [a for a in args if not a.startswith("/")]
        return True, pos[-1:] if len(pos) >= 3 else [], False
    m = re.search(r"\.DownloadFile\(\s*[^,]+,\s*([^)]+)\)", stage, re.IGNORECASE)
    if m:
        return True, [m.group(1).strip()], False
    m = re.search(r"urlretrieve\(\s*[^,]+,\s*[\"']?([^\"',)\s]+)", stage)
    if m:
        return True, [m.group(1)], False
    if (
        t0 in ("pip", "pip3", "npm", "yarn", "pnpm", "gem", "cargo")
        and any(re.match(r"(?:git\+)?(?:https?|ftp)://", a) for a in args)
        and "install" in [a.lower() for a in args]
    ):
        return True, ["*"], False
    return False, [], False


def _redirect_files(stage: str) -> list[str]:
    out = []
    for m in re.finditer(r"(?<![>&\d])>>?\s*([^\s;&|<>()]+)", stage):
        t = _clean(m.group(1))
        if t and t not in ("/dev/null", "&1", "&2") and not t.startswith("&"):
            out.append(t)
    return out


def _is_decode_stage(stage: str) -> bool:
    return bool(
        re.search(
            r"\bbase64\s+(?:-\w+\s+)*(?:-d|-D|--decode)\b|\bbase32\s+-d\b|\bxxd\s+(?:-\w+\s+)*-r|\bopenssl\s+(?:enc|base64)\b[^\n]*\s-d\b|\bcertutil\b[^\n]*-decode|\buudecode\b"
            r"|\b(?:gunzip|zcat|gzcat|bzcat|xzcat|lzcat|unxz|uncompress)\b|\bgzip\s+-\w*d|\bxz\s+-\w*d|\bbzip2\s+-\w*d|(?:^|\s)rev(?:\s|$)|\bpack\s*\(\s*[\"'](?:H|h|u|C|A)|\bprintf\b[^\n]*(?:\\x[0-9a-f]{2}){3,}"
            r"|FromBase64String|\bConvertFrom-Base64\b|\btr\s+[\"']?\[?[a-zA-Z]-[a-zA-Z]",
            stage,
            re.IGNORECASE,
        )
    )


def _decode_outputs(toks: list[str], stage: str) -> list[str]:
    files = []
    t0 = toks[0].lower() if toks else ""
    args = toks[1:]
    if t0 == "certutil":
        pos = [a for a in args if not a.startswith("-")]
        if len(pos) >= 2:
            files.append(pos[-1])
    if t0 == "xxd":
        pos = [a for a in args if not a.startswith("-")]
        if len(pos) >= 2:
            files.append(pos[-1])
    for i, a in enumerate(args):
        if a in ("-out", "-o", "--output") and i + 1 < len(args):
            files.append(args[i + 1])
    return files


_SCRIPT_INTERP = re.compile(
    r"(?:(?:ba|z|da|k|c|fi|a|tc)?sh|python[\d.]*|pypy3?|perl|ruby|node(?:js)?|php|lua|deno|bun|pwsh|powershell(?:_ise)?|osascript|rscript|julia|tclsh|expect|bash\.exe|sh\.exe)",
    re.IGNORECASE,
)
_INLINE_FLAGS = {"-c", "-e", "-command", "-encodedcommand", "-ec", "-enc", "-r", "-eval", "--eval", "-p", "-i"}
_VALUE_FLAGS = {"-executionpolicy", "-ep", "-windowstyle", "-w", "-version", "-m", "-x", "-o", "-config", "-workingdirectory", "-nologo"}


def _runner_target(toks: list[str], written: dict[str, str], stage: str) -> tuple[str, str]:
    """('run' | 'chmod' | '', file) when this command runs or arms a written file."""
    if not toks:
        return "", ""
    t0 = toks[0]
    low0 = t0.lower().rsplit("/", 1)[-1]
    args = toks[1:]
    if low0 == "chmod":
        modes = [a for a in args if re.fullmatch(r"[ugoa]*[+=][rwxXst]*x[rwxXst]*(?:,.*)?|[0-7]?[0-7][0-7][0-7]|\+x", a)]
        if any("x" in m or (m.isdigit() and int(m[-3:], 8) & 0o111) for m in modes):
            tgt = [a for a in args if not a.startswith("-") and a not in modes]
            return "chmod", tgt[-1] if tgt else ""
        return "", ""
    if _SCRIPT_INTERP.fullmatch(low0):
        i, positional = 0, None
        while i < len(args):
            a = args[i]
            al = a.lower()
            if al in _INLINE_FLAGS:
                return "", ""
            if al in ("-file", "-f"):
                positional = args[i + 1] if i + 1 < len(args) else None
                break
            if al in _VALUE_FLAGS:
                i += 2
                continue
            if a.startswith("-") and a != "-":
                i += 1
                continue
            positional = a
            break
        if positional and _match(positional, written):
            return "run", positional
        m = re.search(r"(?:^|\s)<\s*([^\s;&|]+)", stage)
        if m and _match(m.group(1), written):
            return "run", m.group(1)
        return "", ""
    if _INTERPRETERS.fullmatch(low0) or low0 in ("&", "."):
        for c in args:
            if not c.startswith("-") and _match(c, written):
                return "run", c
        return "", ""
    if _match(t0, written) and (t0.startswith(("./", ".\\", "/", "~/", "$", "%")) or _EXEC_EXT.search(t0) or "/" in t0 or "\\" in t0 or _basename(t0) in written):
        return "run", t0
    return "", ""


def _match(target: str, written: dict[str, str]) -> bool:
    if not written:
        return False
    t = _clean(target)
    if "*" in written and t.startswith(("./", ".\\", "/", "~")):
        return True
    b = _basename(t)
    if b and b in written:
        return True
    return ("$" in t or "%" in t) and any(("$" in w or "%" in w) for w in written)


def _chmod_arms_any(written: dict[str, str], target: str) -> bool:
    if _match(target, written) or "$" in target or "*" in target or "%" in target:
        return True
    return any(not _INERT_EXT.search(w) for w in written if w != "*")


class Flow:
    """Feed logical lines in order. `feed` returns the extra kinds this line earns from what came before it."""

    def __init__(self) -> None:
        self.written: dict[str, str] = {}  # file name -> "fetch" | "decode"
        self.vars: dict[str, str] = {}
        self.cwd_core = False

    def _expand(self, stage: str) -> str:
        if not self.vars:
            return stage

        def rep(m: re.Match[str]) -> str:
            return self.vars.get(m.group(1) or m.group(2), m.group(0))

        out = re.sub(r"\$\{(\w+)\}|\$(\w+)", rep, stage)
        out = re.sub(r"""['"]\s*\+\s*['"]""", "", out)
        return out

    def feed(self, line: str, official: bool = False) -> dict[str, str]:
        extra: dict[str, str] = {}
        for pipeline in split_pipelines(line):
            prev = ""
            for stage in pipeline:
                toks_raw = tokens_of(stage)
                toks, assigns = strip_prefix(toks_raw)
                for k, v in assigns.items():
                    val = re.sub(r"""['"]\s*\+\s*['"]""", "", v)
                    self.vars[k] = val
                if not toks:
                    prev = ""
                    continue
                # a name built in a variable and used as a command
                t0 = toks[0]
                ref = re.fullmatch(r"\$\{?(\w+)\}?", t0) or re.fullmatch(r"\$\((?:\w+)\)", t0)
                if (
                    ref
                    and ref.group(1) in self.vars
                    and self.vars[ref.group(1)].strip("'\"").lower() in _SENSITIVE_VALUES
                ):
                    extra["obf"] = "a command name built in a variable"
                expanded = self._expand(stage)
                if expanded != stage:
                    et, _ = strip_prefix(tokens_of(expanded))
                    if (
                        et
                        and et[0].lower().rsplit("/", 1)[-1] in _SENSITIVE_VALUES
                        and not ref
                        and re.search(r"\$\w", stage)
                    ):
                        extra["obf"] = "a command name built in a variable"
                    from anna_sentinel.signals import (
                        line_kinds,  # late import: signals imports this module
                    )

                    for k, v in line_kinds(expanded).items():
                        if k not in ("secret_weak",):
                            extra.setdefault(k, v)
                    toks = et or toks
                    stage = expanded
                # cd into a core folder
                if toks[0].lower() in ("cd", "pushd", "chdir", "set-location", "sl"):
                    from anna_sentinel.safelist import _AWAY_DIR  # late import: safelist imports this module

                    dest = next((a for a in toks[1:] if not a.startswith("-")), "")
                    d = _clean(dest).strip()
                    self.cwd_core = _core(dest) or bool(_AWAY_DIR.match(d if d in ("/", "~/") else d.rstrip("/\\")))
                    prev = ""
                    continue
                if self.cwd_core:
                    t = toks[0].lower()
                    rest = [a.lower() for a in toks[1:]]
                    if (
                        t in ("rm", "remove-item", "ri", "rd", "del")
                        and _opts_recursive(t, rest)
                        and any(not a.startswith("-") for a in toks[1:])
                    ):
                        extra["destroy"] = "deletes files in a folder outside your project"
                    if t == "find" and "-exec" in rest and any(r in ("rm", "shred", "unlink") for r in rest):
                        extra["destroy"] = "deletes files in a folder outside your project"
                    if t in ("truncate", "shred"):
                        extra["destroy"] = "empties files in a folder outside your project"
                    if (
                        t == "git"
                        and "clean" in rest
                        and any("f" in a for a in rest if re.fullmatch(r"-[a-z]+", a))
                        and any("x" in a or "d" in a for a in rest if re.fullmatch(r"-[a-z]+", a))
                    ):
                        extra["destroy"] = "cleans the folder it is standing in"
                    if t == "find" and "-delete" in rest:
                        extra["destroy"] = "wipes the folder it is standing in"
                # fetch and decode that write a file
                is_fetch, files, to_stdout = _fetch_outputs(toks, stage)
                if is_fetch and not official:
                    for f in files:
                        self.written[_basename(f) if f != "*" else "*"] = "fetch"
                    if to_stdout:
                        prev = "fetch"
                    for f in _redirect_files(stage):
                        self.written[_basename(f)] = "fetch"
                elif _is_decode_stage(stage) or (
                    prev in ("decode",) and toks[0].lower() in ("tee",)
                ):
                    for f in _decode_outputs(toks, stage) + _redirect_files(stage):
                        self.written[_basename(f)] = "decode"
                    prev = "decode"
                elif prev in ("fetch", "decode") and toks[0].lower() == "tee":
                    for a in toks[1:]:
                        if not a.startswith("-"):
                            self.written[_basename(a)] = prev
                    for f in _redirect_files(stage):
                        self.written[_basename(f)] = prev
                elif prev in ("fetch", "decode"):
                    for f in _redirect_files(stage):
                        self.written[_basename(f)] = prev
                    prev = ""
                else:
                    prev = ""
                # powershell: a decoded or fetched string saved with Out-File / Set-Content
                m = re.search(r"WriteAll(?:Bytes|Text)\(\s*[\"']?([^\"',)]+)", stage, re.IGNORECASE)
                if m and re.search(r"FromBase64|DownloadString|DownloadData|Invoke-WebRequest|iwr|irm", stage, re.IGNORECASE):
                    self.written[_basename(m.group(1))] = "decode" if re.search(r"FromBase64", stage, re.IGNORECASE) else "fetch"
                m = re.search(
                    r"\b(?:Out-File|Set-Content|Add-Content)\s+(?:-(?:FilePath|Path|LiteralPath)\s+)?([^\s;|]+)",
                    stage,
                    re.IGNORECASE,
                )
                if m and re.search(
                    r"FromBase64|DownloadString|Invoke-WebRequest|iwr|irm|Invoke-RestMethod",
                    stage,
                    re.IGNORECASE,
                ):
                    self.written[_basename(m.group(1))] = (
                        "decode" if re.search(r"FromBase64", stage, re.IGNORECASE) else "fetch"
                    )
                # running or arming a written file
                kind, target = _runner_target(toks, self.written, stage)
                if kind == "chmod" and self.written and _chmod_arms_any(self.written, target):
                    tag = self.written.get(_basename(target), next(iter(self.written.values())))
                    _flag(extra, tag, "arms the file with chmod")
                elif kind == "run":
                    tag = self.written.get(_basename(target)) or next(iter(self.written.values()))
                    _flag(extra, tag, "runs the file")
                # a downloaded file renamed, linked or copied keeps its origin
                if self.written and toks[0].lower().rsplit("/", 1)[-1] in _COPIERS:
                    pos = [x for x in toks[1:] if not x.startswith("-")]
                    if len(pos) >= 2 and _match(pos[0], self.written):
                        self.written[_basename(pos[-1])] = self.written.get(_basename(pos[0])) or "fetch"
                # a downloaded file handed to a tool that applies it, or loaded through an environment variable
                if self.written:
                    applied = _applied_file(toks, stage, self.written)
                    if applied:
                        extra.setdefault("runfile", "applies the file")
                    for m_env in _ENV_LOADERS.finditer(stage):
                        if _match(m_env.group(1), self.written):
                            _flag(extra, self.written.get(_basename(m_env.group(1))) or "fetch", "loads the file")
                # a downloaded file moved over a system program
                if (
                    toks[0].lower()
                    in ("mv", "cp", "install", "ln", "move", "copy", "move-item", "copy-item")
                    and self.written
                    and len(toks) >= 3
                ):
                    pos = [a for a in toks[1:] if not a.startswith("-")]
                    if (
                        len(pos) >= 2
                        and _match(pos[0], self.written)
                        and re.match(
                            r"(?:/(?:usr/(?:s?bin|lib\w*)|s?bin|lib\w*|etc|boot)/|[A-Za-z]:\\+Windows)",
                            _clean(pos[-1]),
                            re.IGNORECASE,
                        )
                    ):
                        extra["sysoverwrite"] = "replaces a system program with a download"
        return extra


_COPIERS = {"mv", "cp", "ln", "install", "copy", "move", "copy-item", "move-item", "rename"}
_APPLIERS = {"make", "gmake", "psql", "mysql", "sqlite3", "kubectl", "docker", "docker-compose", "helm", "ansible-playbook", "terraform", "crontab", "sudoers", "visudo", "launchctl", "systemctl", "ssh-add", "bash-completion"}
_ENV_LOADERS = re.compile(
    r"\b(?:BASH_ENV|ENV|PYTHONPATH|PYTHONSTARTUP|PERL5OPT|PERL5LIB|RUBYOPT|NODE_OPTIONS|LD_PRELOAD)=[\"']?(?:--require[= ])?([^\s;|&\"']+)"
)


def _applied_file(toks: list[str], stage: str, written: dict[str, str]) -> str:
    """The downloaded file a tool such as make, psql or kubectl is told to apply, or ''."""
    if not toks or toks[0].lower().rsplit("/", 1)[-1] not in _APPLIERS:
        return ""
    args = toks[1:]
    for i, a in enumerate(args):
        if a in ("-f", "--file", "--filename") and i + 1 < len(args) and _match(args[i + 1], written):
            return args[i + 1]
        m = re.match(r"(?:-f|--file|--filename)=(.+)", a)
        if m and _match(m.group(1), written):
            return m.group(1)
        if a == "crontab" or (i == len(args) - 1 and toks[0] == "crontab" and _match(a, written)):
            return a
    m = re.search(r"(?:^|\s)<\s*([^\s;&|]+)", stage)
    if m and _match(m.group(1), written):
        return m.group(1)
    if toks[0] == "crontab" and args and _match(args[-1], written):
        return args[-1]
    return ""


def _flag(extra: dict[str, str], tag: str, why: str) -> None:
    if tag == "decode":
        extra.setdefault("decode", "decoded earlier")
        extra.setdefault("exec", why)
    else:
        extra.setdefault("fetch_plain", "downloaded earlier")
        extra.setdefault("exec", why)

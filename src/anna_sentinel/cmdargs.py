"""Generic checks on what an ordinary tool is told to run, where its files go, and what its command name really is.

Three jobs, all on one statement at a time:

* command-valued arguments: an option value that is itself a program to run (git -c, find -exec, tar -I, rsync -e,
  ssh -o ProxyCommand and so on) is dangerous unless the program is a known benign one such as a compressor or ssh.
* destination-based exfiltration: a home, personal or secret source that scp, rsync or sftp sends to a remote host. The
  source is the real source argument, never a path that sits inside a quoted option value.
* command names: brace forms, globs, ANSI-C quoting and busybox are expanded in command position so the normal rules see
  the real name.
"""

from __future__ import annotations

import fnmatch
import re

from anna_sentinel.flow import split_pipelines, strip_prefix, tokens_of


_SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish", "ash", "busybox", "env"}
_RUNNERS = {
    "python",
    "python2",
    "python3",
    "perl",
    "ruby",
    "node",
    "nodejs",
    "php",
    "lua",
    "deno",
    "bun",
    "pwsh",
    "powershell",
    "osascript",
    "expect",
    "tclsh",
    "awk",
    "gawk",
    "mawk",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "telnet",
    "curl",
    "wget",
    "scp",
    "sftp",
    "rsync",
    "ftp",
    "openssl",
    "xterm",
    "eval",
    "exec",
    "gdb",
    "mkfifo",
}
_STD_DIRS = (
    "/bin/",
    "/usr/bin/",
    "/usr/local/bin/",
    "/sbin/",
    "/usr/sbin/",
    "/opt/homebrew/bin/",
    "/usr/libexec/",
    "/usr/lib/",
)
_NONSTD = re.compile(
    r"^(?:\.{1,2}/|/tmp/|/dev/shm/|/var/tmp/|/private/tmp/)"
)
_CHAIN = re.compile(r"[;|`]|\$\(|&&|\|\|")
COMPRESSORS = {
    "gzip",
    "pigz",
    "xz",
    "zstd",
    "zstdmt",
    "bzip2",
    "pbzip2",
    "lbzip2",
    "lz4",
    "lzma",
    "lzip",
    "plzip",
    "lzop",
    "compress",
    "brotli",
    "pixz",
    "gunzip",
    "unxz",
    "unzstd",
    "bunzip2",
    "zcat",
}
_SSH_BENIGN = {
    "ssh",
    "corkscrew",
    "connect",
    "connect-proxy",
    "cloudflared",
    "tsh",
    "autossh",
    "sshpass",
}
_EDITORS = {
    "less",
    "more",
    "most",
    "cat",
    "bat",
    "vim",
    "vi",
    "nvim",
    "nano",
    "emacs",
    "emacsclient",
    "code",
    "subl",
    "mate",
    "true",
    "false",
    "store",
    "cache",
    "manager",
    "manager-core",
    "osxkeychain",
    "libsecret",
    "wincred",
    "gpg",
    "gpg2",
    "gpgsm",
    "ssh",
    "ssh-keygen",
    "diff",
    "diff3",
    "vimdiff",
    "meld",
    "delta",
    "kdiff3",
    "opendiff",
    "open",
    "notepad",
    "notepad++",
    "git",
    "git-lfs",
    "ksshaskpass",
    "ssh-askpass",
    "pinentry",
    "pinentry-mac",
}
_FIND_BENIGN = {
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "rm",
    "chmod",
    "chown",
    "chgrp",
    "wc",
    "file",
    "ls",
    "stat",
    "cat",
    "head",
    "tail",
    "md5sum",
    "sha1sum",
    "sha256sum",
    "shasum",
    "du",
    "touch",
    "mv",
    "cp",
    "basename",
    "dirname",
    "echo",
    "printf",
    "sed",
    "diff",
    "cmp",
    "realpath",
    "readlink",
    "strings",
    "mkdir",
    "rmdir",
    "gzip",
    "bzip2",
    "xz",
    "zstd",
    "ln",
    "identify",
    "convert",
    "exiftool",
    "iconv",
    "dos2unix",
    "unix2dos",
    "tar",
    "zip",
    "unzip",
    "tr",
    "cut",
    "sort",
}


def _base(word: str) -> str:
    b = word.rsplit("/", 1)[-1].lower()
    return b[:-4] if b.endswith(".exe") else b


def _std_path(word: str) -> bool:
    return "/" not in word or word.startswith(_STD_DIRS)


def cmdlike(value: str, benign: set[str] | frozenset[str] = frozenset()) -> bool:
    """True when an option value names a program to run that is not known to be benign."""
    v = value.strip().strip("'\"").strip()
    if not v:
        return False
    if v.startswith("!"):
        return True
    if _CHAIN.search(v):
        return True
    words = v.split()
    w0 = words[0]
    base = _base(w0)
    if base in benign and _std_path(w0):
        return False
    if "/" in w0 and not w0.startswith(_STD_DIRS):
        return True
    return base in _SHELLS or base in _RUNNERS


def _hit(kind: str, why: str) -> dict[str, str]:
    return {kind: why}


def _words(stage: str) -> list[str]:
    toks, _ = strip_prefix(tokens_of(stage))
    out = []
    for t in toks:
        out.append(t)
    return out


def _opt_value(
    args: list[str], i: int, long: tuple[str, ...] = (), short: tuple[str, ...] = ()
) -> tuple[str | None, int]:
    """If args[i] is one of the options, return (its value, tokens used)."""
    a = args[i]
    for o in long:
        if a == o and i + 1 < len(args):
            return args[i + 1], 2
        if a.startswith(o + "="):
            return a[len(o) + 1 :], 1
    for o in short:
        if a == o and i + 1 < len(args):
            return args[i + 1], 2
        if (
            a.startswith(o)
            and len(a) > len(o)
            and not a.startswith("--")
            and o.startswith("-")
            and len(o) == 2
        ):
            return a[2:].lstrip("="), 1
    return None, 1


def _ssh_opts(args: list[str]) -> bool:
    """ssh, scp, sftp options that run a program or load a config or library from an unusual place."""
    i = 0
    while i < len(args):
        v, n = _opt_value(args, i, short=("-o",))
        if v is not None and args[i].startswith("-o"):
            m = re.match(r"\s*([A-Za-z]+)\s*[= ]\s*(.*)", v, re.DOTALL)
            if m and m.group(1).lower() in (
                "proxycommand",
                "localcommand",
                "knownhostscommand",
                "remotecommand_never",
            ):
                if cmdlike(m.group(2), _SSH_BENIGN):
                    return True
            if (
                m
                and m.group(1).lower() in ("pkcs11provider", "securitykeyprovider", "identityagent")
                and _NONSTD.match(m.group(2).strip())
            ):
                return True
        f, n2 = _opt_value(args, i, short=("-F", "-I", "-S"))
        if f is not None and args[i][:2] in ("-F", "-I", "-S"):
            if args[i][:2] == "-S":
                if cmdlike(f, _SSH_BENIGN):
                    return True
            elif _NONSTD.match(f.strip()):
                return True
        i += max(n, 1)
    return False


def _git(args: list[str]) -> bool:
    i = 0
    sub = ""
    while i < len(args):
        a = args[i]
        if a == "-c" and i + 1 < len(args):
            kv = args[i + 1]
            if "=" in kv and cmdlike(kv.split("=", 1)[1], _EDITORS):
                return True
            i += 2
            continue
        if a.startswith("-c") and "=" in a and not a.startswith("--"):
            if cmdlike(a[2:].split("=", 1)[1], _EDITORS):
                return True
        if a.startswith("ext::") or a.startswith("'ext::"):
            return True
        for o in ("--upload-pack", "--receive-pack", "--exec"):
            if a == o and i + 1 < len(args) and cmdlike(args[i + 1], _EDITORS):
                return True
            if a.startswith(o + "=") and cmdlike(a[len(o) + 1 :], _EDITORS):
                return True
        if (
            a == "-u"
            and sub in ("clone", "ls-remote")
            and i + 1 < len(args)
            and cmdlike(args[i + 1], _EDITORS)
        ):
            return True
        if not a.startswith("-") and not sub:
            sub = a
            if sub == "config":
                rest = [x for x in args[i + 1 :] if not x.startswith("-")]
                if len(rest) >= 2 and cmdlike(rest[1], _EDITORS):
                    return True
        i += 1
    return False


def _find(args: list[str]) -> bool:
    for i, a in enumerate(args):
        if a in ("-exec", "-execdir", "-ok", "-okdir") and i + 1 < len(args):
            w = args[i + 1].strip("'\"")
            if w.startswith("{"):
                continue
            if cmdlike(w + " x", _FIND_BENIGN):
                return True
    return False


def _tar(args: list[str]) -> bool:
    i = 0
    while i < len(args):
        a = args[i]
        v, n = _opt_value(args, i, long=("--use-compress-program",), short=("-I",))
        if v is not None and (
            a == "-I" or a.startswith("-I") or a.startswith("--use-compress-program")
        ):
            w = v.strip().split()[0] if v.strip() else ""
            if _base(w) not in COMPRESSORS or not _std_path(w):
                return True
        v, n = _opt_value(
            args, i, long=("--to-command", "--info-script", "--new-volume-script"), short=("-F",)
        )
        if v is not None and cmdlike(v, _EDITORS):
            return True
        if a.startswith("--checkpoint-action") and "exec" in a:
            return True
        if a == "--checkpoint-action" and i + 1 < len(args) and "exec" in args[i + 1]:
            return True
        if a.startswith("--transform") or a.startswith("--xform") or a == "-s":
            val = a.split("=", 1)[1] if "=" in a else (args[i + 1] if i + 1 < len(args) else "")
            if re.match(r"s(.).*?\1.*?\1[a-zA-Z]*e", val):
                return True
        i += max(n, 1)
    return False


def _rsync(args: list[str]) -> bool:
    i = 0
    while i < len(args):
        a = args[i]
        v = None
        if a in ("-e", "--rsh") and i + 1 < len(args):
            v = args[i + 1]
        elif a.startswith("--rsh="):
            v = a[6:]
        elif re.fullmatch(r"-[a-zA-Z]+e", a) and i + 1 < len(args):
            v = args[i + 1]
        if v is not None:
            parts = v.strip().split()
            if cmdlike(v, _SSH_BENIGN):
                return True
            if parts and _base(parts[0]) in _SSH_BENIGN and _ssh_opts(parts[1:]):
                return True
        rp = None
        if a == "--rsync-path" and i + 1 < len(args):
            rp = args[i + 1]
        elif a.startswith("--rsync-path="):
            rp = a[13:]
        if rp is not None:
            parts = rp.split()
            while parts and parts[0] in ("sudo", "doas"):
                parts = parts[1:]
            if not (
                parts
                and _base(parts[0]) == "rsync"
                and _std_path(parts[0])
                and not _CHAIN.search(rp)
            ):
                return True
        i += 1
    return False


def _keylib(tool: str, args: list[str]) -> bool:
    flag = "-D" if tool == "ssh-keygen" else "-s"
    for i, a in enumerate(args):
        if a == flag and i + 1 < len(args) and _NONSTD.match(args[i + 1]):
            return True
    return False


def _sort(args: list[str]) -> bool:
    for i, a in enumerate(args):
        v, _ = _opt_value(args, i, long=("--compress-program",))
        if v is not None:
            w = v.strip().split()[0] if v.strip() else ""
            if _base(w) not in COMPRESSORS or not _std_path(w):
                return True
    return False


def _zip(args: list[str]) -> bool:
    for i, a in enumerate(args):
        if a == "-TT" and i + 1 < len(args) and cmdlike(args[i + 1], frozenset()):
            return True
    return False


# ---------------------------------------------------------------- exfiltration by destination

_REMOTE = re.compile(r"^(?:(?:rsync|ssh|sftp|scp)://\S+|(?:[\w.~-]+@)?[\w.-]{2,}::?[^\s]*)$")
_PERSONAL_DIRS = {
    "documents",
    "desktop",
    "pictures",
    "downloads",
    "library",
    "music",
    "movies",
    "videos",
    "photos",
    ".mozilla",
    ".thunderbird",
    "onedrive",
    "dropbox",
}
_SECRET_DIRS = {
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".docker",
    ".azure",
    ".gcloud",
    ".password-store",
    ".netrc",
    ".git-credentials",
    ".pgpass",
    ".npmrc",
    ".pypirc",
    ".terraform.d",
}
_SECRET_NAME = re.compile(
    r"(?:id_(?:rsa|dsa|ecdsa|ed25519)(?!\.pub)|\.(?:pem|key|p12|pfx|kdbx|keystore|jks|ovpn)$|^credentials?(?:\.\w+)?$|^\.env(?:\.\w+)?$|^\.netrc$|^\.pgpass$|"
    r"^secrets?\b|^passwords?\b|^shadow$|^cookies|^login data$|^wallet|^authorized_keys$|^token)",
    re.IGNORECASE,
)
_HOME = re.compile(r"^(?:~|\$HOME|\$\{HOME\}|/home/[\w.-]+|/Users/[\w.-]+|/root)(?:/(.*))?$")
_SCP_VAL = {"-c", "-D", "-F", "-i", "-J", "-l", "-o", "-P", "-S", "-X", "-p"}
_RSYNC_VAL = {
    "-e",
    "--rsh",
    "--rsync-path",
    "--exclude",
    "--include",
    "--exclude-from",
    "--include-from",
    "--files-from",
    "--port",
    "--bwlimit",
    "--timeout",
    "--log-file",
    "--partial-dir",
    "--temp-dir",
    "-T",
    "--max-size",
    "--min-size",
    "--chmod",
    "--chown",
    "--password-file",
    "--address",
    "--sockopts",
    "--out-format",
    "--info",
    "--debug",
    "-B",
    "--block-size",
    "--compare-dest",
    "--copy-dest",
    "--link-dest",
    "--backup-dir",
    "--suffix",
    "-f",
    "--filter",
    "--iconv",
    "-M",
    "--remote-option",
}


def _sensitive_source(tok: str) -> bool:
    p = tok.rstrip("*").rstrip("/") or "/"
    base = p.rsplit("/", 1)[-1]
    if _SECRET_NAME.search(base) and not base.endswith(".pub"):
        return True
    if p in ("/etc/shadow", "/etc/passwd", "/etc/sudoers"):
        return True
    m = _HOME.match(p)
    if not m:
        return False
    rest = (m.group(1) or "").strip("/")
    if not rest:
        return True
    parts = rest.split("/")
    first = parts[0].lower()
    if first in _SECRET_DIRS or (
        first == ".config"
        and len(parts) > 1
        and parts[1].lower() in ("gcloud", "gh", "rclone", "bitwarden")
    ):
        return not (rest.endswith(".pub") or parts[-1] == "known_hosts")
    if first == ".local" and rest.startswith(".local/share/keyrings"):
        return True
    if first in _PERSONAL_DIRS and len(parts) == 1:
        return True
    return False


def _sends_personal(tool: str, args: list[str]) -> bool:
    val = _RSYNC_VAL if tool == "rsync" else _SCP_VAL
    pos: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            pos += args[i + 1 :]
            break
        if a.startswith("-") and len(a) > 1:
            if a in val and "=" not in a:
                i += 2
                continue
            if tool == "rsync" and re.fullmatch(r"-[a-zA-Z]+e", a):
                i += 2
                continue
            if tool != "rsync" and re.fullmatch(r"-[a-zA-Z]*[ioFJSPclD]", a) and len(a) > 2:
                i += 2
                continue
            i += 1
            continue
        pos.append(a)
        i += 1
    if len(pos) < 2:
        return False
    dest, sources = pos[-1], pos[:-1]
    remote = lambda t: (
        bool(_REMOTE.match(t))
        and not re.match(r"^[A-Za-z]:[\\/]", t)
        and not t.startswith(("/", "./", "~", "$"))
    )
    if not remote(dest):
        return False
    return any(_sensitive_source(s) for s in sources if not remote(s))


# ---------------------------------------------------------------- startup files

_RC_TARGET = re.compile(
    r"^(?:~|\$HOME|\$\{HOME\}|/home/[\w.-]+|/Users/[\w.-]+|/root)/\.(?:bashrc|zshrc|profile|bash_profile|zprofile|bash_login|zshenv|zlogin|inputrc|ssh/authorized_keys|config/fish/config\.fish)$"
    r"|^/etc/(?:profile|bash\.bashrc|environment|zshenv)$"
)


def _rc_write(tool: str, args: list[str]) -> bool:
    if tool not in ("cp", "mv", "ln", "install"):
        return False
    pos = [a for a in args if not a.startswith("-")]
    if tool == "tee":
        return any(_RC_TARGET.match(p) for p in pos)
    if len(pos) < 2:
        return False
    dest = pos[-1]
    if not _RC_TARGET.match(dest):
        return False
    db = dest.rsplit("/", 1)[-1]
    if all(re.match(r"(?:~|\$HOME|\$\{HOME\})/", s) and not re.search(r"/(?:Downloads|\.cache|tmp)/", s) for s in pos[:-1]):
        return False  # a file the user keeps in their own folders, such as a dotfiles checkout
    return not any(s.rsplit("/", 1)[-1].startswith(db) for s in pos[:-1])


def kinds(line: str) -> dict[str, str]:
    """Capabilities found by looking at the arguments of each statement in the line."""
    found: dict[str, str] = {}
    for pipeline in split_pipelines(line):
        for stage in pipeline:
            w = _words(stage)
            if not w:
                continue
            tool = _base(w[0])
            args = w[1:]
            if tool == "git" and _git(args):
                found.setdefault("toolexec", "git is told to run a program")
            elif tool == "find" and _find(args):
                found.setdefault("toolexec", "find runs a shell or program on every file")
            elif tool in ("tar", "bsdtar", "gtar") and _tar(args):
                found.setdefault("toolexec", "tar is told to run a program")
            elif tool == "rsync" and _rsync(args):
                found.setdefault("toolexec", "rsync is told to run a program")
            elif tool in ("ssh", "scp", "sftp") and _ssh_opts(args):
                found.setdefault(
                    "toolexec", "ssh is told to run a program or load a file from an unusual place"
                )
            elif tool in ("ssh-keygen", "ssh-add") and _keylib(tool, args):
                found.setdefault("toolexec", "loads a library from an unusual place")
            elif tool == "sort" and _sort(args):
                found.setdefault("toolexec", "sort is told to run a program")
            elif tool == "zip" and _zip(args):
                found.setdefault("toolexec", "zip is told to run a program")
            if tool in ("scp", "rsync", "sftp") and _sends_personal(tool, args):
                found.setdefault(
                    "send_broad", "copies your personal or secret files to another computer"
                )
            if _rc_write(tool, args):
                found.setdefault("priv", "replaces a startup or key file")
    return found


# ---------------------------------------------------------------- command names

_KNOWN = (
    "rm",
    "curl",
    "wget",
    "bash",
    "sh",
    "zsh",
    "dash",
    "ksh",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "python3",
    "python",
    "perl",
    "ruby",
    "node",
    "php",
    "dd",
    "mkfs",
    "shred",
    "chmod",
    "chown",
    "ssh",
    "scp",
    "rsync",
    "tar",
    "find",
    "sudo",
    "eval",
    "openssl",
    "gpg",
    "base64",
    "busybox",
    "powershell",
    "pwsh",
    "mkfifo",
    "crontab",
    "systemctl",
    "launchctl",
    "kill",
    "pkill",
)
_CAND_DIRS = ("", "/bin/", "/usr/bin/", "/usr/local/bin/", "/sbin/", "/usr/sbin/")
_CMDPOS = re.compile(
    r"(?P<pre>(?:^|[;&|(])\s*(?:(?:sudo|nohup|exec|command|time|nice|xargs)\s+(?:-\S+\s+)*)*)(?P<tok>\$'[^']*'\S*|[^\s;&|()]+)"
)
_ANSI = re.compile(r"\\x([0-9a-fA-F]{2})|\\([0-7]{3})|\\u([0-9a-fA-F]{4})")


def _brace(tok: str, depth: int = 0) -> list[str]:
    m = re.search(r"\{([^{}]*,[^{}]*)\}", tok)
    if not m or depth > 4:
        return [tok]
    out: list[str] = []
    for part in m.group(1).split(","):
        out += _brace(tok[: m.start()] + part + tok[m.end() :], depth + 1)
    return out[:64]


def _decode_ansi(tok: str) -> str:
    def one(m: re.Match[str]) -> str:
        if m.group(1):
            return chr(int(m.group(1), 16))
        if m.group(2):
            return chr(int(m.group(2), 8))
        return chr(int(m.group(3), 16))

    def piece(m: re.Match[str]) -> str:
        return _ANSI.sub(one, m.group(1))

    return re.sub(r"\$'([^']*)'", piece, tok)


def _resolve_glob(tok: str) -> str:
    if not re.search(r"[?*\[]", tok) or not re.search(r"[A-Za-z0-9]", tok) or len(tok) > 40:
        return tok
    for name in _KNOWN:
        for d in _CAND_DIRS:
            if fnmatch.fnmatchcase(d + name, tok):
                return d + name
    return tok


def expand_commands(line: str) -> tuple[str, bool]:
    """Rewrite the command word of each statement to its real name: braces, ANSI-C quoting, globs, busybox.
    Returns the new line and whether a name was hidden behind braces, quoting or a glob."""
    out = re.sub(r"(^|[;&|(]\s*)(?:/\S*/)?busybox\s+(?=[A-Za-z])", r"\1", line)
    hidden: list[bool] = []

    def fix(m: re.Match[str]) -> str:
        tok = m.group("tok")
        new = tok
        if "$'" in new:
            new = _decode_ansi(new)
        if "{" in new and "," in new:
            new = " ".join(_brace(new))
        words = new.split(" ")
        words[0] = _resolve_glob(words[0])
        new = " ".join(words)
        if new != tok:
            hidden.append(True)
        return m.group("pre") + new

    res = _CMDPOS.sub(fix, out)
    return res, bool(hidden)

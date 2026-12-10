"""The known-safe list. A shell paste may be LOOKS OK only when every command in it, and every option it uses, is here.

The DANGEROUS and RISKY rules elsewhere still decide those two verdicts. This module only decides what may stay LOOKS OK:
it parses the paste into commands (per statement, per pipe stage, inside $( ), backticks, subshells and sh -c strings),
and returns a plain reason for each command or option that is not on the list. The caller turns each reason into a RISKY
finding. Unknown never means safe.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from anna_sentinel.cmdargs import COMPRESSORS, cmdlike, expand_commands


MAX_DEPTH = 6
_SHELL_WORDS = {"sh", "bash", "zsh", "dash", "ksh", "ash"}
_INTERP = _SHELL_WORDS | {
    "python",
    "python2",
    "python3",
    "node",
    "nodejs",
    "perl",
    "ruby",
    "php",
    "lua",
    "deno",
    "bun",
    "pwsh",
    "powershell",
}
_KEYWORDS = {
    "if",
    "then",
    "else",
    "elif",
    "fi",
    "do",
    "done",
    "while",
    "until",
    "!",
    "{",
    "}",
    "time",
    "esac",
}
_DROP_ONLY = {"fi", "done", "esac", "{", "}", "then", "else", "do"}


# ------------------------------------------------------------------ parsing


@dataclass
class Cmd:
    words: list[str] = field(default_factory=list)
    assigns: list[tuple[str, str]] = field(default_factory=list)
    redirs: list[tuple[str, str]] = field(default_factory=list)
    stage: int = 0  # position in its pipeline, 0 is the first stage
    line: int = 1
    bg: bool = False  # ended with a single & so it runs in the background
    sub_risks: list[str] = field(default_factory=list)  # why a $( ) used as an argument is not plain


_FETCHERS = {"curl", "wget", "nc", "ncat", "ssh", "scp", "ftp", "sftp", "socat", "telnet"}
_READERS = {"cat", "head", "tail", "less", "more", "base64", "xxd", "od", "strings", "tac", "nl"}


def _sub_risk(words: list[str]) -> str:
    """A $( ) whose output becomes an argument: downloaded text or a file from outside the project is not plain."""
    if not words:
        return ""
    n = words[0].rsplit("/", 1)[-1]
    if n in _FETCHERS:
        return "an argument is built from text it downloads"
    if n in _READERS:
        for a in words[1:]:
            if not a.startswith("-") and not a.startswith("$") and not project_path(a):
                return f"an argument is built from `{a}`, a file outside your project"
            if a.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")):
                return f"an argument is built from `{a}`, a scratch file anyone could have written"
    return ""


@dataclass
class Parsed:
    cmds: list[Cmd] = field(default_factory=list)
    problems: list[tuple[int, str]] = field(default_factory=list)


def _match(s: str, i: int, op: str, cl: str) -> int:
    """Index of the bracket that closes the one at s[i], skipping quotes and nested pairs. -1 when unbalanced."""
    depth, q = 0, ""
    while i < len(s):
        c = s[i]
        if q:
            if c == "\\" and q == '"':
                i += 1
            elif c == q:
                q = ""
        elif c in "'\"":
            q = c
        elif c == "\\":
            i += 1
        elif c == op:
            depth += 1
        elif c == cl:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


_OPS = re.compile(r"&>>|&>|>>|>\||>&|<<<|<<-?|<&|<>|>|<")
_ASSIGN = re.compile(r"^([A-Za-z_]\w*)\+?=(.*)$", re.S)


def parse(text: str, line: int = 1, depth: int = 0, out: Parsed | None = None) -> Parsed:
    out = out or Parsed()
    if depth > MAX_DEPTH:
        out.problems.append((line, "nested too deeply to read"))
        return out
    cur = Cmd(line=line)
    word: list[str] = []
    has = False
    quoted = False
    stage = 0
    pending_redir = ""
    n, i = len(text), 0

    pending_sub: list[str] = []

    def end_word() -> None:
        nonlocal has, word, pending_redir, quoted
        if not has:
            return
        w = "".join(word)
        if pending_redir:
            cur.redirs.append((pending_redir, w))
            pending_redir = ""
        elif (m := _ASSIGN.match(w)) and not cur.words:
            cur.assigns.append((m.group(1), m.group(2)))
        else:
            cur.words.append(w)
            if len(cur.words) > 1:
                cur.sub_risks.extend(pending_sub)
        pending_sub.clear()
        word, has, quoted = [], False, False

    def end_cmd(sep: str, bg: bool = False) -> None:
        nonlocal cur, stage
        end_word()
        cur.bg = bg
        ws = cur.words
        while ws and ws[0] in _KEYWORDS:
            if ws[0] in _DROP_ONLY and len(ws) == 1:
                ws.clear()
                break
            ws.pop(0)
        if ws and ws[0] in ("for", "select") and "in" in ws[:4]:
            ws.clear()  # the header of a loop only lists words, the body is parsed on its own
        elif ws and ws[0] == "for":
            out.problems.append((cur.line, "a loop header I cannot read"))
        elif ws and (ws[0] in ("case", "function") or ws[0].endswith("()")):
            out.problems.append((cur.line, f"`{ws[0]}` syntax"))
            ws.clear()
        if cur.words or cur.assigns or cur.redirs:
            cur.stage = stage
            out.cmds.append(cur)
        stage = stage + 1 if sep == "|" else 0
        cur = Cmd(line=line)

    def sub(inner: str) -> None:
        before = len(out.cmds)
        parse(inner, line, depth + 1, out)
        for c in out.cmds[before:]:
            r = _sub_risk(c.words)
            if r:
                pending_sub.append(r)

    while i < n:
        c = text[i]
        if c in " \t\r":
            end_word()
        elif c == "\n":
            end_cmd(";")
        elif c == "#" and not has:
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif c == "\\":
            if i + 1 < n and text[i + 1] != "\n":
                word.append(text[i + 1])
                has = True
            i += 1
        elif c == "'":
            j = text.find("'", i + 1)
            if j < 0:
                out.problems.append((line, "an unclosed quote"))
                return out
            word.append(text[i + 1 : j])
            has = quoted = True
            i = j
        elif c == '"':
            j, buf = i + 1, []
            while j < n and text[j] != '"':
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j + 1])
                    j += 2
                    continue
                if text.startswith("$(", j):
                    k = _match(text, j + 1, "(", ")")
                    if k < 0:
                        out.problems.append((line, "an unclosed $("))
                        return out
                    sub(text[j + 2 : k])
                    buf.append("$SUB")
                    j = k + 1
                    continue
                if text[j] == "`":
                    k = text.find("`", j + 1)
                    if k < 0:
                        out.problems.append((line, "an unclosed backtick"))
                        return out
                    sub(text[j + 1 : k])
                    buf.append("$SUB")
                    j = k + 1
                    continue
                buf.append(text[j])
                j += 1
            if j >= n:
                out.problems.append((line, "an unclosed quote"))
                return out
            word.append("".join(buf))
            has = quoted = True
            i = j
        elif text.startswith("$((", i):
            k = text.find("))", i)
            word.append("$ARITH")
            has = True
            i = (k + 1) if k > 0 else n
        elif text.startswith("$(", i) or (text.startswith(("<(", ">("), i) and not has):
            k = _match(text, i + 1, "(", ")")
            if k < 0:
                out.problems.append((line, "an unclosed $("))
                return out
            sub(text[i + 2 : k])
            word.append("$SUB" if text[i] == "$" else "$PROC")
            has = True
            i = k
        elif c == "`":
            k = text.find("`", i + 1)
            if k < 0:
                out.problems.append((line, "an unclosed backtick"))
                return out
            sub(text[i + 1 : k])
            word.append("$SUB")
            has = True
            i = k
        elif c == "(" and not has:
            k = _match(text, i, "(", ")")
            if k < 0:
                out.problems.append((line, "an unclosed ("))
                return out
            end_cmd(";")
            sub(text[i + 1 : k])
            i = k
        elif c == ")":
            end_word()
        elif c == "&" and text.startswith("&&", i):
            end_cmd("&")
            i += 1
        elif c == "|" and text.startswith("||", i):
            end_cmd("|")
            stage = 0
            i += 1
        elif c == ";":
            if text.startswith(";;", i):
                out.problems.append((line, "`case` syntax"))
                i += 1
            end_cmd(";")
        elif c == "|":
            if text.startswith("|&", i):
                i += 1
            end_cmd("|")
        elif c == "&" and not has and pending_redir == "" and not word:
            end_cmd(";", bg=True)
        elif c == "&" and has and "".join(word) and re.fullmatch(r"\d*[<>]?", "".join(word)):
            word.append("&")
        elif c == "&":
            end_cmd(";", bg=True)
        elif c in "<>" or text.startswith("&>", i):
            if has and re.fullmatch(r"\d+", "".join(word)):
                fd = "".join(word)
            else:
                end_word()
                fd = ""
            m = _OPS.match(text, i)
            op = fd + (m.group(0) if m else text[i])
            word, has, quoted = [], False, False
            pending_redir = op
            i += (len(m.group(0)) if m else 1) - 1
        else:
            if c in "{}" and not has and (i + 1 >= n or text[i + 1] in " \t\n;"):
                word.append(c)
                has = True
            else:
                word.append(c)
                has = True
        i += 1
    end_cmd(";")
    return out


# ------------------------------------------------------------------ paths and values

_PROJ_BAD_NAMES = {
    ".bashrc",
    ".zshrc",
    ".profile",
    ".bash_profile",
    ".zprofile",
    ".zshenv",
    ".inputrc",
    "authorized_keys",
    ".bash_login",
    ".bash_logout",
}
_PROJ_BAD_DIRS = {".ssh", ".gnupg", ".aws", ".kube", ".docker", ".config"}


def project_path(p: str) -> bool:
    """A path inside the folder you are working in, or a scratch file in /tmp. Not a startup file, a key folder or a parent."""
    p = p.strip()
    if not p or p.startswith("-") or "://" in p or "$SUB" in p or "$PROC" in p or "$ARITH" in p:
        return False
    if p.startswith(("/tmp/", "/var/tmp/")):
        parts = p.split("/")
        return ".." not in parts and not (set(parts) & (_PROJ_BAD_DIRS | _PROJ_BAD_NAMES))
    if p.startswith(("/", "~")) or p.startswith(("$HOME", "${HOME}")):
        return False
    if re.search(r"[{,]\s*(?:[/~$]|\.\.)", p) or _ST.get("away"):  # {/usr,/etc} expands outside, and after cd ~ a relative path is not yours
        return False
    if p.startswith("$") and not p.startswith(("$PWD", "${PWD}")):
        return False
    parts = p.split("/")
    if ".." in parts or (set(parts) & (_PROJ_BAD_DIRS | _PROJ_BAD_NAMES)):
        return False
    if ".git" in parts and (set(parts) & {"hooks", "config"}):
        return False
    return True


def exec_path(p: str) -> bool:
    """A file you may run: inside the project, and not a scratch file in /tmp."""
    return project_path(p) and not p.strip().startswith(("/tmp/", "/var/tmp/"))


_NULLISH = {"/dev/null", "/dev/stdout", "/dev/stderr", "-"}


def redirect_ok(op: str, target: str) -> bool:
    t = target.strip()
    if "<" in op and ">" not in op:
        return True  # reading
    if re.fullmatch(r"\d*[>&]+", op) and re.fullmatch(r"\d+|-", t):
        return True  # 2>&1
    return t in _NULLISH or project_path(t)


_SAFE_ENV = {
    "NODE_ENV",
    "DEBUG",
    "CI",
    "FORCE_COLOR",
    "NO_COLOR",
    "PYTHONUNBUFFERED",
    "PYTHONDONTWRITEBYTECODE",
    "RUST_LOG",
    "RUST_BACKTRACE",
    "LOG_LEVEL",
    "TZ",
    "LANG",
    "LC_ALL",
    "PORT",
    "CGO_ENABLED",
    "GOOS",
    "GOARCH",
    "DOCKER_BUILDKIT",
    "COMPOSE_PROJECT_NAME",
    "TERM",
    "PYTEST_ADDOPTS",
    "VERBOSE",
    "NPM_CONFIG_LOGLEVEL",
    "COLUMNS",
    "LINES",
    "HUSKY",
    "SKIP_TESTS",
    "ENV",
    "STAGE",
    "ENVIRONMENT",
}
_INSTALL_DIR_VARS = {
    "UV_INSTALL_DIR",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "DENO_INSTALL",
    "BUN_INSTALL",
    "PNPM_HOME",
    "XDG_BIN_HOME",
}
_BAD_VAR = re.compile(
    r"^(?:PATH|IFS|HOME|SHELL|ENV|BASH_ENV|PROMPT_COMMAND|PS[1-4]|CDPATH|LD_\w*|DYLD_\w*|GIT_\w*|PYTHON\w*|NODE_\w*|PERL\w*|RUBY\w*|JAVA\w*|"
    r"EDITOR|VISUAL|PAGER|MANPAGER|GIT\w*|\w*_PROXY|\w*_COMMAND|\w*ASKPASS|SSL_\w*|CURL_\w*|REQUESTS_\w*|XDG_\w*|LESS\w*|SUDO_\w*|"
    r"GOFLAGS|GOPROXY|GOROOT|CARGO_\w*|NPM_\w*|PIP_\w*|UV_\w*|KUBECONFIG|AWS_\w*|OPENSSL_\w*|BROWSER|TMPDIR|MAIL\w*)$",
    re.IGNORECASE,
)


def env_reason(name: str, value: str, prefix: bool) -> str:
    if ("$SUB" in value or "`" in value) and (prefix or _BAD_VAR.match(name) or name in _SAFE_ENV or name in _INSTALL_DIR_VARS):
        return f"variable `{name}` is set from a command result"
    if name in _INSTALL_DIR_VARS:
        v = value.strip()
        if re.fullmatch(r"(?:\$HOME|\$\{HOME\}|~)(?:/(?!\.\.(?![\w.-]))[\w.-]+)*", v):
            return ""
        return f"variable `{name}` points outside your home folder"
    if name in _SAFE_ENV:
        return ""
    if prefix:
        return f"variable `{name}` is not on the safe list"
    if _BAD_VAR.match(name):
        return f"variable `{name}` changes how other programs behave"
    return ""


# ------------------------------------------------------------------ option scanning


@dataclass
class Spec:
    short: str = ""
    long: frozenset[str] = frozenset()
    valued: frozenset[str] = (
        frozenset()
    )  # options that take a value (the value is data unless vcheck says otherwise)
    any_opts: bool = False
    pos: str = "any"  # any | project (every positional is a project path) | none | url_ok
    vcheck: dict[str, object] = field(default_factory=dict)
    deny: frozenset[str] = frozenset()
    custom: object = None
    subs: dict[str, Spec] | None = None
    pre: Spec | None = None  # options that may come before the subcommand


def S(
    short: str = "",
    long: str = "",
    valued: str = "",
    any_opts: bool = False,
    pos: str = "any",
    deny: str = "",
    custom=None,
    vcheck=None,
    subs=None,
    pre=None,
) -> Spec:
    return Spec(
        short,
        frozenset(long.split()),
        frozenset(valued.split()),
        any_opts,
        pos,
        vcheck or {},
        frozenset(deny.split()),
        custom,
        subs,
        pre,
    )


def scan(name: str, args: list[str], sp: Spec) -> tuple[str, list[str]]:
    """Check the options of one command against its spec. Returns (reason, positional arguments)."""
    pos: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            pos += args[i + 1 :]
            break
        if a.startswith("--"):
            opt, eq, val = a.partition("=")
            if opt in sp.deny or not (sp.any_opts or opt in sp.long or opt in sp.valued):
                return f"option `{opt}` of `{name}` is not on the safe list", pos
            if opt in sp.valued and not eq:
                i += 1
                val = args[i] if i < len(args) else ""
            chk = sp.vcheck.get(opt)
            if chk and (eq or opt in sp.valued) and not chk(val):
                return f"option `{opt} {val}` of `{name}` is not on the safe list", pos
        elif a.startswith("-") and len(a) > 1 and not re.fullmatch(r"-\d+", a):
            if a in sp.deny:
                return f"option `{a}` of `{name}` is not on the safe list", pos
            if a in sp.valued or a in sp.long:  # single-dash long forms such as -name
                if a in sp.valued:
                    i += 1
                    val = args[i] if i < len(args) else ""
                    chk = sp.vcheck.get(a)
                    if chk and not chk(val):
                        return f"option `{a} {val}` of `{name}` is not on the safe list", pos
                i += 1
                continue
            body = a[1:]
            for j, ch in enumerate(body):
                o = "-" + ch
                if o in sp.deny:
                    return f"option `{o}` of `{name}` is not on the safe list", pos
                if o in sp.valued:
                    val = body[j + 1 :]
                    if not val:
                        i += 1
                        val = args[i] if i < len(args) else ""
                    chk = sp.vcheck.get(o)
                    if chk and not chk(val):
                        return f"option `{o} {val}` of `{name}` is not on the safe list", pos
                    break
                if not (sp.any_opts or ch in sp.short):
                    return f"option `{o}` of `{name}` is not on the safe list", pos
        else:
            pos.append(a)
        i += 1
    return "", pos


def _all_proj(pos: list[str]) -> str:
    for p in pos:
        if not project_path(p):
            return f"path `{p}` is outside the folder you are working in"
    return ""


# ------------------------------------------------------------------ the table of commands

_URL = re.compile(r"^(?:https?|ssh|git)://|^git@|^[\w.-]+@[\w.-]+:")
_GIT_HOSTS = re.compile(
    r"^(?:https://|git@|ssh://git@)(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|git\.sr\.ht|huggingface\.co)[/:]"
)
_GIT_C_KEYS = {
    "color.ui",
    "core.pager",
    "core.editor",
    "user.name",
    "user.email",
    "credential.helper",
    "core.autocrlf",
    "pull.rebase",
    "init.defaultbranch",
    "http.sslverify",
    "core.sshcommand",
    "diff.tool",
    "merge.tool",
    "push.default",
    "advice.detachedhead",
    "core.quotepath",
    "http.postbuffer",
}
_GIT_BENIGN_PROGS = {
    "less",
    "more",
    "cat",
    "vim",
    "vi",
    "nano",
    "emacs",
    "code",
    "ssh",
    "store",
    "cache",
    "osxkeychain",
    "manager",
    "delta",
    "meld",
}
_GIT_DENY = "--exec --ext-diff --extcmd --upload-pack --receive-pack --exec-path --tree-filter --index-filter --msg-filter --env-filter --commit-filter --mirror"
_COMMON_GIT = [
    "status",
    "log",
    "diff",
    "show",
    "branch",
    "tag",
    "add",
    "commit",
    "checkout",
    "switch",
    "restore",
    "fetch",
    "pull",
    "merge",
    "init",
    "ls-files",
    "rev-parse",
    "describe",
    "blame",
    "shortlog",
    "reflog",
    "grep",
    "mv",
    "rm",
    "cherry-pick",
    "revert",
    "reset",
    "clean",
    "archive",
    "apply",
    "am",
    "format-patch",
    "worktree",
    "gc",
    "fsck",
    "remote",
    "stash",
    "submodule",
    "notes",
    "ls-remote",
    "rev-list",
    "version",
    "help",
]


def _git_kv_ok(kv: str) -> bool:
    k, _, v = kv.partition("=")
    if k.lower() not in _GIT_C_KEYS and not re.fullmatch(r"(?i)alias\.[\w-]+", k):
        return False
    if k.lower() == "http.sslverify" and v.lower() in ("false", "0", "no", "off"):
        return False
    return not cmdlike(v, _GIT_BENIGN_PROGS) and not v.startswith("!")


def _git(name: str, args: list[str]) -> str:
    i = 0
    while i < len(args) and args[i].startswith("-"):
        a = args[i]
        if a == "-c" and i + 1 < len(args):
            if not _git_kv_ok(args[i + 1]):
                return f"git setting `{args[i + 1]}` is not on the safe list"
            i += 2
            continue
        if a == "-C" and i + 1 < len(args):
            if not project_path(args[i + 1]):
                return "git is pointed at a folder outside your project"
            i += 2
            continue
        if a in ("--no-pager", "-p", "--version", "--help", "--bare"):
            i += 1
            continue
        return f"option `{a}` of `git` is not on the safe list"
    if i >= len(args):
        return ""
    sub, rest = args[i], args[i + 1 :]
    if sub == "config":
        return _git_config(rest)
    if sub == "push":
        r, pos = scan("git push", rest, S(any_opts=True, deny=_GIT_DENY))
        if r:
            return r
        for p in pos:
            if _URL.match(p) and not _GIT_HOSTS.match(p):
                return "git push goes to an address that is not a well-known git host"
        return ""
    if sub == "clone":
        r, pos = scan("git clone", rest, S(any_opts=True, deny=_GIT_DENY + " -u"))
        if r:
            return r
        for p in pos:
            if p.startswith(("ext::", "file:", "fd::")) or p.startswith("-"):
                return "git clone reads from an unusual address"
        return ""
    if sub == "rebase":
        r, _ = scan(
            "git rebase",
            rest,
            S(
                short="i",
                long="--continue --abort --skip --interactive --autosquash --no-autosquash --autostash --onto --root --quit",
                valued="--onto",
            ),
        )
        return r
    if sub == "bisect":
        return (
            ""
            if rest
            and rest[0] in ("start", "good", "bad", "reset", "log", "skip", "visualize", "view")
            else "git bisect runs a command"
        )
    if sub in ("difftool", "mergetool"):
        r, _ = scan(
            "git " + sub,
            rest,
            S(short="ydt", long="--tool --no-prompt --dir-diff --gui", valued="-t --tool"),
        )
        return r
    if sub == "submodule":
        r, _ = scan("git submodule", rest, S(any_opts=True))
        return r
    if sub == "lfs":
        return (
            ""
            if rest
            and rest[0] in ("install", "pull", "track", "ls-files", "fetch", "status", "version")
            else "git lfs subcommand is not on the safe list"
        )
    if sub not in _COMMON_GIT:
        return f"git subcommand `{sub}` is not on the safe list"
    r, pos = scan("git " + sub, rest, S(any_opts=True, deny=_GIT_DENY))
    if r:
        return r
    if sub in ("fetch", "pull", "ls-remote"):
        for p in pos:
            if _URL.match(p) and not _GIT_HOSTS.match(p):
                return f"git {sub} goes to an address that is not a well-known git host"
    return ""


def _git_config(rest: list[str]) -> str:
    r, pos = scan(
        "git config",
        rest,
        S(
            short="",
            long="--global --local --system --list --get --get-all --unset --add --edit",
            any_opts=False,
        ),
    )
    if r:
        return r
    if "--system" in rest or "--edit" in rest:
        return "git config changes a system setting"
    if not pos or "--list" in rest or "--get" in rest or "--unset" in rest:
        return ""
    if len(pos) >= 2 and _git_kv_ok(pos[0] + "=" + pos[1]):
        return ""
    return f"git setting `{pos[0]}` is not on the safe list"


_PKG_NAME = re.compile(
    r"^(?:@[\w.-]+/)?[A-Za-z0-9][\w.-]*(?:\[[\w,-]+\])?(?:[=<>!~^@]=?[\w.*,<>=!~^-]+)*$"
)


def _pkg_args(name: str, pos: list[str]) -> str:
    for p in pos:
        if (
            p in (".", "./")
            or (project_path(p) and p.startswith(("./", "requirements", "-r")))
            or (p.endswith((".txt", ".toml", ".lock")) and project_path(p))
        ):
            continue
        if not _PKG_NAME.match(p):
            return f"`{name}` is asked to install `{p}`, which is not a plain package name"
    return ""


def _npm(name: str, args: list[str]) -> str:
    subs_any = [
        "install",
        "i",
        "add",
        "ci",
        "run",
        "run-script",
        "test",
        "t",
        "start",
        "build",
        "view",
        "info",
        "ls",
        "list",
        "outdated",
        "audit",
        "init",
        "version",
        "help",
        "update",
        "upgrade",
        "remove",
        "rm",
        "uninstall",
        "exec",
        "dev",
        "lint",
        "format",
        "publish-check",
        "cache",
        "pack",
        "why",
    ]
    for i, a in enumerate(args):
        if a.startswith("-") and a not in ("--", "-g", "--global"):
            continue
        if a == "--":
            return ""
        sub, rest = a, args[i + 1 :]
        break
    else:
        return ""
    if sub in ("exec", "dlx", "x"):
        return f"`{name} {sub}` runs a package fetched from the internet"
    if sub not in subs_any and sub not in ("config",):
        return f"`{name} {sub}` is not on the safe list"
    bad = {
        "--registry",
        "--userconfig",
        "--script-shell",
        "--globalconfig",
        "--prefix",
        "--cache",
        "--ignore-scripts=false",
        "--unsafe-perm",
        "--cwd",
    }
    for t in rest:
        if t.split("=")[0] in bad:
            return f"option `{t}` of `{name}` is not on the safe list"
        if sub in ("install", "i", "add") and (
            t.startswith(("http:", "https:", "git+", "git:", "ssh:", "file:", "/", "~", ".."))
            or "://" in t
        ):
            return f"`{name}` is asked to install from `{t}`, which is not a registry package"
    if sub in ("config",):
        return (
            ""
            if rest and rest[0] in ("get", "list", "ls")
            else f"`{name} config` changes a setting"
        )
    return ""


def _pip(name: str, args: list[str]) -> str:
    if not args:
        return ""
    sub, rest = args[0], args[1:]
    if sub in (
        "list",
        "freeze",
        "show",
        "check",
        "--version",
        "-V",
        "help",
        "search",
        "cache",
        "inspect",
        "debug",
        "index",
    ):
        return ""
    if sub in ("uninstall",):
        return ""
    if sub in ("install", "download"):
        sp = S(
            short="UqvIre",
            long="--upgrade --user --no-cache-dir --quiet --pre --force-reinstall --no-deps --editable --requirement --require-hashes --no-build-isolation",
            valued="-r -c -e --requirement --constraint --index-url -i --extra-index-url --target -t",
            vcheck={
                "-i": _pypi,
                "--index-url": _pypi,
                "--extra-index-url": _pypi,
                "-r": project_path,
                "--requirement": project_path,
                "-c": project_path,
                "-e": project_path,
            },
        )
        r, pos = scan(name + " install", rest, sp)
        return r or _pkg_args(name, pos)
    return f"`{name} {sub}` is not on the safe list"


def _pypi(v: str) -> bool:
    return bool(re.match(r"https://(?:pypi\.org|files\.pythonhosted\.org|test\.pypi\.org)/", v))


def _python(name: str, args: list[str]) -> str:
    """python and python3: a project file, or one of the well-known modules."""
    i = 0
    while i < len(args) and args[i].startswith("-") and args[i] not in ("-m", "-c"):
        if args[i] not in (
            "-u",
            "-B",
            "-O",
            "-W",
            "-X",
            "-v",
            "-V",
            "--version",
            "-q",
            "-E",
            "-s",
            "-I",
        ) and not args[i].startswith(("-W", "-X")):
            return f"option `{args[i]}` of `{name}` is not on the safe list"
        i += 1
    if i >= len(args):
        return ""
    a = args[i]
    if a == "-c":
        return f"`{name} -c` runs code written in the command"
    if a == "-m":
        mod = args[i + 1] if i + 1 < len(args) else ""
        rest = args[i + 2 :]
        if mod == "pip":
            return _pip("pip", rest)
        if mod == "http.server":
            r, pos = scan(
                name + " -m http.server",
                rest,
                S(
                    long="--directory --bind -b -d",
                    valued="--directory -d --bind -b",
                    vcheck={
                        "-d": project_path,
                        "--directory": project_path,
                        "--bind": lambda v: v in ("127.0.0.1", "localhost"),
                        "-b": lambda v: v in ("127.0.0.1", "localhost"),
                    },
                ),
            )
            return r
        if mod in (
            "venv",
            "pytest",
            "unittest",
            "json.tool",
            "black",
            "ruff",
            "mypy",
            "build",
            "flake8",
            "isort",
            "pylint",
            "coverage",
            "timeit",
            "compileall",
            "py_compile",
            "this",
            "platform",
            "sysconfig",
            "site",
            "ensurepip",
            "uv",
        ):
            return ""
        return f"python module `{mod}` is not on the safe list"
    if exec_path(a) and a.endswith(".py"):
        return ""
    return f"`{name}` is asked to run `{a}`, which is not a Python file in your project"


def _node(name: str, args: list[str]) -> str:
    if not args:
        return ""
    for a in args:
        if a in ("-e", "--eval", "-p", "--print", "-r", "--require", "--import", "--loader"):
            return f"option `{a}` of `{name}` runs code written in the command"
    a = next((x for x in args if not x.startswith("-")), "")
    if a in ("-v", "--version") or (not a and ("-v" in args or "--version" in args)):
        return ""
    if exec_path(a) and a.endswith((".js", ".mjs", ".cjs", ".ts")):
        return ""
    return f"`{name}` is asked to run `{a}`, which is not a script in your project"


def _make(name: str, args: list[str]) -> str:
    r, pos = scan(
        name,
        args,
        S(
            short="jknsBwiqe",
            long="--dry-run --keep-going --silent --always-make --no-print-directory",
            valued="-j -C -f --file --directory",
            vcheck={
                "-C": exec_path,
                "-f": exec_path,
                "--file": exec_path,
                "--directory": project_path,
                "-j": lambda v: True,
            },
        ),
    )
    if r:
        return r
    for p in pos:
        if "=" in p and p.split("=")[0].upper() in (
            "SHELL",
            "CC",
            "CXX",
            "PATH",
            "LD",
            "LDFLAGS",
            "MAKE",
            "MAKEFLAGS",
        ):
            return f"make variable `{p.split('=')[0]}` changes what make runs"
    return ""


def _cargo(name: str, args: list[str]) -> str:
    subs = [
        "build",
        "test",
        "run",
        "check",
        "clippy",
        "fmt",
        "doc",
        "bench",
        "clean",
        "add",
        "remove",
        "update",
        "tree",
        "new",
        "init",
        "fetch",
        "search",
        "metadata",
        "version",
        "vendor",
        "audit",
        "nextest",
        "publish-check",
    ]
    sub = next((a for a in args if not a.startswith(("-", "+"))), "")
    if sub == "install":
        for t in args:
            if t.split("=")[0] in ("--git", "--index", "--registry", "--root", "--path"):
                if t.split("=")[0] == "--git" and "--git" in args:
                    url = (
                        args[args.index("--git") + 1]
                        if t == "--git" and args.index("--git") + 1 < len(args)
                        else t.split("=", 1)[-1]
                    )
                    if _GIT_HOSTS.match(url):
                        continue
                return f"option `{t.split('=')[0]}` of `cargo install` is not on the safe list"
        return ""
    return "" if sub in subs or not sub else f"`cargo {sub}` is not on the safe list"


_GO_HOSTS = (
    "github.com",
    "gitlab.com",
    "golang.org",
    "google.golang.org",
    "gopkg.in",
    "k8s.io",
    "sigs.k8s.io",
    "go.uber.org",
    "honnef.co",
    "mvdan.cc",
    "gotest.tools",
    "cuelang.org",
    "go.etcd.io",
    "filippo.io",
    "entgo.io",
    "bitbucket.org",
    "codeberg.org",
)


def _go(name: str, args: list[str]) -> str:
    sub = next((a for a in args if not a.startswith("-")), "")
    rest = args[args.index(sub) + 1 :] if sub else []
    if (
        sub
        in ("build", "test", "fmt", "vet", "version", "clean", "list", "doc", "work", "tool", "mod")
        or not sub
    ):
        if sub == "tool":
            return "`go tool` runs another program"
        return ""
    if sub in ("run", "install", "get"):
        for t in rest:
            if t.startswith("-"):
                continue
            if t.startswith(("./", "../", ".")) and project_path(t):
                continue
            if t.split("/")[0] in _GO_HOSTS and sub != "run":
                continue
            return f"`go {sub}` is asked to use `{t}`, which is not a local package or a well-known host"
        return ""
    return f"`go {sub}` is not on the safe list"


def _kubectl(name: str, args: list[str]) -> str:
    sub = next((a for a in args if not a.startswith("-")), "")
    rest = args[args.index(sub) + 1 :] if sub else []
    if sub in (
        "get",
        "describe",
        "logs",
        "top",
        "version",
        "api-resources",
        "explain",
        "cluster-info",
        "diff",
        "events",
        "auth",
        "wait",
    ):
        return ""
    if sub == "config":
        return (
            ""
            if rest
            and rest[0]
            in ("get-contexts", "current-context", "use-context", "view", "get-clusters")
            else "kubectl config change is not on the safe list"
        )
    if sub == "rollout":
        return (
            ""
            if rest and rest[0] in ("status", "history")
            else "kubectl rollout change is not on the safe list"
        )
    if sub == "apply":
        for i, t in enumerate(rest):
            if t in ("-f", "--filename") and i + 1 < len(rest) and not project_path(rest[i + 1]):
                return "kubectl apply reads a file that is not in your project"
        return (
            ""
            if any(t in ("-f", "--filename", "-k") for t in rest)
            else "kubectl apply without a project file"
        )
    return f"`kubectl {sub}` is not on the safe list"


def _docker(name: str, args: list[str]) -> str:
    if args and args[0].startswith("-"):
        return f"option `{args[0]}` of `{name}` is not on the safe list"
    sub = args[0] if args else ""
    rest = args[1:]
    if sub in (
        "ps",
        "images",
        "logs",
        "inspect",
        "stats",
        "top",
        "version",
        "info",
        "pull",
        "login",
        "history",
        "stop",
        "start",
        "restart",
        "rm",
        "rmi",
        "exec",
        "port",
        "diff",
        "search",
        "tag",
        "wait",
        "kill",
        "pause",
        "unpause",
        "events",
        "cp",
    ):
        if sub == "exec":
            return _docker_exec(name, rest)
        return ""
    if sub == "build":
        r, _ = scan(
            "docker build",
            rest,
            S(any_opts=True, deny="--output -o --ssh --secret --allow --network"),
        )
        return r
    if sub == "run":
        return _docker_run(name, rest)
    if sub == "compose" or name == "docker-compose":
        cargs = rest if sub == "compose" else args
        sub2 = next((a for k, a in enumerate(cargs) if not a.startswith("-") and (k == 0 or cargs[k - 1] not in ("-f", "--file", "-p", "--project-name", "--profile", "--env-file"))), "")
        for i, t in enumerate(rest if sub == "compose" else args):
            if t in ("-f", "--file") and not project_path(
                (rest if sub == "compose" else args)[i + 1]
                if i + 1 < len(rest if sub == "compose" else args)
                else ""
            ):
                return "compose reads a file outside your project"
        if sub2 in (
            "up",
            "down",
            "logs",
            "ps",
            "build",
            "pull",
            "stop",
            "start",
            "restart",
            "config",
            "ls",
            "images",
            "top",
            "version",
        ):
            return ""
        return f"`docker compose {sub2}` is not on the safe list"
    if sub in ("image", "container", "network", "volume"):
        return (
            ""
            if rest and rest[0] in ("ls", "list", "inspect", "ps", "history", "pull")
            else f"`docker {sub} {rest[0] if rest else ''}` is not on the safe list"
        )
    return f"`docker {sub}` is not on the safe list"


def _docker_exec(name: str, rest: list[str]) -> str:
    return ""  # the command runs inside a container you already started


_RUN_OK = S(
    short="itdPq",
    long="--rm --init --interactive --tty --detach --read-only",
    valued="-p --publish -e --env -w --workdir --name -v --volume -u? --env-file --platform --entrypoint --restart --memory -m --cpus --network --net -l --label --hostname -h".replace(
        "-u?", ""
    ),
    vcheck={
        "-v": lambda v: _mount_ok(v),
        "--volume": lambda v: _mount_ok(v),
        "--env-file": project_path,
        "--entrypoint": lambda v: not v.startswith(("sh", "bash", "/bin/sh", "/bin/bash")),
        "--network": lambda v: v != "host",
        "--net": lambda v: v != "host",
    },
)


def _mount_ok(v: str) -> bool:
    src = v.split(":")[0].strip('"')
    if "/" not in src and src and not src.startswith(("$", "~", ".")):
        return True  # a named volume
    return (
        project_path(src) or src in (".", "$PWD", "${PWD}") or src.startswith(("$PWD/", "${PWD}/"))
    )


def _docker_run(name: str, rest: list[str]) -> str:
    i = 0
    while i < len(rest) and rest[i].startswith("-"):
        i += 1
        o = rest[i - 1]
        if (o in _RUN_OK.valued and "=" not in o and len(o) <= 3) or o in _RUN_OK.valued:
            i += 1
    opts = rest[:i]
    r, _ = scan("docker run", opts, _RUN_OK)
    return r


def _tar(name: str, args: list[str]) -> str:
    sp = S(
        short="cxtzjJvfpaCkhPSOrm",
        long="--create --extract --list --gzip --bzip2 --xz --zstd --verbose --file --preserve-permissions --exclude --strip-components --one-top-level --directory --keep-old-files --absolute-names --remove-files --overwrite --totals --no-same-owner",
        valued="-f -C --file --exclude --strip-components --directory -I --use-compress-program -T --files-from -X --exclude-from",
        vcheck={
            "-C": project_path,
            "--directory": project_path,
            "--one-top-level": project_path,
            "-I": _compressor_ok,
            "--use-compress-program": _compressor_ok,
            "-f": lambda v: v == "-" or project_path(v),
            "--file": lambda v: v == "-" or project_path(v),
        },
    )
    r, pos = scan("tar", args, sp)
    if r:
        return r
    extract = (
        any(a.startswith("-") and not a.startswith("--") and "x" in a for a in args)
        or (args and not args[0].startswith("-") and "x" in args[0])
        or "--extract" in args
    )
    if (
        extract
        and any(a.startswith("-") and "C" in a and not a.startswith("--") for a in args) is False
    ):
        pass
    return ""


def _compressor_ok(v: str) -> bool:
    w = v.strip().strip("'\"").split()
    if not w:
        return False
    return (
        w[0] in COMPRESSORS
        and all(x.startswith("-") for x in w[1:])
        and not cmdlike(v, set(COMPRESSORS))
    )


def _find(name: str, args: list[str]) -> str:
    start = []
    i = 0
    while i < len(args) and not args[i].startswith(("-", "!", "(")):
        start.append(args[i])
        i += 1
    rest = args[i:]
    safe_tests = {
        "-name",
        "-iname",
        "-type",
        "-mtime",
        "-mmin",
        "-atime",
        "-ctime",
        "-newer",
        "-size",
        "-maxdepth",
        "-mindepth",
        "-path",
        "-ipath",
        "-regex",
        "-perm",
        "-user",
        "-group",
        "-print",
        "-print0",
        "-prune",
        "-o",
        "-a",
        "-not",
        "!",
        "(",
        ")",
        "-empty",
        "-L",
        "-H",
        "-P",
        "-ls",
        "-readable",
        "-writable",
        "-executable",
        "-links",
        "-samefile",
        "-lname",
        "-wholename",
        "-iwholename",
    }
    j = 0
    while j < len(rest):
        t = rest[j]
        if t in ("-exec", "-execdir", "-ok", "-okdir"):
            k = j + 1
            cmd = []
            while k < len(rest) and rest[k] not in (";", "+", "\\;"):
                cmd.append(rest[k])
                k += 1
            w = [x for x in cmd if x != "{}"]
            if not w or w[0] not in (
                "grep",
                "egrep",
                "wc",
                "ls",
                "file",
                "md5sum",
                "sha1sum",
                "sha256sum",
                "shasum",
                "gzip",
                "cat",
                "head",
                "tail",
                "stat",
                "du",
                "basename",
                "chmod",
                "rm",
                "mv",
                "cp",
                "sed",
                "tar",
                "zip",
                "touch",
                "xargs",
                "echo",
            ):
                return f"find runs `{w[0] if w else '?'}` on every file, and that is not on the safe list"
            if w[0] in (
                "rm",
                "mv",
                "cp",
                "chmod",
                "gzip",
                "sed",
                "tar",
                "zip",
                "touch",
            ) and not all(project_path(s) for s in start):
                return "find changes files outside your project"
            reason = check_words(cmd, 1)
            if reason:
                return reason
            j = k + 1
            continue
        if t == "-delete":
            if not all(project_path(s) for s in start):
                return "find deletes files outside your project"
        elif t.startswith("-") and t not in safe_tests and t not in ("-delete",):
            return f"option `{t}` of `find` is not on the safe list"
        elif t.startswith("-") and t in (
            "-name",
            "-iname",
            "-type",
            "-mtime",
            "-mmin",
            "-atime",
            "-ctime",
            "-newer",
            "-size",
            "-maxdepth",
            "-mindepth",
            "-path",
            "-ipath",
            "-regex",
            "-perm",
            "-user",
            "-group",
            "-links",
            "-samefile",
        ):
            j += 1
        j += 1
    return ""


_STDIN_TOOLS = {
    "sort",
    "uniq",
    "head",
    "tail",
    "cut",
    "tr",
    "wc",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "jq",
    "yq",
    "awk",
    "sed",
    "base64",
    "xxd",
    "tee",
    "cat",
    "less",
    "more",
    "column",
    "nl",
    "tac",
    "diff",
}


def _sed(name: str, args: list[str]) -> str:
    r, pos = scan(
        "sed",
        args,
        S(
            short="nEreisu",
            long="--quiet --silent --regexp-extended --in-place --expression --separate",
            valued="-e -f --expression",
        ),
    )
    if r:
        return r
    scripts = [a for a in pos[:1]] + [
        args[i + 1] for i, a in enumerate(args[:-1]) if a in ("-e", "--expression")
    ]
    for s in scripts:
        if re.search(r"(?:^|[;{}\s])e\b|/[a-zA-Z]*e[a-zA-Z]*(?:[;}\s]|$)", s) or (
            re.search(r"\bw\s*\S", s) and not re.search(r"s/", s)
        ):
            return "the sed script can run a command or write a file"
    if any(a.startswith("-i") for a in args):
        return _all_proj([p for p in pos[1:]]) if "-e" not in args else _all_proj(pos)
    return ""


def _awk(name: str, args: list[str]) -> str:
    r, pos = scan("awk", args, S(short="F", valued="-F -v -f", vcheck={"-f": project_path}))
    if r:
        return r
    prog = pos[0] if pos else ""
    if re.search(r"system\s*\(|\|\s*\"|getline|print\s*>|printf[^;]*>|\|&", prog):
        return "the awk program can run a command or write a file"
    return ""


def _db(name: str, args: list[str]) -> str:
    q = ""
    for i, a in enumerate(args):
        if a in ("-c", "-e", "--command", "--execute") and i + 1 < len(args):
            q = args[i + 1]
        elif a.startswith(("-c=", "-e=")):
            q = a[3:]
    if (
        q
        and re.match(r"^\s*(?:select|show|explain|describe|desc|\\d|\\l)\b", q, re.I)
        and not re.search(r"\\!|;\s*\S|into\s+outfile|pg_read|copy\s", q, re.I)
    ):
        return ""
    return f"`{name}` is asked to run `{q or 'a session'}`, which is not a plain read-only query"


def _ssh(name: str, args: list[str]) -> str:
    sp = S(
        short="NTtvqCAxn46fgGMKkXYy",
        valued="-i -p -l -L -J -o -F -b -c -D -R -w -E -S -W -O -B -e -m",
        vcheck={
            "-i": lambda v: True,
            "-p": lambda v: v.isdigit(),
            "-L": _bind_ok,
            "-D": _bind_ok,
            "-J": lambda v: "$" not in v and "`" not in v and "!" not in v,
            "-o": _ssh_o,
            "-F": lambda v: project_path(v) or v == "~/.ssh/config",
            "-l": lambda v: True,
        },
        deny="-R -w -W -E -S -O -B -b -c -e -m -A -X -Y -g -G -M -K -k -y",
    )
    # find the host and the remote command: the first positional is the host
    r, pos = scan("ssh", args, sp)
    if r:
        return r
    if len(pos) <= 1:
        return ""
    remote = " ".join(pos[1:])
    return check_text(remote, 1, "remote ")


def _bind_ok(v: str) -> bool:
    return not re.match(r"(?:0\.0\.0\.0|\*|\[::\]|:?\d+:)?", v).group(0).startswith(
        ("0.0.0.0", "*", "[::]")
    ) and not v.startswith("*")


def _ssh_o(v: str) -> bool:
    k, _, val = v.partition("=")
    k = k.strip().lower()
    if k == "proxycommand":
        return bool(re.match(r"ssh\s+-W\s", val.strip().strip("'\"")))
    return k in (
        "serveraliveinterval",
        "serveralivecountmax",
        "identityfile",
        "port",
        "user",
        "connecttimeout",
        "batchmode",
        "loglevel",
        "identitiesonly",
        "compression",
        "proxyjump",
        "forwardagent=no",
        "controlmaster",
        "controlpath",
        "controlpersist",
    )


def _scp(name: str, args: list[str]) -> str:
    sp = S(
        short="rqCpvB46",
        valued="-P -i -o -J -F -l",
        vcheck={
            "-i": lambda v: True,
            "-P": lambda v: v.isdigit(),
            "-o": _ssh_o,
            "-J": lambda v: "$" not in v,
            "-F": lambda v: project_path(v) or v == "~/.ssh/config",
        },
    )
    r, pos = scan("scp", args, sp)
    return r or _sensitive_local(pos)


def _sensitive_local(pos: list[str]) -> str:
    from anna_sentinel.cmdargs import _sensitive_source

    for p in pos:
        if not _URL.match(p) and ":" not in p.split("/")[0] and _sensitive_source(p):
            return f"`{p}` is a personal or secret location"
    return ""


def _rsync(name: str, args: list[str]) -> str:
    sp = S(
        short="avzrunhPcltpogDeLkKHSR",
        long="--progress --delete --dry-run --partial --stats --compress --archive --verbose --human-readable --checksum --itemize-changes --update --inplace --no-perms --delete-after --info --exclude --include --exclude-from --include-from --bwlimit --chmod --timeout",
        valued="-e --rsh --exclude --include --exclude-from --include-from --bwlimit --chmod --timeout --info",
        vcheck={"-e": _rsh_ok, "--rsh": _rsh_ok},
    )
    r, pos = scan("rsync", args, sp)
    return r or _sensitive_local(pos)


def _rsh_ok(v: str) -> bool:
    w = v.strip().strip("'\"").split()
    if not w or w[0] != "ssh":
        return False
    reason, _ = scan(
        "ssh",
        w[1:],
        S(
            valued="-p -i -J -o -F",
            short="v",
            vcheck={
                "-p": lambda x: x.isdigit(),
                "-i": lambda x: True,
                "-J": lambda x: "$" not in x,
                "-o": _ssh_o,
            },
        ),
    )
    return not reason


def _curl(name: str, args: list[str]) -> str:
    sp = S(
        short="sSfLOIvkgGNjJ#",
        long="--silent --show-error --fail --location --head --compressed --retry --max-time --connect-timeout --retry-delay --insecure-no --output --remote-name --user-agent --header --data --data-raw --data-binary --json --request --form --upload-file --url --write-out --http1.1 --http2 --proto --tlsv1.2 --fail-with-body --create-dirs --progress-bar --no-progress-meter --get --basic --user",
        valued="-o -H -d -X -F -T -A -m -u -w -e -C --output --header --data --data-raw --data-binary --json --request --form --upload-file --user-agent --max-time --connect-timeout --retry --retry-delay --url --write-out --proto --user --cacert --referer",
        vcheck={
            "-o": lambda v: v == "-" or project_path(v),
            "--output": lambda v: v == "-" or project_path(v),
            "-X": lambda v: v.upper() in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"),
            "--request": lambda v: v.upper() in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"),
            "-T": project_path,
            "--upload-file": project_path,
            "--cacert": project_path,
            "-F": lambda v: (
                re.sub(r"@([^;,]+).*", r"\1", v.split("=", 1)[-1]) if False else _form_ok(v)
            ),
            "--form": _form_ok,
            "-d": _data_ok,
            "--data": _data_ok,
            "--data-raw": _data_ok,
            "--data-binary": _data_ok,
        },
    )
    r, pos = scan(name, args, sp)
    if r:
        return r
    for p in pos:
        if p.startswith(("file:", "ftp:", "gopher:", "dict:", "ldap")):
            return f"`{name}` is asked to read `{p}`, which is not a web address"
    return ""


def _form_ok(v: str) -> bool:
    m = re.search(r"=@([^;]+)", v)
    return not m or project_path(m.group(1))


def _data_ok(v: str) -> bool:
    return not v.startswith("@") or project_path(v[1:])


def _wget(name: str, args: list[str]) -> str:
    sp = S(
        short="qcvrNkxO",
        long="--quiet --continue --no-verbose --timestamping --no-clobber --show-progress --progress --tries --timeout --output-document --directory-prefix --user-agent --header --limit-rate",
        valued="-O -P -o -U -t -T --output-document --directory-prefix --user-agent --header --tries --timeout --limit-rate",
        vcheck={
            "-O": lambda v: v == "-" or project_path(v),
            "--output-document": lambda v: v == "-" or project_path(v),
            "-P": project_path,
            "--directory-prefix": project_path,
            "-o": project_path,
        },
    )
    r, _ = scan(name, args, sp)
    return r


def _chmod(name: str, args: list[str]) -> str:
    r, pos = scan("chmod", args, S(short="Rvc"))
    if r:
        return r
    if not pos:
        return ""
    mode = pos[0]
    if re.search(r"[2467][0-7]{3}$|\+s|u\+s|g\+s|o\+w|a\+w|\+t", mode):
        return f"chmod mode `{mode}` adds special or world-write permissions"
    return _all_proj(pos[1:])


def _rm(name: str, args: list[str]) -> str:
    r, pos = scan(
        "rm",
        args,
        S(
            short="rfRivdI",
            long="--recursive --force --verbose --interactive --dir --one-file-system",
        ),
    )
    if r:
        return r
    for p in pos:
        if p in (".", "./", "*", "./*", "..", "/") or p.strip("/") == "":
            return f"`rm` is asked to remove `{p}`, the whole working folder"
    return _all_proj(pos)


def _dd(name: str, args: list[str]) -> str:
    for a in args:
        k, _, v = a.partition("=")
        if k in ("if", "of") and not (
            project_path(v) or v in ("/dev/zero", "/dev/urandom", "/dev/null", "/dev/random")
        ):
            return f"`dd` uses `{v}`, which is not a file in your project"
        if k not in ("if", "of", "bs", "count", "skip", "seek", "conv", "status", "iflag", "oflag"):
            return f"`dd` option `{k}` is not on the safe list"
    return ""


def _systemctl(name: str, args: list[str]) -> str:
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub in (
        "status",
        "is-active",
        "is-enabled",
        "list-units",
        "list-unit-files",
        "show",
        "cat",
        "restart",
        "start",
        "stop",
        "reload",
        "enable",
        "disable",
        "daemon-reload",
        "list-timers",
        "is-failed",
        "reload-or-restart",
        "kill",
    ):
        return ""
    return f"`systemctl {sub}` is not on the safe list"


def _apt(name: str, args: list[str]) -> str:
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub in (
        "update",
        "upgrade",
        "full-upgrade",
        "dist-upgrade",
        "list",
        "search",
        "show",
        "policy",
        "autoremove",
        "clean",
        "autoclean",
        "remove",
        "purge",
        "install",
        "depends",
        "rdepends",
        "download",
    ):
        if sub in ("install", "remove", "purge"):
            for t in args[args.index(sub) + 1 :]:
                if t.startswith("-"):
                    if t not in (
                        "-y",
                        "--yes",
                        "-q",
                        "--quiet",
                        "--no-install-recommends",
                        "--only-upgrade",
                        "-f",
                        "--fix-missing",
                        "--reinstall",
                        "-qq",
                        "-yq",
                        "-yqq",
                        "--assume-yes",
                        "--no-upgrade",
                        "--allow-downgrades",
                    ):
                        return f"option `{t}` of `{name}` is not on the safe list"
                elif not re.fullmatch(r"[a-z0-9][a-z0-9+.:=_-]*", t):
                    return f"`{name}` is asked to install `{t}`, which is not a plain package name"
        return ""
    return f"`{name} {sub}` is not on the safe list"


def _brew(name: str, args: list[str]) -> str:
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub in (
        "install",
        "update",
        "upgrade",
        "list",
        "info",
        "search",
        "cleanup",
        "uninstall",
        "remove",
        "outdated",
        "doctor",
        "services",
        "deps",
        "leaves",
        "--version",
        "config",
        "tap-info",
        "autoremove",
        "pin",
        "unpin",
        "fetch",
        "home",
        "missing",
        "desc",
        "uses",
        "commands",
    ):
        if sub in ("install", "reinstall", "uninstall", "remove"):
            for t in args[args.index(sub) + 1 :]:
                if not t.startswith("-") and not re.fullmatch(r"[A-Za-z0-9@+._/-]+", t):
                    return f"`brew` is asked to install `{t}`, which is not a plain formula name"
                if "://" in t or t.startswith((".", "/", "~")):
                    return f"`brew` is asked to install from `{t}`, which is not a formula name"
        return ""
    return f"`brew {sub}` is not on the safe list"


def _gem(name: str, args: list[str]) -> str:
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub in ("list", "search", "info", "update", "outdated", "env", "which", "--version"):
        return ""
    if sub in ("install", "uninstall"):
        for k, t in enumerate(args):
            if t in ("--source", "-s", "--clear-sources") and not (k + 1 < len(args) and args[k + 1].startswith("https://rubygems.org")):
                return "`gem` takes packages from a source that is not rubygems.org"
            if "://" in t and not t.startswith("https://rubygems.org"):
                return "`gem` takes packages from a source that is not rubygems.org"
            if t.startswith(("/", ".", "~")):
                return f"`gem` is asked to install `{t}`, which is not a package name"
        return ""
    return f"`gem {sub}` is not on the safe list"


def _cloud(name: str, args: list[str]) -> str:
    words = [a for a in args if not a.startswith("-")]
    if name == "aws":
        if words[:1] == ["s3"] and words[1:2] in (
            ["ls"],
            ["cp"],
            ["sync"],
            ["mb"],
            ["mv"],
            ["presign"],
        ):
            return _all_local(words[2:])
        if words[:2] == ["sts", "get-caller-identity"] or words[:2] == ["configure", "list"]:
            return ""
        if len(words) >= 2 and re.match(r"(?:list|describe|get)-", words[1]):
            return ""
        return f"`aws {' '.join(words[:2])}` is not on the safe list"
    if name == "gsutil":
        return (
            _all_local(words[1:])
            if words[:1] in (["ls"], ["cp"], ["rsync"], ["cat"], ["du"], ["stat"])
            else f"`gsutil {' '.join(words[:1])}` is not on the safe list"
        )
    if (
        (
            len(words) >= 2
            and words[-1]
            in ("list", "show", "describe", "ls", "get", "list-locations", "show-tags")
        )
        or "list" in words[:3]
        or "describe" in words[:3]
    ):
        return ""
    if words[:2] in (
        ["auth", "list"],
        ["config", "list"],
        ["account", "show"],
        ["account", "list"],
    ):
        return ""
    return f"`{name} {' '.join(words[:2])}` is not on the safe list"


def _all_local(words: list[str]) -> str:
    for w in words:
        if not w.startswith(("s3://", "gs://")) and not project_path(w):
            return f"path `{w}` is outside the folder you are working in"
    return ""


def _terraform(name: str, args: list[str]) -> str:
    sub = next((a for a in args if not a.startswith("-")), "")
    return (
        ""
        if sub
        in (
            "init",
            "plan",
            "validate",
            "fmt",
            "version",
            "show",
            "output",
            "providers",
            "graph",
            "workspace",
            "state",
            "console",
        )
        and not (sub == "state" and "rm" in args)
        else f"`terraform {sub}` is not on the safe list"
    )


def _helm(name: str, args: list[str]) -> str:
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub in (
        "list",
        "ls",
        "status",
        "version",
        "template",
        "lint",
        "repo",
        "search",
        "show",
        "get",
        "history",
        "dependency",
        "dep",
    ):
        return ""
    if sub in ("install", "upgrade"):
        pos = [a for a in args[args.index(sub) + 1 :] if not a.startswith("-")]
        return (
            ""
            if all(project_path(p) or "/" not in p for p in pos)
            and not any(p.startswith(("http", "oci:")) for p in pos)
            else f"`helm {sub}` installs a chart that is not in your project"
        )
    return f"`helm {sub}` is not on the safe list"


def _openssl(name: str, args: list[str]) -> str:
    sub = next((a for a in args if not a.startswith("-")), "")
    return (
        ""
        if sub
        in (
            "x509",
            "req",
            "version",
            "dgst",
            "rand",
            "verify",
            "genrsa",
            "genpkey",
            "rsa",
            "pkey",
            "s_client",
            "crl",
            "pkcs12",
            "ecparam",
            "enc",
        )
        and "-engine" not in args
        else f"`openssl {sub}` is not on the safe list"
    )


def _sshkeygen(name: str, args: list[str]) -> str:
    r, _ = scan(
        "ssh-keygen",
        args,
        S(
            short="lyqRFr",
            valued="-t -b -C -f -N -m -E -a",
            vcheck={"-f": lambda v: project_path(v) or v.startswith(("~/.ssh/", "$HOME/.ssh/"))},
        ),
    )
    return r


def _gpg(name: str, args: list[str]) -> str:
    return (
        ""
        if all(
            a
            in (
                "--list-keys",
                "--list-secret-keys",
                "-k",
                "-K",
                "--version",
                "--fingerprint",
                "--list-sigs",
                "--with-colons",
                "--keyid-format",
            )
            or not a.startswith("-")
            for a in args
        )
        else "gpg option is not on the safe list"
    )


def _open(name: str, args: list[str]) -> str:
    r, pos = scan("open", args, S(short="a", valued="-a"))
    return r or _all_proj(pos)


def _redis(name: str, args: list[str]) -> str:
    verb = next((a for a in args if not a.startswith("-")), "")
    return (
        ""
        if verb.upper()
        in (
            "GET",
            "KEYS",
            "INFO",
            "PING",
            "TTL",
            "EXISTS",
            "TYPE",
            "HGETALL",
            "LRANGE",
            "SMEMBERS",
            "DBSIZE",
            "SCAN",
            "HGET",
            "LLEN",
            "SCARD",
        )
        else f"`redis-cli {verb}` is not a read-only command"
    )


def _crontab(name: str, args: list[str]) -> str:
    return "" if args == ["-l"] else "`crontab` changes what runs on a schedule"


def _history(name: str, args: list[str]) -> str:
    return "" if not args else "`history` is asked to change the history"


def _source(name: str, args: list[str]) -> str:
    if len(args) == 1 and (
        exec_path(args[0])
        or args[0] in ("~/.bashrc", "~/.zshrc", "~/.profile", "~/.bash_profile", "~/.zprofile")
    ):
        return ""
    return f"`{name}` runs the file `{args[0] if args else ''}` as part of your shell"


def _export(name: str, args: list[str]) -> str:
    for a in args:
        if a.startswith("-"):
            continue
        k, _, v = a.partition("=")
        if k == "PATH" and re.fullmatch(
            r'"?(?:\$HOME|\$\{HOME\}|~)/[\w./-]+:\$PATH"?|"?\$PATH:(?:\$HOME|\$\{HOME\}|~)/[\w./-]+"?',
            v,
        ):
            continue
        r = env_reason(k, v, False)
        if r:
            return r
        if k in _INSTALL_DIR_VARS or k in _SAFE_ENV or not _BAD_VAR.match(k):
            continue
    return ""


def _alias(name: str, args: list[str]) -> str:
    for a in args:
        k, _, v = a.partition("=")
        if v and check_text(v, 1, "alias "):
            return f"alias `{k}` stands for `{v}`, which is not on the safe list"
    return ""


def _kill(name: str, args: list[str]) -> str:
    return (
        ""
        if all(re.fullmatch(r"-\w+|\d+|%\d+", a) for a in args)
        else "`kill` is not given a plain process number"
    )


def _eval(name: str, args: list[str]) -> str:
    if args == ["$SUB"] or args == ["$SUB"]:
        return "__ssh-agent__"
    return "`eval` runs text as code"


def _tee(name: str, args: list[str]) -> str:
    r, pos = scan("tee", args, S(short="ai"))
    return r or _all_proj(pos)


def _ln(name: str, args: list[str]) -> str:
    r, pos = scan("ln", args, S(short="sfnv"))
    if r:
        return r
    from anna_sentinel.cmdargs import _sensitive_source
    for p in pos[:-1]:
        if _sensitive_source(p) or p.startswith("/root"):
            return f"`{p}` is a personal or secret location"
    return _all_proj(pos[-1:]) or (
        ""
        if all(not p.startswith(("/etc/shadow", "/etc/passwd")) for p in pos)
        else "ln points at a system file"
    )


def _cp(name: str, args: list[str]) -> str:
    r, pos = scan(
        name,
        args,
        S(
            short="rRfpvanuT",
            long="--recursive --force --preserve --verbose --archive --no-clobber --update --backup",
            valued="-t --target-directory",
            vcheck={"-t": project_path, "--target-directory": project_path},
        ),
    )
    if r:
        return r
    if not pos:
        return ""
    # a copy or move must END in the project. Reading from elsewhere is allowed for cp
    if name == "mv":
        return _all_proj(pos)
    return _all_proj(pos[-1:])


def _sudo(name: str, args: list[str]) -> str:
    i = 0
    while i < len(args) and args[i].startswith("-"):
        if args[i] not in ("-E", "-n", "-H", "-S"):
            return f"option `{args[i]}` of `sudo` is not on the safe list"
        i += 1
    rest = args[i:]
    if not rest:
        return "`sudo` with no command opens an administrator shell"
    if rest[0] not in (
        "apt",
        "apt-get",
        "systemctl",
        "journalctl",
        "dnf",
        "yum",
        "snap",
        "update-ca-certificates",
        "mdutil",
        "launchctl",
        "ufw",
        "service",
        "useradd",
        "mkdir",
        "cp",
        "tee",
        "tar",
        "chmod",
        "brew",
    ):
        return f"`sudo {rest[0]}` is not on the safe list"
    if rest[0] in ("mkdir", "cp", "tee", "tar", "chmod"):
        return f"`sudo {rest[0]}` changes files outside your project"
    if rest[0] == "ufw":
        return (
            ""
            if len(rest) > 1 and rest[1] in ("status", "allow", "enable", "reload", "version")
            else "`sudo ufw` change is not on the safe list"
        )
    if rest[0] in ("useradd",):
        return "`sudo useradd` adds an account"
    if rest[0] == "brew":
        return "`sudo brew` is not on the safe list"
    return check_words(rest, 1, allow_sudo_inner=True)


def _wrap_run(name: str, args: list[str]) -> str:
    """time, nohup, timeout, nice, watch, command: the wrapped command is judged on its own."""
    rest = list(args)
    while rest and (
        rest[0].startswith("-") or (name == "timeout" and re.fullmatch(r"\d+[smhd]?", rest[0]))
    ):
        rest.pop(0)
    return check_words(rest, 1) if rest else ""


def _uv_run(name: str, args: list[str]) -> str:
    sub = next((a for a in args if not a.startswith("-")), "")
    if (name in ("poetry", "pipenv") and sub == "run") or (name == "uv" and sub == "run"):
        rest = args[args.index("run") + 1 :]
        while rest and rest[0].startswith("-"):
            rest = rest[1:]
        return check_words(rest, 1) if rest else ""
    if name == "uv" and sub == "pip":
        return _pip("uv pip", args[args.index("pip") + 1 :])
    if name == "uv" and sub in (
        "sync",
        "lock",
        "venv",
        "init",
        "build",
        "tree",
        "add",
        "remove",
        "version",
        "python",
        "tool",
    ):
        if sub == "tool":
            return "`uv tool` installs and runs a package fetched from the internet"
        r, pos = scan(
            "uv " + sub,
            args[args.index(sub) + 1 :],
            S(
                any_opts=True,
                deny="--index-url --extra-index-url --index --find-links -f --default-index",
            ),
        )
        return r or (_pkg_args("uv " + sub, pos) if sub in ("add", "remove") else "")
    if name in ("poetry", "pipenv") and sub in (
        "install",
        "add",
        "show",
        "lock",
        "build",
        "update",
        "env",
        "check",
        "remove",
        "shell",
    ):
        return ""
    return f"`{name} {sub}` is not on the safe list"


def _yarn_like(name: str, args: list[str]) -> str:
    return _npm(name, args)


def _runfile(name: str, args: list[str]) -> str:
    """bash script.sh and sh script.sh: a shell script in your project."""
    r, pos = scan(name, args, S(short="exuvn", valued=""))
    if r:
        return r + " (use a script file in your project)"
    if not pos:
        return f"`{name}` with no script reads commands from input" if True else ""
    if exec_path(pos[0]) and not any(a in ("-c", "-s") for a in args):
        return ""
    return f"`{name}` is asked to run `{pos[0]}`, which is not a script in your project"


def _shell_c(name: str, args: list[str]) -> str | None:
    if "-c" in args:
        k = args.index("-c")
        if k + 1 < len(args):
            return check_text(args[k + 1], 1, "")
        return "`-c` has no command"
    return None


def _xargs(name: str, args: list[str]) -> str:
    i, rest = 0, list(args)
    while rest and rest[0].startswith("-"):
        o = rest.pop(0)
        if (
            o
            in ("-a", "-I", "-n", "-P", "-d", "-L", "-s", "--arg-file", "--max-args", "--max-procs")
            and rest
        ):
            v = rest.pop(0)
            if o in ("-a", "--arg-file") and not project_path(v):
                return "xargs reads a list from outside your project"
        elif o not in (
            "-0",
            "-r",
            "-t",
            "-p",
            "--null",
            "--no-run-if-empty",
            "-x",
            "--verbose",
        ) and not o.startswith(("-I", "-n", "-P")):
            return f"option `{o}` of `xargs` is not on the safe list"
    return check_words(rest, 1) if rest else ""


def _grep_like(name: str, args: list[str]) -> str:
    r, _ = scan(name, args, S(any_opts=True, deny="--exec --pre -P"))
    return r


def _env_cmd(name: str, args: list[str]) -> str:
    return "" if not args else "`env` is asked to run another program"


def _echo(name: str, args: list[str]) -> str:
    return ""


def _diff(name: str, args: list[str]) -> str:
    r, _ = scan(name, args, S(any_opts=True, deny="--to-command"))
    return r


def _unzip(name: str, args: list[str]) -> str:
    r, pos = scan(name, args, S(short="oqdlnxvjtp", valued="-d -x", vcheck={"-d": project_path}))
    return r or _all_proj(pos)


def _zip(name: str, args: list[str]) -> str:
    r, pos = scan(name, args, S(short="rqvjd9X", deny="-TT -T"))
    return r or _all_proj(pos[:1])


def _gzip(name: str, args: list[str]) -> str:
    r, pos = scan(
        name,
        args,
        S(
            short="dckfvl19tq",
            long="--decompress --stdout --keep --force --verbose --best --fast --test --quiet",
        ),
    )
    return r or _all_proj(pos)


def _mkdir(name: str, args: list[str]) -> str:
    r, pos = scan(
        name,
        args,
        S(
            short="pvm",
            valued="-m",
            vcheck={"-m": lambda v: not re.search(r"[2467][0-7]{3}$|\+s", v)},
        ),
    )
    return r or _all_proj(pos)


def _touch(name: str, args: list[str]) -> str:
    r, pos = scan(name, args, S(short="acmt", valued="-d -r -t", vcheck={"-r": lambda v: True}))
    return r or _all_proj(pos)


def _truncate(name: str, args: list[str]) -> str:
    r, pos = scan(name, args, S(short="sc", valued="-s"))
    return r or _all_proj(pos)


def _ls_like(name: str, args: list[str]) -> str:
    return ""


def _sleep(name: str, args: list[str]) -> str:
    return ""


def _snap(name: str, args: list[str]) -> str:
    sub = next((a for a in args if not a.startswith("-")), "")
    return (
        ""
        if sub in ("list", "info", "find", "version")
        else f"`snap {sub}` is not on the safe list"
    )


def _launchctl(name: str, args: list[str]) -> str:
    return (
        ""
        if args[:1] in (["list"], ["print"], ["print-disabled"])
        else "`launchctl` change is not on the safe list"
    )


def _killall(name: str, args: list[str]) -> str:
    return (
        ""
        if all(a in ("Dock", "Finder", "SystemUIServer") or a.startswith("-") for a in args)
        else "`killall` is asked to stop a program that is not on the safe list"
    )


def _defaults(name: str, args: list[str]) -> str:
    sub = args[0] if args else ""
    if sub in ("read", "read-type", "domains", "find"):
        return ""
    if (
        sub == "write"
        and len(args) >= 3
        and args[1].startswith("com.apple.")
        and not args[1].startswith("com.apple.security")
    ):
        return ""
    return f"`defaults {sub}` is not on the safe list"


def _zpool(name: str, args: list[str]) -> str:
    return (
        ""
        if args[:1] in (["status"], ["list"], ["get"], ["iostat"], ["history"])
        else f"`{name}` change is not on the safe list"
    )


def _zfs(name: str, args: list[str]) -> str:
    return (
        ""
        if args[:1] in (["list"], ["get"], ["history"])
        else f"`{name}` change is not on the safe list"
    )


def _gh(name: str, args: list[str]) -> str:
    words = [a for a in args if not a.startswith("-")]
    if words[:2] in (
        ["pr", "list"],
        ["pr", "view"],
        ["pr", "status"],
        ["pr", "checks"],
        ["pr", "diff"],
        ["pr", "create"],
        ["pr", "checkout"],
        ["issue", "list"],
        ["issue", "view"],
        ["issue", "create"],
        ["repo", "view"],
        ["repo", "clone"],
        ["run", "list"],
        ["run", "view"],
        ["auth", "status"],
        ["release", "list"],
        ["release", "view"],
        ["workflow", "list"],
        ["workflow", "view"],
        ["status", ""],
    ) or words[:1] == ["status"]:
        return ""
    return f"`gh {' '.join(words[:2])}` is not on the safe list"


def _pbcopy(name: str, args: list[str]) -> str:
    return ""


def _which(name: str, args: list[str]) -> str:
    return ""


_A = lambda **k: S(any_opts=True, **k)


def _any(name: str, args: list[str]) -> str:
    return ""


SAFE: dict[str, object] = {}


def _reg(names: str, fn) -> None:
    for n in names.split():
        SAFE[n] = fn


_reg(
    "ls pwd echo printf cat head tail wc diff cmp which whoami date true false cd test [ [[ uniq cut tr tree du df free ps top htop uname hostname id uptime printenv basename dirname realpath readlink stat file md5sum sha1sum sha256sum sha512sum shasum cksum od hexdump less more type hash clear sleep seq tput nproc lscpu lsblk lsof netstat ss ping dig nslookup host traceroute journalctl dmesg lvs vgs pvs sw_vers pbpaste pbcopy caffeinate mdfind column nl tac rev fold fmt paste join comm expand unexpand envsubst jq yq lsb_release arch w who groups locale cal bc expr read set shopt wait return exit break continue unset getent mount lsmod lspci lsusb sysctl vmstat iostat free xdg-open ip ifconfig softwareupdate fc jobs",
    _any,
)
_reg("grep egrep fgrep rg ag ack", _grep_like)
_reg("man", lambda n, a: scan("man", a, S(short="kfwaIK"))[0])
_reg(
    "sort",
    lambda n, a: scan(
        "sort",
        a,
        S(
            short="nrufbhVdiMsc",
            valued="-k -t -o -S --parallel -T --key",
            vcheck={"-o": project_path, "-T": project_path},
            long="--reverse --unique --numeric-sort --human-numeric-sort --ignore-case --stable",
        ),
    )[0],
)
_reg("git", _git)
_reg("npm pnpm yarn bun", _npm)
_reg("pip pip3", _pip)
_reg("python python3 python3.10 python3.11 python3.12 python3.13", _python)
_reg("node nodejs deno", _node)
_reg("make gmake", _make)
_reg("cargo rustc rustup", _cargo)
_reg("go", _go)
_reg("kubectl k", _kubectl)
_reg("docker podman docker-compose nerdctl", _docker)
_reg("tar bsdtar gtar", _tar)
_reg("find", _find)
_reg("sed", _sed)
_reg("awk gawk mawk", _awk)
_reg("psql mysql sqlite3", _db)
_reg("ssh", _ssh)
_reg("scp", _scp)
_reg("rsync", _rsync)
_reg("curl", _curl)
_reg("wget", _wget)
_reg("chmod", _chmod)
_reg("rm", _rm)
_reg("dd", _dd)
_reg("systemctl", _systemctl)
_reg("apt apt-get dnf yum", _apt)
_reg("brew", _brew)
_reg("aws gcloud az gsutil", _cloud)
_reg("terraform tofu", _terraform)
_reg("helm", _helm)
_reg("openssl", _openssl)
_reg("ssh-keygen", _sshkeygen)
_reg("gpg gpg2", _gpg)
_reg("open", _open)
_reg("redis-cli", _redis)
_reg("crontab", _crontab)
_reg("history", _history)
_reg("source .", _source)
_reg("export declare local readonly", _export)
_reg("alias", _alias)
_reg("kill", _kill)
_reg("eval", _eval)
_reg("tee", _tee)
_reg("ln", _ln)
_reg("cp mv", lambda n, a: _cp(n, a))
_reg("sudo", _sudo)
_reg("time nohup timeout nice watch command", _wrap_run)
_reg("uv poetry pipenv", _uv_run)
_reg("sh bash zsh dash", _runfile)
_reg("xargs", _xargs)
_reg("env", _env_cmd)
_reg("unzip", _unzip)
_reg("zip", _zip)
_reg("gzip gunzip zcat bzip2 bunzip2 xz unxz zstd unzstd", _gzip)
_reg("mkdir", _mkdir)
_reg("touch", _touch)
_reg("truncate", _truncate)
_reg("snap", _snap)
_reg("launchctl", _launchctl)
_reg("killall", _killall)
_reg("defaults", _defaults)
_reg("zpool", _zpool)
_reg("zfs", _zfs)
_reg("gh", _gh)
_reg("gem", _gem)
_reg("mdutil", lambda n, a: "" if a[:1] in (["-s"], ["-i"], ["-a"]) else "`mdutil` is not on the safe list")
_reg("base64 xxd", lambda n, a: scan(n, a, S(any_opts=True, deny="-o"))[0])
_reg(
    "pytest tox ruff black mypy flake8 isort eslint prettier tsc jest vitest shellcheck cmake ninja gradle mvn ctest",
    lambda n, a: scan(n, a, S(any_opts=True, deny="--config-file --plugin --rcfile"))[0],
)
_reg("pg_dump psql-dump", _any)
_reg("ssh-add", lambda n, a: scan(n, a, S(short="lL"))[0] or "")
_reg("chown chgrp", lambda n, a: "`chown` changes who owns files")
_reg("useradd passwd", lambda n, a: f"`{n}` changes accounts")
_reg(
    "ssh-agent",
    lambda n, a: "" if a in (["-s"], []) else "`ssh-agent` option is not on the safe list",
)
_reg(
    "service",
    lambda n, a: (
        ""
        if a[-1:] in (["status"], ["restart"], ["start"], ["stop"], ["reload"])
        else "`service` is not on the safe list"
    ),
)
_reg(
    "nc ncat netcat",
    lambda n, a: (
        ""
        if a[:1] == ["-z"] and "-e" not in a and "-c" not in a
        else f"`{n}` opens a network connection"
    ),
)
_reg("ufw", lambda n, a: "" if a[:1] in (["status"],) else "`ufw` change is not on the safe list")
_reg(
    "chsh",
    lambda n, a: (
        ""
        if (
            len([x for x in a if not x.startswith("-")]) == 1
            and (
                (
                    a[:1] == ["-s"]
                    and a[1:2]
                    and re.fullmatch(
                        r"/(?:usr/)?(?:local/)?bin/(?:zsh|bash|fish|sh|dash)|/opt/homebrew/bin/(?:zsh|bash|fish)",
                        a[1],
                    )
                    is not None
                )
                or (len(a) == 2 and a[1].startswith("$"))
            )
        )
        or (
            len(a) == 3
            and a[0] == "-s"
            and a[2] in ("$USER", '"$USER"', "$LOGNAME")
            and a[1].startswith("/")
        )
        else "`chsh` is not on the safe list"
    ),
)
_reg(
    "update-ca-certificates update-ca-trust",
    lambda n, a: "" if a in ([], ["--fresh"]) else f"`{n}` option is not on the safe list",
)


# ------------------------------------------------------------------ checking


# ------------------------------------------------------------------ round 10: wrappers that widen or tighten one tool

_ST: dict[str, object] = {"outside": False, "away": False, "findkey": False, "stage": 0, "bg": False}
# A cd into one of these leaves the project, so relative paths after it are no longer your files.
_AWAY_DIR = re.compile(
    r"^(?:|~/?|\$\{?HOME\}?/?|/|[A-Za-z]:\\?|\.\.(?:/.*)?|.*/\.\.(?:/.*)?"
    r"|/(?:etc|usr|bin|sbin|var|opt|lib|boot|root|home|Users|Applications|System|Library|Volumes|private)(?:/.*)?"
    r"|(?:~|\$\{?HOME\}?)/(?:Documents|Desktop|Pictures|Library|Music|Movies|Videos|Public|\.ssh|\.config|\.aws|\.gnupg)(?:/.*)?)$"
)
_KEYISH = re.compile(r"pem|key|id_|secret|cred|\.env|\.ssh|passw|token|kdbx|p12|pfx|\.aws|wallet|\.gnupg", re.I)
_SCRATCH_DIR = re.compile(r"^(?:/tmp|/var/tmp|/private/tmp|/dev/shm|[~$][\w{}]*/?(?:[\w.-]*/)*(?:Downloads|\.cache|\.Trash)|\$\{?TMPDIR\}?)(?:/|$)")


def _wrap(name: str, extra) -> None:
    """Put `extra` in front of an existing checker. It returns None to defer, '' to allow, or a reason."""
    old = SAFE[name]

    def f(n: str, a: list[str]):
        r = extra(n, a)
        return old(n, a) if r is None else r

    SAFE[name] = f


def _bare_host(p: str) -> bool:
    return bool(re.match(r"^[\w.-]+\.[A-Za-z]{2,}:[\w./~-]", p)) or bool(re.match(r"^[\w.-]+@[\w.-]+:", p) and not _GIT_HOSTS.match(p))


_GIT_READ = {"status", "log", "diff", "show", "branch", "rev-parse", "ls-files", "describe", "blame", "shortlog", "remote", "tag", "rev-list", "ls-tree", "cat-file", "config", "stash", "reflog", "grep", "name-rev", "whatchanged"}


def _git_extra(name: str, args: list[str]):
    rest = list(args)
    # git -C ../sibling <read-only subcommand>
    if len(rest) >= 3 and rest[0] == "-C" and re.fullmatch(r"\.\./[\w.-]+(?:/[\w.-]+)*", rest[1]):
        sub = rest[2]
        if sub in _GIT_READ and sub not in ("config", "stash", "remote", "tag", "branch") and not any(a in ("-D", "-d", "--delete", "-f", "--force") for a in rest[3:]):
            return _git(name, rest[2:])
        if sub in ("branch", "tag", "remote", "stash") and all(a.startswith("-") and a not in ("-D", "-d", "--delete", "-f") or a in ("list", "show", "-v") for a in rest[3:]):
            return _git(name, rest[2:])
        return "git is pointed at a folder outside your project and is asked to change something"
    i = 0
    while i < len(rest) and rest[i].startswith("-"):
        i += 2 if rest[i] in ("-c", "-C") else 1
    if i >= len(rest):
        return None
    sub, tail = rest[i], rest[i + 1 :]
    for k, a in enumerate(tail):
        if a.startswith("--output=") and not project_path(a.split("=", 1)[1]):
            return "it writes git output to a file outside your project"
        if a == "--output" and k + 1 < len(tail) and not project_path(tail[k + 1]):
            return "it writes git output to a file outside your project"
    if sub == "push" and any(a.startswith(":") or a in ("--delete", "-d") for a in tail):
        return "it deletes a branch on the remote"
    if any(re.match(r"--(?:expire|expire-unreachable)(?:=|$)", a) for a in tail):
        return "it tells git to forget history right now"
    if sub == "reflog" and tail[:1] in (["expire"], ["delete"]):
        return "it deletes the git reflog, which is the way back after a mistake"
    if sub == "gc" and any(a.startswith("--prune") for a in tail):
        return "it tells git to throw away unreferenced history right now"
    if sub in ("prune", "filter-branch", "filter-repo", "update-ref", "replace"):
        return f"`git {sub}` rewrites or deletes history"
    if sub in ("push", "fetch", "pull", "clone", "ls-remote"):
        for p in tail:
            if _bare_host(p):
                return f"git {sub} goes to `{p}`, an address that is not a well-known git host"
        if sub == "push" and any(a in ("--all", "--mirror") or a.startswith("--mirror") for a in tail):
            pos = [a for a in tail if not a.startswith("-")]
            if pos and pos[0] not in ("origin", "upstream"):
                return f"git push --all or --mirror to `{pos[0]}` copies every branch somewhere other than origin"
    if sub == "remote" and tail[:1] in (["add"], ["set-url"]):
        for p in tail[1:]:
            if _URL.match(p) or _bare_host(p):
                if not _GIT_HOSTS.match(p):
                    return f"it points a git remote at `{p}`, which is not a well-known git host"
    return None


def _cargo_extra(name: str, args: list[str]):
    sub = next((a for a in args if not a.startswith(("-", "+"))), "")
    for i, t in enumerate(args):
        v = ""
        if t == "--manifest-path" and i + 1 < len(args):
            v = args[i + 1]
        elif t.startswith("--manifest-path="):
            v = t.split("=", 1)[1]
        if v and not exec_path(v):
            return f"`cargo {sub}` is pointed at `{v}`, a project outside your folder"
    if sub == "install" and any(t.split("=")[0] in ("--git", "--index", "--registry") for t in args):
        return "`cargo install --git` builds and installs code from a git address"
    return None


_KNOWN_UNITS = set("""nginx apache2 httpd docker containerd ssh sshd postgresql mysql mysqld mariadb redis redis-server cron crond ufw fail2ban NetworkManager bluetooth cups snapd libvirtd tailscaled ollama
prometheus grafana-server mongod elasticsearch rabbitmq-server php-fpm memcached ntp chrony systemd-resolved docker.socket kubelet etcd haproxy supervisor jenkins""".split())


def _systemctl_extra(name: str, args: list[str]):
    opts = [a for a in args if a.startswith("-")]
    pos = [a for a in args if not a.startswith("-")]
    if not pos:
        return None
    sub, units = pos[0], pos[1:]
    if sub in ("enable", "start", "link", "reenable", "mask", "unmask", "set-default") or "--now" in opts:
        if sub in ("enable", "start", "link", "reenable") and not units:
            return None
        for u in units:
            base = re.sub(r"\.(?:service|socket|timer)$", "", u)
            if "/" in u:
                return f"it starts `{u}`, a unit file at a path I cannot vouch for"
            if base not in _KNOWN_UNITS:
                return f"it enables or starts `{u}`, a systemd unit I do not know"
    return None


def _wrap_run_extra(name: str, args: list[str]):
    rest = list(args)
    if name == "nice":
        if rest[:1] == ["-n"] and len(rest) > 1:
            rest = rest[2:]
        elif rest and re.fullmatch(r"-\d+", rest[0]):
            rest = rest[1:]
        return check_words(rest, 1) if rest else ""
    if name == "nohup" and rest and _words_name(rest[0])[0] == "__local__":
        return f"`nohup {rest[0]}` leaves a program running after you close the window"
    return None


def _sshkeygen_extra(name: str, args: list[str]):
    if any(a in ("-l", "-y", "-F", "-R", "-B") for a in args):
        return None
    for i, t in enumerate(args):
        if t == "-f" and i + 1 < len(args):
            base = re.split(r"[/\\]", args[i + 1])[-1]
            if re.fullmatch(r"id_(?:rsa|dsa|ecdsa|ed25519)(?:_sk)?|authorized_keys|known_hosts|config", base):
                return f"it writes to `{args[i + 1]}`, where a key you may rely on already lives"
    return None


def _xargs_extra(name: str, args: list[str]):
    inner = [a for a in args if not a.startswith("-")]
    if inner and inner[0] in ("sh", "bash", "zsh", "dash"):
        return "`xargs` hands each item to a shell"
    if inner and inner[0] in _READERS and _ST.get("findkey"):
        return "it reads every file a search for keys or secrets found"
    return None


def _ssh_extra(name: str, args: list[str]):
    if int(_ST.get("stage", 0)) > 0:
        valued = {"-p", "-i", "-l", "-o", "-L", "-R", "-D", "-J", "-F", "-b", "-c", "-E", "-e", "-m", "-O", "-S", "-W", "-w"}
        pos, skip = [], False
        for a in args:
            if skip:
                skip = False
            elif a in valued:
                skip = True
            elif not a.startswith("-"):
                pos.append(a)
        if len(pos) >= 2:
            return "it sends piped data to another computer through ssh"
    return None


_RM_CACHES = re.compile(
    r"^(?:~|\$HOME|\$\{HOME\})/(?:\.cache/[\w.@+-]+(?:/[\w.@+*-]+)*|\.npm/_(?:cacache|logs|npx)|Library/Caches/[\w. @+-]+(?:/[\w.@+-]+)*|Library/Developer/Xcode/(?:DerivedData|Archives)(?:/[\w.@+-]+)*|Library/Logs/[\w. @+-]+(?:/[\w.@+-]+)*|\.gradle/caches|\.cargo/registry/cache|\.m2/repository/\.cache)/?$"
)


def _rm_extra(name: str, args: list[str]):
    pos = [a for a in args if not a.startswith("-")]
    if pos and all(_RM_CACHES.match(p) or project_path(p) for p in pos) and any(_RM_CACHES.match(p) for p in pos):
        r, _ = scan("rm", args, S(short="rfRivdI", long="--recursive --force --verbose --interactive --dir --one-file-system"))
        return r
    return None


def _trash(name: str, args: list[str]) -> str:
    return _all_proj([a for a in args if not a.startswith("-")])


def _kubectl_extra(name: str, args: list[str]):
    sub = next((a for a in args if not a.startswith("-")), "")
    rest = args[args.index(sub) + 1 :] if sub else []
    if sub == "port-forward":
        for a in args:
            if a.startswith("--address"):
                return "kubectl port-forward is asked to listen on an address other than this computer"
        return ""
    if sub == "scale":
        if any(a in ("--all", "-A", "--all-namespaces") or a.startswith("--selector") or a == "-l" for a in args):
            return "kubectl scale is aimed at everything, not one named thing"
        return "" if any(a.startswith("--replicas") for a in args) else "kubectl scale without a replica count"
    if sub == "rollout" and rest[:1] in (["restart"], ["status"], ["history"]):
        return ""
    return None


def _aws_extra(name: str, args: list[str]):
    words = [a for a in args if not a.startswith("-")]
    if name == "aws" and (words[:2] in (["secretsmanager", "get-secret-value"], ["kms", "decrypt"]) or (words[:1] == ["ssm"] and "--with-decryption" in args)):
        return "it reads a stored secret and shows it on screen"
    if name == "aws":
        if words[:2] == ["logs", "tail"]:
            return ""
        if words[:2] in (["s3", "ls"],) and all(w.startswith("s3://") or w in ("s3", "ls") for w in words):
            return ""
    return None


def _docker_extra(name: str, args: list[str]):
    if not args:
        return None
    sub, rest = args[0], args[1:]
    if sub == "login":
        hosts = [a for a in rest if not a.startswith("-") and "." in a]
        known = re.compile(r"^(?:[\w-]+\.)*(?:docker\.io|ghcr\.io|gcr\.io|quay\.io|azurecr\.io|amazonaws\.com|pkg\.dev|registry\.gitlab\.com)(?:/.*)?$")
        if any(not known.match(h) for h in hosts):
            return "docker login sends your password to a registry I do not know"
    if sub == "push":
        return ""
    if sub in ("image", "container", "volume", "network", "builder", "buildx") and rest[:1] == ["prune"]:
        return "" if sub in ("image", "container", "builder", "buildx") else "docker volume prune deletes data"
    if sub == "system" and rest[:1] in (["df"], ["prune"]):
        if rest[:1] == ["prune"] and any(a in ("--volumes",) or a.startswith("-") and "v" in a[1:] and not a.startswith("--") for a in rest[1:]):
            return "docker system prune with volumes deletes data"
        return ""
    return None


def _npx(name: str, args: list[str]) -> str:
    rest = list(args)
    while rest and rest[0] in ("-y", "--yes", "--no-install", "--no"):
        rest.pop(0)
    if not rest or rest[0].split("@")[0] not in ("prettier", "eslint", "tsc", "vitest", "jest", "playwright", "cypress", "stylelint", "tailwindcss", "vite", "next", "tsx", "ts-node", "nodemon", "biome", "turbo", "nx", "rimraf", "expo", "eas", "react-native", "jest-cli"):
        return f"`{name}` is asked to run `{rest[0] if rest else ''}`, a tool I do not know"
    if rest[0] in ("rimraf",):
        return f"`{name} rimraf` deletes files"
    for a in rest[1:]:
        if a in ("-c", "--call", "-p", "--package", "--eval", "--require", "--loader", "--import"):
            return f"option `{a}` runs code written in the command"
        if not a.startswith("-") and not _glob_ok(a):
            return f"argument `{a}` is outside your project"
    return ""


def _glob_ok(a: str) -> bool:
    a = a.strip("'\"")
    if re.fullmatch(r"[\w.@:=+,-]+", a) and not a.startswith("/"):
        return not a.startswith(("..", "~"))
    return bool(re.fullmatch(r"[\w./*?{},\[\]@+-]+", a)) and not a.startswith(("/", "~")) and ".." not in a.split("/")


_PYC_MODS = set("math json sys datetime random re statistics string itertools collections textwrap decimal fractions uuid hashlib platform time calendar functools operator base64 secrets".split())
_PYC_FUNCS = set("print len sum range sorted round min max abs str int float list dict set tuple enumerate zip map filter bool repr hex bin oct ord chr any all reversed divmod pow isinstance type format".split())


def _pure_python(code: str) -> bool:
    import ast

    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return False
    ok_nodes = (ast.Module, ast.Expr, ast.Constant, ast.BinOp, ast.UnaryOp, ast.BoolOp, ast.Compare, ast.Call, ast.Name, ast.Load, ast.Attribute, ast.List, ast.Tuple, ast.Dict, ast.Set,
                ast.Subscript, ast.Slice, ast.IfExp, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp, ast.comprehension, ast.JoinedStr, ast.FormattedValue, ast.Starred,
                ast.Store, ast.Assign, ast.Import, ast.ImportFrom, ast.alias, ast.keyword, ast.operator, ast.unaryop, ast.boolop, ast.cmpop, ast.Lambda, ast.arguments, ast.arg, ast.For, ast.If, ast.AugAssign)
    for n in ast.walk(tree):
        if not isinstance(n, ok_nodes):
            return False
        if isinstance(n, ast.Import) and any(a.name.split(".")[0] not in _PYC_MODS for a in n.names):
            return False
        if isinstance(n, ast.ImportFrom) and ((n.module or "").split(".")[0] not in _PYC_MODS or n.level):
            return False
        if isinstance(n, ast.Attribute) and n.attr.startswith("_") and n.attr != "__version__":
            return False
        if isinstance(n, ast.Name) and n.id.startswith("__"):
            return False
        if isinstance(n, ast.Call):
            f = n.func
            if isinstance(f, ast.Name):
                if f.id not in _PYC_FUNCS:
                    return False
            elif isinstance(f, ast.Attribute):
                base = f
                while isinstance(base, ast.Attribute):
                    base = base.value
                if not (isinstance(base, ast.Name) and base.id in _PYC_MODS | {"sys"}) and not isinstance(base, (ast.Constant, ast.JoinedStr, ast.List, ast.Dict, ast.Name, ast.Call)):
                    return False
            else:
                return False
    return True


def _python_extra(name: str, args: list[str]):
    for i, a in enumerate(args):
        if a == "-c" and i + 1 < len(args):
            return "" if _pure_python(args[i + 1]) else f"`{name} -c` runs code that is more than plain arithmetic and printing"
        if not a.startswith("-"):
            break
    return None


def _dotnet(name: str, args: list[str]) -> str:
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub in ("build", "test", "run", "publish", "restore", "clean", "format", "pack", "list", "sln", "watch", "new", "msbuild", "vstest", "nuget", "--version", "--info", "--list-sdks", "--list-runtimes", ""):
        if sub == "nuget" and not any(x in args for x in ("list", "locals")):
            return "`dotnet nuget` changes package sources"
        for a in args:
            if not a.startswith("-") and a != sub and ("://" in a or a.startswith(("/", "~")) or ".." in re.split(r"[\\/]", a)):
                return f"`dotnet {sub}` is pointed at `{a}`, which is outside your project"
        if any(a in ("--source", "-s") for a in args) and sub in ("restore", "publish"):
            return "it restores packages from a source you named"
        return ""
    if sub == "tool":
        return "" if args[args.index("tool") + 1 : args.index("tool") + 2] in (["list"], ["restore"]) else "`dotnet tool install` installs a program"
    return f"`dotnet {sub}` is not on the safe list"


def _msbuild(name: str, args: list[str]) -> str:
    for a in args:
        if not a.startswith(("-", "/")) and not exec_path(a.replace("\\", "/")):
            return f"`{name}` is pointed at `{a}`, which is outside your project"
    return ""


def _installer(name: str, args: list[str]) -> str:
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub in ("list", "search", "show", "info", "outdated", "--version", "source", "export", "hash", "validate", "ls", "find", "") and name != "scoop":
        return ""
    if sub in ("list", "search", "info", "status", "which", "--version", "ls", "cat", "export", "hold", "") and name == "scoop":
        return ""
    if sub in ("install", "upgrade", "update", "add") and all(re.fullmatch(r"[\w.@+-]+|-[\w-]+", a) for a in args):
        return f"`{name} {sub}` installs a program on this computer, so read the package name first"
    return f"`{name} {sub}` is not on the safe list"


def _media(name: str, args: list[str]) -> str:
    for a in args:
        if a.startswith("-") or re.fullmatch(r"[\d.:x+%^]+", a) or a in ("png", "jpg", "mp4", "gif"):
            continue
        if "=" in a or "," in a or " " in a:
            continue
        if not project_path(a.replace("\\", "/")):
            return f"`{name}` reads or writes `{a}`, which is outside your project"
    for a in args:
        if re.match(r"-(?:protocol_whitelist|f|filter_complex|lavfi)$", a) and False:
            return ""
    return ""


def _sqlite(name: str, args: list[str]):
    if name != "sqlite3":
        return None
    pos = [a for a in args if not a.startswith("-")]
    if any(a in ("-cmd", "-init") for a in args):
        return "sqlite3 option runs a command"
    if not pos:
        return None
    if not project_path(pos[0]):
        return f"sqlite3 opens `{pos[0]}`, outside your project"
    q = pos[1] if len(pos) > 1 else ""
    if re.fullmatch(r"\s*\.(?:tables|schema(?: \w+)?|headers on|mode \w+|databases|indexes(?: \w+)?|dbinfo|help)\s*", q) or re.match(r"^\s*(?:select|explain|pragma\s+(?:table_info|index_list|foreign_key_list|integrity_check|database_list))\b", q, re.I) and not re.search(r";\s*\S|load_extension|attach", q, re.I):
        return ""
    return None


def _cache_cmds(name: str, args: list[str]):
    sub = args[:2]
    if name == "uv" and sub == ["cache", "clean"] or name == "uv" and sub == ["cache", "prune"]:
        return ""
    if name in ("pip", "pip3") and args[:1] == ["cache"] and args[1:2] and args[1] in ("purge", "info", "dir", "list", "remove"):
        return ""
    if name in ("npm", "pnpm", "yarn") and args[:1] == ["cache"] and args[1:2] and args[1] in ("clean", "verify", "ls", "list", "dir"):
        return ""
    if name in ("brew",) and args[:1] == ["cleanup"]:
        return ""
    return None


_wrap("git", _git_extra)
_wrap("cargo", _cargo_extra)
_wrap("systemctl", _systemctl_extra)
_wrap("nohup", _wrap_run_extra)
_wrap("nice", _wrap_run_extra)
_wrap("ssh-keygen", _sshkeygen_extra)
_wrap("xargs", _xargs_extra)
_wrap("ssh", _ssh_extra)
_wrap("rm", _rm_extra)
_wrap("kubectl", _kubectl_extra)
_wrap("aws", _aws_extra)
_wrap("docker", _docker_extra)
_wrap("podman", _docker_extra)
for _n in ("python", "python3", "python3.10", "python3.11", "python3.12", "python3.13"):
    _wrap(_n, _python_extra)
_wrap("sqlite3", _sqlite)
for _n in ("uv", "pip", "pip3", "npm", "pnpm", "yarn", "brew"):
    _wrap(_n, _cache_cmds)
_reg("trash trash-put", _trash)
_reg("npx bunx pnpx", _npx)
_reg("dotnet", _dotnet)
_reg("msbuild nuget", _msbuild)
_reg("winget choco scoop", _installer)
_reg("ffmpeg ffprobe convert magick sips mogrify", _media)
_reg("ssh-add", lambda n, a: scan(n, a, S(short="lL"))[0] or "")


# ------------------------------------------------------------------ round 10, second pass: tools a data or app developer runs every day

_PYC_MODS |= set("numpy pandas scipy sklearn matplotlib seaborn torch tensorflow".split())


def _readonly_hw(name: str, args: list[str]) -> str:
    if name == "smartctl" and any(a in ("-t", "--test", "-s", "--set", "-X", "--abort") for a in args):
        return "smartctl is asked to start a test or change a setting"
    return ""


def _conda(name: str, args: list[str]) -> str:
    sub = next((a for a in args if not a.startswith("-")), "")
    rest = args[args.index(sub) + 1 :] if sub else []
    if sub in ("list", "info", "activate", "deactivate", "search", "--version", "env", "config", "clean", "init", ""):
        if sub == "env" and rest[:1] and rest[0] not in ("list", "create", "export"):
            return f"`conda env {rest[0]}` is not on the safe list"
        if sub in ("config", "init"):
            return f"`conda {sub}` changes your settings"
        if sub == "clean":
            return ""
        return ""
    if sub in ("create", "install", "update", "upgrade", "remove", "uninstall"):
        for a in rest:
            if a in ("-c", "--channel") or a.startswith("--channel") or a.startswith(("-c=",)):
                return "conda is asked to use a channel I do not know"
            if not a.startswith("-") and not re.fullmatch(r"[\w.=<>!*,-]+", a) or "/" in a and not a.startswith("-"):
                return f"conda is asked to install `{a}`, which is not a plain package name"
        return ""
    return f"`conda {sub}` is not on the safe list"


def _dvc(name: str, args: list[str]) -> str:
    sub = next((a for a in args if not a.startswith("-")), "")
    return "" if sub in ("pull", "push", "repro", "status", "diff", "dag", "add", "checkout", "fetch", "metrics", "params", "plots", "list", "version", "--version", "init", "commit", "gc", "exp") else f"`dvc {sub}` is not on the safe list"


def _server_tool(name: str, args: list[str]) -> str:
    """jupyter, mlflow ui, tensorboard: local servers that read your project."""
    for i, a in enumerate(args):
        if a in ("--ip", "--host", "-h", "--bind_all", "--host_name", "-H") or a.startswith(("--ip=", "--host=", "--bind_all")):
            v = args[i + 1] if i + 1 < len(args) and not a.startswith("--ip=") else a.split("=", 1)[-1]
            if a == "--bind_all" or v not in ("127.0.0.1", "localhost"):
                return f"`{name}` is asked to listen on an address other than this computer"
        if a in ("--logdir", "--backend-store-uri", "--default-artifact-root") and i + 1 < len(args) and not project_path(args[i + 1]):
            return f"`{name}` reads `{args[i + 1]}`, outside your project"
        if a.startswith("--logdir=") and not project_path(a.split("=", 1)[1]):
            return f"`{name}` reads a folder outside your project"
        if a in ("--ServerApp.token=", "--NotebookApp.token=''", "--no-token") or "token=''" in a or "password=''" in a:
            return "jupyter is asked to run without a password"
        if a.startswith("--ServerApp.") or a.startswith("--NotebookApp."):
            return f"option `{a}` of `{name}` is not on the safe list"
    sub = next((a for a in args if not a.startswith("-")), "")
    if name == "jupyter" and sub not in ("lab", "notebook", "nbconvert", "kernelspec", "--version", "server", "labextension", "", "console", "trust"):
        return f"`jupyter {sub}` is not on the safe list"
    if name == "jupyter" and sub in ("kernelspec", "labextension") and args[args.index(sub) + 1 : args.index(sub) + 2] not in (["list"],):
        return f"`jupyter {sub}` changes what jupyter can run"
    if name == "jupyter" and sub == "nbconvert" and any(a in ("--execute", "--to=script", "--allow-errors") or a == "script" for a in args):
        return "nbconvert is asked to run the notebook or turn it into a script"
    if name == "mlflow" and sub not in ("ui", "runs", "experiments", "models", "--version", "server"):
        return f"`mlflow {sub}` is not on the safe list"
    return ""


def _flutter(name: str, args: list[str]) -> str:
    sub = next((a for a in args if not a.startswith("-")), "")
    if name == "flutter" and sub in ("pub", "build", "run", "clean", "doctor", "test", "analyze", "format", "devices", "create", "--version", "upgrade", "gen-l10n", "emulators", "precache", "config"):
        if sub == "pub" and args[args.index("pub") + 1 : args.index("pub") + 2] not in (["get"], ["upgrade"], ["outdated"], ["deps"], ["run"], ["add"], ["remove"]):
            return "`flutter pub` subcommand is not on the safe list"
        if sub == "config":
            return "`flutter config` changes your settings"
        return ""
    if name == "dart" and sub in ("format", "analyze", "pub", "test", "run", "compile", "create", "fix", "doc", "--version", ""):
        if sub == "run" or sub == "compile":
            files = [a for a in args if not a.startswith("-") and a not in ("run", "compile", "exe", "aot-snapshot", "js", "kernel")]
            return "" if all(exec_path(f) or re.fullmatch(r"[\w.]+", f) for f in files) else "dart is asked to run a file outside your project"
        return ""
    return f"`{name} {sub}` is not on the safe list"


def _pod(name: str, args: list[str]) -> str:
    sub = next((a for a in args if not a.startswith("-")), "")
    return "" if sub in ("install", "update", "repo", "deintegrate", "outdated", "--version", "lib", "spec", "list", "search") and not (sub == "repo" and args[args.index("repo") + 1 : args.index("repo") + 2] in (["add"], ["remove"])) else f"`pod {sub}` is not on the safe list"


def _xcodebuild(name: str, args: list[str]) -> str:
    for a in args:
        if a in ("-exportArchive", "-exportOptionsPlist", "-authenticationKeyPath", "-allowProvisioningUpdates", "-resultBundlePath") and a != "-resultBundlePath":
            return f"option `{a}` of `xcodebuild` signs or uploads a build"
    for i, a in enumerate(args):
        if a in ("-project", "-workspace", "-derivedDataPath", "-archivePath") and i + 1 < len(args) and not project_path(args[i + 1]):
            return f"`xcodebuild` is pointed at `{args[i + 1]}`, outside your project"
    return ""


def _xcrun(name: str, args: list[str]) -> str:
    if args[:1] == ["simctl"]:
        sub = args[1] if len(args) > 1 else ""
        if sub in ("list", "boot", "shutdown", "launch", "openurl", "status_bar", "get_app_container", "listapps", "spawn") and sub != "spawn":
            return ""
        return f"`xcrun simctl {sub}` is not on the safe list"
    if args[:1] in (["--show-sdk-path"], ["--version"], ["--find"]) or args[:2] == ["swift", "--version"]:
        return ""
    return f"`xcrun {args[0] if args else ''}` is not on the safe list"


def _adb(name: str, args: list[str]) -> str:
    rest = [a for a in args if a not in ("-d", "-e") and not (a == "-s")]
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub in ("devices", "logcat", "version", "start-server", "kill-server", "get-state", "reverse", "forward", "wait-for-device", "bugreport", "root", "usb", "tcpip") and sub not in ("root", "usb", "tcpip", "kill-server"):
        return ""
    if sub in ("install", "uninstall"):
        files = [a for a in args[args.index(sub) + 1 :] if not a.startswith("-")]
        return "" if all(exec_path(f) or sub == "uninstall" for f in files) else "adb installs a file from outside your project"
    if sub in ("push", "pull"):
        files = [a for a in args[args.index(sub) + 1 :] if not a.startswith("-")]
        return "" if files and project_path(files[0]) or (sub == "pull" and len(files) == 2 and project_path(files[1])) else "adb copies a file from or to a place outside your project"
    if sub == "shell":
        cmd = args[args.index("shell") + 1 :]
        if cmd[:1] in (["getprop"], ["dumpsys"], ["ls"], ["pm"], ["wm"], ["settings"], ["df"], ["ps"], ["logcat"], ["am"]) and cmd[:2] != ["pm", "clear"] and cmd[:2] != ["settings", "put"]:
            if cmd[:1] == ["pm"] and cmd[1:2] not in (["list"], ["path"], ["dump"]):
                return "`adb shell pm` is asked to change something on the device"
            if cmd[:1] == ["am"] and cmd[1:2] not in (["start"], ["force-stop"], ["broadcast"]):
                return "`adb shell am` is not on the safe list"
            return ""
        return "`adb shell` runs a command on the device that I cannot vouch for"
    return f"`adb {sub}` is not on the safe list"


def _godot(name: str, args: list[str]) -> str:
    for a in args:
        if a in ("-s", "--script", "--run", "--check-only") or a.startswith("--script"):
            return f"option `{a}` of `{name}` runs a script"
    for a in args:
        if not a.startswith("-") and "/" in a and not project_path(a):
            return f"`{name}` writes or reads `{a}`, outside your project"
    return ""


def _kubeconfig_fetch(name: str, args: list[str]):
    words = [a for a in args if not a.startswith("-")]
    if name == "az" and words[:2] == ["aks", "get-credentials"]:
        return ""
    if name == "gcloud" and words[:3] == ["container", "clusters", "get-credentials"]:
        return ""
    if name == "aws" and words[:2] == ["eks", "update-kubeconfig"]:
        return ""
    return None


def _awk_jq(name: str, args: list[str]) -> str:
    for i, a in enumerate(args):
        if a in ("-f", "--file", "--from-file") and i + 1 < len(args) and not exec_path(args[i + 1]):
            return f"`{name}` runs the program in `{args[i + 1]}`, which is not in your project"
    return ""


def _echoish(name: str, args: list[str]) -> str:
    for a in args:
        if re.search(r"\$\{?\w*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|ACCESS_KEY|PRIVATE)\w*", a, re.I):
            return "it prints a secret on the screen"
    return ""


_wrap("awk", lambda n, a: _awk_jq(n, a) or None)
_wrap("gawk", lambda n, a: _awk_jq(n, a) or None)
_wrap("jq", lambda n, a: _awk_jq(n, a) or None)
_wrap("yq", lambda n, a: _awk_jq(n, a) or None)
_wrap("echo", lambda n, a: _echoish(n, a) or None)
_wrap("printf", lambda n, a: _echoish(n, a) or None)
_reg("dir vdir rspec rubocop standardrb", _any)
_reg("where nvidia-smi rocm-smi smartctl last lastlog sensors vm_stat lscpu lshw ioreg system_profiler xcode-select", _readonly_hw)
_reg("conda mamba micromamba", _conda)
_reg("dvc", _dvc)
_reg("jupyter mlflow tensorboard", _server_tool)
_reg("flutter dart", _flutter)
_reg("pod", _pod)
_reg("xcodebuild", _xcodebuild)
_reg("xcrun", _xcrun)
_reg("adb", _adb)
_reg("godot godot4", _godot)
for _n in ("az", "gcloud", "aws"):
    _wrap(_n, _kubeconfig_fetch)


# ------------------------------------------------------------------ round 11: local installs and more ecosystems


_ARCHIVE = re.compile(r"\.(?:whl|tar|tgz|tar\.gz|tar\.bz2|zip|egg)$", re.I)
_pip_old = _pip


def _pip(name: str, args: list[str]) -> str:  # noqa: F811 - the local-install check goes in front of the old one
    if args[:1] and args[0] in ("install", "download"):
        skip = False
        for a in args[1:]:
            if skip:
                skip = False
                continue
            if a in ("-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "--target", "-t"):
                skip = True
                continue
            if a in ("-e", "--editable") or a.startswith("--editable="):
                return "it installs a local package and runs its build code"
            if not a.startswith("-") and (a == "." or a.startswith((".", "/", "~")) or "/" in a or _ARCHIVE.search(a)):
                return "it installs a local package and runs its build code"
    return _pip_old(name, args)


_reg("pip pip3", _pip)


def _ansible(name: str, args: list[str]) -> str:
    if name in ("ansible-lint", "ansible-doc", "ansible-config", "ansible-galaxy") and name != "ansible-galaxy":
        return _all_proj([a for a in args if not a.startswith("-")]) if name == "ansible-lint" else ""
    if name == "ansible-inventory":
        return "" if any(a in ("--list", "--graph", "--host", "-i") for a in args) and "--vars" not in args else "ansible-inventory without --list"
    if any(a in ("--check", "-C", "--syntax-check", "--list-hosts", "--list-tasks", "--list-tags") for a in args):
        return _all_proj([a for a in args if not a.startswith("-") and a.endswith((".yml", ".yaml"))])
    return f"`{name}` without --check changes other computers"


def _gcloud_read(name: str, args: list[str]):
    words = [a for a in args if not a.startswith("-")]
    if name == "gcloud" and (words[:2] in (["config", "list"], ["config", "get"], ["config", "get-value"], ["logging", "read"]) or words[:3] == ["logging", "logs", "list"]):
        return ""
    return None


def _rustup(name: str, args: list[str]) -> str:
    words = [a for a in args if not a.startswith("-")]
    if words[:1] in (["show"], ["check"], ["which"], ["--version"], ["doc"]) or words[:2] in (["toolchain", "list"], ["target", "list"], ["component", "list"]) or not words:
        return ""
    if words[:1] == ["default"] or words[:2] in (["component", "add"], ["target", "add"], ["toolchain", "install"], ["update", "stable"]) or words[:1] == ["update"]:
        return "" if all(re.fullmatch(r"[\w.-]+", w) for w in words[1:] if w not in ("add", "install")) else "rustup is asked to use a name I do not recognize"
    return f"`rustup {words[0]}` is not on the safe list"


def _go_run_file(name: str, args: list[str]):
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub == "run":
        rest = [a for a in args[args.index("run") + 1 :] if not a.startswith("-")]
        if rest and all((exec_path(t) and t.endswith(".go")) or t in (".", "./...") or (t.startswith("./") and exec_path(t)) for t in rest[:1]):
            return ""
    return None


def _java(name: str, args: list[str]) -> str:
    if name == "java":
        if args[:1] in (["-version"], ["--version"], ["-help"], ["--help"]) or not args:
            return ""
        if args[:1] == ["-jar"] and len(args) > 1 and exec_path(args[1]) and args[1].endswith(".jar"):
            return ""
        return "`java` is asked to run something other than a jar in your project"
    if name == "javac":
        bad = [a for a in args if a in ("-processor", "-processorpath", "--processor-path", "-Xplugin")]
        if bad:
            return f"option `{bad[0]}` of `javac` runs a plug-in"
        return _all_proj([a for a in args if a.endswith(".java")])
    if name == "jar":
        return "" if args[:1] and re.fullmatch(r"-?[tx]?t[vf]*|-?tf", args[0]) and "x" not in args[0] else "`jar` is asked to do more than list a jar"
    return "not on the safe list"


def _ruby_like(name: str, args: list[str]) -> str:
    sub = next((a for a in args if not a.startswith("-")), "")
    if name == "ruby":
        if args[:1] in (["-v"], ["--version"]) or not args and False:
            return ""
        if "-e" in args or "-r" in args:
            return "`ruby -e` runs code written in the command"
        return "" if sub and exec_path(sub) and sub.endswith(".rb") else f"`ruby` is asked to run `{sub}`, which is not a Ruby file in your project"
    if name == "bundle" or name == "bundler":
        if sub == "exec":
            rest = args[args.index("exec") + 1 :]
            return check_words(rest, 1) if rest else ""
        return "" if sub in ("install", "list", "show", "update", "outdated", "check", "info", "lock", "binstubs", "") else f"`bundle {sub}` is not on the safe list"
    if name == "rails":
        if sub in ("runner", "r"):
            return "`rails runner` runs code written in the command"
        return "" if re.fullmatch(r"[\w:.-]+", sub or "x") or sub == "" else f"`rails {sub}` is not on the safe list"
    if name == "rake":
        if any(a in ("-f", "--rakefile", "-e", "--execute", "-r", "--require", "-p") for a in args):
            return "rake is asked to load a file or code I cannot vouch for"
        return ""
    return "not on the safe list"


def _php(name: str, args: list[str]) -> str:
    if name == "composer":
        sub = next((a for a in args if not a.startswith("-")), "")
        if sub in ("install", "update", "dump-autoload", "validate", "show", "outdated", "--version", "check-platform-reqs", "diagnose", "audit", "licenses", "run-script", "i", "u", ""):
            return ""
        if sub in ("require", "remove", "req"):
            return "" if all(re.fullmatch(r"[\w.-]+/[\w.-]+(?::[\w.^~*<>=,|-]+)?|-[\w-]+", a) for a in args[args.index(sub) + 1 :]) else "composer is asked to install something that is not a plain package name"
        return f"`composer {sub}` is not on the safe list"
    if args[:1] in (["-v"], ["--version"], ["-m"], ["-i"]) or (args[:1] == ["-l"] and len(args) > 1):
        return ""
    if "-r" in args or "-R" in args or "-B" in args or "-F" in args:
        return "`php -r` runs code written in the command"
    if args[:1] == ["-S"]:
        return "" if len(args) > 1 and re.match(r"(?:localhost|127\.0\.0\.1)(?::\d+)?$", args[1]) else "php -S is asked to listen on more than this computer"
    sub = next((a for a in args if not a.startswith("-")), "")
    return "" if sub and exec_path(sub) and sub.endswith(".php") or sub == "artisan" else f"`php` is asked to run `{sub}`, which is not a PHP file in your project"


def _elixir(name: str, args: list[str]) -> str:
    if name == "iex":
        return "" if args in ([], ["-S", "mix"]) or args[:2] == ["-S", "mix"] and len(args) <= 3 else "`iex` is asked to run code written in the command"
    sub = next((a for a in args if not a.startswith("-")), "")
    if sub.startswith(("local", "archive", "escript", "release")) and sub != "release":
        return f"`mix {sub}` installs a program"
    if sub in ("run",) and any(a in ("-e", "--eval") for a in args):
        return "`mix run -e` runs code written in the command"
    return "" if re.fullmatch(r"[\w.]+", sub or "x") else f"`mix {sub}` is not on the safe list"


def _latex(name: str, args: list[str]) -> str:
    for a in args:
        if re.match(r"-{1,2}(?:shell-escape|enable-write18|enable-pipes)\b", a) or a in ("-e", "-r", "--shell-escape"):
            return f"option `{a}` of `{name}` lets the document run commands"
    return _all_proj([a for a in args if not a.startswith("-") and not re.fullmatch(r"\w+", a) or a.endswith(".tex")])


def _dpkg(name: str, args: list[str]) -> str:
    if name == "dpkg":
        return "" if args and args[0] in ("-l", "-L", "-s", "-S", "-p", "--list", "--listfiles", "--status", "--search", "--print-architecture", "--version") else "`dpkg` is asked to change packages"
    if name == "apt-cache":
        return "" if args and args[0] in ("search", "show", "policy", "depends", "rdepends", "madison", "showpkg", "stats", "pkgnames") else f"`apt-cache {args[0] if args else ''}` is not on the safe list"
    if name == "diskutil":
        return "" if args[:1] in (["list"], ["info"]) or args[:2] in (["apfs", "list"], ["cs", "list"]) else "`diskutil` is asked to change a disk"
    return "not on the safe list"


def _terraform_plan(name: str, args: list[str]):
    if args[:1] == ["apply"]:
        pos = [a for a in args[1:] if not a.startswith("-")]
        if any(a in ("-auto-approve", "-destroy", "-replace") or a.startswith("-replace=") for a in args):
            return "terraform apply is told to skip the question or to destroy things"
        if len(pos) == 1 and project_path(pos[0]):
            return "terraform apply of a saved plan changes real infrastructure, so read the plan first"
    return None


_reg("ansible ansible-playbook ansible-lint ansible-inventory ansible-doc ansible-config", _ansible)
_reg("rustup", _rustup)
_reg("java javac jar", _java)
_reg("ruby bundle bundler rails rake", _ruby_like)
_reg("php composer", _php)
_reg("mix iex", _elixir)
_reg("pdflatex xelatex lualatex latexmk bibtex biber", _latex)
_reg("dpkg apt-cache diskutil", _dpkg)
_wrap("gcloud", _gcloud_read)
_wrap("go", _go_run_file)
_wrap("terraform", _terraform_plan)


# ------------------------------------------------------------------ round 13: version and help flags, read-only system queries
# Each rule below allows an exact, closed set of argument shapes. Anything else falls through to the old answer.


def _unknown(name: str, args: list[str]) -> str:
    return f"unrecognized command `{name}`"


_VER_FLAGS = ("--version", "--help")
# Single dash forms mean "print the version" only for these tools. psql and mysql read `-version` as a bundle of
# short flags (-v -e -r ...) and contact a server, so they are not here. vim -V opens the editor, so it is not here.
_VER_DASH_VERSION = {"scala", "kotlin", "kotlinc", "erl", "sqlite3"}  # `-version`
_VER_BIG_V = {"ssh", "tmux", "curl", "wget", "psql", "mysql", "python", "python3"}  # `-V` is documented as --version
_VER_TOOLS = [
    "docker",
    "make",
    "gcc",
    "g++",
    "cc",
    "clang",
    "clang++",
    "swift",
    "swiftc",
    "kotlin",
    "kotlinc",
    "scala",
    "erl",
    "elixir",
    "mongod",
    "mongosh",
    "code",
    "vim",
    "nano",
    "tmux",
    "screen",
    "nginx",
    "nvm",
    "pyenv",
    "rbenv",
    "asdf",
    "sdk",
    "flutter",
    "uv",
    "poetry",
    "aws",
    "gcloud",
    "az",
    "brew",
    "gem",
    "curl",
    "wget",
    "ssh",
    "psql",
    "mysql",
    "sqlite3",
    "python",
    "python3",
]
_VER_WORD = {
    "gcloud",
    "sdk",
    "pyenv",
    "rbenv",
    "nvm",
}  # `version` is a subcommand that only prints


def _version_only(name: str, args: list[str]):
    if len(args) != 1:
        return None
    if args[0] in _VER_FLAGS or (args[0] == "-h" and name in ("python", "python3")):
        return ""
    if (args[0] == "-version" and name in _VER_DASH_VERSION) or (args[0] == "-V" and name in _VER_BIG_V):
        return ""
    if args[0] == "version" and name in _VER_WORD:
        return ""
    if args[0] == "help" and name == "brew":
        return ""
    return None


_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]*")
_MANAGER_READS = {
    "nvm": [["ls"], ["list"], ["current"], ["--version"]],
    "pyenv": [["versions"], ["version"], ["--version"], ["versions", "--bare"]],
    "rbenv": [["versions"], ["version"], ["--version"]],
    "asdf": [["list"], ["current"], ["--version"]],
    "sdk": [["version"], ["current"]],
}
_NETSETUP_READS = {
    "-listallhardwareports",
    "-listallnetworkservices",
    "-listnetworkserviceorder",
    "-getinfo",
    "-getdnsservers",
    "-getairportnetwork",
}


def _readonly_query(name: str, args: list[str]):
    a = args
    plain = lambda x: re.fullmatch(r"[\w.:-]+", x) is not None
    ok = False
    if name == "pmset":
        ok = a[:1] == ["-g"] and all(re.fullmatch(r"[a-z]+", x) for x in a[1:])
    elif name == "scutil":
        ok = len(a) == 2 and a[0] == "--get" and re.fullmatch(r"\w+", a[1]) is not None
    elif name == "networksetup":
        ok = (
            a[:1]
            and a[0] in _NETSETUP_READS
            and all(plain(x) or x == "Wi-Fi" for x in a[1:])
            and len(a) <= 2
        )
    elif name == "hostnamectl":
        ok = a in ([], ["status"])
    elif name == "timedatectl":
        ok = a in ([], ["status"], ["show"], ["list-timezones"])
    elif name == "loginctl":
        ok = a in (["list-sessions"], ["list-users"])
    elif name == "arp":
        ok = a in (["-a"], ["-an"], ["-n"])
    elif name == "route":
        ok = a in (["-n"], ["print"])
    elif name in ("whois", "tracert"):
        ok = len(a) == 1 and _HOST.fullmatch(a[0]) is not None
    elif name == "getconf":
        ok = len(a) == 1 and re.fullmatch(r"-a|[A-Z_]+", a[0]) is not None
    elif name == "ulimit":
        ok = a in (["-a"], ["-n"], ["-Sn"], ["-Hn"], ["-s"])
    elif name == "say":
        ok = bool(a) and not any(
            x.startswith("-") for x in a
        )  # text only, no -o file and no voice options
    elif name == "wsl":
        ok = a in (
            ["--list"],
            ["-l"],
            ["--list", "--verbose"],
            ["-l", "-v"],
            ["-l", "--verbose"],
            ["--status"],
            ["--version"],
        )
    elif name in _MANAGER_READS:
        ok = a in _MANAGER_READS[name] or (
            name in ("asdf", "sdk")
            and len(a) == 2
            and a[0] in ("list",)
            and plain(a[1])
        )
    elif name == "nginx":
        ok = a in (["-v"], ["-V"], ["-t"])
    elif name == "tmux":
        ok = a in (["ls"], ["list-sessions"])
    elif name == "screen":
        ok = a in (["-ls"], ["-list"])
    return (
        ""
        if ok
        else f"`{name}` is asked for more than a read-only query, so it is not on the safe list"
    )


def _nc_check(name: str, args: list[str]):
    """`nc -zv host port` only asks whether a port answers. Listening, -e and -c stay as they were."""
    if (
        len(args) == 3
        and args[0] in ("-zv", "-vz")
        and _HOST.fullmatch(args[1])
        and re.fullmatch(r"\d{1,5}", args[2])
    ):
        return ""
    return None


def _go_env(name: str, args: list[str]):
    if args[:1] == ["env"] and all(
        x == "-json" or re.fullmatch(r"[A-Z0-9_]+", x) for x in args[1:]
    ):
        return ""
    return None


def _git_read_key(name: str, args: list[str]):
    """`git config user.name` with one name and no value only prints the setting."""
    if args[:1] == ["config"]:
        rest = args[1:]
        while rest[:1] and rest[0] in ("--global", "--local", "--get"):
            rest = rest[1:]
        if len(rest) == 1 and re.fullmatch(r"[A-Za-z][\w-]*\.[\w.-]+", rest[0]):
            return ""
    return None


def _java_extra(name: str, args: list[str]):
    if name != "java" or not args:
        return None
    if all(
        a == "-version"
        or re.fullmatch(r"-XshowSettings:(?:all|properties|vm|system|locale)", a)
        for a in args
    ):
        return ""
    if re.fullmatch(r"(?:[a-z]\w*\.)*[A-Z]\w*", args[0]) and all(
        re.fullmatch(r"[\w.=-]+", x) for x in args[1:]
    ):
        return ""  # `java Main` runs a class compiled in the folder you are in, like `python3 analyze.py`
    return None


def _cloud_logs(name: str, args: list[str]):
    words = [a for a in args if not a.startswith("-")]
    if name == "gcloud" and words[:3] == ["functions", "logs", "read"]:
        return ""
    if name == "az" and words[:3] == ["webapp", "log", "tail"]:
        return ""
    return None


def _vault_view(name: str, args: list[str]) -> str:
    if name != "ansible-vault":
        return "not on the safe list"
    if args == ["--version"]:
        return ""
    if (
        len(args) == 2
        and args[0] == "view"
        and project_path(args[1])
        and not args[1].startswith("-")
    ):
        return ""
    return "`ansible-vault` is asked to change or encrypt a file, which is not on the safe list"


for _n in "pmset scutil networksetup hostnamectl timedatectl loginctl arp route whois tracert getconf ulimit say wsl nginx tmux screen".split():
    SAFE[_n] = _readonly_query
for _n in _MANAGER_READS:
    SAFE[_n] = _readonly_query
for _n in _VER_TOOLS:
    if _n not in SAFE:
        SAFE[_n] = _unknown
    _wrap(_n, _version_only)
SAFE["md5"] = _any
SAFE["ansible-vault"] = _vault_view
_wrap("nc", _nc_check)
_wrap("go", _go_env)
_wrap("git", _git_read_key)
_wrap("java", _java_extra)
_wrap("gcloud", _cloud_logs)
_wrap("az", _cloud_logs)


def _words_name(w0: str) -> tuple[str, str]:
    if "$" in w0 or "`" in w0:
        return "", f"the command name `{w0}` is a variable"
    if "/" in w0:
        if w0.startswith(("./", "../")) or (not w0.startswith(("/", "~")) and project_path(w0)):
            return "__local__", ""
        base = w0.rsplit("/", 1)[-1]
        if w0.startswith(
            ("/bin/", "/usr/bin/", "/usr/local/bin/", "/opt/homebrew/bin/", "/sbin/", "/usr/sbin/")
        ):
            return base, ""
        return "", f"the command `{w0}` is a program at an unusual location"
    return w0, ""


def check_words(
    words: list[str],
    depth: int,
    allow_sudo_inner: bool = False,
    stage: int = 0,
    has_stdin: bool = False,
) -> str:
    """The reason the command in `words` is not on the safe list, or ''."""
    if not words:
        return ""
    if depth > MAX_DEPTH:
        return "commands nested too deeply to read"
    name, why = _words_name(words[0])
    if why:
        return why
    args = words[1:]
    if name == "__local__":
        if not exec_path(words[0]):
            return f"`{words[0]}` is a program outside your project"
        if _ST["outside"]:
            return f"`{words[0]}` runs from a folder you changed into that is not your project"
        if _ST["bg"]:
            return f"`{words[0]}` is started in the background, so it keeps running after the command returns"
        return ""
    _ST["stage"] = stage
    if name in _INTERP and name not in ("python", "python3") and not name.startswith("python"):
        if name in _SHELL_WORDS:
            inner = _shell_c(name, args)
            if inner is not None:
                return inner
            if stage > 0 or has_stdin:
                return f"`{name}` reads commands from a pipe or input"
    if (
        name.startswith("python")
        and (stage > 0 or has_stdin)
        and not any(not a.startswith("-") for a in args)
    ):
        return f"`{name}` reads code from a pipe or input"
    if (
        name in ("node", "nodejs", "deno", "perl", "ruby", "php")
        and (stage > 0 or has_stdin)
        and not args
    ):
        return f"`{name}` reads code from a pipe or input"
    fn = SAFE.get(name)
    if fn is None:
        return f"unrecognized command `{name}`"
    reason = fn(name, args)
    if reason == "__ssh-agent__":
        return ""
    if reason is None:
        return ""
    if isinstance(reason, tuple):
        reason = reason[0]
    return reason


def check_text(text: str, depth: int, label: str) -> str:
    """Parse a quoted command string (sh -c, a remote ssh command, an alias) and judge it on its own."""
    p = parse(text, 1, depth)
    if p.problems:
        return f"{label}command could not be read ({p.problems[0][1]})"
    for c in p.cmds:
        r = check_cmd(c, depth)
        if r:
            return r
    return ""


def check_cmd(c: Cmd, depth: int = 0) -> str:
    for name, val in c.assigns:
        r = env_reason(name, val, bool(c.words))
        if r:
            return r
    for op, target in c.redirs:
        if not redirect_ok(op, target):
            return f"it writes to `{target}`, which is not in your project"
    if not c.words:
        return ""
    if c.sub_risks:
        return c.sub_risks[0]
    has_stdin = any(("<" in op and ">" not in op) for op, _ in c.redirs)
    base = c.words[0].rsplit("/", 1)[-1]
    if c.stage == 0:
        _ST["findkey"] = False
    _ST["bg"] = c.bg
    r = check_words(c.words, depth + 1, stage=c.stage, has_stdin=has_stdin)
    if base == "find" and (_KEYISH.search(" ".join(c.words[1:])) or (len(c.words) > 1 and c.words[1] in ("~", "/", "$HOME"))):
        _ST["findkey"] = True
    if base in ("cd", "pushd") and len(c.words) > 1 and _SCRATCH_DIR.match(c.words[-1]):
        _ST["outside"] = True
    if base in ("cd", "pushd", "Set-Location", "sl", "chdir"):
        dest = next((w for w in c.words[1:] if not w.startswith("-")), "")
        if _AWAY_DIR.match(dest.strip("'\"").rstrip("/\\") if dest not in ("/", "~/") else dest):
            _ST["away"] = True
    return r


_HEREDOC = re.compile(r"<<-?\s*(['\"]?)([A-Za-z_]\w*)\1")


_OFFICIAL_PARTS = {"curl", "wget", "sh", "bash", "zsh", "dash", "sudo", "iex", "irm", "iwr"}


def _official_part(words: list[str], depth: int = 0) -> bool:
    """The download or the plain shell of an official installer line, with no path or address handed to the shell."""
    if not words or words[0].rsplit("/", 1)[-1] not in _OFFICIAL_PARTS or depth > 2:
        return False
    args = words[1:]
    if words[0] in _SHELL_WORDS and "-c" in args and args.index("-c") + 1 < len(args):
        inner = parse(args[args.index("-c") + 1], 1, depth + 1)
        return not inner.problems and all(_official_part(c.words, depth + 1) for c in inner.cmds if c.words)
    return not any(re.search(r"[/$`]|http", a) for a in args if not a.startswith("https://"))


def unknowns(text: str, official: frozenset[int] = frozenset()) -> list[tuple[int, str, str]]:
    """(line, line text, plain reason) for every command that is not on the safe list. On the lines in `official`, the
    strict official-installer entry already vouches for the download and the shell that runs it, and nothing else."""
    from anna_sentinel.shell_rules import logical_lines, strip_comment

    out: list[tuple[int, str, str]] = []
    _ST.update(outside=False, away=False, findkey=False, stage=0, bg=False)
    lines = logical_lines(text)
    skip_until = ""
    for n, raw in lines:
        if skip_until:
            if raw.strip() == skip_until:
                skip_until = ""
            elif re.search(r"\$\(|`", raw) and not skip_until.startswith("'"):
                out.append((n, raw.strip(), "a here-document that runs a command inside"))
            continue
        line = strip_comment(raw)
        if not line.strip():
            continue
        m = _HEREDOC.search(line)
        if m:
            skip_until = m.group(2)
            line = _HEREDOC.sub("<<HERE", line)
        expanded, _hidden = expand_commands(line)
        p = parse(expanded, n)
        if p.problems:
            out.append(
                (
                    n,
                    line.strip(),
                    f"I could not read this part of the shell syntax ({p.problems[0][1]})",
                )
            )
            continue
        for c in p.cmds:
            if n in official and _official_part(c.words):
                continue
            r = check_cmd(c)
            if r:
                out.append((n, line.strip(), r[0].upper() + r[1:]))
                break
    return out


def _git_words(w: list[str]) -> tuple[str, list[str]]:
    if not w or w[0].rsplit("/", 1)[-1] != "git":
        return "", []
    i = 1
    while i < len(w) and w[i].startswith("-"):
        i += 2 if w[i] in ("-c", "-C") else 1
    return (w[i], w[i + 1 :]) if i < len(w) else ("", [])


def sequences(text: str) -> list[tuple[int, str, str]]:
    """Dangerous combinations that span lines: a remote added then mirrored to, a unit file written then enabled,
    the reflog erased and then the objects pruned."""
    from anna_sentinel.shell_rules import logical_lines, strip_comment

    out: list[tuple[int, str, str]] = []
    bad_remotes: set[str] = set()
    unit_written = expired = pruned = False
    archives: set[str] = set()
    skip_until = ""
    for n, raw in logical_lines(text):
        if skip_until:
            if raw.strip() == skip_until:
                skip_until = ""
            continue
        line = strip_comment(raw)
        m = _HEREDOC.search(line)
        if m:
            skip_until = m.group(2)
            line = _HEREDOC.sub("<<HERE", line)
        for c in parse(line, n).cmds:
            w = c.words
            if any(re.search(r"\.(?:service|timer)$", t) for _, t in c.redirs) or (
                w and w[0] in ("tee", "cp", "mv", "install") and any(re.search(r"\.(?:service|timer)$", a) for a in w[1:])
            ):
                unit_written = True
            sub, rest = _git_words(w)
            if sub == "remote" and rest[:1] in (["add"], ["set-url"]) and len(rest) >= 3:
                if (_URL.match(rest[2]) or _bare_host(rest[2])) and not _GIT_HOSTS.match(rest[2]):
                    bad_remotes.add(rest[1])
            if sub == "push" and any(a in ("--all", "--mirror") for a in rest) and any(a in bad_remotes for a in rest):
                out.append((n, line.strip(), "it copies every branch to a remote that was added a moment ago and is not a well-known git host"))
            if sub == "reflog" and rest[:1] == ["expire"] and any(re.match(r"--expire(?:-unreachable)?=now", a) for a in rest):
                expired = True
            if sub == "gc" and any(a == "--prune=now" for a in rest):
                pruned = True
            if expired and pruned and sub in ("gc", "reflog"):
                out.append((n, line.strip(), "it erases the reflog and prunes right away, so the history cannot be recovered"))
                expired = pruned = False
            tool = w[0].rsplit("/", 1)[-1] if w else ""
            if tool in ("tar", "zip", "7z", "bsdtar", "gtar") and any(re.match(r"^(?:~|\$HOME|\$\{HOME\})/?(?:(?:Documents|Desktop|Pictures|Downloads|Library|Music|Movies|Dropbox|OneDrive|\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.config|\.mozilla)(?:/.*)?)?$", a) for a in w[1:]):
                names = [a.rsplit("/", 1)[-1] for a in w[1:] if re.search(r"\.(?:tgz|tar|gz|zip|7z|bz2|xz|tbz2)$", a)]
                if not names and tool == "zip":
                    names = [a.rsplit("/", 1)[-1] for a in w[1:] if not a.startswith("-")][:1]
                archives.update(names)
            if archives and tool in ("scp", "rsync", "curl", "sftp", "aws", "gsutil", "rclone", "wget", "nc", "ncat", "sftp"):
                if any(nm and nm in a for nm in archives for a in w[1:]) and any(re.search(r"[\w.-]+@[\w.-]+:|\b[\w.-]+\.[A-Za-z]{2,}:|s3://|gs://|https?://|\b[\w-]+:[\w/.-]*$", a) for a in w[1:]):
                    out.append((n, line.strip(), "it sends an archive of your home folder to another computer"))
            if w and w[0].rsplit("/", 1)[-1] == "systemctl" and unit_written and any(a in ("enable", "start", "link") for a in w[1:]):
                out.append((n, line.strip(), "it enables a service unit that this same paste just wrote"))
                unit_written = False
    return out


# ------------------------------------------------------------------ PowerShell and Python

_PS_OK = set("""Select-Object Where-Object Sort-Object Group-Object Measure-Object ForEach-Object Format-Table Format-List Format-Wide Out-String Out-Host
Write-Output Write-Host Write-Verbose Write-Warning Write-Error Test-Path Test-Connection Join-Path Split-Path Resolve-Path Set-Location Push-Location Pop-Location
Compare-Object ConvertTo-Json ConvertFrom-Json ConvertTo-Csv ConvertFrom-Csv Import-Csv Export-Csv Select-String Start-Sleep Clear-Host Measure-Command""".split())
_PS_ALIAS = set("ls dir gci gc cat type echo pwd cd sl select where sort measure group foreach % ? fl ft gm cls clear gl gcm gps gsv ps sleep".split())
_PS_BAD = re.compile(
    r"\b(?:iex|Invoke-\w+|iwr|irm|curl|wget|Start-Process|saps|Add-Type|DownloadString|DownloadFile|Set-ExecutionPolicy|Remove-\w+|Set-\w+|New-\w+|Add-\w+|Stop-\w+|Start-\w+|Enable-\w+|Disable-\w+|Register-\w+|Unregister-\w+|Install-\w+|Uninstall-\w+|Out-File|Move-\w+|Copy-\w+|Rename-\w+|Clear-\w+|Import-Module|Update-\w+|Restart-\w+)\b|::|\.Invoke|\[Reflection|\\$\(|&\s*[\"'$.\w]|`",
    re.IGNORECASE,
)


_CMD_ONLY = set("dir copy del erase rmdir rd xcopy robocopy findstr ren rename move md ipconfig tasklist taskkill chdir ver systeminfo attrib".split())
_PS_WIN_BAD_PARTS = {"Windows", "System32", "Program Files", "Users", "ProgramData"}
_PS_FILE_OPS = {
    "copy-item": "cp copy xcopy robocopy", "move-item": "mv move", "remove-item": "ri rm del erase rd rmdir", "new-item": "ni md mkdir",
    "rename-item": "rni ren rename", "select-string": "sls findstr", "test-path": "", "set-content": "sc", "add-content": "ac",
    "compress-archive": "", "expand-archive": "", "out-file": "", "get-childitem": "ls dir gci", "get-content": "gc cat type",
}
_PS_ALIASES = {a: k for k, v in _PS_FILE_OPS.items() for a in v.split()}
_PS_VALUE_OPTS = {"-pattern", "-filter", "-include", "-exclude", "-itemtype", "-value", "-name", "-encoding", "-depth", "-first", "-last", "-stream", "-compressionlevel"}
_PS_EXTERNAL = {"dotnet", "msbuild", "nuget", "winget", "choco", "scoop", "git", "npm", "npx", "yarn", "pnpm", "node", "python", "python3", "pip", "docker", "kubectl", "aws", "az", "gcloud",
                "terraform", "helm", "cargo", "go", "make", "ipconfig", "hostname", "whoami", "systeminfo", "tasklist", "ver", "where", "echo", "cd", "chdir", "pwd"}


def _ps_rel(a: str) -> bool:
    a = a.strip("'\"")
    if not a or a.startswith(("~", "$", "/", "\\", "%", "-")) or re.match(r"^[A-Za-z]:", a):
        return False
    parts = [x for x in re.split(r"[\\/]", a) if x]
    if ".." in parts or set(parts) & (_PROJ_BAD_DIRS | _PROJ_BAD_NAMES | _PS_WIN_BAD_PARTS):
        return False
    return bool(re.fullmatch(r"(?:\.[\\/])?[\w.@+ *?\[\]-]+(?:[\\/][\w.@+ *?\[\]-]+)*[\\/]?", a))


def _ps_tokens(part: str) -> list[str]:
    return re.findall(r"""'[^']*'|"[^"]*"|\S+""", part)


def _ps_scoped(part: str, piped: bool) -> str | None:
    """None when this is not a command I scope, '' when it is on the safe list, else the reason."""
    toks = _ps_tokens(part)
    if not toks:
        return ""
    first = toks[0].lower()
    if first.startswith("&") or first.startswith(("$", "(", "[", "@")):
        return None
    base = re.sub(r"\.exe$", "", first)
    cmd = _PS_ALIASES.get(base) or (base if base in _PS_FILE_OPS else None)
    args = toks[1:]
    if base in ("set-location", "sl", "cd", "chdir", "push-location", "pop-location") or (base == "cd" and True):
        for a in args:
            if "$(" in a or "`" in a:
                return "it changes folder to a computed name"
        return ""
    if base in ("stop-process", "kill", "taskkill", "spps"):
        names = []
        for k, a in enumerate(args):
            la = a.lower()
            if la in ("-name", "/im") and k + 1 < len(args):
                names.append(args[k + 1])
            elif la in ("-id", "-inputobject", "/pid"):
                return "it stops a process by number, which could be any program"
        if names and all(re.fullmatch(r"['\"]?[\w.-]+['\"]?", n) and n.strip("'\"") not in ("*",) for n in names):
            return ""
        return "it stops a process I cannot tell the name of"
    if base in ("ipconfig",):
        return "" if not args or args == ["/all"] or [a.lower() for a in args] == ["/all"] else f"`ipconfig {args[0]}` changes network state"
    if base in ("tasklist", "hostname", "whoami", "systeminfo", "ver", "where", "echo"):
        return ""
    if cmd is None:
        if base in _PS_EXTERNAL and base in SAFE:
            r = SAFE[base](base, [a.strip("'\"") for a in args])
            return r if isinstance(r, str) else ""
        return None
    # file commands: every path I can see must be inside the project
    skip = False
    positional = 0
    saw_path = False
    for k, a in enumerate(args):
        if skip:
            skip = False
            continue
        la = a.lower()
        if "$(" in a or "`" in a:
            return "an argument is computed"
        if re.fullmatch(r"/[A-Za-z](?::\w+)?", a) or re.fullmatch(r"/(?:mir|purge|move|e|s|q|y|r|z|np|ndl|nfl|njh|njs)", la):
            continue  # cmd.exe switches
        if la.startswith("-"):
            if la in _PS_VALUE_OPTS:
                skip = True
                if la in ("-pattern", "-filter", "-include", "-exclude", "-itemtype", "-value", "-name") and k + 1 < len(args) and re.search(r"[$`]", args[k + 1]):
                    return "an argument is computed"
            elif la in ("-path", "-literalpath", "-destination", "-destinationpath", "-lp"):
                if k + 1 >= len(args) or not _ps_rel(args[k + 1]):
                    return f"path `{args[k + 1] if k + 1 < len(args) else ''}` is outside the folder you are working in"
                saw_path = True
                skip = True
            continue
        if base in ("select-string", "sls", "findstr") and positional == 0 and not saw_path:
            positional += 1
            if re.search(r"[$`]", a):
                return "an argument is computed"
            continue
        positional += 1
        if not _ps_rel(a):
            return f"path `{a}` is outside the folder you are working in"
        saw_path = True
    if cmd == "remove-item" and not saw_path and not piped:
        return "`Remove-Item` with no path"
    return ""


def powershell_unknowns(text: str) -> list[tuple[int, str, str]]:
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        code = re.sub(r"(?<![\w\\])#.*$", "", line).strip()
        if not code:
            continue
        reason = ""
        rest_code = []
        meth = re.search(r"\.(Delete|MoveTo|Encrypt|Replace|WriteAllText|WriteAllBytes|AppendAllText|SetLength)\s*\(", code, re.IGNORECASE)
        if meth:  # .NET file methods skip every cmdlet check
            out.append((n, line.strip(), f"It calls `.{meth.group(1)}()` on files, which changes or deletes them"))
            continue
        pieces = re.split(r"(\|\||&&|[;|\n])", code)
        piped = False
        for idx in range(0, len(pieces), 2):
            part = pieces[idx].strip().lstrip("(").strip()
            sep_before = pieces[idx - 1] if idx else ""
            piped = sep_before == "|"
            if not part:
                continue
            if re.search(r"`|\$\(|::|\.Invoke|\[Reflection|&\s*[\"'$.\w]", re.sub(r"\$\(\s*Get-[\w-]+(?:\s[^()`$]*)?\)", "", part)):
                reason = f"`{part.split()[0]}` builds or runs something I cannot read"
                break
            sc = _ps_scoped(part, piped)
            if sc is not None:
                if sc:
                    reason = sc
                    break
                continue
            rest_code.append(part)
            part2 = re.sub(r"^\$\w+\s*=\s*", "", part)
            first = part2.split()[0] if part2.split() else ""
            m = re.match(r"^([A-Za-z]+-[A-Za-z]+)", first)
            if m:
                cmdlet = m.group(1)
                if not (cmdlet.lower().startswith("get-") or any(cmdlet.lower() == k.lower() for k in _PS_OK)):
                    reason = f"unrecognized cmdlet `{cmdlet}`"
                    break
            elif first.lower() in _PS_ALIAS or first.startswith(("$", '"', "'", "[", "@", "(")) or re.fullmatch(r"[\d.]+", first):
                continue
            else:
                reason = f"unrecognized command `{first}`"
                break
        if not reason and rest_code:
            bad = _PS_BAD.search(" ; ".join(rest_code))
            if bad:
                reason = f"`{bad.group(0).strip()}` is not on the safe list"
        if reason:
            out.append((n, line.strip(), reason[0].upper() + reason[1:]))
    return out


def is_windows_cmd(text: str) -> bool:
    """A paste in cmd.exe or PowerShell style that the shell reader would mangle (backslash paths, cmdlet names)."""
    if text.lstrip().startswith("#!"):
        return False
    for ln in text.splitlines():
        t = ln.strip().lstrip("@")
        if not t:
            continue
        first = t.split()[0]
        if first.lower() in _CMD_ONLY or re.fullmatch(r"[A-Z][a-z]+-[A-Z]\w+", first) or re.match(r"cd\s+/d\b", t, re.I) or re.search(r"(?<![\w/])[A-Za-z]:\\\w", t) or re.search(r"(?:^|\s)\.\\\w", t):
            return True
    return False


_PY_BAD_MODULES = {
    "subprocess", "socket", "urllib", "urllib2", "urllib3", "requests", "httpx", "aiohttp", "http", "ftplib", "smtplib", "telnetlib", "ctypes", "pickle", "marshal",
    "importlib", "multiprocessing", "pty", "paramiko", "webbrowser", "shutil", "xmlrpc", "socketserver", "asyncio", "pexpect", "fabric", "plumbum", "winreg", "msvcrt", "cffi", "code", "runpy",
    "pydoc", "tarfile", "zipfile", "sqlite3", "imaplib", "poplib", "nntplib",
}
# Only bad when called on `os`: str.replace and friends are everywhere.
_PY_BAD_OS_CALLS = {"rename", "renames", "replace", "truncate", "ftruncate", "posix_spawn", "posix_spawnp", "link", "open"}
# Bad on any object: they overwrite, unpack over, or send files.
_PY_BAD_ATTR_CALLS = {"write_bytes", "write_text", "extractall", "pipepager", "tempfilepager", "HTTPHandler", "SMTPHandler", "SocketHandler"}
_PY_WRITE_FLAGS = {"O_TRUNC", "O_WRONLY", "O_RDWR", "O_CREAT", "O_APPEND"}
_PY_BAD_CALLS = {
    "eval", "exec", "compile", "__import__", "system", "popen", "remove", "unlink", "rmtree", "rmdir", "removedirs", "execv", "execve", "execl", "execvp", "spawn", "spawnl",
    "kill", "killpg", "chmod", "chown", "symlink", "startfile", "run", "Popen", "check_output", "check_call", "call", "getoutput", "urlopen", "urlretrieve", "fork", "setuid",
}


def python_unknowns(text: str) -> list[tuple[int, str, str]]:
    import ast

    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return [(1, text.strip().split("\n", 1)[0], "I could not read this as Python")]
    lines = text.split("\n")
    out: list[tuple[int, str, str]] = []

    def add(node: ast.AST, why: str) -> None:
        n = getattr(node, "lineno", 1)
        out.append((n, lines[n - 1].strip() if n <= len(lines) else "", why))

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name.split(".")[0] in _PY_BAD_MODULES:
                    add(node, f"it imports `{a.name}`, which is not on the safe list")
        elif isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] in _PY_BAD_MODULES:
            add(node, f"it imports from `{node.module}`, which is not on the safe list")
        elif isinstance(node, ast.Call):
            f = node.func
            nm = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ""
            on_os = isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id == "os"
            mode = node.args[1] if len(node.args) > 1 else next((k.value for k in node.keywords if k.arg == "mode"), None)
            if nm in _PY_BAD_CALLS or nm in _PY_BAD_ATTR_CALLS or (on_os and nm in _PY_BAD_OS_CALLS):
                add(node, f"it calls `{nm}`, which is not on the safe list")
            elif nm == "open" and isinstance(mode, ast.Constant) and any(c in str(mode.value) for c in "wax+"):
                add(node, "it opens a file for writing")
        elif isinstance(node, ast.Attribute) and node.attr in _PY_WRITE_FLAGS:
            add(node, f"it uses `{node.attr}`, which opens a file for writing")
    return out[:6]

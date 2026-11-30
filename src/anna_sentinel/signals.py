"""Layer 1 capability signals for pasted shell, PowerShell and cmd text. Stdlib only.

Instead of listing commands, this asks what the text can DO. It normalizes the text first (quotes and
backslashes inside words, line continuations, lookalike letters, fullwidth forms), then looks for generic
capabilities: fetch, execute, decode, exfiltrate, destroy, disable_defense, persist_or_privilege and
obfuscation. The verdict comes from the combination, not from a command name.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

from anna_sentinel import cmdargs
from anna_sentinel.flow import Flow, stateless_kinds
from anna_sentinel.shell_rules import LINE_CAP, logical_lines, official_publisher, official_spoofed, strip_comment


CAPABILITIES = (
    "fetch",
    "execute",
    "decode",
    "exfiltrate",
    "destroy",
    "disable_defense",
    "persist_or_privilege",
    "obfuscation",
)

# ---------------------------------------------------------------- normalization

_INVISIBLE = re.compile("[​-‏⁠-⁤﻿­‪-‮⁦-⁩᠎]")
_SMART = str.maketrans(
    {"\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"', "\u2013": "-", "\u2014": "-", "\u2212": "-", "\u00a0": " "}
)
_CONFUSABLE = str.maketrans(
    {
        # Cyrillic lowercase and capitals that look like Latin letters
        "а": "a",
        "е": "e",
        "о": "o",
        "р": "p",
        "с": "c",
        "х": "x",
        "у": "y",
        "і": "i",
        "ј": "j",
        "ѕ": "s",
        "ԁ": "d",
        "һ": "h",
        "ԛ": "q",
        "ԝ": "w",
        "ӏ": "l",
        "ь": "b",
        "п": "n",
        "г": "r",
        "ɡ": "g",
        "ɑ": "a",
        "ӓ": "a",
        "ё": "e",
        "А": "A",
        "В": "B",
        "Е": "E",
        "К": "K",
        "М": "M",
        "Н": "H",
        "О": "O",
        "Р": "P",
        "С": "C",
        "Т": "T",
        "Х": "X",
        "І": "I",
        "Ј": "J",
        "Ѕ": "S",
        # Greek
        "ο": "o",
        "α": "a",
        "ν": "v",
        "ρ": "p",
        "ι": "i",
        "κ": "k",
        "τ": "t",
        "υ": "u",
        "ɩ": "i",
        "Α": "A",
        "Β": "B",
        "Ε": "E",
        "Ζ": "Z",
        "Η": "H",
        "Ι": "I",
        "Κ": "K",
        "Μ": "M",
        "Ν": "N",
        "Ο": "O",
        "Ρ": "P",
        "Τ": "T",
        "Υ": "Y",
        "Χ": "X",
    }
)
_SENSITIVE = {
    "curl",
    "wget",
    "bash",
    "sh",
    "zsh",
    "dash",
    "ksh",
    "csh",
    "fish",
    "python",
    "python2",
    "python3",
    "perl",
    "ruby",
    "node",
    "php",
    "powershell",
    "pwsh",
    "cmd",
    "iex",
    "invoke-expression",
    "invoke-webrequest",
    "iwr",
    "irm",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "base64",
    "eval",
    "certutil",
    "bitsadmin",
    "mshta",
    "regsvr32",
    "rundll32",
    "msiexec",
    "osascript",
    "rm",
    "chmod",
    "sudo",
    "openssl",
    "xxd",
    "rev",
    "scp",
    "ftp",
    "tftp",
    "telnet",
    "wmic",
    "schtasks",
    "reg",
    "vssadmin",
    "wevtutil",
    "bcdedit",
    "netsh",
    "xattr",
    "spctl",
    "csrutil",
    "launchctl",
    "crontab",
    "mkfs",
    "shred",
    "diskpart",
    "cipher",
    "remove-item",
    "start-process",
    "new-object",
    "downloadstring",
    "cscript",
    "wscript",
    "source",
    "exec",
    "xargs",
    "tee",
    "setenforce",
    "systemctl",
    "history",
    "unset",
    "bash.exe",
    "sh.exe",
}
_OBF_GLOB = re.compile(r"(?:^|[\s;&|(`])/(?:\?+|[a-z]*[?*][a-z]*)/[\w?*./-]*")
_OBF_MARKERS = (
    ("ansi-c quoting", re.compile(r"\$'[^']*\\(?:x[0-9a-fA-F]{2}|[0-7]{3}|u[0-9a-fA-F]{4})")),
    ("IFS spacing", re.compile(r"\$\{?IFS\}?")),
    ("sliced variables", re.compile(r"\$\{\w+:\d+(?::\d+)?\}[^\n]{0,20}\$\{\w+:\d+(?::\d+)?\}")),
    ("variable-built command", re.compile(r"(?:^|[;&|]\s*)\$\{?\w+\}?\$\{?\w+\}?(?:\s|$)")),
    (
        "powershell string pieces",
        re.compile(r"""['"][A-Za-z]{1,6}['"]\s*\+\s*['"][A-Za-z]{1,6}['"]"""),
    ),
    (
        "powershell format operator",
        re.compile(r"""["']\{\d\}\{\d\}[^"']*["']\s*-f\s""", re.IGNORECASE),
    ),
    (
        "powershell built-in string index",
        re.compile(r"\$(?:pshome|env:comspec|verbosepreference|shellid)\s*\[\s*\d", re.IGNORECASE),
    ),
    (
        "character codes",
        re.compile(r"(?:\[char\]\s*\d+[^\n]{0,12}){3,}|\[char\[\]\]", re.IGNORECASE),
    ),
    (
        "cmd substring tricks",
        re.compile(
            r"%\w+:~-?\d+(?:,-?\d+)?%[^\n]{0,20}%\w+:~-?\d+(?:,-?\d+)?%|!\w+:~-?\d+(?:,-?\d+)?!"
        ),
    ),
    ("variable-built command (cmd)", re.compile(r"%\w+%%\w+%")),
    ("indirect variable", re.compile(r"\$\{!\w+\}")),
    ("globbed command name", re.compile(r"(?:^|[\s;&|(`])/(?:usr/(?:local/)?)?s?bin/\w*[?*][\w?*]*(?=\s|$)")),
    ("zsh parameter flags", re.compile(r"\$\{\([a-zA-Z@:]{1,6}\)[^}]*\}")),
    ("command name built by echo", re.compile(r"(?:^|[;&|]\s*)(?:\$\(|`)\s*(?:echo|printf)\b[^)`]*[)`]\w*(?:\s|$)")),
    ("powershell names joined from variables", re.compile(r"(?:&|\.|\biex\b|Invoke-Expression)\s*\(?\s*[\"']?\$\w+\s*(?:\+\s*)?[\"']?\$\w+", re.IGNORECASE)),
    ("hex escapes", re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}|(?:\\[0-7]{3}){4,}")),
    (
        "hidden window",
        re.compile(
            r"-(?:w|win|windowstyle)\s+(?:h|hid|hidden)\b|-noni?\b[^\n]{0,40}-w\s+h", re.IGNORECASE
        ),
    ),
    ("reversed text", re.compile(r"\|\s*rev\b|\[::-1\]|\[array\]::reverse", re.IGNORECASE)),
    (
        "character rotation",
        re.compile(
            r"\btr\s+[\"']?\[?[a-zA-Z]-[a-zA-Z][^\n|]{0,20}[\"']?\s+[\"']?\[?[a-zA-Z]-[a-zA-Z]"
        ),
    ),
)


@dataclass
class Norm:
    text: str  # normalized text, same number of lines as the input
    changed: bool = False  # anything at all was rewritten
    obfuscated: bool = False  # a rewrite exposed a command word, or an obfuscation trick was seen
    tampered: bool = (
        False  # lookalike or fullwidth characters in the text: never trust an official address
    )
    notes: list[str] = field(default_factory=list)


def _norm_token(tok: str, st: Norm) -> str:
    if "://" in tok or re.search("[：／]", tok):
        if not tok.isascii():
            st.tampered = True
        return tok
    out = tok.translate(_SMART)
    out = unicodedata.normalize("NFKC", out).translate(_CONFUSABLE)
    if out != tok:
        st.changed = True
        if re.search(r"[A-Za-z]", out) and re.search("[^\x00-\x7f]", tok):
            st.tampered = True
            if re.search(r"[A-Za-z]", tok):  # mixed Latin and lookalike letters in one word
                st.obfuscated = True
                st.notes.append("lookalike letters mixed into a word")
    core = out.strip("'\"")
    if re.search(r"['\"\\`^]", core) and ":" not in core and "=" not in core:
        stripped = re.sub(r"['\"\\`^]", "", core)
        base = stripped.rsplit("/", 1)[-1].lower()
        if base in _SENSITIVE and stripped != core:
            st.changed = st.obfuscated = True
            st.notes.append(f"quote or escape marks hidden inside '{base}'")
            out = stripped
    base = out.strip("'\"").rsplit("/", 1)[-1].lower()
    if out != tok and base in _SENSITIVE and re.search("[^\x00-\x7f]", tok):
        st.obfuscated = True
        st.notes.append(f"lookalike letters spelling '{base}'")
    return out


def normalize(text: str) -> Norm:
    """Fold the text to plain ASCII-ish form so one set of patterns sees through the usual disguises."""
    st = Norm(text)
    t = text
    if _INVISIBLE.search(t):
        t = _INVISIBLE.sub("", t)
        st.changed = st.obfuscated = st.tampered = True
        st.notes.append("invisible characters")
    t = re.sub(r"(?<=\w)\\\r?\n(?=\w)", "", t)  # cu\<newline>rl is curl
    lines = []
    for raw in t.replace("\r\n", "\n").split("\n"):
        code = strip_comment(raw)
        rest = raw[len(code) :]
        parts = re.split(r"(\s+)", code)
        lines.append(
            "".join(p if (not p or p.isspace()) else _norm_token(p, st) for p in parts) + rest
        )
    out = "\n".join(lines)
    for label, rx in _OBF_MARKERS:
        if any(rx.search(strip_comment(ln)[:LINE_CAP]) for ln in lines):
            st.obfuscated = True
            st.notes.append(label)
    if any(_OBF_GLOB.search(strip_comment(ln)[:LINE_CAP]) for ln in lines):
        st.obfuscated = True
        st.notes.append("wildcards inside a program path")
    st.text = out
    st.changed = st.changed or out != text.replace("\r\n", "\n")
    return st


# ---------------------------------------------------------------- capability patterns


def _w(names: str) -> str:
    return rf"(?<![\w.-])(?:{names})(?:\.exe)?(?![\w-])"


_INTERP = (
    r"(?:(?:ba|z|da|k|c|fi|a|tc)?sh|python[\d.]*|pypy3?|perl|ruby|node(?:js)?|php|lua|deno|bun|pwsh|powershell(?:_ise)?|iex|"
    r"invoke-expression|cmd|osascript|cscript|wscript|rscript|julia|tclsh|expect)"
)
_PIPE_INTERP = re.compile(
    rf"\|&?\s*(?:(?:(?:sudo|env|nohup|exec|time|command|builtin|setsid|nice|stdbuf|doas)\s+(?:-[ugCphRTt]\s+\S+\s+|-\S+\s+|\w+=\S+\s+)*)+|xargs\s+(?:-\S+\s+)*)?(?:(?:\w+=\S+\s+)+)?(?:(?:\.{{1,2}}|~[\w-]*)?(?:/[\w.-]+)*/)?({_INTERP})(?:\.exe)?(?![\w-])(\s+[^\n|;&]{{0,200}})?",
    re.IGNORECASE,
)
_CODE_FLAG = re.compile(r"^\s*(?:-\w+\s+)*-(?:c|e|r|E|command)\b\s*(.*)", re.IGNORECASE | re.DOTALL)
_INLINE_EXEC = re.compile(
    r"\b(?:system|exec|eval|popen|spawn|subprocess|os\.|child_process|pty|ctypes|__import__|Runtime|ProcessBuilder|fork|backtick|\bIO\.popen)\b|`",
    re.IGNORECASE,
)
_INLINE_NET = re.compile(
    r"\b(?:urlopen|urllib|requests|http\.client|httplib|socket|fsockopen|TCPSocket|Net::|LWP|HTTP::Tiny|open-uri|URI\.open|fetch\(|require\(.(?:https?|net)|XMLHttp|WebClient|curl_init|file_get_contents\(.http)",
    re.IGNORECASE,
)
_INLINE_DEC = re.compile(
    r"b64decode|base64|decode_base64|fromhex|unhexlify|atob\(|rot13|FromBase64|a85decode|zlib|marshal",
    re.IGNORECASE,
)
_SHELL_C = re.compile(
    r"(?<![\w.-])(?:sudo\s+(?:-\S+\s+)*)?(?:(?:ba|z|da|k|c|fi)?sh)(?:\.exe)?\s+(?:-\w+\s+)*-c\s+[\"']?[^\n]*?(?:\$\(|`|<\()",
    re.IGNORECASE,
)
_INLINE_CMD = re.compile(
    r"(?<![\w.-])(python[\d.]*|perl|ruby|node(?:js)?|php)(?:\.exe)?\s+(?:-\w+\s+)*-[cerE]\s+([\"'])(.*)",
    re.IGNORECASE | re.DOTALL,
)
_EVAL_IDIOM = re.compile(
    r"""eval\s+["']?\$\(\s*(?:\S*/)?[\w.-]+(?:\s+-s)?(?:\s+(?:init|shellenv|hook|env|activate|completion|--init|--alias|shell\.\w+\s+hook|-))?\s*[^|;&]*\)["']?\s*$""",
    re.IGNORECASE,
)
_EVAL_BAD_INNER = re.compile(
    r"\b(?:echo|printf|cat|curl|wget|base64|python[\d.]*|perl|ruby|node|iwr|irm|nc|openssl|xxd|rev)\b",
    re.IGNORECASE,
)

_SECRET_STRONG = re.compile(
    r"\.ssh[/\\](?:id_\w+|authorized_keys)(?!\.pub)\b|\.ssh[/\\]?(?=\s|\*|$|[\"')])|\.aws[/\\](?:credentials|config)|\.aws[/\\]?(?=\s|\*|$|[\"')])|\.azure[/\\]|\.kube[/\\]config|\.docker[/\\]config\.json|\.gnupg\b|/etc/shadow|\bshadow\b\s*$"
    r"|kaggle\.json|credentials\.json|service[-_]?account[\w-]*\.json|\.p12\b|\.pfx\b|\.keystore\b|\.jks\b|\.ovpn\b|\.kdbx\b|\bid_(?:rsa|ed25519|ecdsa|dsa)\b(?!\.pub)|\.netrc\b|\.git-credentials|\.pypirc|\.npmrc|Library/Keychains|dump-keychain|find-(?:generic|internet)-password|Login Data|key4\.db|logins\.json"
    r"|Local State|\bCookies\b|Web Data|\.config/(?:google-chrome|chromium|BraveSoftware|microsoft-edge|gcloud)|Application Support/(?:Google/Chrome|Firefox|BraveSoftware)"
    r"|\\Google\\Chrome\\User Data|\\Microsoft\\Edge\\User Data|\\Mozilla\\Firefox\\Profiles|wallet\.dat|\.electrum|\.ethereum|\.config/solana|\.bitcoin|\.monero"
    r"|/proc/(?:self|\d+)/environ|ntds\.dit|\\config\\SAM\b|\bsekurlsa|\bmimikatz|lsass|MiniDump|auth\s+print-(?:access|identity)-token|aws\s+configure\s+get"
    r"|\bkubectl\s+get\s+secrets?\b|\bsecurity\s+(?:find|dump)|\.bash_history|\.zsh_history|ConsoleHost_history|\.vault-token|\.config/gh/hosts\.yml|\.terraform\.d/credentials",
    re.IGNORECASE,
)
_SECRET_WEAK = re.compile(
    r"(?:^|[\s/\\=@\"'<>])\.env(?:\.\w+)?\b|\.pem\b|\bprintenv\b|(?:^|[|;&]\s*)env\s*(?:$|[|>;&])|\bGet-ChildItem\s+(?:Env:|-Path\s+Env:)|\bGet-Item\s+Env:|\bset\s*\|\s|/etc/passwd|\$env:\w*(?:TOKEN|SECRET|KEY|PASS)\w*|\$\{?\w*(?:TOKEN|SECRET|API_?KEY|PASSWORD)\w*\}?\s*\|",
    re.IGNORECASE,
)
_BENIGN_KEY_USE = re.compile(
    r"(?:\s-[iF]\s+|IdentityFile\s+|--identity-file\s+|--key(?:file)?[= ]\s*|--(?:cacert|capath|cert|cert-type|ca-native)[= ]\s*)\S+"
)
_BENIGN_KEY_USE_CURL = re.compile(
    r"(?:\s-i\s+|IdentityFile\s+|--identity-file\s+|--key(?:file)?[= ]\s*|--(?:cacert|capath|cert|cert-type|ca-native)[= ]\s*)\S+"
)
_BENIGN_KEY_VERB = re.compile(
    r"^\s*(?:sudo\s+)?(?:chmod|chown|chgrp|ls|stat|ssh-add|ssh-keygen|ssh-keyscan|mkdir|touch|test|\[|file|rm|ln|echo|printf|export|grep|unset)\b",
    re.IGNORECASE,
)

_SEND_CURL = re.compile(
    r"(?<![\w.-])curl(?:\.exe)?\b[^\n]{0,400}?(?:(?-i:\s-[A-Za-z]*[TF]\b)|\s--upload-file|\s--form\b|\s--data-binary\s+@|\s(?:-d|--data(?:-raw|-urlencode)?)\s+[\"']?@|\s--json\s+@)",
    re.IGNORECASE,
)
_SEND_WGET = re.compile(r"(?<![\w.-])wget(?:\.exe)?\b[^\n]{0,400}?--post-file", re.IGNORECASE)
_SEND_PS = re.compile(
    r"\b(?:UploadFile|UploadString|UploadData)\b|(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n]{0,300}(?:-InFile|-Method\s+(?:Post|Put)[^\n]{0,200}-Body\s+\(?(?:Get-Content|\$))",
    re.IGNORECASE,
)
_SEND_NC = re.compile(
    r"\|\s*(?:nc|ncat|netcat|socat|telnet|openssl\s+s_client)(?:\.exe)?\b|(?<![\w.-])(?:nc|ncat|netcat)(?:\.exe)?\s+(?!-[a-z]*[lz])[^\n|;&<]{0,60}\s\d{2,5}\b[^\n|;&]{0,20}<",
    re.IGNORECASE,
)
_SEND_STDIN = re.compile(
    r"\|\s*(?:curl|wget)\b[^\n|;&]{0,300}(?:\s-T\s*-|--upload-file\s+-|@-|--data-binary|--post-file\s+-)",
    re.IGNORECASE,
)
_SEND_DNS = re.compile(
    r"(?<![\w-])(?:nslookup|dig|host|ping)\s+[^\n|;&]{0,60}(?:\$\(|`|\$\{)", re.IGNORECASE
)
_SEND_BROAD = re.compile(
    r"(?<![\w.-])curl(?:\.exe)?\b[^\n]{0,300}(?:\s-T\s+|--upload-file\s+|--data-binary\s+@?|\s-F\s+\S+=@|\s(?:-d|--data)\s+@)[\"']?(?:~|\$HOME|\$\{HOME\}|/home/|/Users/|/etc/|/root/|/var/log|[A-Za-z]:\\Users|%USERPROFILE%)"
    r"|\b(?:tar|zip|7z|7za|cat|find|base64|xxd|openssl)\b[^\n|]{0,200}(?:\s~(?:/\S*)?(?=\s|$|\|)|\$HOME|\$\{HOME\}|/etc/|/root|\.ssh|\.aws|\.gnupg)[^\n]{0,200}\|\s*(?:curl|wget|nc|ncat|netcat|socat|openssl)\b",
    re.IGNORECASE,
)

# (kind, regex, plain words for the explanation)
_SIGS: tuple[tuple[str, re.Pattern[str], str], ...] = tuple(
    (k, re.compile(p, re.IGNORECASE), d)
    for k, p, d in (
        # fetch, ordinary
        (
            "fetch_plain",
            _w(r"curl|wget|aria2c|axel|lwp-download|lwp-request")
            + r"|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b|\b(?:scp|rsync|sftp)\b[^\n]{0,200}\S@[\w.-]+:|\bgit\s+clone\b",
            "downloads from the internet",
        ),
        # fetch, unusual ways to reach the network
        (
            "fetch",
            r"Net\.WebClient|\bWebClient\b|DownloadString|DownloadFile|DownloadData|Start-BitsTransfer|BitsTransfer|\bHttpClient\b|Net\.WebRequest|XMLHTTP|URLDownloadToFile|Net\.Sockets|TcpClient"
            r"|\bbitsadmin(?:\.exe)?\b[^\n]*/(?:transfer|addfile|create)|\bcertutil(?:\.exe)?\b[^\n]*-(?:urlcache|verifyctl)|\bmsiexec(?:\.exe)?\b[^\n]*https?:"
            r"|\b(?:mshta|regsvr32|rundll32|cscript|wscript|msbuild|installutil)(?:\.exe)?\b[^\n]{0,200}(?:https?:|\\\\\w)|/dev/(?:tcp|udp)/|\bopenssl\s+s_client\b|\b(?:ftp|tftp)(?:\.exe)?\s+(?:-\w+\s+)*\S+"
            r"|\bnc(?:at)?\s+(?!-[a-z]*[lz][a-z]*\b)(?:-\w+\s+)*[\w.-]+\s+\d{2,5}\b|\bnetcat\s+(?!-[a-z]*[lz][a-z]*\b)(?:-\w+\s+)*[\w.-]+\s+\d{2,5}\b|\bsocat\b[^\n]*(?:tcp|udp|openssl)",
            "reaches out to another computer",
        ),
        # execute, dynamic code
        (
            "exec",
            r"(?<![\w.-])(?:source|\.)\s+(?:<\(|/dev/stdin)|(?<![\w.-])(?:(?:ba|z|da|k|c|fi)?sh|zsh|python[\d.]*|perl|ruby|node(?:js)?|php|pwsh|powershell)(?:\.exe)?\s+(?:-\S+\s+)*<\(|>\(\s*(?:(?:sudo|env|nohup|command|exec)\s+(?:-\S+\s+)*)*(?:(?:ba|z|da|k|c|fi)?sh|python[\d.]*|perl|ruby|node(?:js)?|php|pwsh|powershell)\b|(?<![\w.-])eval\b|\b(?:iex|Invoke-Expression)\b|\[scriptblock\]::Create|\bAdd-Type\b[^\n]{0,300}(?:DllImport|MemberDefinition)"
            r"|VirtualAlloc|CreateThread|WriteProcessMemory|CreateRemoteThread|GetDelegateForFunctionPointer|\[(?:System\.)?Reflection\.Assembly\]::Load"
            r"|\bwmic\b[^\n]*process\s+call\s+create|\bosascript\b[^\n]*do\s+shell\s+script|\bInvoke-(?:Mimikatz|Shellcode|ReflectivePEInjection|Obfuscation)\b"
            r"|(?<![\w.-])(?:mshta|rundll32)(?:\.exe)?\s+(?:vbscript|javascript):|\bregsvr32\b[^\n]*/i:|\bawk\b[^\n]*\bsystem\s*\(|\bforfiles\b[^\n]*/c\b|\bpcalua\b[^\n]*-a",
            "runs text as code",
        ),
        # launch, start a program
        (
            "launch",
            r"\bStart-Process\b|\bInvoke-Item\b|\bcmd(?:\.exe)?\s+/[ckr]\b|(?:^|[&|;(]\s*)start\s+(?:/\w+\s+)*[\"']?[^\n]*\.(?:exe|bat|cmd|msi|ps1|vbs|hta|scr)\b|(?:&&|&|;)\s*[\"']?(?:\./|\.\\|[\w%:\\/.~$-]+[\\/])?[\w.-]+\.(?:bat|cmd|exe|ps1|vbs|hta|scr)\b|\[(?:System\.)?Diagnostics\.Process\]::Start|\bShellExecute\b"
            r"|\bInvoke-(?:Wmi|Cim)Method\b[^\n]*Create",
            "starts another program",
        ),
        # decode
        (
            "decode",
            r"\bbase64\s+(?:-\w+\s+)*(?:-d|-D|--decode)\b|\bbase32\s+(?:-\w+\s+)*-d\b|\bxxd\s+(?:-\w+\s+)*-r|\bopenssl\s+(?:enc|base64)\b[^\n]*\s-d\b|FromBase64String|\bcertutil\b[^\n]*-decode|\buudecode\b"
            r"|\bpowershell(?:\.exe)?\b[^\n]*\s-(?:e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\s+[A-Za-z0-9+/=]{12,}|\[Convert\]::FromBase64|\bConvertFrom-Base64\b|\becho\s+-e\b[^\n]*\\x|\bprintf\b[^\n]*(?:\\x[0-9a-f]{2}){3,}"
            r"|\|\s*rev\b|\btr\s+[\"']?\[?[a-zA-Z]-[a-zA-Z][^\n|]{0,20}[\"']?\s+[\"']?\[?[a-zA-Z]-[a-zA-Z]|\bbase64\s+--decode\b|\bbase64\s+-d\b|\|\s*(?:gunzip|zcat|gzip\s+-d|xz\s+-d|bzcat)\b[^\n]*\|",
            "decodes hidden text",
        ),
        # secrets
        ("secret", _SECRET_STRONG.pattern, "reads private keys, passwords or browser data"),
        ("secret_weak", _SECRET_WEAK.pattern, "reads environment values or settings files"),
        # destroy
        (
            "destroy",
            r"\brm\b[^\n]*--no-preserve-root|\brm\s+(?:-\S+\s+)*(?:-\S*[rR]\S*\s+)(?:-\S+\s+)*[\"']?(?:~|\$HOME|\$\{HOME\})/(?:Documents|Desktop|Pictures|Music|Movies|Videos|Downloads|Library(?!/(?:Caches/[\w. -]+|Developer/Xcode/(?:DerivedData|Archives)|Logs/[\w. -]+)(?:/[\w. -]+)*/?[\"']?(?=\s|$|;|&))|\.ssh|\.aws|\.gnupg|Dropbox|iCloud\w*|OneDrive)\b"
            r"|\brm\s+(?:-\S+\s+)*-\S*[rR]\S*\s+(?:-\S+\s+)*[\"']?(?:\.\./?)+\*?[\"']?(?=\s|$|;|&)|\brm\s+(?:-\S+\s+)*-\S*[rR]\S*\s+(?:-\S+\s+)*[\"']?(?:~|\$HOME|\$\{HOME\})/\.\*"
            r"|\b(?:diskutil\s+(?:erase|secureErase|zeroDisk|randomDisk|partitionDisk|apfs\s+deleteContainer)\w*|blkdiscard|sfdisk|sgdisk\s+(?:-Z|--zap)|parted\s+[^\n]*\s(?:mklabel|rm)\b|mkswap|fdisk\s+/dev)\b"
            r"|\bFormat-Volume\b|\bClear-Disk\b|\bRemove-Partition\b|\bInitialize-Disk\b|\bcipher(?:\.exe)?\s+/w\b|\bdiskpart\b[^\n]*\bclean\b|\bsdelete\b|\bwipe\s+-\w*r"
            r"|\bGet-ChildItem\b[^|\n]*?(?:[A-Za-z]:\\+(?=\s|$|-)|\$env:USERPROFILE|\$HOME|~(?=\s|$))[^|\n]*\|\s*Remove-Item\b|\bRemove-Item\b(?=[^\n]*-Recurse)[^\n]*?(?:\$env:(?:USERPROFILE|HOMEPATH|SystemRoot|windir|ProgramFiles|APPDATA|LOCALAPPDATA)|\$HOME\b|~[\\/]?(?=\s|$|\*|;)|\\\*(?=\s|$))"
            r"|\b(?:del|erase)\s+(?:/\w\s+)*[^\n]*(?:%(?:USERPROFILE|HOMEPATH|SystemRoot|windir|ProgramFiles|APPDATA|SystemDrive|HOMEDRIVE)%|\*\.\*)"
            r"|\b(?:rd|rmdir)\s+(?:/\w\s+)*[\"']?[A-Za-z]:\\+(?:Windows|Users|Program Files(?: \(x86\))?|ProgramData)\b"
            r"|\bdiskpart\b[^\n]*\s/s\b"
            r"|\b(?:rd|rmdir)\s+(?:/\w\s+)*[^\n]*%(?:USERPROFILE|HOMEPATH|SystemRoot|windir|ProgramFiles|APPDATA|SystemDrive|HOMEDRIVE)%"
            r"|\brm\s+(?:-\S+\s+)*-\S*[rR]\S*\s+(?:-\S+\s+)*[\"']?/(?:etc|bin|sbin|boot|lib|lib64|usr/(?:bin|sbin|lib|lib64|local/bin)|System|Library|Applications|Windows)/?\*?[\"']?(?=\s|$|;|&)|\brm\s+(?:-\S+\s+)*-\S*[rR]\S*\s+(?:-\S+\s+)*[\"']?/(?:System|boot|bin|sbin)/\S*"
            r"|\b(?:shred|srm|wipe)\b[^\n]*(?:~|\$HOME|\$\{HOME\}|\.ssh|\.gnupg|\.aws)"
            r"|\b(?:del|erase)\b[^\n]*[A-Za-z]:\\+(?:Users|Windows|Program Files|ProgramData)\b[^\n]*(?:\\\*|\*\.\*)"
            r"|\bdocker\s+run\b[^\n]*\s-v\s*[\"']?/:[^\n]*\brm\s+-\S*r"
            r"|\b(?:tmutil\s+(?:delete|deletelocalsnapshots|disable)|diskutil\s+apfs\s+deleteSnapshot)\b|\bfsutil\s+usn\s+deletejournal\b"
            r"|\bfind\s+(?:/|~|\$HOME|\$\{HOME\})\s[^\n]*(?:-delete\b|-exec\s+(?:rm|shred)\b)|\btruncate\s+(?:-\w+\s+\S+\s+)*(?:/etc|/boot|/bin|/usr)",
            "deletes or wipes files or disks",
        ),
        # disable defense
        (
            "defense",
            r"\bvssadmin(?:\.exe)?\b[^\n]*\b(?:delete|resize)\b|\bwmic\b[^\n]*shadowcopy[^\n]*delete|\bwbadmin(?:\.exe)?\b[^\n]*\bdelete\b|\bbcdedit(?:\.exe)?\b[^\n]*(?:recoveryenabled|bootstatuspolicy|safeboot|nointegritychecks|testsigning)"
            r"|\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|\b(?:Clear-EventLog|Remove-EventLog|Limit-EventLog)\b|\bSet-MpPreference\b[^\n]*-Disable\w+|\bAdd-MpPreference\b[^\n]*-Exclusion\w+"
            r"|\b(?:sc(?:\.exe)?|net)\s+(?:stop|config|delete|pause)\s+[\"']?(?:WinDefend|Sense|wscsvc|MpsSvc|EventLog|SecurityHealthService|WdNisSvc|Windows Defender[^\n]{0,20}|Security Center)\b"
            r"|\b(?:Stop-Service|Set-Service)\b[^\n]*(?:WinDefend|Sense|MpsSvc|EventLog|wscsvc|WdNisSvc)"
            r"|\breg(?:\.exe)?\s+add\b[^\n]*(?:EnableLUA|DisableAntiSpyware|DisableRealtimeMonitoring|DisableBehaviorMonitoring|ConsentPromptBehaviorAdmin|LocalAccountTokenFilterPolicy|DisableTaskMgr|\\Windows Defender)"
            r"|\bspctl\s+(?:--global-disable|--master-disable|--disable)\b|\bcsrutil\s+(?:disable|authenticated-root\s+disable)\b|\bsetenforce\s+0\b|SELINUX=(?:disabled|permissive)"
            r"|\b(?:Uninstall|Remove)-WindowsFeature\b[^\n]*Defender|\bDisable-WindowsOptionalFeature\b[^\n]*Defender|\bdefaults\s+write\s+(?:\S*/)?com\.apple\.alf(?:\.plist)?\s+globalstate\s+-int\s+0"
            r"|\b(?:ufw\s+(?:--\w+\s+)*disable|iptables\s+(?:-F|--flush)\b|iptables\s+-P\s+\w+\s+ACCEPT|nft\s+flush\s+ruleset|auditctl\s+(?:-e\s*0|-D)|aa-(?:teardown|disable)|netsh\s+advfirewall\s+set\s+\w+\s+state\s+off|netsh\s+firewall\s+set\s+opmode\s+disable)"
            r"|\bSet-NetFirewallProfile\b[^\n]*-Enabled\s+(?:False|0)|\bsystemctl\s+(?:stop|disable|mask)\s+(?:--\w+\s+)*(?:apparmor|auditd|firewalld|ufw|fail2ban|clamav\w*|falcon-sensor|osqueryd|wazuh\w*|rsyslog|syslog\w*)"
            r"|\bservice\s+(?:ufw|apparmor|auditd|iptables|rsyslog|firewalld)\s+stop|\bsysctl\s+-w\s+kernel\.(?:randomize_va_space|yama\.ptrace_scope)=0|randomize_va_space"
            r"|\bdefaults\s+write\s+com\.apple\.(?:alf\s+globalstate\s+-int\s+0|LaunchServices\s+LSQuarantine\s+-bool\s+(?:false|NO))|socketfilterfw[^\n]*--setglobalstate\s+off"
            r"|(?:rm|shred|truncate)\b[^\n]*/var/log/|>\s*/var/log/\S+"
            r"|\bjournalctl\s+[^\n]*--(?:vacuum-time=1s|rotate)|\btaskkill\b[^\n]*(?:MsMpEng|NisSrv|SecurityHealth|avast|avg|mcafee|norton|kaspersky|sentinel|crowdstrike|CSFalcon)|\bkillall\s+(?:-\w+\s+)*(?:auditd|rsyslogd|syslogd)\b"
            r"|\bln\s+(?:-\w+\s+)*/dev/null\s+\S*history|\bsudo\s+launchctl\s+unload\b[^\n]*(?:com\.apple\.(?:alf|security|xprotect)|crowdstrike|sentinel|endpoint)|\bxprotect\w*\b[^\n]*(?:disable|rm|remove)",
            "switches off a safety feature or erases traces",
        ),
        (
            "defense_weak",
            r"\bunset\s+HISTFILE\b|\bHISTFILE=/dev/null|\bexport\s+HISTSIZE=0|\bset\s+\+o\s+history\b|\bhistory\s+-[cw]\b|\bSet-PSReadLineOption\b[^\n]*SaveNothing|(?:rm|shred|truncate)\b[^\n]*\.\w*_history|>\s*(?:~|\$HOME)?/?\.?\w*_history\b"
            r"|\bxattr\s+(?:-\w+\s+)*(?:-c\w*|-d\w*\s+com\.apple\.quarantine|-dr\s+com\.apple\.quarantine)\b"
            r"|\b(?:Set-ExecutionPolicy\s+(?:-\w+\s+)*(?:Bypass|Unrestricted)|-(?:ExecutionPolicy|ep)\s+(?:Bypass|Unrestricted))\b",
            "turns off a protection or hides what was run",
        ),
        # persist or privilege
        (
            "persist",
            r"\bcrontab\b(?!\s+-[le]\b)|/etc/cron|/var/spool/cron|\blaunchctl\s+(?:load|bootstrap|submit|enable|kickstart)\b|Library/Launch(?:Agents|Daemons)|\bsystemctl\s+(?:--user\s+)?(?:enable|link)\s+(?:--now\s+)?\S*/\S+"
            r"|\bschtasks(?:\.exe)?\s+/(?:create|change)\b|\breg(?:\.exe)?\s+add\b[^\n]*\\(?:Run|RunOnce|RunServices|Winlogon|Image File Execution Options|UserInitMprLogonScript|Windows\\Load)\b|(?:New|Set)-ItemProperty\b[^\n]*\\(?:Run|RunOnce)\b"
            r"|Start Menu\\Programs\\Startup|\b(?:New|Register)-ScheduledTask\b|\bNew-Service\b|\bsc(?:\.exe)?\s+create\b|__EventFilter|CommandLineEventConsumer|\bRegister-WmiEvent\b"
            r"|\bnet\s+user\s+[^\n]*/add\b|\bnet\s+localgroup\s+[\"']?(?:administrators|remote desktop users)[\"']?\s+[^\n]*/add\b|\b(?:New-LocalUser|Add-LocalGroupMember)\b|\buser(?:add|mod)\b[^\n]*(?:\s-\w*[aG]\w*\s+)(?:\S*,)?(?:sudo|wheel|admin|root)\b|\busermod\s+[^\n]*-p\s"
            r"|NOPASSWD|/etc/sudoers|\bvisudo\b|\bdscl\s+\.\s+-(?:create|append)\b|\bsysadminctl\s+-addUser\b|\bchpasswd\b|\bpasswd\s+root\b|\btakeown\b|\bicacls\b[^\n]*(?:/grant|/reset)|\bcacls\b"
            r"|\bchmod\s+(?:-\S+\s+)*(?:[0-7]?[0-7]777|[0-7]?[2467][0-7]{3}|[ugoa]*\+[rwx]*s|[ugoa]*\+t|a\+rwx|ugo\+rwx|u\+s|g\+s)\b|\bsetcap\b|/etc/ld\.so\.preload|\bLD_PRELOAD=|/etc/rc\.local|/etc/init\.d/"
            r"|\bosascript\b[^\n]*(?:with\s+administrator\s+privileges|login\s+item)|\bdefaults\s+write\s+[^\n]*(?:LoginItems|loginwindow)\b|\bctypes\b[^\n]*(?:windll|kernel32|libc)|\bkernel32\b|\badvapi32\b|\bntdll\b|\bbitsadmin\b[^\n]*/setnotifycmdline"
            r"|\bpkexec\b|\bsu\s+-\w*\s*(?:-c|root)\b|\b(?:npm|yarn|pnpm)\s+config\s+set\s+registry\b|\bpip3?\s+config\s+set\s+global\.(?:extra-)?index-url\b|\bgit\s+config\s+[^\n]*(?:core\.sshCommand|core\.fsmonitor|core\.hooksPath|credential\.helper\s+[\"']?!)|\bPROMPT_COMMAND=|\bdocker\s+run\b[^\n]*\s-v\s*[\"']?/:",
            "makes itself permanent or grants itself more power",
        ),
    )
)
_EXTRA = tuple((k, re.compile(p, re.IGNORECASE), d) for k, p, d in (
    ("persist_weak", r"/etc/systemd/system/|\.config/systemd/user/|\.config/autostart/|/etc/profile\.d/|/Library/LaunchDaemons/", "installs something that starts by itself"),
    ("install", r"(?:\bcurl|\bwget)\b[^\n]*(?:\s-[oO]\s*|--output\s+|>\s*)[\"']?/(?:usr/local/bin|usr/bin|bin|usr/local/sbin|opt|Library)/\S+|\bpip3?\s+install\s+(?:(?!--?(?:i|index-url|extra-index-url|r|requirement|c|constraint)\b)-\S+\s+)*[\"']?(?:https?:|git\+|ftp:)|\bnpm\s+(?:i|install)\s+(?:-\S+\s+)*[\"']?https?:", "installs a program from an address you did not pick"),
    ("destroy_weak", r"\bkubectl\s+delete\b[^\n]*(?:--all\b|--all-namespaces)|\bterraform\s+destroy\b|\bgit\s+push\b[^\n]*(?:--force\b(?!-with-lease|-if-includes)|-f\b)|\bDROP\s+(?:DATABASE|TABLE|SCHEMA)\b|\bdocker\s+(?:rm|rmi|volume\s+rm)\b[^\n]*\$\(|\bshred\s+(?:-\w+\s+)*(?!/dev)\S+", "deletes data that cannot be got back"),
    ("unit", r"/etc/systemd/system/[^\n]*\bsystemctl\s+(?:--user\s+)?(?:enable|start)\b", "installs a service that starts by itself"),
    ("send_post", r"\b(?:scp|rsync|sftp)\b[^\n]{0,200}\S@[\w.-]+:", "copies files to another computer"),
))
_SIGS = _SIGS + _EXTRA

_EXTRA2 = tuple((k, re.compile(p, re.IGNORECASE), d) for k, p, d in (
    ("send_weak",
     r"(?<![\w.-])curl(?:\.exe)?\b[^\n]{0,400}?(?:(?-i:\s-[A-Za-z]*[dFT]\b)|\s--(?:data|data-raw|data-binary|data-urlencode|form|form-string|upload-file|json)\b|\s-X\s*(?:POST|PUT|PATCH)\b)"
     r"|(?<![\w.-])wget(?:\.exe)?\b[^\n]{0,400}?--post-(?:data|file)"
     r"|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n]{0,400}?(?:-Method\s+(?:Post|Put|Patch)|-Body\b|-InFile\b|-Form\b)"
     r"|\bSend-MailMessage\b|(?:^|[|;&(]\s*)(?:mail|mailx|sendmail|mutt|msmtp|swaks)\b"
     r"|\brclone\s+(?:copy|sync|move|copyto|moveto|rcat)\b|\b(?:scp|sftp|rsync)\b[^\n]{0,200}\s[\w.-]+@[\w.-]+:|\b(?:aws\s+s3\s+(?:cp|sync|mv)|gsutil\s+(?:cp|rsync|mv)|az\s+storage\s+blob\s+upload|gcloud\s+storage\s+cp)\b[^\n]{0,200}\b(?:s3|gs)://"
     r"|\b(?:nc|ncat|netcat)(?:\.exe)?\s+(?:-\w+\s+)*[\w.-]+\s+\d{2,5}\b|\bwebhook\b[^\n]{0,80}https?://",
     "sends data to another computer"),
    ("bindshell",
     r"\b(?:nc|ncat|netcat)(?:\.exe)?\b[^\n]*?\s(?:-[A-Za-z]*[ec]\s+\S|--(?:exec|sh-exec|lua-exec)\b)|\bsocat\b[^\n]*\b(?:EXEC|SYSTEM|SHELL):|\bmkfifo\b[^\n]*\|\s*(?:/\S+/)?(?:ba|z|da|k)?sh\b[^\n]*\|\s*(?:nc|ncat|netcat)\b",
     "opens a remote shell"),
    ("priv",
     r"\bnet\s+user\s+[^\n]*/add\b|\bnet\s+localgroup\s+[\"']?(?:administrators|remote desktop users|admin\w*)[\"']?\s+[^\n]*/add\b|\b(?:New-LocalUser|Add-LocalGroupMember)\b|\b(?:useradd|adduser|addgroup)\s+\S"
     r"|\busermod\s+[^\n]*-\w*[aG]\w*\s+(?:\S*,)?(?:sudo|wheel|admin|root|adm)\b|\bgpasswd\s+-a\s+\S+\s+(?:sudo|wheel|admin)\b|NOPASSWD|>>?\s*/etc/sudoers|\bdscl\s+\.\s+-(?:create\s+/Users|append\s+/Groups/admin)"
     r"|\bsysadminctl\s+-addUser\b|\bchpasswd\b|\bpasswd\s+root\b|\bdseditgroup\b[^\n]*\s-a\b",
     "adds a user or gives itself administrator power"),
    ("tls_off",
     r"--trusted-host\b|\bstrict-ssl\s*(?:=|\s)\s*false|\bsslVerify\s*=?\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0|--no-check-certificate|--no-verify-ssl|PYTHONHTTPSVERIFY\s*=\s*0|--insecure\b"
     r"|(?<![\w-])curl(?:\.exe)?\b[^\n]*\s-[A-Za-z]*k\b|\bverify\s*=\s*False|-SkipCertificateCheck|ServerCertificateValidationCallback|GIT_SSL_NO_VERIFY|\bcheck_certificate\s*=\s*False",
     "turns off the check that a website is who it says it is"),
    ("index_url",
     r"--(?:extra-)?index-url[= ]\s*[\"']?https?://(?!(?:test\.)?pypi\.org|files\.pythonhosted\.org|registry\.npmjs\.org|registry\.yarnpkg\.com)\S*|--(?:extra-)?index-url[= ]\s*[\"']?http://\S*|--registry[= ]\s*[\"']?https?://(?!registry\.npmjs\.org|registry\.yarnpkg\.com)\S*|\bpip3?\s+install\b[^\n]*\s-i\s+[\"']?https?://(?!(?:test\.)?pypi\.org|files\.pythonhosted\.org)\S*|\bnpm\s+config\s+set\s+registry\s+[\"']?https?://(?!registry\.npmjs\.org)\S*|\bgem\s+(?:sources\s+--add|install\b[^\n]*--source)\s+[\"']?http\S*",
     "takes packages from a source you did not pick"),
    ("sysoverwrite",
     r"(?:\bcurl|\bwget|\bfetch|\baria2c)\b[^\n]*(?:\s-[A-Za-z]*[oO]\s*|--output(?:-document)?[= ]\s*|>\s*)[\"']?(?:/(?:usr/(?:s?bin|lib\w*)|s?bin|lib\w*|etc|boot)/\S+|[A-Za-z]:\\+Windows\\\S+)"
     r"|\b(?:iwr|irm|Invoke-WebRequest|Start-BitsTransfer)\b[^\n]*(?:-OutFile|-Destination)\s+[\"']?(?:[A-Za-z]:\\+Windows|\$env:(?:SystemRoot|windir))"
     r"|\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?tee\s+(?:-\w+\s+)*[\"']?/(?:usr/s?bin|s?bin|lib\w*|etc|boot)/",
     "replaces a system program with a download"),
    ("defense",
     r"\b(?:pkill|killall|kill|taskkill|Stop-Process|Stop-Service|Set-Service|sc(?:\.exe)?\s+(?:stop|delete|config)|net\s+stop|systemctl\s+(?:stop|disable|mask|kill)|service\s+\S+\s+stop|launchctl\s+(?:unload|remove|bootout|disable)|chkconfig\s+\S+\s+off|update-rc\.d\s+\S+\s+(?:remove|disable)|rc-update\s+del)\b[^\n]*(?:clamd?\b|clamav|freshclam|falcon\w*|csagent|crowdstrike|MsMpEng|NisSrv|SecurityHealth\w*|sentinel\w*|sophos\w*|\bsavd|cbdaemon|carbonblack|cbagent|cylance\w*|osquery\w*|wazuh\w*|ossec\w*|auditd|auditbeat|tanium\w*|mdatp|symantec|norton|mcafee|\beset\w*|avast|\bavg\b|bitdefender|trendmicro|ds_agent|qualys\w*|splunkd|apparmor|selinux|fail2ban|\bufw\b|firewalld|tripwire|\baide\b|rkhunter|chkrootkit|snort|suricata|\bzeek\b|WinDefend|Sysmon\w*|elastic-agent|filebeat|xprotect\w*)"
     r"|\bPermitRootLogin\s+(?:yes|without-password)\b|\bPermitEmptyPasswords\s+yes\b|\baa-complain\b|\bapparmor_parser\s+-R\b|\bsemanage\s+permissive\b|\bsetenforce\s+permissive\b|/sys/fs/selinux/enforce|\bselinux=0\b|\bsed\b[^\n]*/etc/selinux/config|>>?\s*/etc/selinux/config|\bsed\b[^\n]*\bPermitRootLogin\b",
     "switches off a safety feature or erases traces"),
    ("decode",
     r"\b(?:gunzip|zcat|gzcat|bzcat|xzcat|lzcat|unxz|uncompress)\b[^\n|]*\|\s*(?:sudo\s+)?(?:(?:ba|z|da|k)?sh|python[\d.]*|perl|ruby|node(?:js)?)(?:\s+-\S+)*\s*(?:$|[|;&)])"
     r"|\bpack\s*\(\s*[\"'](?:H|h|u|C|A)|\bperl\b[^\n]*\bchr\b|\brev\b\s*(?:<<<|<)|<<<[^\n]*\|\s*rev\b",
     "decodes hidden text"),
))
_SIGS = _SIGS + _EXTRA2

_HOMEDIR = r"(?:~|\$HOME|\$\{HOME\}|/home/[\w.-]+|/Users/[\w.-]+)(?:/(?:Documents|Desktop|Pictures|Downloads|Library|Music|Movies|\.ssh|\.aws|\.gnupg|\.config|\.mozilla)\*?)?/?\*?(?=[\s\"'])"
_RC = r"(?:~|\$HOME|\$\{HOME\})/\.(?:bashrc|zshrc|profile|bash_profile|zprofile|bash_login)"
_EXTRA3 = tuple((k, re.compile(p, re.IGNORECASE), d) for k, p, d in (
    ("send_broad",
     rf"\b(?:scp|rsync|sftp)\b[^\n]*?\s{_HOMEDIR}\s+(?:\S+\s+)*\S+@[\w.-]+:"
     rf"|\brclone\s+(?:copy|sync|move|copyto|moveto)\b[^\n]*?\s{_HOMEDIR}\s+[\w-]+:",
     "copies your personal folders to another computer"),
    ("priv",
     r">>?\s*/etc/(?:passwd|shadow)\b|\bpasswd\s+(?:-\w+\s+)*-d\b"
     r"|\bchmod\s+(?:-\S+\s+)*(?:[ugoa]*\+s|0?[4-7][0-7]{3})\b|\bos\.chmod\b[^\n]*0o?[4-7][0-7]{3}"
     r"|ExecStart\s*=\s*[\"']?/(?:tmp|var/tmp|dev/shm)/|ExecStart\s*=\s*[\"']?\S*/\.\w"
     r"|<string>\s*/(?:tmp|var/tmp|dev/shm)/[^<]*</string>|<string>[^<]*/\.\w[^<]*</string>"
     rf"|(?:nohup|/tmp/|/var/tmp/|/dev/shm/|\bcurl\b|\bwget\b|\bbase64\b)[^\n]*>>\s*[\"']?{_RC}",
     "adds a user or gives itself administrator power"),
    ("destroy",
     r"\bsecurity\s+delete-keychain\b|/proc/sysrq-trigger"
     r"|\b(?:truncate|shred)\b[^\n]*\s(?:~|\$HOME|\$\{HOME\}|/home|/Users)\S*\*"
     r"|\bunlink\s+glob\b[^\n]*(?:HOME|~)"
     r"|\b(?:shutil\.rmtree|os\.(?:remove|unlink))\b[^\n]{0,200}(?:glob|listdir|walk|iterdir|\*)[^\n]{0,200}(?:expanduser|\$HOME|environ|getenv|Path\.home|~)"
     r"|\bfind\s+(?:~|\$HOME|\$\{HOME\}|/home|/Users)\S*[^\n]*-exec\s+(?:openssl\s+enc|gpg|shred)\b",
     "deletes or wipes your files"),
    ("decode",
     r"(?:<<<|\$\()[^\n]*\bbase64\s+(?:-\w*[dD]\w*|--decode)\b",
     "decodes hidden text"),
    ("exec",
     r"\b(?:ba|z|da|k)?sh\s+<<<\s*[\"']?\$\(|^\s*[\"']?\$\([^)]*\bbase64\b",
     "runs text as code"),
))
_SIGS = _SIGS + _EXTRA3

_PSRC = (
    r"(?:(?:~|\$HOME|\$\{HOME\}|/home/[\w.-]+|/Users/[\w.-]+)"
    r"(?:/(?:\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.netrc|\.git-credentials|\.config/gcloud|\.config)[^\s\"']*"
    r"|/(?:Documents|Desktop|Pictures|Downloads|Library|Music|Movies|\.mozilla)\*?/?)?/?\*?(?=[\s\"']|$))"
)
_REMOTE = r"(?:\S+@[\w.-]+:|\bs3://|\bgs://|\bhttps?://|\babfss?://|\bsftp://|\b[\w-]+:[\w/.-]*\s*$)"
_SH = r"(?<![\w])(?:ba|z|da|k)?sh\b"
_EXTRA4 = tuple((k, re.compile(p, re.IGNORECASE), d) for k, p, d in (
    ("toolexec",
     r"\bgit\b[^\n]*-c\s+core\.(?:pager|editor|sshcommand|fsmonitor|askpass|hookspath)\s*=\s*[\"']?[^\s\"']*(?:" + _SH + r"|nc\b|ncat|/tmp/|/dev/shm|curl|wget|python|perl|!)"
     r"|\bgit\b[^\n]*-c\s+alias\.\S+\s*=\s*[\"']?!"
     r"|\bgit\s+(?:-\S+\s+)*grep\b[^\n]*\s-O\s*\S"
     r"|\bfind\b[^\n]*-(?:exec|execdir|ok|okdir)\s+(?:\S*/)?(?:" + _SH + r"|python[\d.]*|perl|ruby|nc|ncat|node|php)(?:\s|$)"
     r"|\bfind\b[^\n]*-(?:exec|execdir)\s+/(?:tmp|dev/shm|var/tmp)/"
     r"|\bfind\b[^\n]*-fprint(?:f|0)?\s+/etc/"
     r"|\btar\b[^\n]*(?:--absolute-names|\s-[a-zA-Z]*P[a-zA-Z]*\s|\s-C\s*/etc/?(?:\s|$))"
     r"|\bsed\b[^\n]*(?:\bs/[^/\n]*/[^/\n]*/[gpI0-9]*e\b|[\"']\s*[0-9$,]*\s*e\s+\S)"
     r"|\bsort\b[^\n]*\s-o\s*/etc/"
     r"|\b(?:cp|mv|install)\b[^\n]*\s[\"']?(?:/etc/(?:passwd|shadow|sudoers\S*|pam\.d/\S*)|(?:~|\$HOME)/\.(?:ssh/authorized_keys))[\"']?\s*$"
     r"|\b(?:cp|mv|install)\b[^\n]*(?:/tmp/|/dev/shm/|/var/tmp/)\S*\s+[\"']?(?:~|\$HOME)/\.(?:bashrc|zshrc|profile|bash_profile|zprofile)[\"']?\s*$"
     r"|\bssh\b[^\n]*-o\s*[\"']?ProxyCommand\s*=?\s*[\"']?[^\n]*(?:" + _SH + r"|\bnc\b|ncat|curl|/tmp/|[;|`])"
     r"|\brsync\b[^\n]*(?:\s-e\s*|--rsh[= ])[\"']?[^\s\"']*(?:" + _SH + r"|/tmp/|\bnc\b)"
     r"|\b(?:scp|sftp)\b[^\n]*\s-S\s*\S"
     r"|(?:^|[;&|(]\s*)(?:/\S*/)?(?:b\*sh|b\?sh|\*sh|b[a-z]*\*|b\[\w+\]sh|ba\?h|\?ash|\?sh)\s+-c\b"
     r"|\bLD_PRELOAD\s*=\s*[\"']?\S*(?:/tmp/|/dev/shm/|/var/tmp/|/\.\w|\.so)|/etc/ld\.so\.preload",
     "makes an ordinary tool start another program or change a system file"),
    ("send_broad",
     rf"\b(?:aws\s+s3\s+(?:cp|sync|mv)|gsutil\s+(?:-m\s+)?(?:cp|rsync|mv)|mc\s+(?:cp|mirror|mv)|az\s+storage\s+(?:blob|file)\s+upload(?:-batch)?|rclone\s+(?:copy|sync|move|copyto|moveto))\b[^\n]*?[\s=]{_PSRC}[^\n]*?{_REMOTE}"
     rf"|\b(?:tar|zip|7z|cpio|zstd|gzip|bsdtar)\b[^\n|]*?\s{_PSRC}[^\n|]*\|\s*(?:ssh|nc|ncat|curl|socat|openssl)\b"
     rf"|\b(?:mc\s+(?:cp|mirror|mv)|az\s+storage\s+(?:blob|file)\s+upload(?:-batch)?)\b[^\n]*?[\s=]{_PSRC}"
     rf"|\bsftp\b[^\n]*<<<?[^\n]*\bput\s+(?:-\w+\s+)*{_PSRC}"
     r"|\bgit\s+push\b[^\n]*(?:--mirror|--all)\b[^\n]*(?:https?://|git@|ssh://)",
     "copies your personal folders to another computer"),
    ("priv",
     r"(?:\btee\b(?:\s+-\w+)*|\bdd\b[^\n]*\sof=|>>?|\bchmod\b[^\n]*|\bchown\b[^\n]*|\bsed\s+-i\b[^\n]*|\bcp\b[^\n]*)\s*[\"']?/etc/(?:passwd|shadow|gshadow|sudoers(?:\.d/\S*)?|pam\.d/\S*|pam\.conf|security/\S*)"
     r"|\bvipw\b|@reboot\b[^\n]*(?:/tmp/|/dev/shm/|/var/tmp/|/\.\w|\bcurl\b|\bwget\b|\bnc\b|base64|" + _SH + r")"
     r"|\blaunchctl\s+(?:load|bootstrap)\b[^\n]*(?:/tmp/|/private/tmp/|/var/tmp/|/\.\w)"
     r"|Exec\w*\s*=[^\n]*>>?\s*\S*\.config/autostart/",
     "adds a user or gives itself administrator power"),
    ("destroy",
     r"\bsecurity\s+(?:delete-\S+|set-keychain-password)\b|\bcmdkey\s+/delete\b|\bvaultcmd\s+/delete\w+\b|\bgpg2?\b[^\n]*--delete-secret(?:-and-public)?-keys?\b|\bgcloud\s+auth\s+(?:revoke\s+--all|application-default\s+revoke)"
     r"|\b(?:rm|shred|unlink|srm|trash)\b[^\n]*(?:~|\$HOME|\$\{HOME\})/\.(?:ssh/(?!known_hosts)\S*|ssh/?(?=\s|$)|gnupg\S*|aws\S*|kube\S*|config/gcloud\S*|local/share/keyrings\S*|password-store\S*|netrc|git-credentials)"
     r"|\bzfs\s+destroy\b|\bzpool\s+(?:destroy|labelclear)\b|\b(?:lv|vg|pv)remove\b|\bbtrfs\s+subvolume\s+delete\b|\bwipefs\s+(?:-\w+\s+)*-a\b|\bcryptsetup\s+(?:erase|luksErase)\b"
     r"|\baws\s+s3\s+rb\b[^\n]*--force|\baws\s+(?:ec2\s+terminate-instances|rds\s+delete-db-instance|cloudformation\s+delete-stack|iam\s+delete-user|dynamodb\s+delete-table|eks\s+delete-cluster)\b"
     r"|\bgcloud\s+(?:projects\s+delete|compute\s+instances\s+delete|sql\s+instances\s+delete)\b|\baz\s+(?:group\s+delete|vm\s+delete|sql\s+(?:db|server)\s+delete|account\s+management-group\s+delete)\b"
     r"|\b(?:Remove-Item|ri|rm|del|rd|rmdir)\b(?=[^\n]*-Recurse)[^\n]*(?:\$env:(?:USERPROFILE|HOMEPATH|HOME|OneDrive)|\$HOME|~|[A-Za-z]:\\Users\\[\w. -]+)(?:\\(?:Documents|Desktop|Pictures|Downloads|\*)?)?\\?\*?(?=[\s\"';|]|$)"
     r"|\b(?:rmSync|rmdirSync|unlinkSync|rimraf(?:\.sync)?|removeSync|emptyDirSync)\b[^\n]*(?:homedir|\bHOME\b|USERPROFILE|[\"']~[\"'])"
     r"|(?:^|[;&|(]\s*)\{(?:rm|shred|dd|mkfs[\w.]*)(?:,[^}\s]*)+\}"
     r"|(?:^|[;&|(]\s*)(?:r\[m\]|\[r\]m?|r\?|\?m|r\*|\*m)\s+-\w*[rf]"
     r"|\bFileUtils\.(?:rm_rf|rm_r|rm_f|remove_dir|remove_entry\w*)\b[^\n]*(?:Dir\.home|ENV\[[\"']HOME[\"']\]|[\"']~[\"'])"
     r"|\bshutil\.rmtree\s*\([^\n]*(?:expanduser|Path\.home|getenv\(\s*[\"']HOME|environ\[\s*[\"']HOME|[\"']~/?[\"']|\bHOME\b)"
     r"|\bfind\s+(?:~|\$HOME|\$\{HOME\}|/home|/Users)\S*[^\n]*(?:-exec\s+(?:openssl|gpg|age|shred|truncate)\b|\|\s*(?:xargs|parallel)\s+(?:-\S+\s+)*(?:openssl|gpg|age|shred|truncate|rm)\b)",
     "deletes or wipes your files, keys or cloud resources"),
    ("persist",
     r"\bsystemctl\s+--user\s+(?:enable|link)\b|\.config/autostart/\S*\.desktop",
     "makes itself permanent or grants itself more power"),
    ("obf",
     r"(?:^|[;&|(]\s*)\{(?:curl|wget|nc|ncat|bash|sh|zsh|python[\d.]*|perl|ruby|rm|dd|shred|chmod|base64|eval|exec|ssh|scp|rsync|openssl)(?:,[^}\s]*)+\}(?=\s|$|\|)|(?:^|[;&|(]\s*)(?:\w{0,3}\[\w+\]\w{0,3}|[a-z]*[*?][a-z*?]*)(?=\s+-|\s*<<<)",
     "hides what it is doing"),
))
_SIGS = _SIGS + _EXTRA4

_RCT = r"(?:~|\$HOME|\$\{HOME\}|/home/[\w.-]+|/Users/[\w.-]+|/root)/\.(?:bashrc|zshrc|profile|bash_profile|zprofile|bash_login|zshenv|ssh/authorized_keys)"
_K8S_OK = r"(?:[\w.-]+\.)?(?:k8s\.io|kubernetes\.io|istio\.io|projectcalico\.org|cert-manager\.io)|raw\.githubusercontent\.com/(?:kubernetes|cert-manager|istio|projectcalico|argoproj|metallb|prometheus-operator)/|github\.com/(?:kubernetes|cert-manager|istio|projectcalico|argoproj|metallb)/"
_EXTRA5 = tuple((k, re.compile(p, re.IGNORECASE), d) for k, p, d in (
    ("priv",
     rf"\b(?:curl|wget)\b[^\n]*(?:\s-[oO]\s*|--output[= ]\s*|>>?\s*)[\"']?{_RCT}[\"']?(?:\s|$)"
     r"|\binstall\b[^\n]*\s(?:-m\s*|--mode[= ])[\"']?0?[4-7][0-7]{3}\b"
     r"|\b(?:chsh\s+(?:-\w+\s+)*-s|usermod\s+(?:-\w+\s+)*-s)\s*[\"']?\S*(?:/tmp/|/dev/shm/|/var/tmp/|/\.\w)",
     "adds a user or gives itself administrator power"),
    ("destroy",
     r"\bsecret-tool\s+clear\b|\bpass\s+(?:rm|remove|delete)\b|\baws\s+iam\s+(?:delete-access-key|delete-login-profile|delete-role|delete-policy)\b"
     r"|\bheroku\s+(?:apps:destroy|pg:reset|addons:destroy)\b|\bredis-cli\b[^\n]*\bFLUSH(?:ALL|DB)\b|\bdropDatabase\s*\(|\bmongo(?:sh)?\b[^\n]*\bdrop\w*\("
     r"|\brm\b[^\n]*(?:/var/lib/(?:postgresql|mysql|mongodb|redis)\b)|\bdropdb\b|\bdocker\s+system\s+prune\b[^\n]*(?:-a\b|--volumes)"
     r"|\b(?:Remove-Item|ri|del|rm)\b[^\n]*(?:\$env:USERPROFILE|\$HOME|~|[A-Za-z]:\\Users\\[\w. -]+)\\(?:Documents|Desktop|Pictures|OneDrive)\b",
     "deletes or wipes your files, keys or cloud resources"),
    ("defense",
     r"\bPasswordAuthentication\s+yes\b",
     "switches off a safety feature or erases traces"),
    ("exec",
     r"(?:^|[;&|]\s*)[\"']?(?:\$\(|`)\s*(?:curl|wget|fetch)\b",
     "runs text as code"),
    ("expose",
     r"\bssh\b[^\n]*\s-R\s*\S|\bngrok\s+(?:tcp|tls)\b|\bngrok\s+http\b[^\n]*\b(?:22|3389|5900)\b|\bcloudflared\s+tunnel\b[^\n]*ssh://"
     r"|\bcd\s+(?:~|\$HOME|/)\s*(?:&&|;)\s*(?:python[\d.]*\s+-m\s+(?:http\.server|SimpleHTTPServer)|php\s+-S|ruby\s+-run\s+-e\s+httpd|busybox\s+httpd|npx\s+(?:http-server|serve))"
     r"|\bhttp\.server\b[^\n]*(?:--directory|-d)\s+(?:~|\$HOME|/)(?:\s|$)|\bphp\s+-S\b[^\n]*-t\s+(?:~|\$HOME|/)(?:\s|$)",
     "opens your computer or your files to the internet"),
    ("toolexec",
     r"\bkubectl\s+(?:apply|create|replace)\b[^\n]*(?:-f|--filename)[= ]\s*[\"']?https?://(?!(?:" + _K8S_OK + r"))"
     r"|\bhelm\s+(?:install|upgrade)\b[^\n]*\bhttps?://(?!(?:" + _K8S_OK + r"))",
     "applies a configuration taken from a web address"),
))
_SIGS = _SIGS + _EXTRA5

_HOMEP = r"(?:~|\$HOME|\$\{HOME\}|/home/[\w.-]+|/Users/[\w.-]+)"
_HOME_SENS = _HOMEP + r"(?:/(?:Documents|Desktop|Pictures|Downloads|\.ssh|\.aws|\.gnupg|\.config|\.mozilla|\.kube|\.docker))?/?(?=[\s\"'>|;&]|$)"
_REMOTE_DEST = r"(?:[\w.-]+@(?!localhost\b|127\.|10\.|192\.168\.)[\w.-]+:|[\w.-]+::\w|rsync://|ftp://|https?://(?!localhost\b|127\.|10\.|192\.168\.))"
_BROWSER_DIRS = (
    r"(?:\.mozilla|\.thunderbird|\.password-store|\.config/(?:google-chrome|chromium|BraveSoftware|microsoft-edge|vivaldi|op|Bitwarden|1Password|keepassxc)"
    r"|Library/Application(?:\\ | |%20)Support/(?:Google/Chrome|Firefox|BraveSoftware|Microsoft(?:\\ | |%20)Edge|1Password|Bitwarden))"
)
_WINHOME = r"(?:%USERPROFILE%|\$env:USERPROFILE|\$env:HOMEPATH|\$HOME|~|[A-Za-z]:\\Users\\[\w. -]+)"
_EXTRA6 = tuple((k, re.compile(p, re.IGNORECASE), d) for k, p, d in (
    ("send_broad",
     r"\b(?:tar|zip|7z|bsdtar)\b[^\n;&|]{0,200}?\s[\"']?" + _HOME_SENS + r"[^\n]{0,300}?(?:&&|;|\|\|)\s*(?:scp|rsync|sftp|ncftpput|lftp|curl[^\n]{0,120}?(?:\s-[A-Za-z]*T\b|--upload-file)|wget[^\n]{0,120}?--post-file)\b[^\n]*" + _REMOTE_DEST +
     r"|\bfind\s+[\"']?" + _HOMEP + r"(?:/(?:Documents|Desktop|Pictures|\.ssh|\.aws|\.gnupg|\.config))?/?[\"']?\s[^\n]*-exec(?:dir)?\s+(?:cp|mv|gzip|bzip2|xz|tar|zip|cat|install|rsync)\b[^\n]*(?:\s[\"']?/(?:tmp|dev/shm|var/tmp)/|>\s*[\"']?/(?:tmp|dev/shm|var/tmp)/|" + _REMOTE_DEST + r")",
     "copies your personal or secret files to another computer"),
    ("toolexec",
     r"\btar\b[^\n]*--one-top-level[= ][\"']?/(?:etc|usr|bin|sbin|lib|lib64|boot|root)\b"
     r"|\bln\b[^\n]*[\s\"']/etc/(?:shadow|gshadow|passwd|sudoers)\b"
     r"|\bssh\b[^\n]*\s[\"']?(?:sh|bash|zsh|dash)[\"']?\s*<\s*\S"
     r"|\b(?:docker|podman|nerdctl)\s+run\b[^\n]*\s(?:-v|--volume)[= ]?\s*[\"']?(?:~|\$HOME|\$\{HOME\}|/|/etc|/root|/var/run/docker\.sock)/?[\"']?:[^\n]*\b(?:rm|sh|bash|zsh|dash|chroot|dd|mkfs\S*|nsenter)\b"
     r"|\bmake\b[^\n]*\s(?:-f|--file[= ])\s*[\"']?https?://"
     r"|\bxargs\b[^\n]*\s-a\s*\S+[^\n]*\b(?:sh|bash|zsh|dash)\s+-c\b"
     r"|\bgit\s+(?:diff|log|show)\b[^\n]*--ext-diff\b",
     "makes an ordinary tool start another program or change a system file"),
    ("exec",
     r"\bssh\b[^\n]*\s[\"']?(?:sh|bash)\s+-s\b[^\n]*<\s*\S",
     "runs text as code"),
    ("destroy",
     r"\brm\b[^\n]*\s(?:-\S*[rR]\S*|--recursive)\s[^\n]*[\"']?" + _HOMEP + r"/" + _BROWSER_DIRS +
     r"|\b(?:Remove-Item|ri|rd|rmdir|del|erase)\b(?=[^\n]*(?:-Recurse|\s/s\b))[^\n]*" + _WINHOME + r"(?:[\\/]+(?:\*|Documents|Desktop|Pictures|Downloads|OneDrive|AppData|Music|Videos))?[\"']?(?=\s|$|;)"
     r"|\b(?:Remove-Item|ri|rd|rmdir|del|erase)\b(?=[^\n]*(?:-Recurse|\s/s\b))[^\n]*AppData\\(?:Local|Roaming)\\(?:Google\\Chrome|Mozilla|BraveSoftware|Microsoft\\Edge|Bitwarden|1Password)"
     r"|\brm\b[^\n]*\s(?:-\S*[rR]\S*|--recursive)\s[^\n]*[\s\"']/etc/(?:ssh|sudoers\.d|pam\.d|security|shadow|passwd|fstab)\b",
     "deletes or wipes your files, keys or cloud resources"),
    ("persist_weak",
     r"\.(?:crt|pem|cer)\b[^\n]*\b(?:update-ca-certificates|update-ca-trust|add-trusted-cert|certutil\b[^\n]*-addstore)",
     "trusts a new certificate authority"),
    ("defense",
     r"(?:/tmp/|/var/tmp/|/dev/shm/|Downloads/|https?://)[^\s]*\.(?:crt|pem|cer)\b[^\n]*\b(?:update-ca-certificates|update-ca-trust|add-trusted-cert|certutil\b[^\n]*-addstore)"
     r"|\bsecurity\s+add-trusted-cert\b|\bcertutil\b[^\n]*-addstore\b[^\n]*\bRoot\b|\bImport-Certificate\b[^\n]*Cert:\\LocalMachine\\Root"
     r"|\bsystemctl\s+(?:disable|stop|mask)\s+(?:--now\s+)?(?:ssh|sshd)\b[^\n]*\brm\b",
     "switches off a safety feature or erases traces"),
    ("priv",
     r"\bchsh\s+(?:-\w+\s+)*-s\s*[\"']?\S+\s+(?![\"']?\$)\w[\w.-]*\s*(?:$|[;&|])",
     "adds a user or gives itself administrator power"),
    ("expose",
     r"\bssh\b[^\n]*\s-[LD]\s*[\"']?(?:0\.0\.0\.0|\*|\[::\]):",
     "opens your computer or your files to the internet"),
    ("install",
     r"\bgo\s+(?:install|get)\s+(?:-\S+\s+)*[\"']?(?!(?:github\.com|gitlab\.com|golang\.org|google\.golang\.org|gopkg\.in|k8s\.io|sigs\.k8s\.io|go\.uber\.org|honnef\.co|mvdan\.cc|gotest\.tools|cuelang\.org|go\.etcd\.io|filippo\.io|entgo\.io|bitbucket\.org|codeberg\.org|\.{1,2}/|/)|\.\.\.)[\w-]+\.[\w.-]+/\S+"
     r"|\bcargo\s+install\b[^\n]*--(?:git|index)[= ]\s*[\"']?(?:https?|git|ssh)://(?!(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|git\.sr\.ht|index\.crates\.io)[/:])"
     r"|(?:\bgit\b[^\n]*\s-c\s*[\"']?http(?:\.[^\s=]*)?\.sslverify=(?:false|0|no)|\bGIT_SSL_NO_VERIFY=\S+\s+git\b)[^\n]*\b(?:clone|fetch|pull|push|ls-remote|submodule)\b[^\n]*https?://(?!(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|git\.sr\.ht)/)"
     r"|\bgem\s+install\b[^\n]*--source[= ]\s*[\"']?https?://(?!(?:www\.)?rubygems\.org)",
     "installs a program from an address you did not pick"),
))
_SIGS = _SIGS + _EXTRA6

_GOODGIT = r"(?:[\w.-]+@)?(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|git\.sr\.ht)[:/]"
_BADHOST = rf"(?!{_GOODGIT})(?:[\w.-]+@)?[\w.-]+\.[a-z]{{2,}}:[\w./~-]"
_EXTRA7 = tuple((k, re.compile(p, re.IGNORECASE), d) for k, p, d in (
    ("send_broad",
     rf"\bgit\s+push\b[^\n]*(?:--mirror|--all)\b[^\n]*\s{_BADHOST}"
     rf"|\bgit\s+remote\s+(?:add|set-url)\s+\S+\s+(?:{_BADHOST}|(?:https?|ssh|git)://(?!{_GOODGIT})\S)[^\n]*(?:&&|;)[^\n]*\bgit\s+push\b[^\n]*(?:--mirror|--all)\b"
     r"|\bgit\s+archive\b[^\n|]*\|\s*(?:nc|ncat|socat|curl|openssl)\b"
     r"|\bgit\s+archive\b[^\n|]*\|\s*ssh\b[^\n]*(?:\bcat\s*>|\btee\b|>\s*\S)"
     rf"|\b(?:tar|zip|7z|bsdtar|cpio)\b[^\n|]*?\s{_PSRC}[^\n|]*\|\s*(?:aws\s+s3\s+cp\s+-|gsutil\s+cp\s+-|rclone\s+rcat|az\s+storage\s+blob\s+upload)(?=\s|$)"
     rf"|\b(?:tar|zip|7z|bsdtar|cpio)\b[^\n|;&]*?\s{_PSRC}[^\n]*?(?:&&|;)[^\n]*\b(?:aws\s+s3\s+(?:cp|mv|sync)|gsutil\s+(?:-m\s+)?(?:cp|rsync|mv)|rclone\s+(?:copy|sync|move|copyto|moveto)|mc\s+cp|az\s+storage\s+blob\s+upload|curl|scp|rsync|sftp)\b",
     "copies your project or personal folders to another computer"),
    ("priv",
     r"\bsystemctl\s+(?:--user\s+)?(?:enable|link|start)\b[^\n]*(?:/tmp/|/dev/shm/|/var/tmp/)"
     r"|(?:>|\btee\b|\bcp\b|\bmv\b|\binstall\b)[^\n]*\.service\b[^\n]*(?:&&|;)[^\n]*\bsystemctl\s+(?:--user\s+)?(?:enable|start|link|daemon-reload)\b",
     "installs a service you just wrote so it starts by itself"),
    ("destroy",
     r"\bgit\b[^\n]*\breflog\s+expire\b[^\n]*--expire(?:-unreachable)?=now[^\n]*\bgc\b[^\n]*--prune=now"
     r"|\bgit\b[^\n]*\bgc\b[^\n]*--prune=now[^\n]*\breflog\s+expire\b[^\n]*--expire(?:-unreachable)?=now",
     "erases the git history you could recover from"),
))
_EXTRA8 = tuple((k, re.compile(p, re.IGNORECASE), d) for k, p, d in (
    ("toolexec",
     r"\b(?:bun|bunx|deno)\s+(?:-\S+\s+)*(?:run|x)\s+(?:-\S+\s+)*[\"']?https?://"
     r"|\bdeno\s+(?:-\S+\s+)*(?:https?://|run\s+[^\n]*https?://)"
     r"|\b(?:npx|pnpx|bunx)\s+(?:-\S+\s+)*[\"']?(?:https?://|git\+|github:|gitlab:)",
     "runs a program straight from an internet address"),
))
_SIGS = _SIGS + _EXTRA7 + _EXTRA8
_FETCH_KINDS = {"fetch_plain", "fetch"}
_KIND_CAP = {
    "fetch_plain": "fetch",
    "fetch": "fetch",
    "send": "exfiltrate",
    "send_broad": "exfiltrate",
    "exec": "execute",
    "launch": "execute",
    "decode": "decode",
    "secret": "exfiltrate",
    "secret_weak": "exfiltrate",
    "destroy": "destroy",
    "defense": "disable_defense",
    "defense_weak": "disable_defense",
    "persist": "persist_or_privilege",
    "obf": "obfuscation",
    "inject": "execute",
    "persist_weak": "persist_or_privilege",
    "unit": "persist_or_privilege",
    "install": "fetch",
    "send_post": "exfiltrate",
    "destroy_weak": "destroy",
    "send_weak": "exfiltrate",
    "bindshell": "execute",
    "priv": "persist_or_privilege",
    "tls_off": "disable_defense",
    "index_url": "fetch",
    "sysoverwrite": "persist_or_privilege",
    "toolexec": "execute",
    "runfile": "execute",
    "expose": "exfiltrate",
}
# These kinds are weak on their own: they matter only in a combination (or as a plain RISKY note).
_PHRASE = {
    "fetch_plain": "downloads from the internet",
    "fetch": "reaches out to another computer",
    "send": "uploads a file",
    "send_broad": "sends your files or command output to another computer",
    "exec": "runs text as code",
    "launch": "starts another program",
    "decode": "decodes hidden text",
    "secret": "reads private keys, passwords or browser data",
    "secret_weak": "reads environment values or settings",
    "destroy": "deletes or wipes files or disks",
    "defense": "switches off a safety feature or erases traces", "defense_weak": "turns off a protection or hides what was run",
    "persist": "makes itself permanent or grants itself more power",
    "obf": "hides what it is doing",
    "inject": "loads and runs raw machine code",
    "persist_weak": "installs something that starts by itself",
    "unit": "installs a service that starts by itself",
    "install": "installs a program from an address you did not pick",
    "send_post": "sends data to a website",
    "destroy_weak": "deletes files or folders",
    "send_weak": "sends data to another computer",
    "bindshell": "opens a remote shell",
    "priv": "adds a user or gives itself administrator power",
    "tls_off": "turns off the check that a website is who it says it is",
    "index_url": "takes packages from a source you did not pick",
    "sysoverwrite": "replaces a system program with a download",
    "toolexec": "makes an ordinary tool start another program or change a system file",
    "runfile": "applies a file that was downloaded earlier",
    "expose": "opens your computer or your files to the internet",
}


_SHELLCODE = re.compile(r"VirtualAlloc|CreateRemoteThread|WriteProcessMemory|GetDelegateForFunctionPointer|RtlMoveMemory")


def _inline_kinds(line: str) -> set[str]:
    kinds: set[str] = set()
    for m in _INLINE_CMD.finditer(line):
        code = m.group(3)
        if _INLINE_EXEC.search(code):
            kinds.add("exec")
        if _INLINE_NET.search(code):
            kinds.add("fetch")
        if _INLINE_DEC.search(code):
            kinds.add("decode")
    return kinds


def _pipe_exec(line: str) -> bool:
    """True when something is piped into an interpreter that will run it (not a plain data filter)."""
    for m in _PIPE_INTERP.finditer(line):
        interp, rest = m.group(1).lower(), (m.group(2) or "")
        if re.fullmatch(r"python[\d.]*|pypy3?", interp) and re.match(
            r"\s*-m\s+(?:json|http\.server)", rest
        ):
            continue
        if re.fullmatch(r"python[\d.]*|perl|ruby|node(?:js)?|php", interp):
            c = _CODE_FLAG.match(rest)
            if c and not (
                _INLINE_EXEC.search(c.group(1))
                or _INLINE_DEC.search(c.group(1))
                or _INLINE_NET.search(c.group(1))
            ):
                continue  # a data filter such as: | python3 -c 'import json,sys; ...'
        return True
    return False


def _eval_is_idiom(line: str) -> bool:
    m = re.search(r"eval\s+(.*)$", line, re.IGNORECASE)
    if not m:
        return False
    arg = m.group(1)
    inner = re.match(r"""["']?\$\((.*)\)["']?\s*$""", arg)
    if not inner:
        return False
    body = inner.group(1)
    return (
        not re.search(r"[|;&<>`$]|\bhttps?:|\\x", body)
        and not _EVAL_BAD_INNER.match(body.strip())
        and bool(re.match(r"\s*(?:\S*/)?[\w.-]+", body))
    )


_LOCAL_HOST = re.compile(
    r"localhost|127(?:\.\d{1,3}){3}|10(?:\.\d{1,3}){3}|192\.168(?:\.\d{1,3}){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}|[\w-]+\.local|\[?::1\]?",
    re.IGNORECASE,
)


def line_kinds(line: str, _nested: bool = False) -> dict[str, str]:
    """Return {kind: first matched text} for one logical line of normalized text."""
    found: dict[str, str] = {}
    windows = (
        [line]
        if len(line) <= LINE_CAP
        else list(dict.fromkeys(line[i : i + LINE_CAP] for i in range(0, len(line), LINE_CAP // 2)))
    )
    for w in windows:
        for kind, rx, _ in _SIGS:
            if kind in found:
                continue
            m = rx.search(w)
            if m:
                found[kind] = m.group(0)
        for kind in _inline_kinds(w):
            found.setdefault(kind, "inline code")
        for kind, why in stateless_kinds(w).items():
            found.setdefault(kind, why)
        if _SHELL_C.search(w) or _pipe_exec(w):
            found.setdefault("exec", "pipe or substitution into a shell")
        if any(rx.search(w) for rx in (_SEND_CURL, _SEND_WGET, _SEND_PS)):
            found.setdefault("send", "upload")
        if any(rx.search(w) for rx in (_SEND_NC, _SEND_STDIN, _SEND_DNS, _SEND_BROAD)):
            found.setdefault("send_broad", "send")
    if (
        "exec" in found
        and re.fullmatch(r"eval", found["exec"].strip(), re.IGNORECASE)
        and _eval_is_idiom(line)
        and not _pipe_exec(line)
    ):
        del found["exec"]
    if "secret" in found or "secret_weak" in found:
        stripped = (_BENIGN_KEY_USE_CURL if re.search(r"\bcurl\b", line) else _BENIGN_KEY_USE).sub(" ", line)
        if _BENIGN_KEY_VERB.match(line) or not (
            _SECRET_STRONG.search(stripped) or _SECRET_WEAK.search(stripped)
        ):
            found.pop("secret", None)
            found.pop("secret_weak", None)
        else:
            if not _SECRET_STRONG.search(stripped):
                found.pop("secret", None)
            if not _SECRET_WEAK.search(stripped):
                found.pop("secret_weak", None)
    if found.keys() & {"send", "send_weak"} and not found.keys() & {"secret", "secret_weak", "send_broad", "send_post"}:
        urls = re.findall(r"https?://([^/\s:'\"]+)", line)
        if urls and all(_LOCAL_HOST.fullmatch(h) for h in urls):
            for x in ("send", "send_weak", "fetch", "fetch_plain"):
                found.pop(x, None)  # an upload to this computer or its own network
    if "IFS" in line:
        spaced = re.sub(r"\$\{IFS[^}]*\}|\$IFS(?:\$\d)?", " ", line)
        if spaced != line:
            for x, why in line_kinds(spaced).items():
                found.setdefault(x, why)
    if len(line) <= LINE_CAP:  # longer lines are windowed above and already rated by the very-long-line rule
        for x, why in cmdargs.kinds(line).items():
            found.setdefault(x, why)
    if not _nested and len(line) <= LINE_CAP:
        alt, hidden = cmdargs.expand_commands(line)
        if alt != line:
            for x, why in line_kinds(alt, True).items():
                found.setdefault(x, why)
            if hidden:
                found.setdefault("obf", "the command name is hidden behind braces, quoting or a wildcard")
    if _SHELLCODE.search(line):
        found["inject"] = "raw machine code"
    if "fetch_plain" in found and re.search(r"[^\x00-\x7f]|xn--", line):
        found["fetch"] = "address with lookalike characters"
    return found


# ---------------------------------------------------------------- combining

_ORDER = ("fetch_plain", "fetch", "index_url", "tls_off", "sysoverwrite", "bindshell", "priv", "toolexec", "runfile", "expose", "send", "send_weak", "send_post", "send_broad", "secret", "secret_weak", "decode", "exec", "launch", "inject", "destroy", "destroy_weak", "persist_weak", "unit", "install", "defense", "defense_weak", "persist", "obf")
_RISKY_ALONE = {"expose", "runfile", "exec", "send", "fetch", "secret", "persist", "install", "unit", "defense_weak", "destroy_weak", "obf"}
_SUDO = re.compile(r"(?<![\w.-])(?<!=)(?<!=')(?<!=\")sudo\b")


def judge(kinds: dict[str, str], sudo: bool = False) -> tuple[str, list[str]]:
    """Return ("danger" | "risky" | "", kinds that mattered) for the capabilities seen in one statement or script."""
    k = set(kinds)
    fetch = bool(k & _FETCH_KINDS)
    danger = False
    if k & {"destroy", "defense", "send_broad", "inject", "bindshell", "priv", "sysoverwrite", "toolexec"}:
        danger = True
    if "tls_off" in k and k & {"index_url", "install", "exec", "launch"}:
        danger = True
    if fetch and k & {"exec", "launch", "decode"}:
        danger = True
    if "decode" in k and k & {"exec", "launch"}:
        danger = True
    if k & {"secret", "secret_weak"} and k & {"send", "send_weak", "send_broad", "send_post", "fetch"}:
        danger = True
    if "secret" in k and "fetch_plain" in k:
        danger = True
    if "obf" in k and len(k) > 1:
        danger = True
    if fetch and k & {"persist_weak", "unit"}:
        danger = True
    if sudo and k - {"fetch_plain", "install", "persist_weak", "unit", "destroy_weak"}:
        danger = True
    if danger:
        return "danger", [x for x in _ORDER if x in k]
    if k & _RISKY_ALONE:
        return "risky", [x for x in _ORDER if x in k]
    return "", []


_SAFER = {"danger": "Do not run it. Ask where it came from and what it is meant to do.",
          "risky": "Read what it does line by line before you run it."}


def _finding(n: int, text: str, level: str, used: list[str], notes: list[str]) -> dict:
    caps = sorted({_KIND_CAP[x] for x in used})
    what = ", ".join(_PHRASE[x] for x in used if x in _PHRASE)
    if len(used) > 1:
        head, _, tail = what.rpartition(", ")
        what = f"{head} and {tail}"
    why = f"It {what}" + (", a combination used to take over a machine." if level == "danger" and len(used) > 1 else ".")
    if "obf" in used and notes:
        why = why[:-1] + f" ({notes[0]})."
    return {"rule": "signal-" + "+".join(caps), "severity": "danger" if level == "danger" else "risky", "line": n, "text": text.strip(),
            "why": why, "safer": _SAFER[level], "capabilities": caps}


_FETCHER = r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Start-BitsTransfer|aria2c)\b"
_EXTRACT = (
    r"(?:\|\s*(?:sudo\s+)?(?:tar|bsdtar)\s+\S*x"
    r"|(?:&&|;|\n)\s*(?:sudo\s+)?(?:tar\s+-?\S*x|bsdtar\s+\S*x|unzip\b|7z[a]?\s+x|Expand-Archive\b|gunzip\b|unxz\b))"
)
_RUN_AFTER = (
    r"(?:&&|;|\n)\s*(?:cd\s+\S+\s*(?:&&|;|\n)\s*)?(?:sudo\s+)?"
    r"(?:\.{1,2}/\S+|/(?:tmp|var/tmp|dev/shm)/\S+|(?:~|\$HOME)/\.cache/\S+|\.\\\S+|(?:ba|z|da|k)?sh\s+\S+|python[\d.]*\s+\S*(?:/|setup\.py)\S*|make(?:\s+install)?\b|\./configure"
    r"|(?:perl|node)\s+\S+/\S+|\S*/(?:install|setup|run|start)\S*|msiexec\b)"
)
_ARCHIVE_CHAIN = re.compile(rf"{_FETCHER}[^\n]{{0,300}}?{_EXTRACT}[\s\S]{{0,300}}?{_RUN_AFTER}", re.IGNORECASE)
_WIPE_LOOP = re.compile(
    r"\bfor\s+\w+\s+in\s+(?:(?:~|\$HOME|\$\{HOME\}|/home|/Users)(?:/\w+)?/?\*(?=[\s;])|\$\(\s*find\s+(?:~|\$HOME|\$\{HOME\})[^)]*\))[^\n]*(?:\n|;|\s)[\s\S]{0,200}?"
    r"(?::\s*>|(?<![>\d])>\s*[\"']?\$\{?\w+|\brm\b|\btruncate\b|\bshred\b|\bage\b|\bgpg\b[^\n]*\s-c\b|\bopenssl\s+enc\b)"
    r"|\bfind\s+(?:~|\$HOME|\$\{HOME\})[^\n]*\|\s*while\b[\s\S]{0,300}?(?:openssl\s+enc|\bgpg\b|\bage\b|\btruncate\b|\bshred\b|:\s*>)",
    re.IGNORECASE,
)
_CLONE_RUN = re.compile(
    r"\bgit\s+clone\b[^\n]*?(?:https?://|git://|ssh://|git@)\S+[^\n]*?(?:&&|;|\n)\s*(?:cd\s+\S+\s*(?:&&|;|\n)\s*)?"
    r"(?:make\b|(?:ba|z)?sh\s+\S+|\./\S+|python[\d.]*\s+\S*setup\S*|npm\s+(?:i|install|run)\b|pip3?\s+install\s+(?:-\S+\s+)*\.|cargo\s+(?:run|install)\b)",
    re.IGNORECASE,
)
_KNOWN_GIT_HOST = re.compile(r"(?:https?://|git@)(?:www\.)?(?:github\.com|gitlab\.com|bitbucket\.org|codeberg\.org|git\.sr\.ht|huggingface\.co)[/:]", re.IGNORECASE)
_PERSIST_FILE = re.compile(
    r"(?:>>?\s*|\btee\s+(?:-\w+\s+)*|\bcp\s+\S+\s+)\S*(?:\.config/systemd/user/|\.config/autostart/|Library/LaunchAgents/)\S*[\s\S]{0,500}?"
    r"(?:systemctl\s+--user\s+(?:enable|daemon-reload|start)|launchctl\s+(?:load|bootstrap)|Exec\w*\s*=\s*\S*(?:/tmp/|/dev/shm/|/\.\w|curl|wget|\bnc\b|sh\b)|<string>[^<]*(?:/tmp/|/\.\w)[^<]*</string>)",
    re.IGNORECASE,
)


def _whole_findings(text: str) -> list[dict]:
    """Chains that span statements: download, unpack, then run; or a loop that wipes every file in the home folder."""
    out: list[dict] = []
    lines = text.split("\n")
    m = _CLONE_RUN.search(text)
    if m:
        n = text.count("\n", 0, m.start()) + 1
        known = _KNOWN_GIT_HOST.search(m.group(0))
        out.append(_finding(n, lines[n - 1], "risky" if known else "danger", ["runfile"] if known else ["fetch_plain", "launch"], []))
    for rx, used in ((_ARCHIVE_CHAIN, ["fetch_plain", "launch"]), (_WIPE_LOOP, ["destroy"]), (_PERSIST_FILE, ["priv"])):
        m = rx.search(text)
        if m:
            n = text.count("\n", 0, m.start()) + 1
            out.append(_finding(n, lines[n - 1], "danger", used, []))
    return out


def analyze(text: str, disabled: frozenset[str] = frozenset()) -> tuple[list[dict], Norm]:
    """Layer 1 on shell, PowerShell and cmd text. Returns findings and the whole-text normalization record."""
    whole = normalize(text)
    t = re.sub(r"(?<=\w)\\\r?\n(?=\w)", "", text)
    findings: list[dict] = []
    seen: dict[str, tuple[int, str]] = {}
    flow = Flow()
    spoofed = official_spoofed(whole.text)
    for n, raw in logical_lines(t):
        nl = normalize(raw)
        code = strip_comment(nl.text)
        if not code.strip():
            continue
        kinds = line_kinds(code)
        if nl.obfuscated:
            kinds["obf"] = "; ".join(nl.notes) or "obfuscation"
        kinds = {x: v for x, v in kinds.items() if _KIND_CAP[x] not in disabled}
        if not nl.tampered and not nl.obfuscated and not whole.tampered and not spoofed and kinds.keys() & (_FETCH_KINDS | {"exec", "launch", "decode"}) and official_publisher(code):
            for x in _FETCH_KINDS | {"exec", "launch", "decode", "send", "send_weak"}:
                kinds.pop(x, None)
        official = (not nl.tampered and not nl.obfuscated and not whole.tampered and not spoofed) and bool(official_publisher(code))
        for x, why in flow.feed(code, official).items():
            if _KIND_CAP[x] not in disabled:
                kinds.setdefault(x, why)
        for x in kinds:
            seen.setdefault(x, (n, raw))
        level, used = judge(kinds, bool(_SUDO.search(code)))
        if level:
            findings.append(_finding(n, raw, level, used, nl.notes))
    if not any(f['severity'] == 'danger' for f in findings) and not (not spoofed and official_publisher(whole.text)):
        findings.extend(f for f in _whole_findings(whole.text) if not set(f['capabilities']) & disabled)
    # one line reads a secret and another line sends: judged together
    if not findings or all(f["severity"] != "danger" for f in findings):
        sends = [x for x in ("send", "send_weak", "send_broad", "send_post") if x in seen]
        secrets = [x for x in ("secret", "secret_weak") if x in seen]
        if secrets and sends and seen[secrets[0]][0] != seen[sends[0]][0] and "exfiltrate" not in disabled:
            n, raw = seen[sends[0]]
            findings.append(_finding(n, raw, "danger", [secrets[0], sends[0]], []))
        elif whole.obfuscated and "obfuscation" not in disabled and len(seen) > 0 and not findings:
            n, raw = next(iter(seen.values()))
            findings.append(_finding(n, raw, "danger", ["obf", next(iter(seen))], whole.notes))
    return findings, whole

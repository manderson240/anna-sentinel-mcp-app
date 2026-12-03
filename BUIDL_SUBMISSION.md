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

Published with the `anna-app` CLI under my developer handle (app id 1102). Version 1.1.2 was cut first, with its bundled Executa built for 5 platforms in the [v1.1.2 release](https://github.com/manderson240/anna-sentinel-mcp-app/releases/tag/v1.1.2). Version 1.2.0 is cut and is the version in Anna review, with its five platform builds in the [v1.2.0 release](https://github.com/manderson240/anna-sentinel-mcp-app/releases/tag/v1.2.0). It adds `check_before_you_run`, a plain verdict (DANGEROUS, RISKY or LOOKS OK) for a pasted terminal command or script, using a text normalizer, a score of what the text can do, 44 rules for bash, zsh and PowerShell and a plain English Python check built on the AST. It can also ask the user's Anna model for a second opinion that can only raise the verdict.

### Why I built this

An agent that writes or runs code needs a cheap check before it acts, and an agent that cites a source needs a check that the source says it. I wanted both as tools an Anna app can call, with a checksum receipt for the snippet that was audited.

### How it works

`audit_code` parses Python with the standard library `ast` module and rejects dangerous imports, calls and dunder attributes, including aliased and wildcard imports. It returns the violations and an HMAC-SHA256 receipt. `verify_receipt` recomputes the hash and signature. `verify_claims` scores claims against a source text by token overlap and a negation flag, or with a model through Ollama when `use_model=true`. `create_a2ui_card` builds a JSON review card. The same tools run over MCP stdio and as an Anna Executa plugin (`describe`, `health`, `invoke`), with the Schema v4 App manifest in `manifest.json` and the store metadata in `app.json`.

### Verification

`uv run pytest -q` prints `828 passed` on the 1.2.0 code in the repo (the 1.1.2 release had 41). Twenty-one of the tests are bypass attempts such as `import os as o`, `import io`, `f = eval` and `__subclasses__`. Others check a valid receipt, a tampered receipt, the Executa calls and the manifest keys. The Executa smoke test in the README returns two violations for `import os as o` and `o.system("id")`.

### Limits

The AST audit is static and is not a sandbox, and its module list is a blocklist. The claim check is word overlap with a negation flag, so it marks "revenue grew" as supported by "revenue fell". Receipts use a public development key unless `ANNA_SENTINEL_SECRET_KEY` is set, so a receipt from an installed copy can be forged and is a checksum, not an attestation. The 1.2.0 receipt says `signed_with_default_key: true` in that case. The 1.2.0 check can miss things and LOOKS OK does not mean safe. On an adversarial set of 729 dangerous inputs that an independent reviewer wrote after reading the README, 28% came back LOOKS OK before round 4 of my fixes and about 13% on an independent re-run after round 4, so round 4 narrowed the weak classes and did not close them. After round 5 the same independent set gave 56 of 729 (7.7%) LOOKS OK, about 25 of them clear misses, mostly known tools in forms I had not covered. After round 6 it gave 36 of 729 (4.9%), about 6 of them clear misses, with none of its 190 harmless inputs flagged. On a fresh batch of 62 dangerous and 44 harmless sibling inputs written after round 6, LOOKS OK came back for 25 of the 62 dangerous inputs (40%) and 8 of the 44 harmless inputs were flagged. The rules cover the named forms better than their unseen siblings. The weak classes were ordinary tools used to run code, subtle installer spoofs, downloaded files applied by another tool, cloud and personal-folder exfiltration or deletion, and hidden command names. My latest untuned set was built from sibling variants of the round 6 fixes: 25 of 118 dangerous inputs came back LOOKS OK and 19 only RISKY, and 1 of 61 harmless inputs was flagged. The one before it, with tools I wrote no rule for, missed 31 of 146. The still-weak classes are program-running options and environment variables of ordinary tools, destructive cloud and database commands, and hidden command names. In round 9 I flipped LOOKS OK to a known-safe list: it now means every command and option is on a short list I wrote, and anything else is RISKY with a plain reason. The numbers above (28%, 12.8%, 7.7%, 4.9%) are the rules-only era. LOOKS OK is the strong signal and RISKY is a weak one, because it covers any command the list does not know. On an independent set of 125 ordinary commands from ecosystems the list had not seen, about 44% came back RISKY, and 7 of 42 unseen dangerous inputs were clear misses. The 729, 125 and 42 sets were written by an independent reviewer and are not committed to the repo, so those figures cannot be reproduced from it. On older sets I had seen, 2.7% of 729 dangerous inputs, 1 of 62 and 8 of 164 (borderline or by design) came back LOOKS OK, and harmless flag rates were 5.3%, 18%, 34% and 7.2%. Those are regression results only. Round 11 closed the named cases (local pip installs RISKY, bun, deno and npx of a URL DANGEROUS, an archive of home then sent elsewhere DANGEROUS) and added read-only forms of many tools. That work came after the independent measurement and nobody has re-measured it. JavaScript is not handled and is read as shell text. LOOKS OK is not a promise. The optional AI second opinion in Layer 2 can only raise a verdict, sends long pastes as head, tail and flagged lines, and its gain is unmeasured. The AI second opinion bills the user's Anna plan, sends the pasted text to the user's Anna model, and is only tested against a mock. The model path needs Ollama and has no measured result here. Version 1.2.0 is submitted for Anna Marketplace review under my developer handle and goes live only after a reviewer approves it. It has no users yet. The organizer's grants need Marketplace publishing and 200 or more Qualified App monthly active users, and qualification is open until March 31, 2027. This BUIDL window closes November 30, 2026 at 15:59 UTC.

### Future roadmap

Release version 1.2.0 on the Anna Marketplace once review approves it. It is aimed at people who are not developers. You paste a terminal command or script that a chatbot, forum post or tutorial told you to run, and Anna Sentinel answers with one plain verdict: dangerous, risky or looks OK. It shows the exact line it flagged, says why in one sentence, and suggests a safer way to do the same thing. It covers Python plus bash and PowerShell one-liners such as pipe-to-shell installs, encoded PowerShell commands and deleting a home folder. Then I measure Qualified App MAU against the 200 user tier.

# Privacy

Anna Sentinel does not keep your data. It has no database, no account and no analytics.

## What it receives

Code snippets, claim strings, source text and receipts that you or Anna pass to its five tools. It reads them, returns a result and forgets them when the call ends. It writes nothing to disk.

## What it sends

By default nothing leaves the process. There are two exceptions. First, `check_before_you_run` can ask your own Anna model for a second opinion, but only when you ask for it on that check, only when the app host offers Anna sampling, and only when the automatic check says LOOKS OK or RISKY. It is off by default. Then the pasted text is sent to your Anna model through the host, and nothing else is sent. If the paste is longer than 6000 characters, the host receives the first and last 1500 characters plus the lines the automatic check flagged, not the whole paste. That request is billed to your Anna plan, with an estimated cost of up to 5 Energy, and it is made once and never retried. If you did not ask for it, the host does not offer sampling, or the automatic check already says DANGEROUS, nothing is sent. The reply can only raise the verdict. Second, `verify_claims` with `use_model=true` on the MCP server. The Anna Executa does not offer that option. Then the claims and the source text are sent to the Ollama server at `OLLAMA_BASE_URL`, which is `http://127.0.0.1:11434` unless you change it. If you point that variable at a remote host, your text goes to that host. I run no server of my own and I receive nothing.

## Receipts

Each audited snippet gets a SHA-256 hash and an HMAC-SHA256 signature. Both are computed locally. The key comes from `ANNA_SENTINEL_SECRET_KEY`. If you do not set it, a public development key is used, the receipt says `signed_with_default_key: true`, and anyone can forge it. A receipt is a checksum and not an attestation. It does not hide the snippet. The tool that checks a pasted command, `check_before_you_run`, returns no receipt.

## Logs

The plugin writes no logs. Anna may keep its own traces of tool calls under its own terms.

## Contact

Open an issue at https://github.com/manderson240/anna-sentinel-mcp-app/issues.

# Anna Sentinel 1.2.1 release notes

Anna Sentinel 1.2.1 is a maintenance release on top of 1.2.0.

- A bad message frame or bad bytes from the host now get an error reply, and the session keeps running. Before, the session ended. (66e5a46)
- A `cd` out of the project folder, a script that is written and then run, and more Python and PowerShell file writes now come back RISKY or DANGEROUS instead of LOOKS OK. Reason text is escaped, and the spoof check for installer hosts looks at a window around the address. (c1af6da)
- Lines that look like the Windows Run box are labelled a Windows command in the card ("Checked as a Windows command"). Only the label changed, the rules that check them are the same. The Executa display name is Anna Sentinel. (6508ef6, 3dbc5e8)
- The eval report path and the labels for the reviewer sets are fixed. (7ae3eb9)
- The safe list accepts version and help flags and read-only system queries, for example `docker --version`, `curl --version`, `pmset -g`, `hostnamectl`, `nvm ls`, `go env` and `git config user.name`. Each addition allows an exact set of arguments, and each has a pinned test with a hostile twin that must stay RISKY or DANGEROUS. Only the safe list changed. No rule changed. (1e71ded, 768e4de)
- The independent reviewer sets are committed under `tests/reviewer_sets`, and `tests/reviewer_eval.py` recomputes the counts from the repo. (932ff21, 5158abf)
- A guard test checks that none of 2518 dangerous inputs gets a weaker verdict than it got on 1.2.0. (2969ab7)

## Measured

On a held-out set of 200 ordinary commands, written by someone who never read the checker and frozen before I changed the safe list, 27 of 200 came back RISKY on 1.2.0 and 22 of 200 on 1.2.1. This is the only unseen measurement. (743bbc6)

On the reviewer's 125 ordinary commands, 22 of 125 were flagged on 1.2.0 and 12 of 125 are flagged now. Round 11 and my safe list changes were made after I had seen that set, so this is a regression result.

I could not get a new unseen set of dangerous inputs. The dangerous side is measured on the 1,100 or more committed reviewer inputs, and none is weaker than on 1.2.0.

`uv run pytest -q` prints `941 passed` (800 on the v1.2.0 tag).

## Exact steps (apply now)

Anna Marketplace rejected 1.2.0 on 2026-12-14 with no reason given. 1.2.0 was never published, so 1.2.1 goes to review in its place. I run none of these. They are for you, in order.

1. Merge `release/1.2.1` into `main` through a pull request.
2. `git tag v1.2.1` on that main commit.
3. `git push origin v1.2.1`
4. Wait until the build workflow has attached all five archives to the v1.2.1 GitHub Release.
5. `anna-app validate --strict`
6. `anna-app apps publish`
7. `anna-app apps submit-review`
8. `anna-app apps status anna-sentinel --json` and confirm it says `pending_review`.
9. After review approves it: `anna-app apps release 1.2.1 --dry-run`
10. Then `anna-app apps release 1.2.1`
11. Send the posts in `docs/LAUNCH_POSTS.md`. Nothing in them has been posted.

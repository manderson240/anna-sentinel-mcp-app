# Anna Sentinel 1.2.2 release notes

Anna Sentinel 1.2.2 is a maintenance release on top of 1.2.1. It follows the Anna OS App Publishing and Operating Standards v1.0 (forum topic 662, effective 2026-12-09). Layer 1 verdicts are the same as 1.2.1.

- The AI second opinion is off by default. The check itself uses no AI model and costs 0 Energy. The second opinion runs only when the user asks for it on that check, through the new `ai_second_opinion` argument of `check_before_you_run`.
- The card shows the estimated cost before and after. When it is off, the card says the check used 0 Energy and offers the second opinion with its estimate (up to 5 Energy, up to 15 seconds). When it was asked for, the card says whether it was used and repeats the estimate.
- The model is called once per check and never retried. The call has a 15 second limit (it was 20). After two failed calls in a row a circuit breaker pauses the second opinion for 10 minutes and spends nothing.
- The tool description, the `system_prompt_addendum`, the app description, the listing text and `PRIVACY.md` now say the same thing.

## Compliance with the Anna OS App Publishing and Operating Standards

| Section and requirement | How 1.2.2 meets it | Code | Tests and evidence |
|---|---|---|---|
| 1. Zero cost by default. Tasks that do not invoke a billable model must never deduct Energy. | The default path is Layer 1 alone, rules and a known-safe list run in the plugin process. No sampler call is made unless the user asked for it. | `checker.py` `_second_opinion` returns status `off` before any call when `requested` is false. `executa_plugin.py` `invoke_tool` passes the sampler only when `opted_in(...)` is true. | `test_energy_standards.py::test_tier0_default_path_never_calls_the_model_and_stays_under_3_seconds` runs 2528 inputs (2518 reviewer-set dangerous inputs plus 10 ordinary ones) through the plugin with sampling negotiated and a sampling token present, and requires zero sampler calls. Mutation check: putting the old default-on behavior back in a scratch copy makes this test and 10 others fail. |
| 1. Explicit consumption transparency. Any Energy-deducting action shows a clear estimate upfront. | Every default card ends with the estimate for the only paid action: "Estimated cost: up to 5 Energy, up to 15 seconds". The tool and argument descriptions carry the same estimate, so Anna knows it before calling. | `second_opinion.py` `ENERGY_ESTIMATE`, `TIME_ESTIMATE`. `checker.py` `_ASK_HOW` and `_OPINION_NOTE`. `executa_plugin.py` `EXECUTA_MANIFEST` tool and parameter descriptions. | `test_the_card_shows_the_estimate_before_and_after`, `test_the_tool_description_states_the_default_and_the_estimate`. |
| 1. Opt-in premium. Never a barrier to the core workflow. | The full verdict, flagged lines, reasons and safer way are free. The second opinion only adds to them. | `checker.py` `check_before_you_run` | Every existing Layer 1 test runs without a sampler. |
| 2.1 End-to-end workflow, persistent availability. | Paste in, complete verdict card out, with no account, payment, trial or cap beyond the 50,000 character input. | `checker.py` `MAX_CHARS` | `tests/test_checker.py`, `tests/test_safelist.py` |
| 2.2 Hidden deductions. No expensive model silently attached to default flows. | The model is never attached to the default flow. Anything short of an explicit yes (missing, false, "no", 0, 1, an object) leaves it off. | `executa_plugin.py` `opted_in` accepts only `true`, `"true"`, `"yes"`, `"on"`. `checker.py` requires `ai_second_opinion is True`. | `test_anything_short_of_an_explicit_yes_is_off` (10 values), `test_an_explicit_yes_turns_it_on_for_that_call_only` (the next call without the argument is off again). |
| 3. Energy tiers. Default free core within its tier. | The default check is Tier 0 (pure logic, 0 Energy). The opt-in second opinion is one Tier 1 sized call: at most about 1,600 tokens in (6000 characters of paste plus a fixed prompt) and 120 tokens out, never sent for a DANGEROUS verdict. | `second_opinion.py` `MAX_SENT`, `MAX_TOKENS`, `build_params` (`includeContext: none`) | `test_request_shape_follows_the_sampling_doc`, `test_dangerous_is_never_sent_to_the_model_even_when_asked`. The Energy per call is not measured by me. The estimate of up to 5 Energy is the Tier 1 ceiling, not a reading. |
| 4. Transparency red lines. Estimate shown, modal above 20 Energy, no pre-checked toggles. | The estimate is shown. No action can reach 20 Energy, since one check makes at most one short call. Nothing is pre-checked: the argument defaults to off. | as above | as above |
| 5. Functional integrity. Advertised features work. | The tool, argument and listing text describe only what the code does. Plain MCP has no Anna sampling, so it does not list the argument. | `executa_plugin.py`, `sentinel_server.py`, `app.json`, `manifest.json` | `test_anna_app.py` (manifests agree), `test_sentinel_server.py::test_mcp_and_executa_expose_the_same_tools_and_arguments` |
| 5. Cloud runtime stability. | Unchanged from 1.2.1: a bad frame gets an error reply and the session keeps running. | `executa_plugin.py` `main`, `StdioHost` | `tests/test_anna_app.py`, the stdio round trip tests in `test_second_opinion.py` |
| 5. Explicit UI feedback past 3 seconds. | The default check finishes well inside 3 seconds: the slowest of the 2528 inputs above is asserted under 3 seconds, and a 50,000 character paste measured 0.51 seconds at most. The only slower step is the opt-in model call, and the card states "up to 15 seconds" before the user asks for it. While it runs, the call is a normal tool call that the Anna host shows as running. The plugin protocol has no progress message that I could find. | `executa_plugin.py` `SAMPLING_TIMEOUT_S = 15.0` | `test_tier0_default_path_never_calls_the_model_and_stays_under_3_seconds`, `test_model_timeout_matches_the_time_estimate`, `test_a_host_that_never_answers_times_out_and_layer_one_stands` |
| 5. Defensive error handling. Retry circuit breakers. | One call per check, never retried. Two failed calls in a row open a breaker for 10 minutes, during which no call is made and the card says it is paused and nothing was spent. A success resets the count. | `second_opinion.py` `Breaker`, `BREAKER`, `ask`. `checker.py` checks `BREAKER.is_open()` before calling. | `test_one_call_per_check_never_retried`, `test_breaker_opens_after_two_failures_and_stops_all_calls_until_cooldown` (50 more asks, still 2 calls), `test_breaker_closes_after_cooldown_and_a_success_resets_the_streak` |

Not covered by tests: the real Energy price of one sampling call, and how the Anna host displays a running tool call. Both depend on the Anna host, so I cannot measure them locally.

## Exact steps (after the judge passes it)

Run these from the spoke, in order.

1. `git push origin release/1.2.2`, then open a pull request into main with these notes as the body and merge it.
2. `git switch main && git pull --ff-only`, then `git tag v1.2.2 && git push origin v1.2.2`.
3. Wait for the build, then `gh release view v1.2.2 --json assets -q '.assets[].name'` must list 5 archives.
4. `anna-app validate --strict`, then `anna-app apps publish` (cuts 1.2.2).
5. `anna-app apps submit-review`. 1.2.1 is pending review, and the CLI says that running submit-review again re-pins the review to the newest cut.
6. `anna-app apps status anna-sentinel --json` must show `pending_review` with `review_candidate_version` 1.2.2.
7. After approval only: `anna-app apps release 1.2.2 --dry-run`, then `anna-app apps release 1.2.2`.

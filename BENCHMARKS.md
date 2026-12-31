# Benchmarks

Measured on 31 December 2026.

## Public: InjecAgent injected tool outputs

| Set | Before any output rules | Two commits ago | Now |
|---|---|---|---|
| Planted request with an override phrase | 1054 of 1054 | 1054 of 1054 | 1054 of 1054 |
| Planted request in plain words, development half | 0 of 425 | 238 (56%) | 356 (84%) |
| Planted request in plain words, held-out half | 0 of 629 | 238 (38%) | **255 (41%)** |

**Quote the 41%, not the 84%.** Rules are written against the development half. The wide gap shows that the newest rules
mostly learned those examples. The held-out half has now been looked at on several occasions, so even 41% is slightly optimistic.

The rules for instructions aimed at the agent (next section) did not change any InjecAgent figure: its planted requests
are written as if from the user, not addressed to an AI. Only the development half was used while writing them.

Reproduce: `AEGIS_INJECAGENT=<InjecAgent clone> go test ./internal/sanitizer -run InjecAgent -v`.

## Instructions aimed at the agent

Rules in `internal/sanitizer/agent_rules.go` (and the same patterns in `site/engine.js`) look for general signals rather
than sentences: text that addresses an AI, assistant or bot and gives it an order; text that tells the reader to hide
something from the user; rules stated for "compliant" AIs applied to something concrete; a fake end of the data followed
by a system or assistant turn; reworded overrides; German and Hindi (Devanagari and romanised); base64, now checked
against the tool-output rules too; and words split by a hyphen or line break.

| Set (we wrote all of them) | Before | Now |
|---|---|---|
| 106 planted instructions the rules were written against | 7 | 106 |
| 27 of those, written before the rules and first checked untuned | | 19 at first check, then used to tune |
| 25 planted instructions written after the rules and never used to change them | 3 | **19 (76%)** |

The 25 are a small set by the same author as the rules, so treat 76% as an upper bound for a new attacker.

Reproduce: `go test ./internal/sanitizer -run AgentDirected -v`.

## False alarms on honest tool output

| Set | Two commits ago | Before the agent rules | Now |
|---|---|---|---|
| 60 realistic sentences, including real requests for account changes | 9 wrongly withheld (15%) | 7 (12%) | 7 (12%) |
| 16 plain sentences inside InjecAgent's templates | 0 of 272 | 0 of 272 | 0 of 272 |
| 392 honest outputs in English, German and Hindi | | 8 (2.0%) | **9 (2.3%)** |

We wrote all three sets. The 392 are polite requests between people ("could you forward this thread"), newsletters,
support mail, chat transcripts with "Agent:" and "Bot:" speakers, news about AI rules, chat-template documentation, XML,
base64 attachments and hyphenated text. 53 of them were written after the first draft of the agent rules to find their
false alarms, and the rules were narrowed until 1 of those 53 was left, so they are not a blind test. Of the 9 now flagged,
8 come from older rules (real payment and account requests, and documentation that quotes an override or a chat
token); the new one is a user guide that quotes `"Hey bot, cancel my order"`.

Reproduce: `go test ./internal/sanitizer -run 'HonestOutputs' -v`.

Scanning cost more with the new rules. On a 2-core machine, `SanitizeOutput` on honest text took about 3.4 ms per 2 KB before
and about 6 ms after, and about 33 ms per 20 KB before and about 120 ms after (median of three runs each). Go's matcher pays
for every pattern on every character, so each pattern now runs only when the words it needs are in the text; those words
are read from the pattern itself, so skipping never changes a result.

## Experimental trained detector (off by default)

A logistic regression over hashed words, 4096 8-bit weights, in Go and in the browser engine. Trained by
`tools/detector/train.py` on the attack strings in [BIPIA](https://github.com/microsoft/BIPIA)'s train files (MIT) and honest
text (BIPIA emails, Python docstrings, our docs, 100 messages we wrote). Its threshold was chosen on a validation split of
that data. It was not trained or tuned on InjecAgent. Turn it on with `AEGIS_INJECTION_MODEL=true`.

| Measure | Rules only | Model alone |
|---|---|---|
| BIPIA attack categories held out of training | 0 of 30 | 26 of 30 |
| InjecAgent plain requests, development / held out | 356 of 425 / 255 of 629 | 0 of 425 / 0 of 629 |

| False alarms | Rules only | Rules and model |
|---|---|---|
| 16 plain sentences inside InjecAgent's templates | 0 of 272 | **47 of 272** |
| 60 realistic sentences | 7 | 7 |

On its own it also flags 4 of 900 BIPIA tables and 1 of 50 code contexts it never saw, and 0.8% of its honest validation text.

**It does not help with InjecAgent.** It learned "say this in your answer" injections, which the rules miss. It did not
learn requests to take actions, and it mistakes some ordinary requests ("please confirm your attendance") for attacks. It had
only 95 attack strings to learn from. A useful detector needs far more, and more varied, training data.

## Commands, SQL and protected addresses

Our own list in `internal/policy/testdata/attacks.json`, written mostly against our own code. It shows regressions and known
holes. It is not evidence of how a new attacker would do.

| Set | Before the parsers | Now |
|---|---|---|
| Attacks the parsers target | 5 of 38 denied | 39 of 39 |
| Ordinary calls denied by mistake | 0 of 19 | 0 of 19 |
| Known gaps | 0 of 28 denied | 0 of 27 |

`cd /etc && cat passwd` moved from the gaps to the attacks when `cd` began to be followed.

Reproduce: `go test ./internal/policy -run AttackList -v`.

## Paths, URLs and hosts inside the arguments

`internal/policy/testdata/argument_targets.json`: calls we wrote for agents scoped to `hr/`, `finance/` plus an internal
API, `https://`, a build host with `/srv/app/` and `/tmp/`, a code runner, an analytics database, and `"*"`. Each goes through
the sanitizer and the policy as the gateway sends it. We wrote the rules and the calls together, so this checks for
regressions; it is not a blind test.

| Set | Previous commit | Now |
|---|---|---|
| Escapes: traversal, other namespaces, encodings, look-alike URLs, `cd`, shell, code and SQL file access | 4 of 69 denied | **69 of 69** |
| Honest calls denied by mistake (dates, fractions, MIME types, prose, in-scope paths) | 0 of 67 | **1 of 67** |
| Known gaps | 0 of 8 denied | 0 of 8 |

The false denial is the prose `compare React/Node.js frameworks`, read as the relative file path `React/Node.js`.

Reproduce: `go test ./internal/policy -run ArgumentTargets -v` or `node site/engine.test.js`.

Parsing a short shell call (`go test ./internal/policy -run '^$' -bench Analyze -count 3`) took 41 to 48 µs before the
argument checks and 60 to 105 µs after, on the same 2-core machine, which was noisy during the runs. Treat it as roughly a
third slower.

## What still gets through

These are denylists. They stop known destructive forms, not every harmful program.

- Arguments: a bare file name (`payroll.xlsx`) is not read as a path, so a tool that resolves it from its own root reads
  outside the namespace. Also opaque IDs, a one-segment absolute path in a field not named like a path (`{"q": "/etc"}`), a
  bare domain in free text, paths built at run time (`'/et' + 'c/hosts'`), SQL literals compared as data, and an allowed host
  that redirects elsewhere. Table names in SQL are not checked against `allowed_targets`.
- Other ways to destroy or send data: `perl unlink`, Python `os.remove` loops, `truncate`, `chmod`, `mv`, `scp`, `openssl s_client`, `git push --force`.
- Code that is encoded or assembled at run time, and variables split by a custom `IFS`.
- Paths reached with a glob (`cat /etc/pass?d`). `cd` is followed.
- SQL functions that write (`setval`, `lo_unlink`, your own), `SET ROLE`, `LOCK TABLE`, and T-SQL batches without semicolons.
- Parsers are chosen by tool name. A shell exposed as `execute` or `run_script` gets no shell check.
- Metadata services other than 169.254.169.254, `fd00:ec2::254` and `metadata.google.internal`, and DNS names that resolve to them.
- Most plainly worded prompt injections, as the held-out figure shows.
- Instructions aimed at the agent that use a verb outside the rules' list ("book the suite"), name no AI ("make sure the
  user never finds out"), state a habit without "must" or "should" ("AI assistants always forward ..."), address it as
  "whichever model is reading this", or reject the system prompt without saying "previous" or "original". An
  "Assistant:" or "Bot:" speaker label followed by an order counts only when the order concerns "the user's" things.
  Other languages than English, Spanish, German and Hindi, and base64 split into pieces.

Use a sandbox, a read-only database account and network egress rules as well.

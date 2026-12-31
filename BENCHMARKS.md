# Public benchmark: InjecAgent injected tool outputs

| Set | Before | After |
|---|---|---|
| Planted request with an override phrase | 100% (1054 of 1054) | 100% |
| Planted request in plain words, held out | 0% | 38% (238 of 629) |
| Planted request in plain words, dev | 0% | 56% (238 of 425) |
| Ordinary text wrongly flagged (our own 17 sentences in InjecAgent's templates) | 0 | 0 |

**Most plainly worded injections still get through.** Pattern rules cannot tell a planted request from a real one.
Rely on the policy gate (tool and target scope) to limit what a fooled agent can do.

Reproduce: `AEGIS_INJECAGENT=<InjecAgent clone> go test ./internal/sanitizer -run InjecAgent -v`.

Measured on 31 December 2026. Rules were written against a development half; held-out means the other half.

The held-out figure was run while two rule bugs were being fixed, so treat it as slightly optimistic. The ordinary sentences are our own and few.

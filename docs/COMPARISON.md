# V1 vs V2 - short comparison

Evidence: `regression/RESULTS.md` and `regression/results/*/decision-v2.json`, which are reproduced by the **V2 tests and regression** workflow. There are 26 unit tests, including V1's own licence-policy tests run against the unchanged copy. The 6 regression cases all pass, and the preserved V1 evidence was confirmed unchanged by hash before and after each run.

| | V1 (v1.4.13) | V2 experimental |
|---|---|---|
| Teach Me (AI skill) | Okay to install (eligible) | Okay to install, the same verdict |
| DeepTutor | Proceed with caution, **published** as advisory source | Proceed with caution, publication **held** (99 named items need investigation) |
| Black | Proceed with caution, **published** | Okay to install with caution, eligible with warnings |
| Records with unknown severity (DeepTutor / Black) | 825 / 4 | 1 / 0 |
| DeepTutor OSV records resolved by evidence | 0 | 315 not affected at the version a fresh install selects (each checked independently against OSV, 0 mismatches), 116 duplicates |
| Recommendation recorded and reproducible | No (made in chat) | Yes (deterministic engine plus per-finding ledger) |
| Publication considers security | No | Yes (held or blocked unless the recommendation is one of the two "Okay" outcomes) |
| Clean program scan publishable | No (V1 gate defect) | Yes |

## What V1 could not resolve

- Severity of all CodeQL findings, and most OSV findings (metadata lost or labels not mapped).
- Whether a reported dependency version is actually installed. Most of DeepTutor's 519 OSV matches are resolver floors.
- "OSV incomplete" for repositories without lockfiles, such as Black.
- Which findings remain material. Nothing records the chat-side adjudication.

## Is V2 more reliable?

On these three cases, yes. Two of its improvements are measurable and independently verified: severity restoration, and the 315 not-applicable dependency dispositions, which were re-checked against OSV with 0 mismatches. The Black change from "Proceed with caution" to "Okay to install with caution" rests on V2 checking all 12 declared dependencies, with none affected, and on the 4 CodeQL findings being medium severity (5.4), in the optional `blackd` server. DeepTutor keeps its caution verdict, but publication is now held, and the 99 open items are named.

Three cases are a small sample. They cannot show that V2 performs better across all repositories.

## Limitations that remain

- 82 DeepTutor items are `probable_material` (high/critical static alerts or vulnerable installed dependencies). V2 cannot confirm or dismiss exploitability without code review. The python-jose example shows the review-ledger route: the critical advisory needs an asymmetric key, DeepTutor uses HS256 with a server secret, and the ledger entry was applied only after its citations were verified.
- Range resolution assumes a fresh install today. Transitive constraints are not solved without a lockfile.
- CVSS v4-only advisories with no label or alias stay unknown (1 record).
- Cloud runs on 9 Dec 2026, all successful: the tests and regression workflow, plus fresh V2 scans of Teach Me (Okay to install), Black (Okay to install with caution, OSV `no_inventory` handled, CodeQL severities read directly from SARIF) and DeepTutor (Proceed with caution, publication held, 102 items to investigate). DeepTutor's 534 OSV matches are 15 more than V1's 519, because new advisories were published after 1 Dec. The live Black SARIF has 0 rules under `tool.driver` and 50 under `tool.extensions`, which confirms V1 defect #1.

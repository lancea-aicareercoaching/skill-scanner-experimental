# V1 vs V2 - short comparison

Evidence: `regression/RESULTS.md` and `regression/results/*/decision-v2.json`, reproduced by the **V2 tests and regression** workflow (34 unit tests, including V1's own licence-policy tests against the unchanged copy; 10 regression cases, preserved evidence hash-checked before and after every run).

## Outcomes

| | V1 (v1.4.13) | V2 automated only | V2 + verified evidence review |
|---|---|---|---|
| Teach Me (AI skill) | Okay to install | Okay to install | no findings to review |
| DeepTutor | Proceed with caution, **published** | Proceed with caution, held, 102 material items open | **Proceed with caution**, held, 2 confirmed risks with required mitigations, 22 material items still open |
| Black | Proceed with caution, **published** | Okay to install with caution | **Okay to install with caution**, every finding in a final state (1 confirmed low-impact risk) |

## How many findings reach a final evidence state

A final state is confirmed risk, false positive or not applicable, each backed by evidence. Counted per finding group (one CodeQL rule per file, or one advisory per package version).

| DeepTutor (686 finding groups) | V1 | V2 automated | V2 + review |
|---|---|---|---|
| Final evidence state | 0 (V1 records no per-finding state) | 446 (65%) | 527 (77%) |
| Material (high/critical/unknown) still open | not tracked | 102 | 22 |
| False positive | – | 0 | 53 |
| Confirmed risk | – | 0 | 12 (2 material, 10 low impact) |

Black: 1 finding group (V1: 4 records with unknown severity). V2 automated: 1 open minor item. V2 + review: 1 of 1 in a final state.

## What changed to get there (no outcome was relaxed)

1. **Exact dependency versions.** Declared Python dependencies are resolved with `uv` from published wheel metadata (nothing built or run). 319 DeepTutor advisories are now judged at the exact version a default install gets, not a guess.
2. **Context for every open alert.** For each CodeQL finding V2 records every data-flow source, its route handler, the flow steps and guard-like code. For npm advisories it records the dependency path from the project root.
3. **A stricter review ledger.** Each cleared finding must quote the guarding code at the pinned commit and must list every data-flow source CodeQL reported. A tamper test with one skipped source and one misquoted line is rejected. Reviews can also add risks that the tools missed.
4. **Mitigation-aware decision.** A confirmed material risk stays "Do not install" unless a cited, user-applicable setting removes it. In that case the outcome is "Proceed with caution" and the required mitigation is listed.

## What the DeepTutor review found

- 53 CodeQL findings are false positives. The code validates names against a registry or a strict pattern, checks paths stay inside their folder, or takes the path as an intended user setting. CodeQL does not model these guards.
- 15 dependency advisories do not apply. For example, python-jose and ecdsa are never used for asymmetric signing (HS256 only), unzipper and brace-expansion are reached only through a browser-side previewer, fflate only through test code, and cross-spawn only through a desktop packaging tool.
- **Confirmed, material, with a mitigation:** the API runs with authentication off and listens on all network interfaces by default. Anyone who can reach the port has admin rights, by design. Mitigation: enable authentication or bind to 127.0.0.1.
- **Confirmed, material, with a mitigation:** the partner-assets route builds file paths from unvalidated skill and notebook names. A user who can manage a partner can copy files from, and create files in, locations outside the partner workspace. Mitigation: single-user use only, or no untrusted accounts. This should be reported privately to the DeepTutor maintainers.
- 10 low-impact confirmed path issues (one directory level, read-only probes of fixed file names).
- **Still open (22):** 11 ReDoS-type regex alerts, 6 front-end sanitisation and XSS alerts and 1 partial SSRF that this pass did not review, plus 4 npm advisories (uuid, dompurify, source-map-js) whose impact depends on code inside third-party packages, which a citation to the pinned repository cannot show.

## Is V2 more reliable?

On these cases, V2 reaches a defensible, evidence-backed state for more findings, and it does so without softening a single outcome. DeepTutor stays "Proceed with caution", now for named reasons with concrete mitigations instead of 102 unexamined alerts. Black stays "Okay to install with caution" because one low-impact risk is real. The evidence is checkable: every applied review entry quotes code that the engine verified at the pinned commit.

Limits on that conclusion:

- The review was done by an AI investigator (Claude). The engine proves the quoted code exists and that every flow source was covered. It does not prove the reasoning is right. A human spot check of the false-positive and confirmed-risk calls is advisable before relying on them.
- Three repositories are a small sample.
- The review step is not yet automatic in the cloud. Running it without a person would need an LLM API key, which is a paid service and needs your approval.

## Remaining limitations

- Resolution targets Python 3.12 on Linux x86_64. Other platforms can resolve differently.
- CVSS v4-only advisories with no label or alias stay unknown (1 DeepTutor record).
- Cloud verification, 9 Dec 2026: the tests workflow passed (34 unit tests, 10 of 10 regression cases); both review ledgers were applied by the cloud workflow with 0 rejected entries and the same results as locally; a fresh Black scan with the uv resolver gave the same outcome. DeepTutor's 534 OSV matches are 15 more than V1's 519, because new advisories were published after 1 Dec.

# V2 vs V1 (summary for chat use)

- V1 lost every CodeQL severity (rule metadata lookup) and mapped GHSA "MODERATE" to unknown. V2 restores them from SARIF extensions, pinned CodeQL query source, CVSS v3 scoring and aliases.
- V1 treated OSV resolver floors (e.g. `aiohttp>=3.9.4` reported as 3.9.5) as installed versions. V2 checks the version a fresh install actually selects.
- V1 marked "no lockfile" as incomplete. V2 checks the declared dependencies.
- V1's four-way recommendation was produced in chat and never saved. V2's is deterministic and stored with a per-finding ledger.
- V1's publisher ignored security findings, accepted incomplete scans and rejected clean ones. V2 adds a security gate on top of the unchanged licence/integrity policy.
- V1 scanned 12 embedded SKILL.md files, text only. V2 scans up to 100 embedded skill folders, including adjacent files.
- Regression results: `regression/RESULTS.md` in the experimental repository.

## Added in 2.0.0-exp.2 (evidence resolution)

- Four final evidence states per finding (confirmed risk, false positive, not applicable, unresolved) instead of open-ended dispositions.
- Exact dependency versions from a `uv` resolution of the declared dependencies (no build, no candidate code), including transitive packages for repositories without lockfiles.
- npm dependency paths, CodeQL data-flow investigation packets and route-handler mapping recorded for every open finding.
- Review ledgers must cover every data-flow source, can set contextual severity and cited mitigations, and can add reviewer-found risks.
- A confirmed material risk with a cited user-applicable mitigation is "Proceed with caution" with required mitigations; without one it is "Do not install".

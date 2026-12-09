# V2 decision policy (decision-policy-v2-exp) and publication gate (bounded-advisory-v3-experimental)

The engine (`scanner_v2/`) is deterministic. Given the same evidence and the same registry/advisory data, it produces the same ledger and recommendation. It reads scanner JSON and the text of pinned manifests and source files. It never imports, builds, installs or runs candidate code.

## 1. Every finding gets a disposition

| Disposition | Meaning | How it is reached automatically |
|---|---|---|
| `material_risk` | Confirmed material risk | OSV `MAL-` (malicious package) advisory; or a CISA KEV-listed vulnerability affecting the runtime dependency version a default install uses; or a verified review-ledger confirmation |
| `probable_material` | Strong signal, not confirmed | Critical/high advisory affecting the version actually installed (lockfile, exact pin, or newest release the declared range allows) in runtime scope; critical/high CodeQL alert with high/very-high precision and a source-to-sink data flow in runtime code; high/critical SkillSpector issue |
| `unresolved` | Potentially material, facts missing | Severity unknown after all lookups; applicability could not be computed; critical/high CodeQL with medium/low precision; critical issue in build-time or optional code; credential-pattern hit |
| `nonblocking_concern` | Applies, but not material | Medium/low severity; high in a dev/build-only dependency or developer tooling path |
| `not_applicable` | Evidence shows it does not apply to a default install | Test/example/docs/benchmark/vendored path; reported version is a resolver floor and the version a fresh install selects is outside the advisory's affected range |
| `false_positive` | Authoritatively void | Advisory withdrawn; or verified review ledger |
| `duplicate` | Already counted | Same advisory, package and version reported from another inventory |

Severity comes from, in order: SARIF rule metadata, then the pinned `github/codeql` query source (`scanner_v2/data/codeql-query-metadata.json`), then the computed CVSS v3.x base score, then the advisory label (`MODERATE` = medium), then a GHSA alias's rating. Unknown severity never counts as low.

## 2. Coverage is classified, not just "incomplete"

| Situation | Material gap? |
|---|---|
| Analyzer failed on content it should cover (CodeQL failure, OSV failure with unparseable manifests, embedded skills partial, evidence pages missing or hash mismatch) | Yes |
| ≥10% of runtime code is in languages CodeQL was not configured for | Yes |
| OSV found no lockfile, and V2 checked every declared dependency at the version a fresh install selects | No (recorded limitation: transitive dependencies not resolved) |
| No dependency manifests at all | No (not applicable) |

## 3. Recommendation (first match wins)

1. **Do not install**: any `material_risk`.
2. **Proceed with caution**: any `probable_material` or `unresolved`, or any material coverage gap. The output lists every such item under `investigation_required`, with the next step.
3. **Okay to install with caution**: only `nonblocking_concern`, non-material limitations, or not-applicable findings with a residual (for example, an unpinned range that also allows vulnerable older versions).
4. **Okay to install**: complete applicable coverage, and every finding is `not_applicable`, `false_positive` or `duplicate` with no residual.

Popularity, stars, maintainer reputation and licence never change the outcome.

## 4. Review ledger (how automated or human investigation resolves items)

An investigator (the V2 skill in chat, or a person) can submit `review-ledger.json`. Each entry changes one ledger key's disposition. It must cite `path`, `lines` and the exact `contains` text at the pinned commit. The engine checks every citation against the source, rejects any entry that fails, and marks applied entries `disposition_source: review_ledger`. The regression suite shows both an applied entry and a rejected one.

## 5. Publication gate (bounded-advisory-v3-experimental)

All V1 `bounded-advisory-v2` licence and integrity checks must still pass, plus:

| Status | When |
|---|---|
| `blocked_integrity` | Screening flagged content, the distribution decision does not match the scan, or there is no terminal scan |
| `blocked_security` | Recommendation is Do not install |
| `held_investigation_required` | Recommendation is Proceed with caution |
| `held_licence_review` | Licence decision is missing or uses a superseded policy |
| `advisory_eligible_with_warnings` | Okay to install with caution |
| `advisory_eligible` | Okay to install |

Clean scans (V1 state `review_required`) are accepted. V1 rejected them. The experimental repository only evaluates the gate. It never publishes candidate source.

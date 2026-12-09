# V2 decision policy (decision-policy-v2-exp) and publication gate (bounded-advisory-v3-experimental)

The engine (`scanner_v2/`) is deterministic. Given the same evidence and the same registry/advisory data, it produces the same ledger and recommendation. It reads scanner JSON and the text of pinned manifests and source files. It never imports, builds, installs or runs candidate code.

## 1. Every finding ends in one evidence state

The final state is what the recommendation uses. The disposition (table below) records how the engine got there.

| State | Reached by |
|---|---|
| `confirmed_risk` | `material_risk` (malicious package, CISA KEV), or a verified review ledger that confirms the risk |
| `false_positive` | withdrawn advisory, or a verified review ledger showing the alert is wrong (for example a guard CodeQL does not model) |
| `not_applicable` | test/example/docs path, version not affected at the exact resolved install, duplicate, or a verified ledger showing the vulnerable code path is not used |
| `unresolved` | everything else (`probable_material`, `unresolved`, `nonblocking_concern`), split into material (critical/high/unknown) and minor |

Materiality uses the ledger's `assessed_severity` when a verified ledger supplies one (contextual impact, like a CVSS environmental score, backed by citations), otherwise the tool severity.

### Dispositions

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

1. **Do not install**: a material `confirmed_risk` with no cited, user-applicable mitigation.
2. **Proceed with caution**: a material `confirmed_risk` whose cited mitigation must be applied (listed under `required_mitigations`), any material `unresolved` finding, or a material coverage gap. Open items are listed under `investigation_required`, with the next step.
3. **Okay to install with caution**: only minor (medium/low or contextually low) confirmed or unresolved findings, non-material limitations, or not-applicable findings with a residual (for example, an unpinned range that also allows vulnerable older versions).
4. **Okay to install**: complete applicable coverage, and every finding is `not_applicable` or `false_positive` with no residual.

Popularity, stars, maintainer reputation and licence never change the outcome.

## 4. Evidence the engine gathers before anyone reviews

- **Exact dependency resolution**: declared Python dependencies are resolved with `uv pip compile --no-build` (published wheel metadata only, nothing built or run) for Python 3.12 on manylinux x86_64. Advisories are checked against those exact versions, including transitive packages when there is no lockfile.
- **npm dependency paths**: for lockfile findings, the parent chains from the project root (marked `(dev)` when they come from devDependencies).
- **Data-flow investigation packets**: for each open CodeQL finding, every source CodeQL reported, the enclosing route handler, the flow steps and guard-like code on the path (containment checks, allow-list lookups, format validation). Guard hints are prompts for a reviewer, never a disposition.

## 5. Review ledger (how investigation resolves items)

An investigator (an AI reviewer in chat, or a person) submits `reviews/<scan-id>/<name>.json`. The engine enforces:

- every citation must quote the exact text at the cited lines of the pinned commit;
- a CodeQL entry must list, in `sources_reviewed`, every data-flow source recorded for that finding, so nothing is cleared on a partial look;
- `assessed_severity` and `mitigation` (a user-applicable setting) need their own citations;
- reviewer-raised findings (`additional_findings`) enter the assessment like tool findings, so a review can add risk as well as remove it.

Any failing entry is rejected and the automated state stands. The regression suite includes a tamper test (a skipped flow source and a misquoted line, both rejected).

## 6. Publication gate (bounded-advisory-v3-experimental)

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

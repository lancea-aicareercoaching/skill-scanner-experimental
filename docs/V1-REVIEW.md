# Review of Skill Scanner V1 (v1.4.13)

Reviewed read-only: `lancea-aicareercoaching/team-skill-review` at commit `917eb9fdb1f445ca84b506be86dc1674a1ca4488`, and the installed Skill Scanner V1 package (v1.4.13). Nothing in V1 was changed.

## Where findings go unresolved before a recommendation is issued

| # | Location in V1 | What happens | Effect on the regression cases |
|---|---|---|---|
| 1 | `scans/scripts/program_triage.py:98` | CodeQL rule metadata is read only from `tool.driver.rules`. CodeQL keeps query metadata (security-severity, precision, tags) under `tool.extensions[].rules`, so the lookup returns nothing. | All 499 DeepTutor and all 4 Black CodeQL records were saved with `security_severity: null, precision: null, help_uri: null` and banded "unknown". |
| 2 | `scans/scripts/program_triage.py:12-24` | The OSV severity band accepts only `critical/high/medium/low`. GitHub advisories say `MODERATE`, and CVSS vectors are never scored. | 326 of DeepTutor's 519 OSV records were "unknown" even though most had a GHSA label or a CVSS v3 vector. |
| 3 | `program-scan.yml:174-181` + OSV evidence | OSV-Scanner reports a resolver *floor* version for range requirements (for example `aiohttp>=3.9.4` was reported as 3.9.5). V1 stores this as though it were the installed version, and never checks whether the version a fresh install picks is affected. | 327 DeepTutor dependency findings concern versions that a fresh install would not select. V1 could not tell them apart from real exposures. |
| 4 | `program-scan.yml:181` | Every non-0/1 OSV exit code becomes `incomplete`, including exit 128 ("no lockfile or recognised manifest"). Nothing else checks the declared dependencies. | Black was "Scan coverage incomplete" even though its 12 declared dependencies can be checked statically. |
| 5 | `program_triage.py:125-137`, `decision.md` | The backend produces only an advisory string (`Findings require review` or `Scan coverage incomplete`). The four-way recommendation is produced in chat by the skill's prose rules and never saved, so it cannot be tested or reproduced. | V1's "Proceed with caution" for DeepTutor and Black exists only in the README and chat. No ledger records which findings were resolved. |
| 6 | `distribution_policy.py:142-143`, `program-publish.yml:77` | The publisher accepts `needs_review` and `incomplete` scans but **rejects a clean scan**. Clean program scans are recorded as `review_required` (`program_scan.py:125`), which is not in the accepted list. | The gate is inverted: DeepTutor and Black, with unresolved findings, were published. A clean program would be refused. |
| 7 | `distribution_policy.py:97-140`, Skill V1 `SKILL.md` ("Keep Proceed with caution eligible for advisory publication"), `docs/SHARED-LIBRARY.md:5` | `bounded-advisory-v2` checks identity, archive digest, licence text and five secret regexes. It never reads security findings, analyzer coverage or the recommendation. The policy says outright that caution and incomplete coverage do not block. | Both DeepTutor (99 items still needing investigation after V2's automated triage) and Black (OSV not run) became public advisory releases. |
| 8 | `scan_embedded_skills.py:10,43` | Only the first 12 `SKILL.md` files are scanned, and only the SKILL.md text is copied. Adjacent scripts in the skill folder are not analysed. | manifest-dev (84 skills) and SkillSpector are `partial`. |
| 9 | Skill V1 `SKILL.md` contextual assessment | Adjudication depends on the chat model reading hundreds of evidence pages per turn, with no deterministic grouping, no saved result and no check of its claims. | Recommendations depend on chat effort and context limits. They are not reproducible. |

## Is `bounded-advisory-v2` sufficient?

For **licensing and integrity**, mostly yes. It is careful: exact SPDX text matching, a pinned reference commit, archive digest recomputed at publish time, and no inference from labels. V2 keeps it unchanged (`pipeline/distribution_policy.py` is a byte-identical copy, apart from a provenance comment, and its V1 tests still run).

For **security**, no. It has no security input at all, so a program with a confirmed malicious dependency would still be "advisory_eligible" if its licence and secret screen passed. Its secret screen covers five token formats, so it is not evidence that no credentials are present. V2 adds a security gate on top of the licence gate (see `DECISION-POLICY.md`).

## Should unresolved findings block publication?

Both, in sequence:

1. Unresolved findings first trigger **automated investigation**. V2 does this in the same run: it restores severities, checks whether the version a fresh install picks is affected, classifies path and dependency scope, looks for direct imports, dedupes, and checks advisories against CISA KEV and OSV malicious-package records.
2. Anything still **material and unresolved** after that holds publication (`held_investigation_required`). This is not a permanent block. It clears when the item is resolved by a verified review ledger or by a fresh scan, without anyone overriding the gate.
3. **Confirmed** material risk (a malicious package, a KEV-listed vulnerability in an applicable runtime dependency, or a reviewer-confirmed risk) blocks publication (`blocked_security`).
4. Only medium/low or otherwise non-material residuals may be published, labelled with their warnings.

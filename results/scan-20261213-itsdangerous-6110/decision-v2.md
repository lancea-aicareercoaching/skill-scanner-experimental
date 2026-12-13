# Install

No risk found; minor scan limitations are listed in the details.

<details><summary>Evidence behind this verdict</summary>

**Detailed recommendation:** Okay to install with caution

**Target:** https://github.com/pallets/itsdangerous @ `672971d66a2ef9f85151e53283113f33d642dabd`
**Scan:** `scan-20261213-itsdangerous-6110` · engine 2.0.0-exp.4 · reason `minor_findings_or_nonmaterial_limitations`

**V1 record:** state `needs_review`, advisory “None”, V1 recommendation: not recorded

## Finding dispositions

| Disposition | Groups |
|---|---|
| not_applicable | 125 |

## Coverage

- codeql_language_coverage (gap): runtime code files in languages CodeQL was not configured for: {'shell': 1} (11% of code files)

## Publication gate (bounded-advisory-v3-experimental): `advisory_eligible_with_warnings`

- ✓ terminal_scan: state=needs_review (clean 'review_required' scans are accepted; V1 rejected them)
- ✓ screening_clean: screening=screened_no_pattern_matches, flags=0
- ✓ distribution_decision_identity: decision scan/commit/archive digest match the scan
- ✓ licence_current_policy: policy=bounded-advisory-v2, status=advisory_eligible, licence=BSD-3-Clause
- ✓ security_gate: recommendation=Okay to install with caution

## Limitations

- Static evidence only; no candidate code executed or installed.
- Dispositions are automated and evidence-bounded; probable_material is not a confirmed exploit.
- Default-install versions reflect registry state at assessment time.
- Path context is heuristic and recorded per finding.

</details>

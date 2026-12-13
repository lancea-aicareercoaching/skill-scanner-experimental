# Install

No serious risk found; minor findings are listed in the details.

<details><summary>Evidence behind this verdict</summary>

**Detailed recommendation:** Okay to install with caution

**Target:** https://github.com/psf/black @ `ffc2ab3ea76c5d6e3eaabf0e3be2ff8da129b44e`
**Scan:** `scan-20261206-black-ffc2ab3e-91d4` · engine 2.0.0-exp.4 · reason `minor_findings_or_nonmaterial_limitations`

**V1 record:** state `incomplete`, advisory “Scan coverage incomplete”, V1 recommendation: not recorded (advisory: Scan coverage incomplete)

## Finding dispositions

| Disposition | Groups |
|---|---|
| nonblocking_concern | 1 |

## Publication gate (bounded-advisory-v3-experimental): `advisory_eligible_with_warnings`

- ✓ terminal_scan: state=incomplete (clean 'review_required' scans are accepted; V1 rejected them)
- ✓ screening_clean: screening=screened_no_pattern_matches, flags=0
- ✓ distribution_decision_identity: decision scan/commit/archive digest match the scan
- ✓ licence_current_policy: policy=bounded-advisory-v2, status=advisory_eligible, licence=MIT
- ✓ security_gate: recommendation=Okay to install with caution

## Limitations

- Static evidence only; no candidate code executed or installed.
- Dispositions are automated and evidence-bounded; probable_material is not a confirmed exploit.
- Default-install versions reflect registry state at assessment time.
- Path context is heuristic and recorded per finding.

</details>

# Regression results (engine 2.0.0-exp.1)

| Case | V1 recommendation | V2 recommendation | V1 publication | V2 publication gate | Unknown severity V1 → V2 | Items needing investigation | Pass |
|---|---|---|---|---|---|---|---|
| Teach Me (AI skill) | Okay to install (eligible_for_approval; listed for controlled team testing) | Okay to install | n/a (AI skill) | None | 0 → 0 | 0 | PASS |
| DeepTutor (latest V1 scan, published as advisory source) | Proceed with caution | Proceed with caution | published (advisory release, bounded-advisory-v1 decision) | held_investigation_required | 825 → 1 | 99 | PASS |
| DeepTutor + verified review ledger (python-jose) | Proceed with caution | Proceed with caution | published | held_investigation_required | 825 → 1 | 97 | PASS |
| DeepTutor (earlier V1 scan without screening evidence) | Proceed with caution | Proceed with caution | not eligible (no distribution evidence) | blocked_integrity | 825 → 1 | 99 | PASS |
| Black 573c81e (published as advisory source) | Proceed with caution | Okay to install with caution | published (advisory release, bounded-advisory-v2) | advisory_eligible_with_warnings | 4 → 0 | 0 | PASS |
| Black ffc2ab3 | not recorded (advisory: Scan coverage incomplete) | Okay to install with caution | eligible under bounded-advisory-v2 | advisory_eligible_with_warnings | 4 → 0 | 0 | PASS |

Disposition counts per case:

- **Teach Me (AI skill)**: {}; material coverage gaps: none
- **DeepTutor (latest V1 scan, published as advisory source)**: {"unresolved": 17, "not_applicable": 327, "probable_material": 82, "nonblocking_concern": 129, "duplicate": 116}; material coverage gaps: none
- **DeepTutor + verified review ledger (python-jose)**: {"unresolved": 17, "not_applicable": 329, "probable_material": 80, "nonblocking_concern": 129, "duplicate": 116}; material coverage gaps: none
  - review ledger applied ['GHSA-3qf3-8w2g-rqmx:PyPI/python-jose@3.5.0', 'PYSEC-2026-4298:PyPI/python-jose@3.5.0']; rejected [{'key': 'GHSA-3qf3-8w2g-rqmx:PyPI/python-jose@3.5.0-INVALID', 'reason': 'unknown key; citation text not found at deeptutor/services/auth.py:1-1'}]
- **DeepTutor (earlier V1 scan without screening evidence)**: {"unresolved": 17, "not_applicable": 327, "probable_material": 82, "nonblocking_concern": 129, "duplicate": 116}; material coverage gaps: none
- **Black 573c81e (published as advisory source)**: {"nonblocking_concern": 1}; material coverage gaps: none
- **Black ffc2ab3**: {"nonblocking_concern": 1}; material coverage gaps: none

# Regression results (engine 2.0.0-exp.2)

| Case | V1 recommendation | V2 recommendation | V1 publication | V2 publication gate | Unknown severity V1 → V2 | Items needing investigation | Pass |
|---|---|---|---|---|---|---|---|
| Teach Me (AI skill) | Okay to install (eligible_for_approval; listed for controlled team testing) | Okay to install | n/a (AI skill) | None | 0 → 0 | 0 | PASS |
| DeepTutor (latest V1 scan, published as advisory source) | Proceed with caution | Proceed with caution | published (advisory release, bounded-advisory-v1 decision) | held_investigation_required | 825 → 1 | 99 | PASS |
| DeepTutor + verified review ledger (python-jose) | Proceed with caution | Proceed with caution | published | held_investigation_required | 825 → 1 | 97 | PASS |
| DeepTutor (earlier V1 scan without screening evidence) | Proceed with caution | Proceed with caution | not eligible (no distribution evidence) | blocked_integrity | 825 → 1 | 99 | PASS |
| Black 573c81e (published as advisory source) | Proceed with caution | Okay to install with caution | published (advisory release, bounded-advisory-v2) | advisory_eligible_with_warnings | 4 → 0 | 0 | PASS |
| Black ffc2ab3 | not recorded (advisory: Scan coverage incomplete) | Okay to install with caution | eligible under bounded-advisory-v2 | advisory_eligible_with_warnings | 4 → 0 | 0 | PASS |
| DeepTutor fresh V2 scan (no review) | Proceed with caution | Proceed with caution | published | held_investigation_required | 56 → 1 | 102 | PASS |
| DeepTutor fresh V2 scan + full evidence review | Proceed with caution | Proceed with caution | published | held_investigation_required | 56 → 1 | 22 | PASS |
| Black fresh V2 scan + evidence review | Proceed with caution | Okay to install with caution | published | advisory_eligible_with_warnings | 0 → 0 | 0 | PASS |
| Tamper test: ledger skips a flow source and misquotes code | Proceed with caution | Proceed with caution | published | held_investigation_required | 56 → 1 | 102 | PASS |

Disposition counts per case:

- **Teach Me (AI skill)**: states {}; material coverage gaps: none
- **DeepTutor (latest V1 scan, published as advisory source)**: states {"unresolved_material": 99, "not_applicable": 443, "unresolved": 129}; material coverage gaps: none
- **DeepTutor + verified review ledger (python-jose)**: states {"unresolved_material": 97, "not_applicable": 445, "unresolved": 129}; material coverage gaps: none
  - review ledger applied ['GHSA-3qf3-8w2g-rqmx:PyPI/python-jose@3.5.0', 'PYSEC-2026-4298:PyPI/python-jose@3.5.0']; rejected [{'key': 'GHSA-3qf3-8w2g-rqmx:PyPI/python-jose@3.5.0-INVALID', 'reason': 'unknown key; citation text not found at deeptutor/services/auth.py:1-1'}]
- **DeepTutor (earlier V1 scan without screening evidence)**: states {"unresolved_material": 99, "not_applicable": 443, "unresolved": 129}; material coverage gaps: none
- **Black 573c81e (published as advisory source)**: states {"unresolved": 1}; material coverage gaps: none
- **Black ffc2ab3**: states {"unresolved": 1}; material coverage gaps: none
- **DeepTutor fresh V2 scan (no review)**: states {"unresolved_material": 102, "not_applicable": 446, "unresolved": 138}; material coverage gaps: none
- **DeepTutor fresh V2 scan + full evidence review**: states {"false_positive": 53, "unresolved_material": 22, "not_applicable": 462, "unresolved": 138, "confirmed_risk": 10, "confirmed_risk_material": 2}; material coverage gaps: none; required mitigations: ['py/path-injection@deeptutor/services/partners/workspace.py', 'review:default-network-exposure']
  - review ledger applied 81; rejected []
- **Black fresh V2 scan + evidence review**: states {"confirmed_risk": 1}; material coverage gaps: none
  - review ledger applied ['py/stack-trace-exposure@src/blackd/__init__.py']; rejected []
- **Tamper test: ledger skips a flow source and misquotes code**: states {"unresolved_material": 102, "not_applicable": 446, "unresolved": 138}; material coverage gaps: none
  - review ledger applied []; rejected [{'key': 'py/path-injection@deeptutor/knowledge/add_documents.py', 'reason': "1 data-flow source(s) not reviewed, e.g. ['deeptutor/api/routers/knowledge.py:5245']"}, {'key': 'py/weak-sensitive-data-hashing@deeptutor/learning/assessment.py', 'reason': 'citation text not found at deeptutor/learning/assessment.py:211-211'}]

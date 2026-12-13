# Proceed with caution

2 confirmed risk(s) that need a setting change before use; 22 serious finding(s) not yet cleared by evidence.

**Before use:**
- Only people who can manage a partner can reach this, and in a single-user install that is the owner of the machine. Run DeepTutor single-user (auth off is acceptable only when bound to 127.0.0.1), and do not give untrusted people accounts that can own or manage partners until upstream validates these names.
- Before first run, either enable authentication in the auth settings or start the server bound to 127.0.0.1 (deeptutor CLI --host 127.0.0.1; for Docker publish 127.0.0.1:8001:8001). Do not expose the port to untrusted networks.

<details><summary>Evidence behind this verdict</summary>

**Detailed recommendation:** Proceed with caution

**Target:** https://github.com/HKUDS/DeepTutor @ `122cd9846e692fe8e5637815a626e906d4f7dc9c`
**Scan:** `scan-20261209-deeptutor-v2a1` · engine 2.0.0-exp.4 · reason `confirmed_material_risk_with_required_mitigation`

**V1 record:** state `needs_review`, advisory “None”, V1 recommendation: Proceed with caution

## Finding dispositions

| Disposition | Groups |
|---|---|
| not_applicable | 343 |
| nonblocking_concern | 138 |
| duplicate | 119 |
| false_positive | 53 |
| probable_material | 14 |
| confirmed_risk | 12 |
| unresolved | 8 |

## Material or unresolved items (first 25)

- **probable_material** · high · `js/xss-through-dom@web/components/settings/ServicePreviewPanel.tsx` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `js/xss-through-dom@web/features/notes/components/AddToNote.tsx` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/polynomial-redos@deeptutor/services/voice/base.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/polynomial-redos@deeptutor/reading/ingestion.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/polynomial-redos@deeptutor/services/memory/consolidator/parse.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/polynomial-redos@deeptutor/services/skill/service.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/polynomial-redos@deeptutor/video_learning/service.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/polynomial-redos@deeptutor/services/persona/service.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/polynomial-redos@deeptutor/services/voice/speech_text.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/polynomial-redos@deeptutor/services/llm/utils.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `GHSA-hrxw-jjj6-2g2j:npm/dompurify@3.4.0` — high advisory affects dompurify 3.4.0, the version pinned by the lockfile; exploitability in this program not established; no direct import found in runtime code (indirect use possible); fixed in 3.5.0
- **probable_material** · high · `GHSA-68fv-2mgg-jv7q:npm/source-map-js@1.2.1` — high advisory affects source-map-js 1.2.1, the version pinned by the lockfile; exploitability in this program not established; no direct import found in runtime code (indirect use possible); fixed in 1.2.2
- **probable_material** · high · `GHSA-w5hq-g745-h8pq:npm/uuid@11.1.0` — high advisory affects uuid 11.1.0, the version pinned by the lockfile; exploitability in this program not established; no direct import found in runtime code (indirect use possible); fixed in 11.1.1, 12.0.1, 13.0.1
- **probable_material** · high · `GHSA-w5hq-g745-h8pq:npm/uuid@8.3.2` — high advisory affects uuid 8.3.2, the version pinned by the lockfile; exploitability in this program not established; no direct import found in runtime code (indirect use possible); fixed in 11.1.1, 12.0.1, 13.0.1
- **unresolved** · critical · `py/partial-ssrf@deeptutor/video_learning/invidious_account_client.py` — critical severity with medium precision; needs code review
- **unresolved** · high · `js/incomplete-multi-character-sanitization@web/lib/markdown-display.ts` — high severity with high precision; needs code review
- **unresolved** · high · `js/incomplete-sanitization@web/lib/latex.ts` — high severity with high precision; needs code review
- **unresolved** · high · `js/incomplete-url-scheme-check@web/components/visualize/VisualizationViewer.tsx` — high severity with high precision; needs code review
- **unresolved** · high · `js/redos@web/lib/latex-normalize.ts` — high severity with high precision; needs code review
- **unresolved** · high · `js/redos@web/lib/markdown-display.ts` — high severity with high precision; needs code review
- **unresolved** · high · `js/regex/missing-regexp-anchor@web/lib/markdown-display.ts` — high severity with medium precision; needs code review
- **unresolved** · high · `py/redos@deeptutor/services/session/_turn_runtime_shared.py` — high severity with high precision; needs code review

## Coverage

- codeql_language_coverage (gap): runtime code files in languages CodeQL was not configured for: {'powershell': 1, 'swift': 1} (0% of code files)

## Publication gate (bounded-advisory-v3-experimental): `held_investigation_required`

- ✓ terminal_scan: state=needs_review (clean 'review_required' scans are accepted; V1 rejected them)
- ✓ screening_clean: screening=screened_no_pattern_matches, flags=0
- ✓ distribution_decision_identity: decision scan/commit/archive digest match the scan
- ✗ licence_current_policy: policy=bounded-advisory-v2, status=review_required, licence=None
- ✗ security_gate: recommendation=Proceed with caution

## Limitations

- Static evidence only; no candidate code executed or installed.
- Dispositions are automated and evidence-bounded; probable_material is not a confirmed exploit.
- Default-install versions reflect registry state at assessment time.
- Path context is heuristic and recorded per finding.

</details>

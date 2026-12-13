# Proceed with caution

99 serious finding(s) not yet cleared by evidence.

<details><summary>Evidence behind this verdict</summary>

**Detailed recommendation:** Proceed with caution

**Target:** https://github.com/HKUDS/DeepTutor @ `122cd9846e692fe8e5637815a626e906d4f7dc9c`
**Scan:** `scan-20261201-deeptutor-7a3f92c6b8` · engine 2.0.0-exp.4 · reason `unresolved_material_findings_or_gaps`

**V1 record:** state `needs_review`, advisory “Findings require review”, V1 recommendation: Proceed with caution

## Finding dispositions

| Disposition | Groups |
|---|---|
| not_applicable | 327 |
| nonblocking_concern | 129 |
| duplicate | 116 |
| probable_material | 82 |
| unresolved | 17 |

## Material or unresolved items (first 25)

- **probable_material** · high · `js/insufficient-password-hash@packages/chat-engine/src/providers/limits.ts` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `js/xss-through-dom@web/components/settings/ServicePreviewPanel.tsx` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `js/xss-through-dom@web/features/notes/components/AddToNote.tsx` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `js/insecure-randomness@web/app/(workspace)/partners/groups/%5BgroupId%5D/page.tsx` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `js/insecure-randomness@web/app/(workspace)/partners/%5BpartnerId%5D/page.tsx` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/polynomial-redos@deeptutor/services/voice/base.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/polynomial-redos@deeptutor/reading/ingestion.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/polynomial-redos@deeptutor/services/memory/consolidator/parse.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/polynomial-redos@deeptutor/services/skill/service.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/polynomial-redos@deeptutor/services/persona/service.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/polynomial-redos@deeptutor/video_learning/service.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/polynomial-redos@deeptutor/services/voice/speech_text.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/polynomial-redos@deeptutor/services/llm/utils.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/path-injection@deeptutor/knowledge/add_documents.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/path-injection@deeptutor/services/parsing/engines/mineru/backend.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/path-injection@deeptutor/services/workspace/catalog.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/path-injection@deeptutor/services/web_source/crawler.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/path-injection@deeptutor/services/setup/data_volume.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/path-injection@deeptutor/services/workspace/data_migration.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/path-injection@deeptutor/services/rag/pipelines/lightrag/engine.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/path-injection@deeptutor/services/file_io.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/path-injection@deeptutor/utils/file_types.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/path-injection@deeptutor/services/rag/index_probe.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/path-injection@deeptutor/services/rag/index_versioning.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/path-injection@deeptutor/knowledge/indexing_run.py` — high-precision dataflow alert from an untrusted source in runtime code

## Coverage

- codeql_language_coverage (gap): runtime code files in languages CodeQL was not configured for: {'powershell': 1, 'swift': 1} (0% of code files)

## Publication gate (bounded-advisory-v3-experimental): `held_investigation_required`

- ✓ terminal_scan: state=needs_review (clean 'review_required' scans are accepted; V1 rejected them)
- ✓ screening_clean: screening=screened_no_pattern_matches, flags=0
- ✓ distribution_decision_identity: decision scan/commit/archive digest match the scan
- ✗ licence_current_policy: policy=bounded-advisory-v1, status=advisory_eligible, licence=Apache-2.0
- ✗ security_gate: recommendation=Proceed with caution

## Limitations

- Static evidence only; no candidate code executed or installed.
- Dispositions are automated and evidence-bounded; probable_material is not a confirmed exploit.
- Default-install versions reflect registry state at assessment time.
- Path context is heuristic and recorded per finding.

</details>

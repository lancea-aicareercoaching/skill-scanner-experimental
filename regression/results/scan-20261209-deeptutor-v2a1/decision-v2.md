# Proceed with caution

102 serious finding(s) not yet cleared by evidence.

<details><summary>Evidence behind this verdict</summary>

**Detailed recommendation:** Proceed with caution

**Target:** https://github.com/HKUDS/DeepTutor @ `122cd9846e692fe8e5637815a626e906d4f7dc9c`
**Scan:** `scan-20261209-deeptutor-v2a1` · engine 2.0.0-exp.3 · reason `unresolved_material_findings_or_gaps`

**V1 record:** state `needs_review`, advisory “None”, V1 recommendation: Proceed with caution

## Finding dispositions

| Disposition | Groups |
|---|---|
| not_applicable | 327 |
| nonblocking_concern | 138 |
| duplicate | 119 |
| probable_material | 84 |
| unresolved | 18 |

## Material or unresolved items (first 25)

- **probable_material** · critical · `py/command-line-injection@deeptutor/services/parsing/engines/mineru/models.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · critical · `py/command-line-injection@deeptutor/services/sandbox/runner/server.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · critical · `py/full-ssrf@deeptutor/services/llm/local_provider.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `js/insufficient-password-hash@packages/chat-engine/src/providers/limits.ts` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `js/insecure-randomness@web/app/(workspace)/partners/groups/%5BgroupId%5D/page.tsx` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `js/insecure-randomness@web/app/(workspace)/partners/%5BpartnerId%5D/page.tsx` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `js/xss-through-dom@web/components/settings/ServicePreviewPanel.tsx` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `js/xss-through-dom@web/features/notes/components/AddToNote.tsx` — high-precision dataflow alert from an untrusted source in runtime code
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
- **probable_material** · high · `py/path-injection@deeptutor/services/config/knowledge_base_config.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/path-injection@deeptutor/api/routers/knowledge.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/path-injection@deeptutor/plugins/lifecycle.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/path-injection@deeptutor/services/rag/linked_kb.py` — high-precision dataflow alert from an untrusted source in runtime code
- **probable_material** · high · `py/path-injection@deeptutor/knowledge/manager.py` — high-precision dataflow alert from an untrusted source in runtime code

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

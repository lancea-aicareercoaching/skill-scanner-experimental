"""Build the DeepTutor review ledger from per-source verdicts.

Reviewer: Claude (AI investigator, V2 experiment). Each verdict was reached by reading the pinned
source; citations are located here by quoted text and re-verified by the engine when applied.
A CodeQL group only gets an entry when EVERY data-flow source CodeQL reported for it has a verdict;
otherwise it stays unresolved. Usage:
  python3 build_ledger.py <checkout> <decision-v2.json> > ledger.json
"""
import json, sys

CO, DEC = sys.argv[1], sys.argv[2]
COMMIT = "122cd9846e692fe8e5637815a626e906d4f7dc9c"
_files = {}

def cite(path, text, after=1):
    lines = _files.setdefault(path, open(f"{CO}/{path}", encoding="utf-8").read().splitlines())
    for i in range(after - 1, len(lines)):
        if text in lines[i]:
            return {"path": path, "lines": [i + 1, i + 1], "contains": text}
    raise SystemExit(f"citation not found: {path}: {text}")

K = "deeptutor/api/routers/knowledge.py"
KA = "deeptutor/multi_user/knowledge_access.py"
REGISTRY = [cite(KA, "if requested and requested in names:"), cite(KA, "if name in user_names:"),
            cite(KA, 'raise AccessError(status_code=404, detail=f"Knowledge base \'{name}\' not found")'),
            cite(K, "if requested and requested in kb_names:")]
CONTAIN = [cite(K, "target.relative_to(raw_resolved)"), cite(K, "target.relative_to(raw_dir.resolve())")]
SAFE_REL = [cite(K, "source_rel = _sanitize_rel_subdir(payload.source)"), cite(K, "src = _safe_join_raw(raw_dir, source_rel)")]

FP, CONF = "false_positive", "confirmed_risk"
def v(disp, why, cites, sev=None, mitigation=None):
    return {"disposition": disp, "why": why, "cites": cites, "sev": sev, "mitigation": mitigation}

reg = lambda fn, extra=(): v(FP, f"{fn}: the route's kb_name is checked against the registered knowledge-base names before any path is built",
                              [cite(K, f"def {fn}(")] + REGISTRY + list(extra))
H = {}
for fn in ["list_kb_raw_files", "create_kb_folder", "serve_kb_raw_file_text_preview", "serve_kb_raw_file", "upload_files",
           "reindex_knowledge_base", "retry_knowledge_base", "clear_progress", "unlink_folder", "sync_folder",
           "add_github_source", "get_github_sources", "remove_github_source", "sync_github_sources", "sync_web_sources"]:
    H[(K, fn)] = reg(fn, CONTAIN if "serve" in fn else ())
H[(K, "move_kb_file")] = reg("move_kb_file", SAFE_REL + [cite(K, "def _safe_join_raw(raw_dir: Path, rel_path: str) -> Path:"), cite(K, "target.relative_to(raw_dir.resolve())")])
H[(K, "delete_kb_file")] = reg("delete_kb_file", CONTAIN + [cite(K, "target = _resolve_raw_file_or_404(raw_dir, filename)")])
H[(K, "serve_kb_visual_asset")] = reg("serve_kb_visual_asset", [cite("deeptutor/services/rag/visual_assets.py", "if not _ID_RE.fullmatch(asset_id):")])
H[(K, "delete_knowledge_base")] = reg("delete_knowledge_base", [cite(K, "manager, resolved_name, _ = _writable_kb(kb_name)", after=3400)])
H[(K, "delete_knowledge_base_by_name")] = reg("delete_knowledge_base_by_name", [cite(K, "return _delete_kb(payload.name)")])
H[(K, "link_folder")] = v(FP, "link_folder: kb_name is checked against registered names; folder_path is the intended user-chosen folder to link (a feature, not traversal). Who may call it is covered by the review finding on default network exposure.",
                          [cite(K, "def link_folder("), cite(K, "manager, resolved_name, _ = _writable_kb(kb_name)", after=4784)] + REGISTRY)
LINKED = [cite("deeptutor/services/rag/linked_kb.py", "def assert_path_allowed(folder_path: str) -> Path:"),
          cite("deeptutor/services/rag/linked_kb.py", "existing directory is permitted"),
          cite("deeptutor/services/rag/linked_kb.py", "if roots and not any(_is_within(resolved, root) for root in roots):")]
for fn in ["connect_obsidian_vault", "probe_linked_folder_route", "connect_linked_folder_route"]:
    H[(K, fn)] = v(FP, f"{fn}: the folder path is the intended user-chosen input, resolved and checked against the optional link allow-list; not a traversal. Exposure to other callers is covered by the review finding on default network exposure.",
                   [cite(K, f"def {fn}(")] + LINKED)
H[("deeptutor/api/routers/subagents.py", "create_connection")] = v(FP, "create_connection: the working folder is intended user input and passes assert_path_allowed",
    [cite("deeptutor/api/routers/subagents.py", "resolved_cwd = str(assert_path_allowed(raw_cwd))")] + LINKED)
H[("deeptutor/api/routers/subagents.py", "delete_connection")] = v(FP, "delete_connection: the name must already be a registered knowledge base of the subagent type (kb_config.json is authoritative) before deletion",
    [cite("deeptutor/api/routers/subagents.py", "if not isinstance(meta, dict) or meta.get(\"type\") != SUBAGENT_KB_TYPE:"),
     cite("deeptutor/knowledge/manager.py", "1. kb_config.json (authoritative source)")])
H[(K, "update_kb_config")] = v(CONF, "update_kb_config builds a path from the raw kb_name without the registry check the other routes use. A route segment cannot contain '/', so the reach is one level ('..'), and the sinks only probe fixed index files; impact is limited to a yes/no signal.",
    [cite(K, "kb_dir = _current_kb_base_dir() / kb_name"), cite(K, "so ``%2F`` becomes a real"), cite(K, "``{kb_name}`` (compiled to ``[^/]+``) cannot span it")], "low")
H[(K, "websocket_progress")] = v(CONF, "websocket_progress uses an unqualified kb_name without the registry check before reading the fixed-name progress file; reach is one level ('..', route segment) and read-only.",
    [cite(K, "progress_tracker = ProgressTracker(kb_name, base_dir)"), cite("deeptutor/knowledge/progress_tracker.py", 'self.progress_file = self.kb_dir / ".progress.json"'),
     cite(K, "``{kb_name}`` (compiled to ``[^/]+``) cannot span it")], "low")
RAG = [cite("deeptutor/tools/rag_tool.py", "resource = resolve_for_rag(kb_name)"), cite("deeptutor/tools/rag_tool.py", "kb_name = resource.name")]
H[(K, "search_kiwix_articles")] = v(FP, "search_kiwix_articles: kb_ref is resolved through the access-checked registry before RAG uses it", [cite(K, "entry = resolve_kb_metadata(kb_ref)")] + RAG + REGISTRY[:2])
for fn in ["edit_text", "edit_text_react"]:
    H[("deeptutor/api/routers/co_writer.py", fn)] = v(FP, f"{fn}: the knowledge-base name reaches RAG only through rag_search, which resolves it against the access-checked registry", RAG + REGISTRY[:2])
FP_PREV = "deeptutor/api/routers/file_preview.py"
H[(FP_PREV, "preview_office_source")] = v(FP, "preview_office_source accepts only same-origin local file URLs matched by fixed patterns and re-enters the registry and containment checks of the target routes",
    [cite(FP_PREV, "if parsed.scheme or parsed.netloc or parsed.fragment or not parsed.path.startswith(\"/\"):"),
     cite(FP_PREV, 're.fullmatch(r"/api/knowledge-bases/([^/]+)/files/(.+)", path)')] + CONTAIN[:1] + REGISTRY[:1])
MP = "deeptutor/api/routers/mastery_path.py"
for fn in ["get_progress_map", "get_progress_board"]:
    H[(MP, fn)] = v(FP, f"{fn}: book_id is rejected if it contains '/', '\\\\', '..' or ':' before any path is built",
                    [cite("deeptutor/learning/storage.py", 'if not value or "/" in value or "\\\\" in value or ".." in value or ":" in value:')])
H[("deeptutor/api/routers/multi_user.py", "put_user_grants")] = v(FP, "put_user_grants is admin-only and each material id must exist in the admin reading manifest before a path is built",
    [cite("deeptutor/api/routers/multi_user.py", "_: object = Depends(require_admin),"), cite("deeptutor/api/routers/multi_user.py", "admin_store.manifest(material_id)")])
H[("deeptutor/api/routers/outputs.py", "read_output")] = v(FP, "read_output requires authentication and serves only paths that resolve inside the public outputs root",
    [cite("deeptutor/api/routers/outputs.py", "_auth: TokenPayload | None = Depends(require_auth),"), cite("deeptutor/services/path_service.py", "relative = candidate.relative_to(root)")])
PS, SS = "deeptutor/services/persona/service.py", "deeptutor/services/skill/service.py"
for fn in ["get_persona", "create_persona", "update_persona", "delete_persona"]:
    H[("deeptutor/api/routers/personas.py", fn)] = v(FP, f"{fn}: persona names must match ^[a-z0-9][a-z0-9-]{{0,63}}$ before any path is built", [cite(PS, "if not _NAME_RE.match(candidate):"), cite(PS, "return self._root / self._validate_name(name)")])
for fn in ["get_skill", "create_skill", "update_skill", "delete_skill"]:
    H[("deeptutor/api/routers/skills.py", fn)] = v(FP, f"{fn}: skill names must match ^[a-z0-9][a-z0-9-]{{0,63}}$ before any path is built", [cite(SS, "if not _NAME_RE.match(candidate):"), cite(SS, "return self._root / self._validate_name(name)")])
PR, PW = "deeptutor/api/routers/partners.py", "deeptutor/services/partners/workspace.py"
H[(PR, "create_partner")] = v(FP, "create_partner derives the partner id with slugify_partner_id and persona names pass the persona name pattern",
    [cite(PR, "partner_id = slugify_partner_id(payload.partner_id or payload.name)"), cite(PS, "if not _NAME_RE.match(candidate):")])
H[(PR, "delete_partner_asset")] = v(FP, "delete_partner_asset rejects names containing '/', '\\\\' or a leading '.'", [cite(PW, 'if "/" in name or "\\\\" in name or name.startswith("."):')])
H[(PR, "add_partner_assets")] = v(CONF, "add_partner_assets passes request-supplied skill and notebook names into filesystem paths without validation (knowledge bases are registry-checked, skills and notebooks are not). A caller who can manage a partner can make the server copy files from, and create files at, locations outside the partner workspace. Report upstream privately.",
    [cite(PR, "skills: list[str] = Field(default_factory=list)"), cite(PR, "notebooks: list[str] = Field(default_factory=list)"),
     cite(PW, 'src_file = src_dir / f"{notebook_id}.json"'), cite(PW, 'dst = _partner_path_service(partner_id).get_workspace_dir() / "skills" / skill_name'),
     cite(PW, 'own = _requester_path_service().get_workspace_dir() / "skills" / skill_name')], "high",
    {"text": "Only people who can manage a partner can reach this, and in a single-user install that is the owner of the machine. Run DeepTutor single-user (auth off is acceptable only when bound to 127.0.0.1), and do not give untrusted people accounts that can own or manage partners until upstream validates these names.",
     "evidence": [cite(PR, '"""Path dependency: the caller owns the partner (or is an admin)."""'), cite(PR, '@router.post("/{partner_id}/assets", dependencies=_MANAGEABLE)')]})
H[("deeptutor/api/routers/plugins.py", "uninstall_plugin")] = v(FP, "uninstall_plugin only removes a plugin id that has a managed installation record in the registry state",
    [cite("deeptutor/plugins/lifecycle.py", 'row = state.get("plugins", {}).get(plugin_id)'), cite("deeptutor/plugins/lifecycle.py", "has no managed installation")])
H[("deeptutor/api/routers/question.py", "websocket_mimic_generate")] = v(FP, "the user-supplied path contributes only its final name component (Path(...).name) to a prefixed directory name under the mimic output root",
    [cite("deeptutor/api/routers/question.py", 'batch_dir = _mimic_output_dir() / f"mimic_{timestamp}_{Path(paper_path).name}"')])
ST = "deeptutor/api/routers/settings.py"
MM = "deeptutor/services/parsing/engines/mineru/models.py"
H[(ST, "start_mineru_models_download")] = v(FP, "admin-only settings route; it runs only an executable with the fixed name mineru-models-download (next to the admin-configured CLI or on PATH), with allow-listed arguments and shell=False. Choosing which local install to use is the intended admin capability.",
    [cite(ST, "_require_settings_admin()", after=1682), cite(MM, "sibling = Path(configured).expanduser().parent / DOWNLOADER_NAME"),
     cite(MM, "mt = model_type if model_type in MODEL_TYPES else \"pipeline\""), cite(MM, "src = source if source in DOWNLOAD_SOURCES else \"huggingface\""), cite(MM, "shell=False,")])
H[(ST, "test_mineru_connection")] = v(FP, "admin-only settings route that probes the admin-configured local CLI path; intended capability",
    [cite(ST, "_require_settings_admin()", after=1735)])
H[(ST, "fetch_models_from_provider")] = v(FP, "admin-only route that queries the model provider endpoint the admin is configuring; the outbound URL is intended input. Exposure to other callers is covered by the review finding on default network exposure.",
    [cite(ST, "_require_settings_admin()", after=2113)])
VL = "deeptutor/api/routers/video_learning.py"
for fn in ["get_video_material", "refresh_video_transcript", "save_video_progress", "list_video_notes"]:
    H[(VL, fn)] = v(FP, f"{fn}: material ids must fully match MATERIAL_ID_RE before a path is built", [cite("deeptutor/video_learning/service.py", 'if not MATERIAL_ID_RE.fullmatch(material_id or ""):')])
VZ = "deeptutor/api/routers/visualizers.py"
H[(VZ, "uninstall_visualizer")] = v(FP, "the resolved target must be inside the visualizer root and contain visualizer.json", [cite("deeptutor/visualizers/store.py", "if not target.is_relative_to(self.root) or target == self.root:")])
H[(VZ, "get_visualizer_asset")] = v(FP, "the visualizer id must be an installed user visualizer in the registry, and the asset must resolve inside that package",
    [cite("deeptutor/visualizers/registry.py", 'if plugin is None or plugin.origin != "user":'), cite("deeptutor/visualizers/store.py", "if not package.is_dir() or not candidate.is_relative_to(package) or not candidate.is_file():")])
WS = "deeptutor/api/routers/workspace.py"
H[(WS, "download_workspace_export")] = v(FP, "operation ids must be 32 lowercase hex characters", [cite("deeptutor/services/workspace/data_migration.py", 'if len(operation_id) != 32 or any(c not in "0123456789abcdef" for c in operation_id):')])
H[(WS, "read_workspace_item")] = v(FP, "item ids must match wsi_<32 hex> and the blob must resolve inside the store root",
    [cite("deeptutor/services/workspace/service.py", 're.fullmatch(r"wsi_[0-9a-f]{32}", workspace_item_id)'), cite("deeptutor/services/workspace/service.py", "blob.relative_to(root.resolve())")])
for fn in ["create_workspace", "validate_workspace", "update_workspace"]:
    H[(WS, fn)] = v(FP, f"{fn}: the workspace folder is the intended user-chosen location; this is configuration, not traversal. Exposure to other callers is covered by the review finding on default network exposure.", [cite(WS, f"def {fn}(")])
SR = "deeptutor/services/sandbox/runner/server.py"
H[(SR, "do_POST")] = v(FP, "the sandbox runner exists to execute commands inside a dedicated container that is not published to the host, drops all capabilities and runs read-only",
    [cite(SR, "only place where untrusted shell commands are actually executed"), cite("docker-compose.yml", "No `ports:` — intentionally not published to the host."),
     cite("docker-compose.yml", "read_only: true")])
H[("deeptutor/api/routers/reading.py", "import_zim_article")] = v(FP, "the article path is validated by validate_article_path and the host is the configured kiwix-serve instance of a registry-resolved knowledge base",
    [cite("deeptutor/api/routers/reading.py", "validate_article_path,"), cite("deeptutor/api/routers/reading.py", "from deeptutor.multi_user.knowledge_access import manager_for_resource, resolve_kb")])

# Sources that are not route handlers (path:line keys)
P = {}
for p, l, why, c in [
    ("tests/services/mcp/test_secrets.py", None, "test-only source", [cite("tests/services/mcp/test_secrets.py", "def test_a_partial_edit_does_not_clear_the_other_fields")]),
    ("tests/services/codex_auth/test_credential_location.py", None, "test-only source", [cite("tests/services/codex_auth/test_credential_location.py", "def test_relocation_is_idempotent")]),
]:
    P[p] = v(FP, why, c)
LOGS = {
 "py/clear-text-logging-sensitive-data@deeptutor/services/mcp/secrets.py": ("the log line records the server and field names of a secret reference, not the secret value",
    [cite("deeptutor/services/mcp/secrets.py", 'match.group("server"),'), cite("deeptutor/services/mcp/secrets.py", 'match.group("field"),')]),
 "py/clear-text-logging-sensitive-data@deeptutor/api/security_guard.py": ("the logged value is the trusted-proxy address list from configuration, not a credential",
    [cite("deeptutor/api/security_guard.py", 'settings["trusted_proxies"],')]),
 "py/clear-text-logging-sensitive-data@deeptutor/services/codex_auth/service.py": ("the log lines record the directory paths of the credential store, not credential contents",
    [cite("deeptutor/services/codex_auth/service.py", 'logger.warning("Could not relocate Codex credentials %s -> %s", legacy.root, target)'),
     cite("deeptutor/services/codex_auth/service.py", 'logger.info("Relocated Codex credentials out of the sandbox-visible tree: %s", target)')]),
 "py/weak-sensitive-data-hashing@deeptutor/learning/assessment.py": ("SHA-1 (usedforsecurity=False) derives a stable assessment id from a session id; it is not protecting a secret",
    [cite("deeptutor/learning/assessment.py", 'return sha1(raw.encode("utf-8"), usedforsecurity=False).hexdigest()')]),
 "py/weak-sensitive-data-hashing@deeptutor/runtime/agentic/client.py": ("a truncated SHA-256 fingerprint of the API key is used only as an in-memory client cache key; no password is stored or verified",
    [cite("deeptutor/runtime/agentic/client.py", 'secret = hashlib.sha256(serialized_key.encode("utf-8")).hexdigest()[:16]')]),
 "py/weak-sensitive-data-hashing@deeptutor/services/llm/provider_factory.py": ("a truncated SHA-256 fingerprint of the API key is used only as a provider cache key; no password is stored or verified",
    [cite("deeptutor/services/llm/provider_factory.py", 'return hashlib.sha256(serialized.encode("utf-8")).hexdigest()[:16]'), cite("deeptutor/services/llm/provider_factory.py", "_secret_fingerprint(config.api_key),")]),
 "js/insufficient-password-hash@packages/chat-engine/src/providers/limits.ts": ("the API key is part of a cache-key fingerprint, not a stored password hash",
    [cite("packages/chat-engine/src/providers/limits.ts", "config.apiKey,")]),
 "js/insecure-randomness@web/app/(workspace)/partners/groups/%5BgroupId%5D/page.tsx": ("Math.random builds client-side display/draft ids, not secrets or tokens",
    [cite("web/lib/partner-groups-api.ts", "const created = `group-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10")]),
 "js/insecure-randomness@web/app/(workspace)/partners/%5BpartnerId%5D/page.tsx": ("Math.random builds a client session label, not a secret or token",
    [cite("web/lib/partner-session.ts", "return `web-${Math.random().toString(36).slice(2, 10)}`;")]),
 "py/incomplete-url-substring-sanitization@deeptutor/runtime/agentic/client.py": ("the substring test selects provider-specific behaviour; it is not an access or trust decision",
    [cite("deeptutor/runtime/agentic/client.py", 'and "api.openai.com" in endpoint')]),
 "py/incomplete-url-substring-sanitization@deeptutor/runtime/ts_engine/config.py": ("the substring test selects provider-specific behaviour; it is not an access or trust decision",
    [cite("deeptutor/runtime/ts_engine/config.py", '".openai.azure.com" in str(config.effective_url)')]),
 "py/incomplete-url-substring-sanitization@deeptutor/services/llm/provider_core/openai_compat_provider.py": ("the substring test selects provider-specific behaviour; it is not an access or trust decision",
    [cite("deeptutor/services/llm/provider_core/openai_compat_provider.py", 'return "api.openai.com" in base')]),
 "py/incomplete-url-substring-sanitization@deeptutor/services/rag/pipelines/graphrag/provider.py": ("the substring test selects provider-specific behaviour; it is not an access or trust decision",
    [cite("deeptutor/services/rag/pipelines/graphrag/provider.py", 'if "api.deepseek.com" in api_base.lower():')]),
 "py/incomplete-url-substring-sanitization@deeptutor/knowledge/manager.py": ("the substring test chooses how to parse a repository reference; it is not an access or trust decision",
    [cite("deeptutor/knowledge/manager.py", 'if "github.com/" in repo_clean:')]),
}
NA = {
 "py/weak-cryptographic-algorithm@deeptutor/partners/channels/weixin.py": ("AES-128-ECB is mandated by the WeChat CDN media protocol and is used only by the optional WeChat channel; DeepTutor cannot choose another mode there",
    [cite("deeptutor/partners/channels/weixin.py", "# AES-128-ECB is mandated by the WeChat CDN media protocol")]),
}
DEP = {
 "GHSA-ghv9-86vm-4v8m:npm/cross-spawn@7.0.6": ("not_applicable", "cross-spawn is reached only through the desktop app's dev-time packager (@electron/packager), whose arguments come from the packaging script, not from users of the installed app",
    [cite("apps/desktop/package.json", '"@electron/packager"')]),
 "PYSEC-2026-1325:PyPI/ecdsa@0.9.0": ("not_applicable", "Minerva is a timing attack on ECDSA P-256 signing. DeepTutor signs and verifies its tokens only with HMAC (HS256) and encrypts handoff tickets with 'dir'; ecdsa is never used for signing.",
    [cite("deeptutor/services/auth.py", '_ALGORITHM = "HS256"'), cite("deeptutor/services/auth.py", "algorithms=[_ALGORITHM]")]),
 "GHSA-wj6h-64fc-37mp:PyPI/ecdsa@0.9.0": ("not_applicable", "Same Minerva timing attack (alias); DeepTutor uses only HS256 and 'dir'.",
    [cite("deeptutor/services/auth.py", '_ALGORITHM = "HS256"')]),
 "GHSA-3qf3-8w2g-rqmx:PyPI/python-jose@3.5.0": ("not_applicable", "The bypass needs the verifier to hold an asymmetric (DER) public key. DeepTutor verifies only with a server-side HMAC secret and a fixed HS256 allow-list; JWE tickets use 'dir'.",
    [cite("deeptutor/services/auth.py", '_ALGORITHM = "HS256"'), cite("deeptutor/services/auth.py", "algorithms=[_ALGORITHM]"), cite("deeptutor/multi_user/session_handoff.py", 'algorithm="dir"')]),
 "PYSEC-2026-4298:PyPI/python-jose@3.5.0": ("not_applicable", "Alias of GHSA-3qf3-8w2g-rqmx; same evidence.",
    [cite("deeptutor/services/auth.py", "algorithms=[_ALGORITHM]")]),
}

XL = "web/components/chat/preview/previewers/XlsxPreview.tsx"
BROWSER_EXCEL = [cite(XL, '"use client";'), cite(XL, 'const mod = await import("exceljs");')]
DEP["GHSA-2756-j7rr-9464:npm/unzipper@0.10.14"] = ("not_applicable", "Zip Slip needs unzipper's filesystem extraction in Node. unzipper arrives only through exceljs, and the web app loads exceljs solely by dynamic import inside a client-side previewer that runs in the browser, where no filesystem extraction exists.", BROWSER_EXCEL)
DEP["GHSA-px8p-9vwx-vf98:npm/fflate@0.8.2"] = ("not_applicable", "fflate arrives only through jspdf, and a repository-wide search finds jspdf imported only by end-to-end test audits, not by application code.",
    [cite("web/tests/e2e/reading-pdf-zoom.audit.ts", 'import { jsPDF } from "jspdf";'), cite("web/tests/e2e/pdf-reading-resize.audit.ts", 'import { jsPDF } from "jspdf";')])
for adv in ["GHSA-6j4f-fj2g-mc7p", "GHSA-mh99-v99m-4gvg", "GHSA-qhr7-859c-m2p7", "GHSA-rgw5-rvv9-x895"]:
    for ver in ["1.1.14", "2.1.1"]:
        DEP[f"{adv}:npm/brace-expansion@{ver}"] = ("not_applicable", "brace-expansion is a denial-of-service risk only when expanding attacker-supplied patterns. Its runtime path is exceljs > archiver/unzipper > glob/minimatch (Node filesystem globbing over library-chosen patterns); exceljs runs only in a browser previewer, and the remaining paths are dev tooling (eslint, openapi-typescript).",
            BROWSER_EXCEL + [cite("web/package.json", '"exceljs": "^4.4.0",')])

dec = json.load(open(DEC))
entries, skipped = [], []
for g in dec["ledger"]:
    if not (g.get("state") == "unresolved" and g.get("material")):
        continue
    key = g["key"]
    if g["analyzer"].startswith("osv"):
        if key in DEP:
            d, why, c = DEP[key]
            entries.append({"key": key, "disposition": d, "rationale": why, "evidence": c})
        else:
            skipped.append(key)
        continue
    if g["analyzer"] != "codeql":
        skipped.append(key); continue
    if key in LOGS or key in NA:
        why, c = (LOGS.get(key) or NA.get(key))
        e = {"key": key, "disposition": FP if key in LOGS else "not_applicable", "rationale": why, "evidence": c,
             "sources_reviewed": g.get("flow_sources") or []}
        entries.append(e); continue
    if g["rule"] not in ("py/path-injection", "py/command-line-injection", "py/full-ssrf", "py/partial-ssrf"):
        skipped.append(key); continue  # handler verdicts are about where paths, commands and URLs come from
    hmap = {s: (s.rsplit(":", 1)[0], fn) for s, fn in (g.get("flow_source_handlers") or {}).items()}
    verdicts, missing = [], []
    for s in g.get("flow_sources") or []:
        path, fn = hmap.get(s, (s.rsplit(":", 1)[0], None))
        vv = H.get((path, fn)) or P.get(path)
        (verdicts if vv else missing).append(vv or s)
    if missing or not verdicts:
        skipped.append(key); continue
    conf = [x for x in verdicts if x["disposition"] == CONF]
    order = {"low": 0, "medium": 1, "high": 2, "critical": 3}
    cites, seen = [], set()
    for x in (conf or verdicts):
        for c in x["cites"]:
            k = (c["path"], c["lines"][0])
            if k not in seen:
                seen.add(k); cites.append(c)
    whys = list(dict.fromkeys(x["why"] for x in (conf or verdicts)))
    e = {"key": key, "disposition": CONF if conf else FP, "sources_reviewed": g["flow_sources"],
         "rationale": ("Confirmed: " if conf else "All data-flow sources are guarded or intended input. ") + " | ".join(whys)[:3000],
         "evidence": cites[:14]}
    if conf:
        e["assessed_severity"] = max((x["sev"] for x in conf), key=order.get)
        mits = [x["mitigation"] for x in conf if x.get("mitigation")]
        if mits and len(mits) == len([x for x in conf if order[x["sev"]] >= 2]) and mits:
            e["mitigation"] = mits[0]
    entries.append(e)

exposure = {
  "id": "default-network-exposure", "title": "Unauthenticated API listens on all network interfaces by default",
  "severity": "high", "disposition": CONF,
  "rationale": "Authentication is off by default and both the CLI server and Docker compose publish the backend on all interfaces. With auth off every caller is treated as the local admin, so anyone who can reach the port can use admin features by design, including linking any existing local folder into a knowledge base (no allow-list by default), changing provider endpoints and deleting data.",
  "evidence": [cite("deeptutor/services/config/runtime_settings.py", '"enabled": False,'), cite("deeptutor/services/auth.py", 'return TokenPayload(username=username or "local", role="admin", user_id="local-admin")'),
               cite("deeptutor_cli/main.py", 'host: str = typer.Option("0.0.0.0", help="Bind address.")'), cite("deeptutor/api/run_server.py", 'host="0.0.0.0",'),
               cite("docker-compose.ghcr.yml", '"${DEEPTUTOR_DOCKER_BACKEND_PORT:-8001}:${DEEPTUTOR_DOCKER_BACKEND_PORT:-8001}"'),
               cite("deeptutor/services/rag/linked_kb.py", "existing directory is permitted")],
  "mitigation": {"text": "Before first run, either enable authentication in the auth settings or start the server bound to 127.0.0.1 (deeptutor CLI --host 127.0.0.1; for Docker publish 127.0.0.1:8001:8001). Do not expose the port to untrusted networks.",
                 "evidence": [cite("deeptutor_cli/main.py", 'host: str = typer.Option("0.0.0.0", help="Bind address.")'), cite("deeptutor/services/auth.py", "AUTH_ENABLED: bool = bool(_AUTH_SETTINGS[\"enabled\"])")]}}
out = {"reviewer": "Claude (AI investigator, V2 experiment). Citations are re-verified by the engine; entries that fail are rejected.",
       "source_commit": COMMIT, "method": "per-source review of every CodeQL data-flow source; dependency advisories checked against how the program uses the package",
       "entries": entries, "additional_findings": [exposure], "not_reviewed": skipped}
json.dump(out, sys.stdout, indent=1)
print(f"entries={len(entries)} not_reviewed={len(skipped)}", file=sys.stderr)

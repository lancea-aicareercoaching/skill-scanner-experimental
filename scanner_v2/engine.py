"""Assess one existing scan folder and write decision-v2.json / decision-v2.md."""
import collections, os, datetime, json, pathlib, posixpath, re
from . import ENGINE_VERSION, decide, ingest, investigate, manifests, paths, render

CODE_EXT = {".py": "python", ".pyw": "python", ".js": "js", ".jsx": "js", ".mjs": "js", ".cjs": "js", ".ts": "js",
            ".tsx": "js", ".mts": "js", ".cts": "js", ".go": "go", ".rs": "rust", ".java": "java", ".kt": "kotlin",
            ".c": "c", ".cc": "cpp", ".cpp": "cpp", ".h": "c", ".hpp": "cpp", ".cs": "csharp", ".rb": "ruby",
            ".php": "php", ".swift": "swift", ".sh": "shell", ".ps1": "powershell"}
CODEQL_SUPPORTED = {"python", "js"}

def _gap(check, material, detail, next_step=None, status="gap"):
    return {"check": check, "status": status, "material": material, "detail": detail, "next_step": next_step}

def _language_coverage(tree):
    counts = collections.Counter()
    for p in tree:
        lang = CODE_EXT.get(posixpath.splitext(p)[1].lower())
        if lang and paths.classify(p) not in paths.NON_RUNTIME:
            counts[lang] += 1
    total = sum(counts.values())
    unsupported = {k: v for k, v in counts.items() if k not in CODEQL_SUPPORTED}
    return counts, total, unsupported

def assess_program(ev, src):
    result, report, records = ev["result"], ev["report"], ev["records"]
    repo = re.sub(r"^https://github.com/", "", result["repository_url"])
    commit = result["source_commit"]
    coverage, notes, out_extra = [], [], {}
    tree = src.source_tree(repo, commit)
    if ev["integrity"]["problems"]:
        coverage.append(_gap("evidence_integrity", True, "; ".join(ev["integrity"]["problems"]),
                             "re-run the scan; evidence pages are missing or do not verify"))
    # --- CodeQL coverage
    cq = report.get("codeql") or {}
    if cq.get("status") == "success":
        declared = cq.get("sarif_findings") or 0
        if declared and not records["codeql"]:
            coverage.append(_gap("codeql_evidence_unavailable", True, f"{declared} findings declared but no per-finding evidence published",
                                 "fresh V2 scan (older report format)"))
    else:
        coverage.append(_gap("codeql", True, f"CodeQL status {cq.get('status')}", "re-run CodeQL (V2 scan workflow)"))
    if tree is not None:
        counts, total, unsupported = _language_coverage(tree)
        share = sum(unsupported.values()) / total if total else 0
        if unsupported:
            coverage.append(_gap("codeql_language_coverage", share >= 0.10 and sum(unsupported.values()) >= 5,
                                 f"runtime code files in languages CodeQL was not configured for: {dict(unsupported)} ({share:.0%} of code files)",
                                 "add the language to the CodeQL matrix"))
        notes.append(f"language inventory from pinned tree: {dict(counts)}")
    else:
        coverage.append(_gap("language_inventory", False, "pinned file tree not retrievable here; unsupported-language coverage not verified",
                             status="limitation"))
    # --- dependency context
    inv_paths = sorted({paths.strip_prefix((r.get("inventory") or {}).get("path", "")) for r in records["osv"]} - {""})
    if tree is not None:
        manifest_paths = sorted(p for p in tree if manifests.is_manifest(p))
    else:
        probe = [n for v in manifests.KNOWN.values() for n in v] + ["requirements.txt", "requirements-dev.txt"]
        manifest_paths = sorted(set(inv_paths) | {n for n in probe if src.source_file(repo, commit, n) is not None})
    ctx = investigate.DependencyContext(src, repo, commit, tree)
    from .usage import UsageIndex
    ctx.usage = UsageIndex(src, repo, commit, tree)
    ctx.load(sorted(set(manifest_paths) | set(inv_paths)))
    if (ctx.declared or ctx.static_runtime_declaration) and not os.environ.get("V2_NO_RESOLVE"):
        pins = ctx.resolve()
        if pins is None:
            coverage.append(_gap("python_resolution", False, f"exact resolution unavailable ({ctx.resolution_note}); newest-allowed heuristic used",
                                 status="limitation"))
        else:
            notes.append(f"Python dependencies resolved to {len(pins)} exact versions: {ctx.resolution_note}")
    groups = investigate.codeql_groups(records["codeql"])
    osv = report.get("osv") or {}
    if osv.get("status") in ("success", "findings"):
        declared = osv.get("vulnerabilities") or 0
        if declared and not records["osv"]:
            coverage.append(_gap("osv_evidence_unavailable", True, f"{declared} matches declared but no per-finding evidence", "fresh V2 scan"))
        groups += investigate.osv_groups(records["osv"], ctx)
    else:
        python_manifests = [p for p in manifest_paths if posixpath.basename(p) in ("pyproject.toml", "setup.cfg") or "requirements" in posixpath.basename(p)]
        other = [p for p in manifest_paths if posixpath.basename(p) in manifests.KNOWN["other"] or posixpath.basename(p) in manifests.KNOWN["npm"]]
        if not manifest_paths and tree is not None:
            coverage.append(_gap("osv", False, "no dependency manifests in the pinned tree; dependency scan not applicable", status="not_applicable"))
        elif ctx.declared or ctx.optional:
            dgroups, info = investigate.declared_dependency_check(ctx, src)
            groups += dgroups
            notes.append(f"OSV produced no inventory; V2 checked {info['checked']} of {info['dependencies_declared']} declared PyPI dependencies at their default-install versions")
            out_extra["declared_dependency_check"] = info
            if not ctx.resolved:
                coverage.append(_gap("osv_transitive", False, "declared dependencies checked at default-install versions; transitive dependencies not resolved without a lockfile",
                                     status="limitation"))
            if info["unavailable"]:
                coverage.append(_gap("osv_declared_unavailable", True, f"could not check: {info['unavailable']}", "retry with OSV/registry access"))
            if other:
                coverage.append(_gap("osv_other_ecosystems", True, f"unchecked manifests: {other}", "add a lockfile-based OSV pass for these ecosystems"))
        else:
            coverage.append(_gap("osv", True, f"OSV incomplete and no parseable dependency declarations (manifests: {manifest_paths or 'unknown'})",
                                 "re-run OSV or add ecosystem support"))
    # --- embedded skills
    emb = report.get("embedded_skills") or {}
    for item in emb.get("results", []):
        groups += investigate.skill_groups(item.get("issues") or [], item.get("path"))
        if item.get("issues_truncated"):
            coverage.append(_gap("embedded_skill_issues_truncated", True, item.get("path"), "fresh scan with larger evidence bound"))
    if emb.get("status") in ("partial", "incomplete"):
        unscanned = (emb.get("discovered_count") or 0) - sum(1 for i in emb.get("results", []) if i.get("status") == "complete")
        coverage.append(_gap("embedded_skills", True, f"{unscanned} of {emb.get('discovered_count')} embedded SKILL.md files not fully inspected",
                             "V2 scans all discovered SKILL.md files in batches"))
    # --- distribution screening flags are security-relevant too
    dv = result.get("distribution_verification") or {}
    for flag in dv.get("flags") or []:
        disp = "unresolved" if "credential" in flag.get("reason", "") else "nonblocking_concern"
        groups.append({"analyzer": "screening", "key": f"screen:{flag.get('path')}", "file": flag.get("path"), "count": 1,
                       "severity": "high" if disp == "unresolved" else "low", "severity_source": "pattern",
                       "disposition": disp, "rationale": flag.get("reason")})
    notes.append({"declared_dependency_check": out_extra["declared_dependency_check"]} if out_extra else "dependency evidence from OSV inventory")
    return groups, coverage, notes, sorted(set(ctx.files_read))

def assess_skill(ev):
    result, report = ev["result"], ev["report"]
    groups = investigate.skill_groups(report.get("issues") or [], result.get("skill_path", "."))
    coverage = []
    insp = result.get("inspection") or {}
    if not insp.get("is_complete"):
        coverage.append(_gap("skillspector", True, f"inspection {insp.get('status')}", "re-run SkillSpector"))
    if report.get("suppressed_count"):
        coverage.append(_gap("suppressed_findings", True, f"{report['suppressed_count']} findings suppressed by heuristics",
                             "review suppressed findings"))
    return groups, coverage, ["AI skill: SkillSpector static analysis of the selected folder only"], []

def assess(folder, src, out_dir=None, v1_recommendation=None, review_ledger=None):
    ev = ingest.load(folder)
    result = ev["result"]
    state = result.get("state")
    kind = result.get("target_kind") or ("ai_skill" if result.get("skill_path") else "unknown")
    base = {"engine_version": ENGINE_VERSION, "assessed_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "scan_id": result.get("request_id"), "target_kind": kind, "repository_url": result.get("repository_url"),
            "source_commit": result.get("source_commit"), "skill_path": result.get("skill_path"),
            "original_evidence": {"folder": folder, "sha256": ev["integrity"]["files"],
                                  "pages_verified": ev["integrity"]["pages_verified"], "problems": ev["integrity"]["problems"]},
            "v1": {"state": state, "advisory": result.get("advisory"), "deployment_eligibility": result.get("deployment_eligibility"),
                   "recommendation": v1_recommendation}}
    if state in ("needs_selection", "scan_error") or kind == "unknown":
        decision = {"recommendation": None, "recommendation_key": None, "reason_code": "no_terminal_result"}
        groups, coverage, notes, files = [], [], [f"state {state}: no verdict"], []
    else:
        if kind == "ai_skill":
            groups, coverage, notes, files = assess_skill(ev)
        else:
            groups, coverage, notes, files = assess_program(ev, src)
            notes.append(_attach_flow_packets(folder, groups, src, result))
        review = None
        if review_ledger:
            from . import review as _review
            applied, rejected = _review.apply(groups, review_ledger, src, re.sub(r"^https://github.com/", "", result.get("repository_url", "")), result.get("source_commit"))
            review = {"applied": applied, "rejected": rejected, "reviewer": review_ledger.get("reviewer")}
        decision = decide.recommend(groups, coverage)
        if review:
            decision["review_ledger"] = review
    out = dict(base, coverage=coverage, notes=notes, decision=decision,
               severity_before=_severity_counts_v1(ev), severity_after=_severity_by_records(groups),
               severity_after_groups=dict(collections.Counter(g["severity"] for g in groups)),
               ledger=groups, candidate_files_read_as_text=files,
               limitations=["Static evidence only; no candidate code executed or installed.",
                            "Dispositions are automated and evidence-bounded; probable_material is not a confirmed exploit.",
                            "Default-install versions reflect registry state at assessment time.",
                            "Path context is heuristic and recorded per finding."])
    if kind == "software_program" and decision.get("recommendation_key"):
        out["publication"] = decide.publication(decision, result, ev["extra"])
    out["provenance"] = src.log
    if out_dir:
        d = pathlib.Path(out_dir)
        d.mkdir(parents=True, exist_ok=True)
        (d / "decision-v2.json").write_text(json.dumps(out, indent=1, default=list) + "\n")
        (d / "decision-v2.md").write_text(render.markdown(out))
        card = dict(decide.verdict_card(out), scan_id=out.get("scan_id"), repository_url=out.get("repository_url"),
                    source_commit=out.get("source_commit"), skill_path=out.get("skill_path"), engine_version=ENGINE_VERSION)
        (d / "verdict.json").write_text(json.dumps(card, indent=1) + "\n")
        _index(d, card)
    return out

def _index(out_dir, card):
    """results/by-target/<owner>__<repo>/<commit>[__<skill path>].json -> latest verdict for that exact target,
    so a repeat request for the same commit is answered without rescanning. One file per target: no write conflicts."""
    d = pathlib.Path(out_dir)
    if d.parent.name != "results" or not card.get("repository_url") or not card.get("source_commit"):
        return
    repo = re.sub(r"^https://github.com/", "", card["repository_url"]).strip("/").replace("/", "__")
    name = card["source_commit"] + (("__" + re.sub(r"[^A-Za-z0-9._-]+", "_", card["skill_path"])) if card.get("skill_path") else "")
    target = d.parent / "by-target" / repo / f"{name}.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        prev = json.loads(target.read_text())
        if prev.get("reviewed") and not card.get("reviewed") and prev.get("scan_id") != card.get("scan_id"):
            return  # an evidence-reviewed verdict for this exact target is not replaced by an unreviewed rescan
    target.write_text(json.dumps(dict(card, result_folder=f"results/{d.name}"), indent=1) + "\n")

def _attach_flow_packets(folder, groups, src, result):
    """Record every CodeQL data-flow source per group (so a review must cover all of them) and attach
    an investigation packet to each open material CodeQL group. Needs the SARIF kept by V2 scans."""
    sarifs = sorted(pathlib.Path(folder).glob("sarif/*.sarif"))
    if not sarifs:
        return "no SARIF in the scan folder; data-flow sources not recorded (V1 evidence keeps none)"
    from .flows import Packets
    repo = re.sub(r"^https://github.com/", "", result.get("repository_url", ""))
    commit = result.get("source_commit")
    P = Packets([json.loads(p.read_text()) for p in sarifs], lambda path: src.source_file(repo, commit, path))
    with_packets = 0
    for g in groups:
        if g["analyzer"] != "codeql":
            continue
        sources, packets = {}, []
        for line in g.get("lines") or []:
            pk = P.packet(g["rule"], g["file"], line)
            for s in pk["sources"]:
                sources[f"{s['path']}:{s['line']}"] = (s.get("handler") or {}).get("name")
            packets.append(pk)
        g["flow_sources"] = sorted(sources)
        g["flow_source_handlers"] = dict(sorted(sources.items()))
        if g["disposition"] in ("probable_material", "unresolved") and packets:
            g["investigation_packet"] = [{"sink": pk["sink"], "sources": [
                {k: s[k] for k in ("path", "line", "text", "kind", "handler")} | {"guard_hints": s["guard_hints"][:8]}
                for s in pk["sources"]]} for pk in packets[:20]]
            with_packets += 1
    return f"data-flow sources recorded from {len(sarifs)} SARIF file(s); investigation packets attached to {with_packets} open CodeQL groups"

def _severity_by_records(groups):
    c = collections.Counter()
    for g in groups:
        if g["analyzer"] in ("codeql", "osv"):
            c[g["severity"]] += g.get("count", 1)
    return dict(c)

def _severity_counts_v2_records(ev):
    from . import severity
    c = collections.Counter()
    for r in ev["records"]["codeql"]:
        c[severity.codeql_severity(r)[0]] += 1
    for r in ev["records"]["osv"]:
        c[severity.osv_severity(r)[0]] += 1
    return dict(c)

def _severity_counts_v1(ev):
    c = collections.Counter()
    for a in ("codeql", "osv"):
        for r in ev["records"][a]:
            c[r.get("severity_band", "unknown")] += 1
    return dict(c)

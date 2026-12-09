"""V2 fresh-scan helpers (trusted code). Candidate code is never imported, built or executed.

validate   -> resolve the request to a pinned public commit
summarize  -> build result.json/report.json + evidence pages from analyzer outputs, fixing the
              V1 evidence defects (CodeQL rule metadata, GHSA severity labels, OSV no-inventory status)
"""
import collections, hashlib, json, os, pathlib, re, subprocess, sys, urllib.parse, urllib.request

PIPELINE = "program-v2exp"
ROOT = pathlib.Path("v2-results")
ID = re.compile(r"[a-z0-9][a-z0-9-]{7,63}$")
PART = re.compile(r"[A-Za-z0-9_.-]{1,100}$")
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from scanner_v2 import severity  # noqa: E402

def _out(**kv):
    with open(os.environ["GITHUB_OUTPUT"], "a") as f:
        for k, v in kv.items():
            f.write(f"{k}={v}\n")

def load_request():
    if os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch":
        return os.environ["SCAN_REQUEST_ID"], {"repository_url": os.environ.get("SCAN_REPOSITORY_URL", ""), "ref": os.environ.get("SCAN_REF") or "HEAD"}
    changed = subprocess.check_output(["git", "diff-tree", "--no-commit-id", "--name-only", "--diff-filter=A", "-r", os.environ["GITHUB_SHA"]], text=True).splitlines()
    matched = [p for p in changed if re.fullmatch(r"requests/scan/[a-z0-9][a-z0-9-]{7,63}\.json", p)]
    if len(matched) != 1:
        raise SystemExit("Exactly one new requests/scan/<id>.json file is required")
    p = pathlib.Path(matched[0])
    if p.stat().st_size > 4096:
        raise SystemExit("Request too large")
    return p.stem, json.loads(p.read_text())

def validate():
    rid, req = load_request()
    if not ID.fullmatch(rid) or not rid.startswith("scan-"):
        raise SystemExit("Request ID must look like scan-YYYYMMDD-xxxx (lowercase)")
    if not isinstance(req, dict) or set(req) - {"repository_url", "ref"}:
        raise SystemExit("Only repository_url and ref are allowed")
    u = urllib.parse.urlsplit(req.get("repository_url", ""))
    parts = u.path.strip("/").removesuffix(".git").split("/")
    if u.scheme != "https" or u.netloc != "github.com" or u.username or u.password or u.query or u.fragment or len(parts) != 2:
        raise SystemExit("Supply a public https://github.com/<owner>/<repo> root URL")
    if not all(PART.fullmatch(x) and x not in (".", "..") for x in parts):
        raise SystemExit("Invalid repository")
    repo = "/".join(parts)
    ref = req.get("ref") or "HEAD"
    if not isinstance(ref, str) or not 1 <= len(ref) <= 200 or any(ord(c) < 32 for c in ref):
        raise SystemExit("Invalid ref")
    h = {"Accept": "application/vnd.github+json", "User-Agent": "skill-scanner-v2-experimental",
         "Authorization": "Bearer " + os.environ["GH_READ_TOKEN"]}
    meta = json.load(urllib.request.urlopen(urllib.request.Request("https://api.github.com/repos/" + repo, headers=h), timeout=30))
    if meta.get("private") is not False:
        raise SystemExit("Only public candidate repositories are supported")
    c = json.load(urllib.request.urlopen(urllib.request.Request(f"https://api.github.com/repos/{repo}/commits/{urllib.parse.quote(ref, safe='')}", headers=h), timeout=30))
    sha = c["sha"]
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise SystemExit("Unverified commit")
    d = ROOT / rid
    d.mkdir(parents=True, exist_ok=True)
    (d / "request.json").write_text(json.dumps({"request_id": rid, "repository_url": "https://github.com/" + repo,
                                                "requested_ref": ref, "source_commit": sha, "pipeline_version": PIPELINE}, indent=2) + "\n")
    _out(request_id=rid, repository=repo, source_commit=sha)

def _rule_for(run, res):
    """Resolve a result's rule. CodeQL stores query metadata in tool.extensions[].rules and points
    to it with result.rule.{index, toolComponent.index}; V1 only looked in tool.driver.rules."""
    tool = run.get("tool", {})
    driver, exts = tool.get("driver", {}), tool.get("extensions", []) or []
    ref = res.get("rule") or {}
    tc = (ref.get("toolComponent") or {}).get("index")
    comp = exts[tc] if isinstance(tc, int) and 0 <= tc < len(exts) else driver
    idx = ref.get("index", res.get("ruleIndex"))
    rules = comp.get("rules", []) or []
    if isinstance(idx, int) and 0 <= idx < len(rules) and rules[idx].get("id") == res.get("ruleId"):
        return rules[idx]
    for c in [driver] + exts:
        for r in c.get("rules", []) or []:
            if r.get("id") == res.get("ruleId"):
                return r
    return {}

def sarif_records(folder):
    out = []
    for path in sorted((folder / "sarif").rglob("*.sarif")) if (folder / "sarif").exists() else []:
        for run in json.loads(path.read_text()).get("runs", []):
            for res in run.get("results", []):
                rule = _rule_for(run, res)
                props = rule.get("properties", {})
                out.append({"rule": res.get("ruleId"), "level": res.get("level") or rule.get("defaultConfiguration", {}).get("level"),
                            "security_severity": props.get("security-severity"), "precision": props.get("precision"),
                            "help_uri": rule.get("helpUri"), "tags": props.get("tags"),
                            "message": str(res.get("message", {}).get("text", ""))[:2000],
                            "locations": (res.get("locations") or [])[:5], "location_count": len(res.get("locations") or []),
                            "has_code_flow": bool(res.get("codeFlows"))})
    return out

def osv_records(folder):
    f = folder / "osv.json"
    out = []
    if not f.is_file():
        return out, 0
    data = json.loads(f.read_text())
    sources = data.get("results", []) or []
    for group in sources:
        for pkg in group.get("packages", []):
            for v in pkg.get("vulnerabilities", []):
                out.append({"id": v.get("id"), "aliases": v.get("aliases", []), "package": pkg.get("package"),
                            "inventory": group.get("source"), "dependency_groups": pkg.get("dependency_groups"),
                            "summary": str(v.get("summary", ""))[:1500], "severity": v.get("severity"),
                            "database_specific": v.get("database_specific"), "withdrawn": v.get("withdrawn"),
                            "affected": v.get("affected", []), "affected_truncated": False, "references": v.get("references", [])[:15]})
    return out, len(sources)

def pages(folder, rid, commit, kind, records, budget=400_000):
    prio = {"critical": 0, "high": 1, "unknown": 2, "medium": 3, "low": 4, "none": 5}
    def band(r):
        return (severity.codeql_severity(r)[0] if kind == "codeql" else severity.osv_severity(r)[0])
    rows = sorted((dict(r, severity_band=band(r)) for r in records), key=lambda r: prio.get(r["severity_band"], 2))
    out, batch, used = [], [], 0
    def flush():
        if not batch:
            return
        n = len(out) + 1
        name = f"evidence-{kind}-{n:06d}.json"
        payload = (json.dumps({"schema_version": 2, "request_id": rid, "source_commit": commit, "analyzer": kind,
                               "page": n, "records": batch}, separators=(",", ":")) + "\n").encode()
        (folder / name).write_bytes(payload)
        out.append({"path": name, "page": n, "count": len(batch), "sha256": hashlib.sha256(payload).hexdigest()})
    for r in rows:
        size = len(json.dumps(r).encode())
        if batch and used + size > budget:
            flush(); batch, used = [], 0
        batch.append(r); used += size
    flush()
    return {"total_records": len(rows), "included_records": sum(p["count"] for p in out), "truncated": False, "pages": out,
            "severity_counts": dict(collections.Counter(r["severity_band"] for r in rows))}

def summarize():
    rid = os.environ["REQUEST_ID"]
    folder = ROOT / rid
    req = json.loads((folder / "request.json").read_text())
    cq_status, osv_status, emb_status = (os.environ.get(k, "unknown") for k in ("CODEQL_STATUS", "OSV_STATUS", "EMBEDDED_STATUS"))
    cq = sarif_records(folder) if cq_status == "success" else []
    osv, sources = osv_records(folder) if osv_status in ("success", "findings") else ([], 0)
    langs = os.environ.get("CODEQL_LANGUAGES", "")
    report = {"schema_version": 2, "target_kind": "software_program", "request_id": rid, **req,
              "scan_mode": "static_code_and_dependency", "antivirus_included": False,
              "codeql": {"status": cq_status if (cq_status != "success" or (folder / "sarif").exists()) else "incomplete",
                         "languages": langs, "sarif_findings": len(cq) if cq_status == "success" else None},
              "osv": {"status": osv_status, "vulnerabilities": len(osv) if osv_status in ("success", "findings") else None,
                      "sources_checked": sources}}
    if osv_status == "no_inventory":
        report["osv"]["explanation"] = "OSV-Scanner found no lockfile or recognised manifest; V2 checks declared dependencies instead"
    emb_file = folder / "skills.json"
    report["embedded_skills"] = json.loads(emb_file.read_text()) if emb_status == "success" and emb_file.is_file() else {"status": "incomplete", "results": []}
    incomplete = cq_status != "success" or osv_status not in ("success", "findings", "no_inventory") or report["embedded_skills"]["status"] in ("partial", "incomplete")
    findings = bool(cq or osv or any((i.get("findings") or 0) for i in report["embedded_skills"].get("results", [])))
    report["state"] = "incomplete" if incomplete else "needs_review" if findings else "no_findings"
    report["contextual_evidence"] = {"schema_version": 2, "request_id": rid, "source_commit": req["source_commit"],
                                     "codeql": pages(folder, rid, req["source_commit"], "codeql", cq),
                                     "osv": pages(folder, rid, req["source_commit"], "osv", osv)}
    dist = folder / "distribution.json"
    if dist.is_file():
        report["distribution_verification"] = json.loads(dist.read_text())
    report["run_url"] = f"{os.environ.get('GITHUB_SERVER_URL')}/{os.environ.get('GITHUB_REPOSITORY')}/actions/runs/{os.environ.get('GITHUB_RUN_ID')}"
    result = {k: report[k] for k in ("schema_version", "target_kind", "request_id", "repository_url", "source_commit", "scan_mode",
                                     "state", "codeql", "osv", "antivirus_included", "run_url")}
    result["pipeline_version"] = PIPELINE
    result["embedded_skills"] = {k: report["embedded_skills"].get(k) for k in ("status", "discovered_count", "selected_count")}
    if "distribution_verification" in report:
        result["distribution_verification"] = report["distribution_verification"]
    (folder / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    (folder / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print("state:", report["state"])

if __name__ == "__main__":
    {"validate": validate, "summarize": summarize}[sys.argv[1]]()

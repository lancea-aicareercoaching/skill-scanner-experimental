"""V2 AI-skill scan helpers: validate the request, then wrap a SkillSpector JSON report
into the same result/report shape the decision engine reads. Nothing in the skill is executed."""
import json, os, pathlib, re, sys, urllib.parse, urllib.request

ROOT = pathlib.Path("v2-results")

def validate():
    rid = os.environ["SCAN_REQUEST_ID"]
    if not re.fullmatch(r"scan-[a-z0-9-]{8,60}", rid):
        raise SystemExit("bad request id")
    u = urllib.parse.urlsplit(os.environ["SCAN_REPOSITORY_URL"])
    parts = u.path.strip("/").split("/")
    if u.scheme != "https" or u.netloc != "github.com" or len(parts) != 2 or u.query or u.fragment or u.username:
        raise SystemExit("Supply https://github.com/<owner>/<repo>")
    repo = "/".join(parts)
    path = os.environ.get("SCAN_SKILL_PATH") or "."
    if path.startswith("/") or "\\" in path or ".." in path.split("/") or not re.fullmatch(r"[A-Za-z0-9_.@+/ -]{1,300}", path):
        raise SystemExit("Invalid skill_path")
    h = {"Authorization": "Bearer " + os.environ["GH_READ_TOKEN"], "User-Agent": "skill-scanner-v2-experimental"}
    meta = json.load(urllib.request.urlopen(urllib.request.Request("https://api.github.com/repos/" + repo, headers=h), timeout=30))
    if meta.get("private") is not False:
        raise SystemExit("Only public candidates")
    ref = os.environ.get("SCAN_REF") or "HEAD"
    sha = json.load(urllib.request.urlopen(urllib.request.Request(
        f"https://api.github.com/repos/{repo}/commits/{urllib.parse.quote(ref, safe='')}", headers=h), timeout=30))["sha"]
    with open(os.environ["GITHUB_OUTPUT"], "a") as f:
        f.write(f"request_id={rid}\nrepository={repo}\nsource_commit={sha}\nskill_path={path}\n")

def wrap():
    rid, repo, sha, path = (os.environ[k] for k in ("REQUEST_ID", "REPOSITORY", "SOURCE_COMMIT", "SKILL_PATH"))
    d = ROOT / rid
    rep_file = d / "skillspector.json"
    report = json.loads(rep_file.read_text()) if rep_file.is_file() else {}
    comp = report.get("analysis_completeness") or {}
    ok = bool(report.get("execution_successful")) and comp.get("is_complete") is True
    issues = report.get("issues") or []
    result = {"schema_version": 1, "request_id": rid, "target_kind": "ai_skill", "pipeline_version": "skill-v2exp",
              "repository_url": "https://github.com/" + repo, "source_commit": sha, "skill_path": path,
              "state": ("needs_review" if issues else "no_findings") if ok else "incomplete",
              "inspection": {k: comp.get(k) for k in ("status", "is_complete", "coverage_percent")},
              "finding_count": len(issues), "risk_assessment": report.get("risk_assessment"),
              "scanner_commit": "a09091e0ebf6c96ff327457529d7b0d372125884",
              "run_url": f"{os.environ.get('GITHUB_SERVER_URL')}/{os.environ.get('GITHUB_REPOSITORY')}/actions/runs/{os.environ.get('GITHUB_RUN_ID')}"}
    (d / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    (d / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    rep_file.unlink(missing_ok=True)

if __name__ == "__main__":
    {"validate": validate, "wrap": wrap}[sys.argv[1]]()

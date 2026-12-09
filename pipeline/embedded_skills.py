"""Static SkillSpector inspection of every embedded skill folder (SKILL.md plus adjacent files).

V1 copied only the SKILL.md text and stopped at 12 skills. V2 copies the whole skill folder
(bounded, regular files only, no symlinks) and scans up to MAX_SKILLS. Nothing is executed:
SkillSpector runs with --no-llm on copied bytes.
"""
import hashlib, json, os, pathlib, re, shutil, subprocess, tempfile

ROOT = pathlib.Path("v2-results")
MAX_SKILLS, MAX_FILES, MAX_BYTES = 100, 150, 10 * 1024 * 1024
EXCLUDED = {".git", ".venv", "venv", "node_modules", "dist", "build", "__pycache__"}

def main():
    rid = os.environ["REQUEST_ID"]
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{7,63}", rid):
        raise SystemExit("bad id")
    cand = pathlib.Path("candidate")
    found = sorted(p for p in cand.rglob("SKILL.md") if not any(x in EXCLUDED for x in p.relative_to(cand).parts))
    rec = {"status": "none_found" if not found else "complete", "discovered_count": len(found), "scan_limit": MAX_SKILLS,
           "selected_count": min(len(found), MAX_SKILLS), "scope": "embedded skill folder (SKILL.md and adjacent files, bounded)", "results": []}
    if len(found) > MAX_SKILLS:
        rec["status"] = "partial"
    for skill in found[:MAX_SKILLS]:
        rel = skill.relative_to(cand).as_posix()
        item = {"path": rel, "status": "incomplete", "findings": None}
        rec["results"].append(item)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                dst = pathlib.Path(tmp) / "skill"
                files = [f for f in skill.parent.rglob("*") if f.is_file() and not f.is_symlink()
                         and not any(x in EXCLUDED for x in f.relative_to(skill.parent).parts)]
                if len(files) > MAX_FILES or sum(f.stat().st_size for f in files) > MAX_BYTES:
                    files = [skill]
                    item["scope"] = "SKILL.md only (folder exceeds bounds)"
                for f in files:
                    t = dst / f.relative_to(skill.parent)
                    t.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(f, t)
                item["files_scanned"] = len(files)
                item["sha256"] = hashlib.sha256(skill.read_bytes()).hexdigest()
                out = pathlib.Path(tmp) / "report.json"
                p = subprocess.run(["skillspector", "scan", str(dst), "--no-llm", "--format", "json", "--output", str(out)],
                                   capture_output=True, timeout=300)
                if p.returncode not in (0, 1) or not out.exists():
                    item["error"] = "analyzer failed"; rec["status"] = "partial"; continue
                d = json.loads(out.read_text())
                comp = d.get("analysis_completeness", {})
                item["status"] = "complete" if d.get("execution_successful") and comp.get("is_complete") else "incomplete"
                if item["status"] != "complete":
                    rec["status"] = "partial"
                issues = d.get("issues", [])
                item.update(findings=len(issues), issues=issues[:200], issues_included=min(len(issues), 200),
                            issues_truncated=len(issues) > 200, risk_severity=(d.get("risk_assessment") or {}).get("severity"),
                            analysis_completeness={k: comp.get(k) for k in ("status", "is_complete", "coverage_percent")})
        except (OSError, ValueError, subprocess.TimeoutExpired) as e:
            item["error"] = str(e)[:200]; rec["status"] = "partial"
    (ROOT / rid).mkdir(parents=True, exist_ok=True)
    (ROOT / rid / "skills.json").write_text(json.dumps(rec, indent=2) + "\n")
    print(rec["status"], len(found))

if __name__ == "__main__":
    main()

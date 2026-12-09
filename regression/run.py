"""Run the V2 engine on preserved V1 evidence and compare with expected outcomes.

Usage: python3 regression/run.py [--cache DIR] [--checkouts DIR]
Candidates are fetched as data (git fetch of one pinned commit; hooks disabled; nothing executed).
"""
import argparse, collections, hashlib, json, os, pathlib, subprocess, sys
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scanner_v2 import engine, ENGINE_VERSION
from scanner_v2.sources import Sources

def checkout(base, repo, commit):
    d = base / (repo.replace("/", "__") + "-" + commit[:12])
    if not (d / ".git").exists():
        d.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ, GIT_LFS_SKIP_SMUDGE="1")
        git = ["git", "-c", "core.hooksPath=/dev/null", "-C", str(d)]
        subprocess.run(["git", "init", "-q", str(d)], check=True)
        subprocess.run(git + ["fetch", "-q", "--depth", "1", f"https://github.com/{repo}", commit], check=True, env=env)
        subprocess.run(git + ["checkout", "-q", "FETCH_HEAD"], check=True, env=env)
    head = subprocess.run(["git", "-C", str(d), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    assert head == commit, "checkout mismatch"
    return d

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", default=str(ROOT / ".cache" / "net"))
    ap.add_argument("--checkouts", default=str(ROOT / ".cache" / "candidates"))
    a = ap.parse_args()
    cases = json.loads((ROOT / "regression" / "cases.json").read_text())["cases"]
    out_dir = ROOT / "regression" / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    rows, failures = [], 0
    for c in cases:
        folder = ROOT / c["folder"] if c.get("folder") else ROOT / "regression" / "v1-evidence" / c["scan_id"]
        before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in folder.iterdir() if p.is_file() and not p.name.startswith("decision-v2")}
        cand = c.get("candidate")
        src_dir = checkout(pathlib.Path(a.checkouts), cand["repo"], cand["commit"]) if cand else None
        ledger = json.loads((ROOT / c["ledger"]).read_text()) if c.get("ledger") else None
        slug = c.get("slug") or (c["scan_id"] + ("-ledger" if ledger else ""))
        commit = json.loads((folder / "result.json").read_text()).get("source_commit")
        d = engine.assess(str(folder.relative_to(ROOT)), Sources(a.cache, False, src_dir, commit), out_dir / slug,
                          c["v1"]["recommendation"], ledger)
        after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in folder.iterdir() if p.is_file() and not p.name.startswith("decision-v2")}
        got = {"recommendation": d["decision"].get("recommendation"), "publication": (d.get("publication") or {}).get("status")}
        checks = {"evidence_unchanged": before == after,
                  "recommendation": got["recommendation"] == c["expected"]["recommendation"],
                  "publication": got["publication"] == c["expected"]["publication"]}
        rev = d["decision"].get("review_ledger")
        if "ledger_applied" in c["expected"]:
            checks["ledger"] = rev is not None and len(rev["applied"]) == c["expected"]["ledger_applied"] and len(rev["rejected"]) == c["expected"]["ledger_rejected"]
        ok = all(checks.values())
        failures += not ok
        led = d.get("ledger", [])
        rows.append({"name": c["name"], "scan_id": c["scan_id"], "v1": c["v1"], "v2": got, "expected": c["expected"], "passed": ok,
                     "checks": checks, "dispositions": d["decision"].get("disposition_counts"),
                     "severity_unknown_v1": d["severity_before"].get("unknown", 0), "severity_unknown_v2": d["severity_after"].get("unknown", 0),
                     "findings_v1_records": sum(d["severity_before"].values()), "ledger_groups": len(led),
                     "material_coverage_gaps": d["decision"].get("material_coverage_gaps"),
                     "investigation_required": len(d["decision"].get("investigation_required") or []),
                     "state_counts": d["decision"].get("state_counts"),
                     "required_mitigations": [m["key"] for m in d["decision"].get("required_mitigations") or []],
                     "review_ledger": rev})
    md = [f"# Regression results (engine {ENGINE_VERSION})", "",
          "| Case | V1 recommendation | V2 recommendation | V1 publication | V2 publication gate | Unknown severity V1 → V2 | Items needing investigation | Pass |",
          "|---|---|---|---|---|---|---|---|"]
    for r in rows:
        md.append(f"| {r['name']} | {r['v1']['recommendation']} | {r['v2']['recommendation']} | {r['v1']['publication']} | {r['v2']['publication']} | "
                  f"{r['severity_unknown_v1']} → {r['severity_unknown_v2']} | {r['investigation_required']} | {'PASS' if r['passed'] else 'FAIL'} |")
    md += ["", "Disposition counts per case:", ""]
    for r in rows:
        md.append(f"- **{r['name']}**: states {json.dumps(r['state_counts'])}; material coverage gaps: {r['material_coverage_gaps'] or 'none'}"
                  + (f"; required mitigations: {r['required_mitigations']}" if r.get('required_mitigations') else ""))
        if r["review_ledger"]:
            ap = r['review_ledger']['applied']
            md.append(f"  - review ledger applied {len(ap) if len(ap) > 8 else ap}; rejected {r['review_ledger']['rejected']}")
    (ROOT / "regression" / "RESULTS.md").write_text("\n".join(md) + "\n")
    (ROOT / "regression" / "results.json").write_text(json.dumps(rows, indent=1) + "\n")
    print("\n".join(md))
    sys.exit(1 if failures else 0)

if __name__ == "__main__":
    main()

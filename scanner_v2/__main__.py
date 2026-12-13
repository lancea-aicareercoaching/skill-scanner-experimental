import argparse, json, sys
from . import engine
from .sources import Sources

p = argparse.ArgumentParser(prog="scanner_v2")
p.add_argument("folder", help="existing scan result folder (result.json, report.json, evidence pages)")
p.add_argument("--out", required=True)
p.add_argument("--cache")
p.add_argument("--offline", action="store_true")
p.add_argument("--v1-recommendation")
p.add_argument("--review-ledger", help="optional review ledger JSON with verified citations")
p.add_argument("--source-dir", help="verified read-only checkout of the scanned commit (data only)")
a = p.parse_args()
import json as _j, pathlib as _p
commit = _j.loads((_p.Path(a.folder) / "result.json").read_text()).get("source_commit")
d = engine.assess(a.folder, Sources(a.cache, a.offline, a.source_dir, commit), a.out, a.v1_recommendation,
                  _j.loads(_p.Path(a.review_ledger).read_text()) if a.review_ledger else None)
print(json.dumps({"scan_id": d["scan_id"], "verdict": d["decision"].get("verdict"), "recommendation": d["decision"].get("recommendation"),
                  "publication": (d.get("publication") or {}).get("status"),
                  "dispositions": d["decision"].get("disposition_counts")}, indent=1))

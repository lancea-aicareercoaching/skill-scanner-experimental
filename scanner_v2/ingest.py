"""Load and verify existing scan evidence without modifying it."""
import hashlib, json, pathlib

class EvidenceError(ValueError):
    pass

def sha256(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()

def load(folder):
    folder = pathlib.Path(folder)
    result = json.loads((folder / "result.json").read_text())
    report = json.loads((folder / "report.json").read_text())
    rid = result.get("request_id")
    if report.get("request_id") not in (None, rid) and report.get("skill") is None:
        raise EvidenceError("result/report request_id mismatch")
    integrity = {"files": {}, "pages_verified": 0, "problems": []}
    for f in sorted(folder.iterdir()):
        if f.is_file():
            integrity["files"][f.name] = sha256(f)
    records = {"codeql": [], "osv": []}
    ctx = report.get("contextual_evidence") or {}
    for analyzer in ("codeql", "osv"):
        section = ctx.get(analyzer) or {}
        for page in section.get("pages", []):
            p = folder / page["path"]
            if "/" in page["path"] or not p.is_file():
                integrity["problems"].append(f"missing evidence page {page['path']}")
                continue
            if sha256(p) != page["sha256"]:
                integrity["problems"].append(f"hash mismatch {page['path']}")
                continue
            data = json.loads(p.read_text())
            if data.get("request_id") != rid or data.get("analyzer") != analyzer or len(data.get("records", [])) != page["count"]:
                integrity["problems"].append(f"identity/count mismatch {page['path']}")
                continue
            integrity["pages_verified"] += 1
            records[analyzer].extend(data["records"])
        if section and len(records[analyzer]) != section.get("total_records"):
            integrity["problems"].append(f"{analyzer}: {len(records[analyzer])} records retrieved, {section.get('total_records')} declared")
    extra = {}
    for name in ("distribution-decision-v2.json", "distribution-decision.json"):
        if (folder / name).is_file():
            extra[name] = json.loads((folder / name).read_text())
    return {"folder": str(folder), "result": result, "report": report, "records": records,
            "integrity": integrity, "extra": extra}

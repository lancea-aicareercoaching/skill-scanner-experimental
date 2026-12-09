"""Build a CodeQL query metadata table from a pinned checkout of github/codeql.

Reads only .ql header comments (trusted upstream query source). Output maps
query @id -> security-severity, precision, problem.severity, tags.
Usage: python3 tools/build_codeql_metadata.py <codeql-checkout> <commit> <out.json>
"""
import json, pathlib, re, sys

TAG = re.compile(r"@([a-z.-]+)\s+(.+)")

def parse(text):
    head = text.split("*/", 1)[0]
    meta = {}
    for line in head.splitlines():
        m = TAG.search(line.strip(" */"))
        if m:
            meta[m.group(1)] = m.group(2).strip()
    return meta

def main(root, commit, out):
    table = {}
    for path in sorted(pathlib.Path(root).rglob("*.ql")):
        meta = parse(path.read_text(encoding="utf-8", errors="replace"))
        qid = meta.get("id")
        if not qid or meta.get("kind") not in ("problem", "path-problem"):
            continue
        sev = meta.get("security-severity")
        table[qid] = {
            "security_severity": float(sev) if sev and re.fullmatch(r"\d+(\.\d+)?", sev) else None,
            "precision": meta.get("precision"),
            "problem_severity": meta.get("problem.severity"),
            "tags": meta.get("tags", "").split(),
            "name": meta.get("name"),
            "source": str(path.relative_to(root)),
        }
    json.dump({"source_repository": "https://github.com/github/codeql", "source_commit": commit,
               "query_count": len(table), "queries": table}, open(out, "w"), indent=1, sort_keys=True)
    print(len(table), "queries")

if __name__ == "__main__":
    main(*sys.argv[1:4])

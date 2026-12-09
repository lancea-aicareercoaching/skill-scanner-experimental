"""Apply a review ledger (from an AI or human investigator) with verified source citations.

Each entry: {"key": <ledger key>, "disposition": one of ALLOWED, "rationale": str,
             "evidence": [{"path": str, "lines": [start, end], "contains": str}, ...]}
Every citation is checked against the pinned source; an entry with any failing
citation is rejected and the automated disposition stands. Applied entries are
marked source=review_ledger so readers can weigh them separately.
"""
ALLOWED = {"false_positive", "not_applicable", "nonblocking_concern", "material_risk", "probable_material"}

def apply(groups, ledger, src, repo, commit):
    by_key = {g["key"]: g for g in groups}
    applied, rejected = [], []
    if ledger.get("source_commit") != commit:
        return [], [{"key": "*", "reason": "ledger source_commit does not match the scan"}]
    for e in ledger.get("entries", []):
        g = by_key.get(e.get("key"))
        problems = []
        if g is None:
            problems.append("unknown key")
        if e.get("disposition") not in ALLOWED:
            problems.append("disposition not allowed")
        if not e.get("rationale"):
            problems.append("missing rationale")
        cites = e.get("evidence") or []
        if not cites and e.get("disposition") != "material_risk":
            problems.append("no source citation")
        for c in cites:
            text = src.source_file(repo, commit, c.get("path", ""))
            lines = c.get("lines") or []
            if text is None:
                problems.append(f"cited file not found: {c.get('path')}")
                continue
            all_lines = text.splitlines()
            if len(lines) != 2 or not (1 <= lines[0] <= lines[1] <= len(all_lines)):
                problems.append(f"bad line range in {c.get('path')}")
                continue
            snippet = "\n".join(all_lines[lines[0] - 1:lines[1]])
            if c.get("contains") and c["contains"] not in snippet:
                problems.append(f"citation text not found at {c['path']}:{lines[0]}-{lines[1]}")
        if problems:
            rejected.append({"key": e.get("key"), "reason": "; ".join(problems)})
            continue
        g["automated_disposition"] = g["disposition"]
        g["disposition"] = e["disposition"]
        g["rationale"] = e["rationale"]
        g["review_evidence"] = cites
        g["disposition_source"] = "review_ledger"
        applied.append(e["key"])
    return applied, rejected

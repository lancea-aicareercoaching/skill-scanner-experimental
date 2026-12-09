"""Apply a review ledger (from an AI or human investigator) with verified source citations.

Entry: {"key": <ledger key>, "disposition": one of ALLOWED, "rationale": str,
        "evidence": [{"path": str, "lines": [start, end], "contains": str}, ...],
        optional "sources_reviewed": ["path:line", ...]    every data-flow source CodeQL reported for the group,
        optional "assessed_severity": "low|medium|high|critical"  contextual impact, with the citations above,
        optional "mitigation": {"text": str, "evidence": [citation, ...]}  a user-applicable setting that removes it}
Top-level "additional_findings": reviewer-raised findings with the same fields plus "title" and "severity";
they enter the assessment as analyzer "review".

Rules enforced here, so a reviewer (human or model) cannot dismiss what it did not look at:
  * every citation must match the pinned source text;
  * for a CodeQL group with recorded data-flow sources, sources_reviewed must cover all of them;
  * the ledger must name the scan's source commit.
Rejected entries leave the automated disposition in place.
"""
ALLOWED = {"false_positive", "not_applicable", "nonblocking_concern", "material_risk", "confirmed_risk", "probable_material", "unresolved"}
SEVERITIES = {"low", "medium", "high", "critical"}

def _check_cites(cites, src, repo, commit, problems):
    if not cites:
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
        if not c.get("contains"):
            problems.append(f"citation without quoted text at {c['path']}:{lines[0]}")
        elif c["contains"] not in snippet:
            problems.append(f"citation text not found at {c['path']}:{lines[0]}-{lines[1]}")

def _entry_problems(e, src, repo, commit):
    problems = []
    if e.get("disposition") not in ALLOWED:
        problems.append("disposition not allowed")
    if not e.get("rationale"):
        problems.append("missing rationale")
    if e.get("assessed_severity") and e["assessed_severity"] not in SEVERITIES:
        problems.append("assessed_severity not allowed")
    _check_cites(e.get("evidence") or [], src, repo, commit, problems)
    if e.get("mitigation"):
        if not e["mitigation"].get("text"):
            problems.append("mitigation without text")
        _check_cites(e["mitigation"].get("evidence") or [], src, repo, commit, problems)
    return problems

def _annotate(g, e):
    g["automated_disposition"] = g.get("disposition")
    g["disposition"] = e["disposition"]
    g["rationale"] = e["rationale"]
    g["review_evidence"] = e.get("evidence")
    g["disposition_source"] = "review_ledger"
    if e.get("assessed_severity"):
        g["assessed_severity"] = e["assessed_severity"]
    if e.get("mitigation"):
        g["mitigation"] = e["mitigation"]

def apply(groups, ledger, src, repo, commit):
    by_key = {}
    for g in groups:  # OSV keys repeat across inventories; the duplicate copies stay as they are
        if g.get("disposition") != "duplicate" or g["key"] not in by_key:
            by_key[g["key"]] = g
    applied, rejected = [], []
    if ledger.get("source_commit") != commit:
        return [], [{"key": "*", "reason": "ledger source_commit does not match the scan"}]
    for e in ledger.get("entries", []):
        g = by_key.get(e.get("key"))
        problems = [] if g is not None else ["unknown key"]
        problems += _entry_problems(e, src, repo, commit)
        if g is not None and g.get("flow_sources"):
            missing = sorted(set(g["flow_sources"]) - set(e.get("sources_reviewed") or []))
            if missing:
                problems.append(f"{len(missing)} data-flow source(s) not reviewed, e.g. {missing[:3]}")
        if problems:
            rejected.append({"key": e.get("key"), "reason": "; ".join(problems)})
            continue
        _annotate(g, e)
        applied.append(e["key"])
    for i, e in enumerate(ledger.get("additional_findings", [])):
        problems = _entry_problems(e, src, repo, commit)
        if e.get("severity") not in SEVERITIES:
            problems.append("severity not allowed")
        if not e.get("title"):
            problems.append("missing title")
        key = f"review:{e.get('id') or i}"
        if problems:
            rejected.append({"key": key, "reason": "; ".join(problems)})
            continue
        g = {"analyzer": "review", "key": key, "rule": e["title"], "file": (e["evidence"][0] or {}).get("path"),
             "count": 1, "severity": e["severity"], "severity_source": "review_ledger (cited)", "context": "runtime"}
        _annotate(g, e)
        g["automated_disposition"] = None
        groups.append(g)
        applied.append(key)
    return applied, rejected

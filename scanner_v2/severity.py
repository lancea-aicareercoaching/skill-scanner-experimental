"""Severity normalisation: CodeQL query metadata, CVSS v3.x scoring, GHSA labels."""
import json, math, pathlib

BANDS = ("critical", "high", "medium", "low")
LABELS = {"critical": "critical", "high": "high", "moderate": "medium", "medium": "medium", "low": "low"}
_META = None

def codeql_metadata():
    global _META
    if _META is None:
        _META = json.loads((pathlib.Path(__file__).parent / "data" / "codeql-query-metadata.json").read_text())
    return _META

def band(score):
    if score is None:
        return "unknown"
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low" if score > 0 else "none"

def _roundup(x):
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0

_W = {"AV": {"N": .85, "A": .62, "L": .55, "P": .2}, "AC": {"L": .77, "H": .44},
      "UI": {"N": .85, "R": .62}, "C": {"H": .56, "L": .22, "N": 0}, "I": {"H": .56, "L": .22, "N": 0},
      "A": {"H": .56, "L": .22, "N": 0}}

def cvss3_base(vector):
    """Official CVSS v3.0/3.1 base score formula. Returns None if not parseable."""
    if not isinstance(vector, str) or not vector.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        return None
    try:
        m = dict(p.split(":", 1) for p in vector.split("/")[1:])
        scope_changed = m["S"] == "C"
        pr = {"N": .85, "L": .68 if scope_changed else .62, "H": .5 if scope_changed else .27}[m["PR"]]
        iss = 1 - (1 - _W["C"][m["C"]]) * (1 - _W["I"][m["I"]]) * (1 - _W["A"][m["A"]])
        impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if scope_changed else 6.42 * iss
        expl = 8.22 * _W["AV"][m["AV"]] * _W["AC"][m["AC"]] * pr * _W["UI"][m["UI"]]
        if impact <= 0:
            return 0.0
        return _roundup(min(1.08 * (impact + expl), 10)) if scope_changed else _roundup(min(impact + expl, 10))
    except (KeyError, ValueError):
        return None

def osv_severity(record):
    """Return (band, score, source). Prefers computed CVSS v3, then advisory label."""
    best = None
    for s in record.get("severity") or []:
        score = cvss3_base(s.get("score"))
        if score is not None and (best is None or score > best):
            best = score
    if best is not None:
        return band(best), best, "cvss_v3_vector"
    label = str(((record.get("database_specific") or {}).get("severity")) or "").lower()
    if label in LABELS:
        return LABELS[label], None, "advisory_label"
    for s in record.get("severity") or []:
        if str(s.get("type", "")).startswith("CVSS_V4"):
            return "unknown", None, "cvss_v4_unscored"
    return "unknown", None, "absent"

def codeql_severity(record):
    """Return (band, score, precision, source)."""
    raw = record.get("security_severity")
    try:
        score = float(raw) if raw is not None else None
    except (TypeError, ValueError):
        score = None
    precision = record.get("precision")
    if score is not None:
        return band(score), score, precision, "sarif_rule_metadata"
    q = codeql_metadata()["queries"].get(record.get("rule") or "")
    if q and q.get("security_severity") is not None:
        return band(q["security_severity"]), q["security_severity"], precision or q.get("precision"), "pinned_codeql_query_source"
    return "unknown", None, precision, "absent"

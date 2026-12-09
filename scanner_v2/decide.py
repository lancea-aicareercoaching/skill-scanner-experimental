"""Deterministic recommendation and publication gate.

Order of precedence (first match wins):
  1. Do not install            any material_risk, or flagged credential material
  2. Proceed with caution      any probable_material / unresolved finding, or a material coverage gap
  3. Okay to install with caution   only nonblocking concerns or nonmaterial limitations remain
  4. Okay to install           complete applicable coverage; every finding resolved as
                               not_applicable / false_positive / duplicate with no residual
Popularity, stars and licence never change the outcome.
"""
from . import DECISION_POLICY, PUBLICATION_POLICY

LABELS = {
    "do_not_install": "Do not install",
    "proceed_with_caution": "Proceed with caution",
    "okay_with_caution": "Okay to install with caution",
    "okay": "Okay to install",
}

def recommend(groups, coverage):
    counts = {}
    for g in groups:
        counts[g["disposition"]] = counts.get(g["disposition"], 0) + 1
    material_gaps = [c for c in coverage if c["material"]]
    minor_gaps = [c for c in coverage if not c["material"]]
    residual = [g for g in groups if g["disposition"] == "not_applicable" and g.get("analyzer") == "osv"]
    if counts.get("material_risk"):
        key, reason = "do_not_install", "confirmed_applicable_material_risk"
    elif counts.get("probable_material") or counts.get("unresolved") or material_gaps:
        key, reason = "proceed_with_caution", "unresolved_material_uncertainty"
    elif counts.get("nonblocking_concern") or minor_gaps or residual:
        key, reason = "okay_with_caution", "nonmaterial_limitations_only"
    else:
        key, reason = "okay", "no_unresolved_risk_in_scope"
    investigation = [
        {"key": g["key"], "analyzer": g["analyzer"], "severity": g["severity"], "disposition": g["disposition"],
         "next_step": _next_step(g)}
        for g in groups if g["disposition"] in ("probable_material", "unresolved")]
    investigation += [{"key": c["check"], "analyzer": c["check"], "severity": "coverage", "disposition": "coverage_gap",
                       "next_step": c.get("next_step", "re-run the analyzer")} for c in material_gaps]
    return {"policy": DECISION_POLICY, "recommendation": LABELS[key], "recommendation_key": key,
            "reason_code": reason, "disposition_counts": counts,
            "material_coverage_gaps": [c["check"] for c in material_gaps],
            "nonmaterial_limitations": [c["check"] for c in minor_gaps] +
                                       (["unpinned_dependency_ranges_allow_vulnerable_versions"] if residual else []),
            "investigation_required": investigation}

def _next_step(g):
    if g["analyzer"] == "codeql":
        return "review the data flow at the pinned lines; confirm whether the source is reachable from untrusted input in a default deployment"
    if g["analyzer"].startswith("osv"):
        return "establish the installed version/scope or obtain severity; a fixed upstream release resolves it"
    return "review the flagged instruction in context"

def publication(decision, result, extra, distribution_policy_ok=None):
    """bounded-advisory-v3-experimental: V1 licence/integrity gate AND a security gate."""
    dv = result.get("distribution_verification") or {}
    dd = extra.get("distribution-decision-v2.json") or dv.get("distribution_decision") or extra.get("distribution-decision.json")
    checks = []
    def check(name, ok, detail):
        checks.append({"check": name, "passed": bool(ok), "detail": detail})
    check("terminal_scan", result.get("state") in ("no_findings", "review_required", "needs_review", "incomplete"),
          f"state={result.get('state')} (clean 'review_required' scans are accepted; V1 rejected them)")
    check("screening_clean", dv.get("status") == "screened_no_pattern_matches" and dv.get("flags") == [],
          f"screening={dv.get('status')}, flags={len(dv.get('flags') or [])}")
    ident = bool(dd) and dd.get("scan_id") == result.get("request_id") and dd.get("source_commit") == result.get("source_commit") \
        and dd.get("archive_sha256") == dv.get("archive_sha256")
    check("distribution_decision_identity", ident, "decision scan/commit/archive digest match the scan")
    check("licence_current_policy", bool(dd) and dd.get("policy") == "bounded-advisory-v2" and dd.get("status") == "advisory_eligible",
          f"policy={dd and dd.get('policy')}, status={dd and dd.get('status')}, licence={dd and dd.get('license')}")
    rec = decision["recommendation_key"]
    check("security_gate", rec in ("okay", "okay_with_caution"), f"recommendation={decision['recommendation']}")
    failed = [c["check"] for c in checks if not c["passed"]]
    if "screening_clean" in failed or "distribution_decision_identity" in failed or "terminal_scan" in failed:
        status = "blocked_integrity"
    elif rec == "do_not_install":
        status = "blocked_security"
    elif rec == "proceed_with_caution":
        status = "held_investigation_required"
    elif "licence_current_policy" in failed:
        status = "held_licence_review"
    else:
        status = "advisory_eligible_with_warnings" if rec == "okay_with_caution" else "advisory_eligible"
    return {"policy": PUBLICATION_POLICY, "status": status, "failed_checks": failed, "checks": checks,
            "note": "Evaluation only. The experimental repository never publishes candidate source."}

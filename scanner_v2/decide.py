"""Deterministic recommendation and publication gate.

Every finding ends in exactly one evidence state:
  confirmed_risk   applicability AND exploit relevance established (malicious package, CISA KEV,
                   or a verified review-ledger confirmation with source citations)
  false_positive   authoritative evidence the finding is wrong (withdrawn advisory, verified ledger)
  not_applicable   evidence it cannot affect a default install (test-only path, version not affected,
                   duplicate, verified ledger)
  unresolved       everything else, split by materiality (critical/high/unknown = material)
Materiality uses a cited review ledger's assessed_severity when present (contextual impact,
like a CVSS environmental score), otherwise the tool severity.

Order of precedence (first match wins):
  1. Do not install                 any material confirmed_risk without a cited user-applicable mitigation
  2. Proceed with caution           a material confirmed_risk whose cited mitigation must be applied
                                    (listed as required_mitigations), any material unresolved finding,
                                    or a material coverage gap
  3. Okay to install with caution   only minor (medium/low) confirmed or unresolved findings,
                                    or non-material limitations
  4. Okay to install                complete applicable coverage and every finding is
                                    false_positive or not_applicable with no residual
Popularity, stars and licence never change the outcome.
"""
from . import DECISION_POLICY, PUBLICATION_POLICY

VERDICT = {  # the three answers a user sees by default
    "do_not_install": "Do not install",
    "proceed_with_caution": "Proceed with caution",
    "okay_with_caution": "Install",
    "okay": "Install",
}
LABELS = {
    "do_not_install": "Do not install",
    "proceed_with_caution": "Proceed with caution",
    "okay_with_caution": "Okay to install with caution",
    "okay": "Okay to install",
}
MATERIAL = {"critical", "high", "unknown"}

def final_state(g):
    d = g["disposition"]
    if d in ("material_risk", "confirmed_risk"):
        return "confirmed_risk"
    if d == "false_positive":
        return "false_positive"
    if d in ("not_applicable", "duplicate"):
        return "not_applicable"
    return "unresolved"

def recommend(groups, coverage):
    counts, states = {}, {}
    for g in groups:
        g["state"] = final_state(g)
        reduced = g.get("context") == "build_tooling" or g.get("scope") in ("build_time", "optional")
        sev = g.get("assessed_severity") or g["severity"]
        g["material"] = sev in MATERIAL and not (reduced and sev != "critical")
        counts[g["disposition"]] = counts.get(g["disposition"], 0) + 1
        k = g["state"] + ("_material" if g["material"] and g["state"] in ("confirmed_risk", "unresolved") else "")
        states[k] = states.get(k, 0) + 1
    material_gaps = [c for c in coverage if c["material"]]
    minor_gaps = [c for c in coverage if not c["material"]]
    residual = [g for g in groups if g["disposition"] == "not_applicable" and g.get("analyzer") == "osv"]
    confirmed_material = [g for g in groups if g["state"] == "confirmed_risk" and g["material"]]
    unmitigated = [g for g in confirmed_material if not g.get("mitigation")]
    if unmitigated:
        key, reason = "do_not_install", "confirmed_material_risk"
    elif confirmed_material:
        key, reason = "proceed_with_caution", "confirmed_material_risk_with_required_mitigation"
    elif states.get("unresolved_material") or material_gaps:
        key, reason = "proceed_with_caution", "unresolved_material_findings_or_gaps"
    elif states.get("confirmed_risk") or states.get("unresolved") or minor_gaps or residual:
        key, reason = "okay_with_caution", "minor_findings_or_nonmaterial_limitations"
    else:
        key, reason = "okay", "no_unresolved_risk_in_scope"
    investigation = [
        {"key": g["key"], "analyzer": g["analyzer"], "severity": g["severity"], "disposition": g["disposition"],
         "next_step": _next_step(g)}
        for g in groups if g["state"] == "unresolved" and g["material"]]
    investigation += [{"key": c["check"], "analyzer": c["check"], "severity": "coverage", "disposition": "coverage_gap",
                       "next_step": c.get("next_step", "re-run the analyzer")} for c in material_gaps]
    return {"policy": DECISION_POLICY, "verdict": VERDICT[key], "recommendation": LABELS[key], "recommendation_key": key,
            "reason_code": reason, "disposition_counts": counts, "state_counts": states,
            "material_coverage_gaps": [c["check"] for c in material_gaps],
            "nonmaterial_limitations": [c["check"] for c in minor_gaps] +
                                       (["unpinned_dependency_ranges_allow_vulnerable_versions"] if residual else []),
            "investigation_required": investigation,
            "required_mitigations": [{"key": g["key"], "finding": g.get("rule") or g.get("advisory"),
                                      "mitigation": g["mitigation"]["text"]} for g in confirmed_material if g.get("mitigation")]}

def verdict_card(d):
    """The short answer: verdict, one-line reason, and what to do first (if anything)."""
    dec = d["decision"]
    key = dec.get("recommendation_key")
    if not key:
        return {"verdict": None, "reason": "the scan did not finish; no verdict", "before_use": []}
    open_items = len(dec.get("investigation_required") or [])
    mitig = [m["mitigation"] for m in dec.get("required_mitigations") or []]
    confirmed = [g for g in d.get("ledger", []) if g.get("state") == "confirmed_risk" and g.get("material") and not g.get("mitigation")]
    if key == "do_not_install":
        reason = f"confirmed serious risk: {confirmed[0].get('rule') or confirmed[0].get('advisory') or confirmed[0]['key']}" if confirmed else "confirmed serious risk"
    elif key == "proceed_with_caution":
        parts = []
        if mitig:
            parts.append(f"{len(mitig)} confirmed risk(s) that need a setting change before use")
        if open_items:
            parts.append(f"{open_items} serious finding(s) not yet cleared by evidence")
        if dec.get("material_coverage_gaps"):
            parts.append("the scan could not check everything")
        reason = "; ".join(parts) or "unresolved serious findings"
    elif key == "okay_with_caution":
        minor = [g for g in d.get("ledger", []) if g.get("state") in ("confirmed_risk", "unresolved")]
        reason = ("no serious risk found; minor findings are listed in the details" if minor
                  else "no risk found; minor scan limitations are listed in the details")
    else:
        reason = "no risk found in what was scanned"
    return {"verdict": VERDICT[key], "reason": reason, "before_use": mitig,
            "reviewed": bool(dec.get("review_ledger")), "open_serious_findings": open_items}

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

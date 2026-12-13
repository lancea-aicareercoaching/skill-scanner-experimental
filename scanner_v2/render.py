"""Plain-language summary of a decision-v2.json record."""
import collections

def markdown(d):
    dec = d["decision"]
    from .decide import verdict_card
    card = verdict_card(d)
    lines = [f"# {card['verdict'] or 'No verdict'}", "", card["reason"].capitalize() + "."]
    if card["before_use"]:
        lines += ["", "**Before use:**"] + [f"- {m}" for m in card["before_use"]]
    lines += ["", "<details><summary>Evidence behind this verdict</summary>", "",
              f"**Detailed recommendation:** {dec.get('recommendation') or 'none'}", "",
             f"**Target:** {d.get('repository_url')} @ `{d.get('source_commit')}`" + (f" (skill `{d['skill_path']}`)" if d.get("skill_path") else ""),
             f"**Scan:** `{d.get('scan_id')}` · engine {d['engine_version']} · reason `{dec.get('reason_code')}`", ""]
    if d.get("v1"):
        lines.append(f"**V1 record:** state `{d['v1']['state']}`, advisory “{d['v1']['advisory']}”, V1 recommendation: {d['v1'].get('recommendation') or 'not recorded'}")
        lines.append("")
    counts = collections.Counter(g["disposition"] for g in d.get("ledger", []))
    if counts:
        lines += ["## Finding dispositions", "", "| Disposition | Groups |", "|---|---|"]
        lines += [f"| {k} | {v} |" for k, v in sorted(counts.items(), key=lambda x: -x[1])]
        lines.append("")
    top = [g for g in d.get("ledger", []) if g["disposition"] in ("material_risk", "probable_material", "unresolved")]
    if top:
        lines += ["## Material or unresolved items (first 25)", ""]
        for g in sorted(top, key=lambda g: ("material_risk", "probable_material", "unresolved").index(g["disposition"]))[:25]:
            lines.append(f"- **{g['disposition']}** · {g['severity']} · `{g['key']}` — {g['rationale']}")
        lines.append("")
    if d.get("coverage"):
        lines += ["## Coverage", ""]
        lines += [f"- {'**material** ' if c['material'] else ''}{c['check']} ({c['status']}): {c['detail']}" for c in d["coverage"]]
        lines.append("")
    if d.get("publication"):
        p = d["publication"]
        lines += [f"## Publication gate ({p['policy']}): `{p['status']}`", ""]
        lines += [f"- {'✓' if c['passed'] else '✗'} {c['check']}: {c['detail']}" for c in p["checks"]]
        lines.append("")
    lines += ["## Limitations", ""] + [f"- {x}" for x in d.get("limitations", [])] + ["", "</details>", ""]
    return "\n".join(lines)

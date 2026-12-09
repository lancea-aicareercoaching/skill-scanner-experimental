# Copied unchanged from lancea-aicareercoaching/team-skill-review@917eb9fdb1f445ca84b506be86dc1674a1ca4488 (V1 licence/integrity policy, reused as-is).
"""Conservative repository-independent policy for unchanged public source ZIPs.
No candidate code is imported, extracted, installed or executed.
"""
import hashlib
import json
import pathlib
import re
import stat
import zipfile

POLICY = "bounded-advisory-v2"
REFERENCES = pathlib.Path(__file__).with_name("license_reference_texts.json")
LICENSE_NAME = re.compile(r"(LICENSE|LICENCE|COPYING)([.][^/]*)?", re.I)
PERMISSIVE = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC"}
BODY_START = {
    "MIT": "Permission is hereby granted",
    "BSD-2-Clause": "Redistribution and use in source and binary forms",
    "BSD-3-Clause": "Redistribution and use in source and binary forms",
    "ISC": "Permission to use, copy, modify,",
}
HEADINGS = {
    "MIT": {"MIT License", "The MIT License (MIT)", "The MIT License", "MIT"},
    "BSD-2-Clause": {"BSD 2-Clause License", "BSD 2-Clause \"Simplified\" License"},
    "BSD-3-Clause": {"BSD 3-Clause License", "BSD 3-Clause \"New\" or \"Revised\" License"},
    "ISC": {"ISC License", "The ISC License", "ISC"},
}
NOTICE = re.compile(r"Copyright\s*(?:\(c\)|©)?\s*\d{4}(?:\s*[-,]\s*\d{4})*\s+[^\r\n]{1,300}", re.I)
RESTRICTIVE = re.compile(r"\b(?:except|prohibited|forbidden|restricted|restriction|condition|permission|noncommercial|non-commercial|not\s+allowed|no\s+redistribution|all\s+rights\s+reserved)\b", re.I)

def norm(text):
    return " ".join(text.split())

def classify(data):
    """Exact normalized license body match; narrow copyright/heading variance only.
    No inference from file names, SPDX labels, repository popularity or API metadata.
    Modified terms or unsupported text are held for review.
    """
    if len(data) > 1_000_000:
        return None
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None
    references = json.loads(REFERENCES.read_text(encoding="utf-8"))["licenses"]
    matches = []
    for ident, canonical in references.items():
        if norm(text) == norm(canonical):
            matches.append(ident)
            continue
        marker = BODY_START.get(ident)
        if not marker or marker not in text or marker not in canonical:
            continue
        header, body = text.split(marker, 1)
        _, standard = canonical.split(marker, 1)
        lines = [x.strip() for x in header.splitlines() if x.strip()]
        notices = [x for x in lines if NOTICE.fullmatch(x) and not RESTRICTIVE.search(x)]
        if notices and all(x in HEADINGS[ident] or x in notices for x in lines) and norm(body) == norm(standard):
            matches.append(ident)
    return matches[0] if len(matches) == 1 else None

def blob_id(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode() + b"\x00" + data).hexdigest()

def file_digest(path):
    with pathlib.Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

def inspect_archive(archive):
    """Return top-level license bytes from a bounded ZIP, preserving all contents."""
    with zipfile.ZipFile(archive) as z:
        entries = z.infolist()
        names = [i.filename for i in entries]
        if not entries or len(entries) > 100000 or sum(i.file_size for i in entries) > 1000000000:
            raise ValueError("Archive exceeds policy bounds")
        if len(set(names)) != len(names):
            raise ValueError("Duplicate archive paths")
        roots = {n.split("/")[0] for n in names}
        if len(roots) != 1 or not next(iter(roots)):
            raise ValueError("Unexpected archive root")
        licenses = {}
        for i in entries:
            n = i.filename
            parts = n.rstrip("/").split("/")
            if n.startswith("/") or "\\" in n or any(p in ("", ".", "..") for p in parts):
                raise ValueError("Unsafe archive path")
            mode = (i.external_attr >> 16) & 0xFFFF
            if stat.S_IFMT(mode) not in (0, stat.S_IFREG, stat.S_IFDIR):
                raise ValueError("Special file or symbolic link requires review")
            if not i.is_dir() and len(parts) == 2 and LICENSE_NAME.fullmatch(parts[1]):
                if i.file_size > 1_000_000:
                    raise ValueError("License exceeds review bound")
                licenses[parts[1]] = z.read(i)
        if z.testzip() is not None:
            raise ValueError("Archive integrity failure")
        return licenses

def derive_decision(evidence, archive):
    """Derive eligibility from existing clean bounded screening and identical bytes."""
    if evidence.get("status") != "screened_no_pattern_matches" or evidence.get("flags") != []:
        raise ValueError("Distribution screening incomplete or flagged")
    for key, pattern in (("scan_id", r"scan-[a-z0-9-]{8,60}"), ("source_commit", r"[0-9a-f]{40}"), ("repository", r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+"), ("archive_sha256", r"[0-9a-f]{64}")):
        if not isinstance(evidence.get(key), str) or not re.fullmatch(pattern, evidence[key]):
            raise ValueError("Invalid distribution evidence identity")
    if any(x in (".", "..") for x in evidence["repository"].split("/")):
        raise ValueError("Invalid repository identity")
    if file_digest(archive) != evidence["archive_sha256"]:
        raise ValueError("Archive differs from scan-stage verified archive")
    licenses = inspect_archive(archive)
    if sorted(licenses) != sorted(evidence.get("license_files", [])):
        raise ValueError("License file set differs from scan evidence")
    blobs = {name: blob_id(data) for name, data in licenses.items()}
    recorded = evidence.get("license_blob_ids")
    if recorded is not None and recorded != blobs:
        raise ValueError("License text differs from scan evidence")
    identified = {name: classify(data) for name, data in licenses.items()}
    decision = {
        "status": "review_required",
        "policy": POLICY,
        "scan_id": evidence["scan_id"],
        "repository": evidence["repository"],
        "source_commit": evidence["source_commit"],
        "archive_sha256": evidence["archive_sha256"],
        "license_files": blobs,
        "identified_licenses": identified,
        "scope": "Unapproved unchanged public source only; retain all original licenses and notices; no installation clearance",
        "limitations": evidence["limitations"],
        "reference_commit": json.loads(REFERENCES.read_text(encoding="utf-8"))["source_commit"],
    }
    if len(licenses) != 1:
        decision["reason"] = "Missing or multiple top-level license texts; review full licensing terms"
        return decision
    name, ident = next(iter(identified.items()))
    decision.update(license=ident, license_file=name, license_blob=blobs[name])
    if ident in PERMISSIVE:
        decision.update(status="advisory_eligible", reason="Recognized unmodified permissive license text; preserve complete archive and original notices")
    elif ident:
        decision["reason"] = "Recognized license requires case-specific review of source redistribution obligations"
    else:
        decision["reason"] = "Unknown, modified or custom license text requires review"
    return decision

def validate_report(result, report, scan, sha):
    if result.get("request_id") != scan or result.get("source_commit") != sha or result.get("target_kind") != "software_program" or result.get("state") not in ("no_findings", "needs_review", "incomplete"):
        raise ValueError("Terminal software scan identity mismatch")
    url = result.get("repository_url", "")
    match = re.fullmatch(r"https://github.com/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", url)
    if not match or any(p in (".", "..") for p in match.group(1).split("/")):
        raise ValueError("Invalid source repository")
    if report.get("request_id") != scan or report.get("source_commit") != sha:
        raise ValueError("Report identity mismatch")
    evidence = result.get("distribution_verification", {})
    if evidence != report.get("distribution_verification") or evidence.get("scan_id") != scan or evidence.get("source_commit") != sha or evidence.get("repository", "").lower() != match.group(1).lower():
        raise ValueError("Distribution evidence mismatch")
    return evidence

# Copied unchanged from lancea-aicareercoaching/team-skill-review@917eb9fdb1f445ca84b506be86dc1674a1ca4488 (V1 licence/integrity policy, reused as-is).
"""Bounded source distribution screening; never execute candidate files."""
import hashlib, json, os, pathlib, re, subprocess, tempfile, zipfile
from distribution_policy import derive_decision

def main():
    scan = os.environ["REQUEST_ID"]
    sha = os.environ["SOURCE_COMMIT"]
    repo = os.environ["SOURCE_REPOSITORY"]
    if not re.fullmatch(r"scan-[a-z0-9-]{8,60}", scan) or not re.fullmatch(r"[0-9a-f]{40}", sha) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo) or any(p in (".","..") for p in repo.split("/")):
        raise ValueError("Invalid source identity")
    dest = pathlib.Path("program-results") / scan / "distribution.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    result = {"scan_id": scan, "source_commit": sha, "repository": repo, "status": "incomplete", "limitations": ["Pattern-based screening is not proof of absence of secrets, private data or malware.", "Redistribution rights and uncertain content require evidence-based review; no candidate code executed."], "flags": []}
    patterns = [rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----", rb"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})", rb"AKIA[A-Z0-9]{16}", rb"xox[baprs]-[A-Za-z0-9-]{10,}", rb"sk_live_[A-Za-z0-9]{16,}"]
    try:
        with tempfile.TemporaryDirectory() as tmp:
            archive = pathlib.Path(tmp) / "source.zip"
            subprocess.run(["curl","-fsSL","--proto","=https","--proto-redir","=https","--max-time","300","--max-filesize","1000000000","-o",str(archive),f"https://codeload.github.com/{repo}/zip/{sha}"],check=True)
            with archive.open("rb") as stream:
                result["archive_sha256"] = hashlib.file_digest(stream,"sha256").hexdigest()
            with zipfile.ZipFile(archive) as z:
                entries = z.infolist()
                if len(entries)>100000 or sum(i.file_size for i in entries)>1000000000:
                    raise ValueError("Archive exceeds screening bounds")
                roots = {i.filename.split("/")[0] for i in entries}
                if len(roots)!=1 or any(i.filename.startswith("/") or ".." in i.filename.split("/") or chr(92) in i.filename for i in entries):
                    raise ValueError("Unsafe archive paths")
                licenses = []
                license_blobs = {}
                for i in entries:
                    if i.is_dir(): continue
                    name = i.filename.split("/",1)[-1]
                    if re.fullmatch(r"(LICENSE|LICENCE|COPYING)([.][^/]*)?",name,re.I):
                        licenses.append(name)
                    if i.file_size>20000000:
                        result["flags"].append({"path":name,"reason":"file exceeds content screening bound"})
                        continue
                    data = z.read(i)
                    if name in licenses:
                        license_blobs[name] = hashlib.sha1(b'blob '+str(len(data)).encode()+bytes([0])+data).hexdigest()
                    if any(re.search(p,data) for p in patterns):
                        result["flags"].append({"path":name,"reason":"potential credential material"})
                    if re.search(r"(?:^|/)(?:[.]env|id_rsa|id_ed25519|credentials[.]json|.*[.]p12|.*[.]pfx)$",name,re.I):
                        result["flags"].append({"path":name,"reason":"potential private credential file"})
                    if data.startswith((b"MZ",b"\x7fELF")) or name.lower().endswith((".exe",".dll",".so",".dylib",".msi",".apk",".whl",".jar",".zip",".7z",".rar",".tar",".gz",".pkl",".pickle",".pt",".pth")):
                        result["flags"].append({"path":name,"reason":"opaque executable, serialized or nested archive requires review"})
                result["license_files"]=licenses
                result["license_blob_ids"]=license_blobs
                result["files_examined"]=sum(not i.is_dir() for i in entries)
                result["status"]="review_required" if result["flags"] or not licenses else "screened_no_pattern_matches"
                if result["status"] == "screened_no_pattern_matches":
                    result["distribution_decision"] = derive_decision(result, archive)
    except Exception as exc:
        result["status"] = "incomplete"
        result["error_type"]=type(exc).__name__
    dest.write_text(json.dumps(result,indent=2)+"\n")

if __name__=="__main__":
    main()

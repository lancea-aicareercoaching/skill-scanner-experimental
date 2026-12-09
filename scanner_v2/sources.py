"""Read-only network evidence: pinned source files, package registries, OSV.

Every fetch is recorded (URL, status, sha256) for provenance. Candidate files
are returned as bytes/text for parsing only. No credentials are sent upstream.
"""
import hashlib, io, json, os, pathlib, re, urllib.error, urllib.parse, urllib.request, zipfile

UA = {"User-Agent": "skill-scanner-v2-experimental"}
SAFE_PATH = re.compile(r"^[A-Za-z0-9_.@+-][A-Za-z0-9_.@+/-]{0,400}$")

class Sources:
    def __init__(self, cache_dir=None, offline=False, source_dir=None, source_commit=None):
        self.cache = pathlib.Path(cache_dir) if cache_dir else None
        self.source_dir = pathlib.Path(source_dir).resolve() if source_dir else None
        self.source_commit = source_commit
        self.offline = offline
        self.log = []
        self._osv_zip = {}

    def _get(self, url, max_bytes=60_000_000, data=None):
        name = hashlib.sha256((url + (data.decode() if data else "")).encode()).hexdigest()
        cached = self.cache / name if self.cache else None
        if cached and cached.exists():
            body = cached.read_bytes()
            status = 200 if body != b"\x00404" else 404
            self.log.append({"url": url, "status": status, "cache": True, "sha256": hashlib.sha256(body).hexdigest()})
            return None if status == 404 else body
        if self.offline:
            self.log.append({"url": url, "status": "offline"})
            return None
        req = urllib.request.Request(url, data=data, headers=dict(UA, **({"Content-Type": "application/json"} if data else {})))
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                body = r.read(max_bytes + 1)
            if len(body) > max_bytes:
                raise ValueError("response exceeds bound")
        except urllib.error.HTTPError as e:
            self.log.append({"url": url, "status": e.code})
            if e.code == 404 and cached:
                self.cache.mkdir(parents=True, exist_ok=True)
                cached.write_bytes(b"\x00404")
            return None
        except (urllib.error.URLError, OSError, ValueError) as e:
            self.log.append({"url": url, "status": "error", "error": type(e).__name__})
            return None
        if cached:
            self.cache.mkdir(parents=True, exist_ok=True)
            cached.write_bytes(body)
        self.log.append({"url": url, "status": 200, "sha256": hashlib.sha256(body).hexdigest()})
        return body

    # -- pinned candidate source (data only) --
    def _local(self, commit):
        return self.source_dir is not None and commit == self.source_commit

    def source_file(self, repo, commit, path):
        if not re.fullmatch(r"[0-9a-f]{40}", commit) or not SAFE_PATH.match(path) or ".." in path.split("/"):
            return None
        if self._local(commit):
            f = (self.source_dir / path)
            if f.is_symlink() or not f.is_file() or self.source_dir not in f.resolve().parents or f.stat().st_size > 5_000_000:
                return None
            self.log.append({"url": f"checkout:{path}", "status": 200})
            return f.read_text("utf-8", "replace")
        body = self._get(f"https://raw.githubusercontent.com/{repo}/{commit}/{urllib.parse.quote(path)}", 5_000_000)
        return None if body is None else body.decode("utf-8", "replace")

    def source_tree(self, repo, commit):
        """List file paths at the pinned commit (verified checkout, else GitHub API; None if unavailable)."""
        if self._local(commit):
            import subprocess
            head = subprocess.run(["git", "-C", str(self.source_dir), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
            if head != commit:
                raise ValueError("checkout does not match the scanned commit")
            out = subprocess.run(["git", "-C", str(self.source_dir), "ls-files", "-z"], capture_output=True, check=True).stdout
            return [p for p in out.decode("utf-8", "surrogateescape").split("\0") if p]
        body = self._get(f"https://api.github.com/repos/{repo}/git/trees/{commit}?recursive=1", 50_000_000)
        if body is None:
            return None
        data = json.loads(body)
        if data.get("truncated"):
            return None
        return [t["path"] for t in data.get("tree", []) if t.get("type") == "blob"]

    # -- registries --
    def releases(self, ecosystem, name):
        if ecosystem == "PyPI":
            body = self._get(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json", 30_000_000)
            if body is None:
                return None
            data = json.loads(body)
            return [v for v, files in data.get("releases", {}).items() if files and not all(f.get("yanked") for f in files)]
        if ecosystem == "npm":
            body = self._get(f"https://registry.npmjs.org/{urllib.parse.quote(name, safe='@')}", 80_000_000)
            if body is None:
                return None
            data = json.loads(body)
            return [v for v, meta in data.get("versions", {}).items() if not meta.get("deprecated")]
        return None

    # -- CISA Known Exploited Vulnerabilities --
    def kev(self):
        if not hasattr(self, "_kev"):
            body = self._get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", 30_000_000) \
                or self._get("https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json", 30_000_000)
            self._kev = None if body is None else {v["cveID"] for v in json.loads(body).get("vulnerabilities", [])}
        return self._kev

    # -- OSV --
    def osv_query(self, ecosystem, name, version):
        """Vulnerabilities for an exact package version. API first, then the public GCS export."""
        body = self._get("https://api.osv.dev/v1/query", 20_000_000,
                         data=json.dumps({"package": {"name": name, "ecosystem": ecosystem}, "version": version}).encode())
        if body is not None:
            return json.loads(body).get("vulns", []), "api.osv.dev"
        vulns = self._osv_export(ecosystem, name)
        if vulns is None:
            return None, "unavailable"
        from .versions import affected
        out = []
        for v in vulns:
            aff = [a for a in v.get("affected", []) if (a.get("package") or {}).get("name", "").lower() == name.lower()]
            if not v.get("withdrawn") and affected(ecosystem, version, aff):
                out.append(v)
        return out, "osv-vulnerabilities.storage.googleapis.com"

    def osv_vuln(self, ecosystem, vid):
        """Full advisory record (V1 evidence truncates 'affected' at 30 entries)."""
        if not re.fullmatch(r"[A-Za-z0-9._:-]{3,80}", vid or ""):
            return None
        body = self._get(f"https://api.osv.dev/v1/vulns/{vid}", 10_000_000) or \
            self._get(f"https://osv-vulnerabilities.storage.googleapis.com/{urllib.parse.quote(ecosystem)}/{vid}.json", 10_000_000)
        return None if body is None else json.loads(body)

    def _osv_export(self, ecosystem, name):
        if ecosystem not in self._osv_zip:
            body = self._get(f"https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip", 400_000_000)
            index = None
            if body is not None:
                index = {}
                with zipfile.ZipFile(io.BytesIO(body)) as z:
                    for info in z.infolist():
                        v = json.loads(z.read(info))
                        for a in v.get("affected", []):
                            pkg = (a.get("package") or {}).get("name", "").lower()
                            index.setdefault(pkg, {})[v["id"]] = v
            self._osv_zip[ecosystem] = index
        index = self._osv_zip[ecosystem]
        if index is None:
            return None
        return list(index.get(name.lower(), {}).values())

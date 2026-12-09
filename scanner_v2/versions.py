"""Version ordering and OSV affected-range evaluation (no resolver, no installs)."""
import re
from packaging.version import Version, InvalidVersion
from packaging.specifiers import SpecifierSet, InvalidSpecifier

_SEMVER = re.compile(r"^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+.*)?$")

def _semver_key(v):
    m = _SEMVER.match(v.strip())
    if not m:
        return None
    pre = m.group(4)
    pre_key = (1,) if pre is None else (0,) + tuple((0, int(p)) if p.isdigit() else (1, p) for p in pre.split("."))
    return (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0), pre_key)

def key(ecosystem, v):
    if ecosystem == "PyPI":
        try:
            return Version(v)
        except InvalidVersion:
            return None
    return _semver_key(v)

def is_prerelease(ecosystem, v):
    if ecosystem == "PyPI":
        try:
            return Version(v).is_prerelease
        except InvalidVersion:
            return True
    m = _SEMVER.match(v)
    return not m or m.group(4) is not None

def affected(ecosystem, version, osv_affected):
    """True/False if determinable from OSV 'affected' entries for this package, else None."""
    k = key(ecosystem, version)
    if k is None:
        return None
    decided = False
    for a in osv_affected or []:
        if version in (a.get("versions") or []):
            return True
        for r in a.get("ranges") or []:
            if r.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            decided = True
            hit = False
            for e in r.get("events") or []:
                if "introduced" in e:
                    iv = e["introduced"]
                    ik = key(ecosystem, iv) if iv != "0" else None
                    if iv == "0" or (ik is not None and k >= ik):
                        hit = True
                elif "fixed" in e:
                    fk = key(ecosystem, e["fixed"])
                    if fk is not None and k >= fk:
                        hit = False
                elif "last_affected" in e:
                    lk = key(ecosystem, e["last_affected"])
                    if lk is not None and k > lk:
                        hit = False
                elif "limit" in e:
                    lk = key(ecosystem, e["limit"])
                    if lk is not None and k >= lk:
                        hit = False
            if hit:
                return True
        if a.get("ranges_truncated"):
            return None
        if not a.get("ranges") and a.get("versions_truncated"):
            return None
    return False if decided else None

def pypi_allowed(spec, releases):
    """Newest non-prerelease release satisfying a PEP 440 specifier string."""
    try:
        s = SpecifierSet(spec or "")
    except InvalidSpecifier:
        return None
    ok = [v for v in releases if key("PyPI", v) is not None and not is_prerelease("PyPI", v) and Version(v) in s]
    return max(ok, key=Version) if ok else None

def newest(ecosystem, releases):
    ok = [v for v in releases if key(ecosystem, v) is not None and not is_prerelease(ecosystem, v)]
    return max(ok, key=lambda v: key(ecosystem, v)) if ok else None

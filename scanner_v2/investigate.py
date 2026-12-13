"""Automated, read-only investigation of scanner findings.

Produces a ledger of finding groups, each with severity (and its source),
location context, applicability, disposition and the evidence used.
Dispositions:
  material_risk        confirmed: malicious-package advisory, known-exploited (CISA KEV) vulnerability in an
                       applicable runtime dependency, or a verified review-ledger confirmation
  probable_material    high-confidence critical/high static finding in runtime code; not yet confirmed
  unresolved           potentially material but applicability/severity could not be established
  nonblocking_concern  applicable but medium/low, or build-time only
  not_applicable       evidence shows the finding does not apply to a default install
  false_positive       withdrawn advisory or equivalent authoritative evidence
  duplicate            same advisory/package/version already counted from another inventory
"""
import tomllib, collections, posixpath, re
from . import manifests, paths, severity, versions

MATERIAL = {"critical", "high"}
INFO_SECURITY_SKILL = {"CRITICAL", "HIGH"}

def _loc(rec):
    loc = (rec.get("locations") or [{}])[0].get("physicalLocation", {})
    return paths.strip_prefix(loc.get("artifactLocation", {}).get("uri", "")), loc.get("region", {}).get("startLine")

def codeql_groups(records):
    groups = collections.OrderedDict()
    for rec in records:
        file, line = _loc(rec)
        g = groups.setdefault((rec.get("rule"), file), {"records": [], "lines": set(), "rec": rec})
        g["records"].append(rec)
        g["lines"].add(line)
    out = []
    for (rule, file), g in groups.items():
        band, score, precision, source = severity.codeql_severity(g["rec"])
        ctx = paths.classify(file)
        flow = any(r.get("has_code_flow") for r in g["records"])
        if ctx in paths.NON_RUNTIME:
            disp, why = "not_applicable", f"{ctx} path; not part of the installed runtime"
        elif band == "unknown":
            disp, why = "unresolved", "severity metadata unavailable"
        elif ctx == "build_tooling":
            disp, why = ("unresolved" if band == "critical" else "nonblocking_concern"), "developer/build tooling path"
        elif band in MATERIAL and precision in ("high", "very-high") and flow:
            disp, why = "probable_material", "high-precision dataflow alert from an untrusted source in runtime code"
        elif band in MATERIAL:
            disp, why = "unresolved", f"{band} severity with {precision or 'unknown'} precision; needs code review"
        else:
            disp, why = "nonblocking_concern", f"{band} severity"
        out.append({"analyzer": "codeql", "key": f"{rule}@{file}", "rule": rule, "file": file,
                    "lines": sorted(x for x in g["lines"] if x is not None), "count": len(g["records"]),
                    "severity": band, "score": score, "severity_source": source, "precision": precision,
                    "context": ctx, "code_flow": flow, "disposition": disp, "rationale": why})
    return out

class DependencyContext:
    """Declared dependency facts at the pinned commit, read as text."""
    def __init__(self, src, repo, commit, tree=None):
        self.src, self.repo, self.commit, self.tree = src, repo, commit, tree
        self._cache, self.declared, self.optional, self.locks = {}, {}, {}, {}
        self.files_read = []
        self.usage, self.usage_cache = None, {}
        self.resolved, self.resolution_note = None, None
        self.static_runtime_declaration = False  # a PEP 621 [project] table declares runtime deps statically

    def resolve(self):
        """Exact default-install versions from a uv resolution of the runtime declarations."""
        from . import resolver
        runtime = {k: v for k, v in self.declared.items()
                   if not all(DEV_MANIFEST.search(f) or paths.classify(f) in paths.NON_RUNTIME for _, f, _ in v)}
        self.resolved, self.resolution_note = resolver.resolve(runtime)
        return self.resolved

    def fetch(self, path):
        if path not in self._cache:
            text = self.src.source_file(self.repo, self.commit, path)
            self._cache[path] = text
            if text is not None:
                self.files_read.append(path)
        return self._cache[path]

    def load(self, manifest_paths):
        for p in manifest_paths:
            base = posixpath.basename(p)
            if re.fullmatch(r"requirements[\w.-]*\.(txt|in)", base):
                for k, v in manifests.parse_requirements(self.fetch, p).items():
                    self.declared.setdefault(k, []).extend(v)
            elif base == "pyproject.toml":
                text = self.fetch(p)
                if text and "/" not in p:
                    try:
                        proj = tomllib.loads(text).get("project") or {}
                        if proj and "dependencies" not in (proj.get("dynamic") or []):
                            self.static_runtime_declaration = True
                    except tomllib.TOMLDecodeError:
                        pass
                if text:
                    req, opt = manifests.parse_pyproject(text, p)
                    for k, v in req.items():
                        self.declared.setdefault(k, []).extend(v)
                    for k, v in opt.items():
                        self.optional.setdefault(k, []).extend(v)
            elif base == "package-lock.json":
                text = self.fetch(p)
                if text:
                    self.locks[p] = manifests.parse_package_lock(text)

    def latest_allowed(self, ecosystem, name):
        releases = self.src.releases(ecosystem, name)
        if not releases:
            return None, "registry unavailable"
        if ecosystem == "PyPI" and self.resolved and manifests.pep503(name) in self.resolved:
            return self.resolved[manifests.pep503(name)], f"exact version from {self.resolution_note}"
        if ecosystem == "PyPI":
            specs = [s for s, _, marker in self.declared.get(manifests.pep503(name), []) if s]
            spec = ",".join(specs)
            v = versions.pypi_allowed(spec, releases)
            return v, f"newest PyPI release satisfying '{spec or 'any'}'"
        return versions.newest(ecosystem, releases), f"newest {ecosystem} release"

def _inventory_kind(rec, ctx):
    path = paths.strip_prefix((rec.get("inventory") or {}).get("path", ""))
    base = posixpath.basename(path)
    pkg = rec.get("package") or {}
    eco, name, ver = pkg.get("ecosystem"), pkg.get("name", ""), pkg.get("version")
    if base in manifests.LOCKFILES:
        scope = "runtime"
        if (eco == "PyPI" and ctx is not None and getattr(ctx, "static_runtime_declaration", False)
                and getattr(ctx, "resolved", None) is not None and manifests.pep503(name) not in ctx.resolved
                and manifests.pep503(name) not in ctx.optional):
            return "locked", "dev_only", path  # in the lockfile only for dev/test/docs groups; a default install does not get it
        lock = ctx.locks.get(path) if ctx else None
        if lock is not None:
            meta = lock.get((name, ver))
            if meta is None:
                scope = "unknown"
            elif meta["dev"]:
                scope = "build_time"
            elif meta["optional"]:
                scope = "optional"
        return "locked", scope, path
    if eco == "PyPI" and ctx is not None:
        specs = ctx.declared.get(manifests.pep503(name), [])
        if specs and all(re.fullmatch(r"===?\s*[^,*]+", s) for s, _, _ in specs if s) and any(s for s, _, _ in specs):
            files = {f for _, f, _ in specs}
            scope = "build_time" if all(DEV_MANIFEST.search(f) for f in files) else "runtime"
            return "pinned", scope, path
        if specs:
            files = {f for _, f, _ in specs}
            scope = "build_time" if all(DEV_MANIFEST.search(f) or paths.classify(f) in paths.NON_RUNTIME for f in files) else "runtime"
            return "range", scope, path
        if manifests.pep503(name) in ctx.optional:
            return "range", "optional", path
        return "transitive", "runtime", path
    return "declared_unknown", "runtime", path

def _own_affected(rec, eco, name):
    norm = manifests.pep503 if eco == "PyPI" else (lambda x: x.lower())
    return [a for a in rec.get("affected") or []
            if (a.get("package") or {}).get("ecosystem") == eco and norm((a.get("package") or {}).get("name", "")) == norm(name or "")]

def _kev_hit(rec, ctx):
    kev = ctx.src.kev() if ctx is not None else None
    ids = {rec.get("id")} | set(rec.get("aliases") or [])
    return bool(kev and ids & kev)

def _install_phrase(kind):
    return {"locked": "pinned by the lockfile", "pinned": "pinned by the manifest",
            "range": "a fresh install selects (newest release allowed by the declared range)",
            "resolved": "uv resolves for a default install (all constraints applied)",
            "transitive": "a fresh install selects for this transitive dependency (parent constraints not verified)"}.get(kind, "reported")

DEV_MANIFEST = re.compile(r"(^|[/_.-])(dev|test|tests|testing|docs?|lint|ci|typing|bench)([/_.-]|$)", re.I)

def _alias_severity(rec, eco, alias_map, ctx):
    """Unknown severity (e.g. PYSEC records with only a CVSS v4 vector): use a GHSA/CVE alias's rating."""
    for alias in rec.get("aliases") or []:
        cand = alias_map.get(alias)
        if cand is None and ctx is not None and alias.startswith("GHSA-"):
            cand = ctx.src.osv_vuln(eco, alias)
            alias_map[alias] = cand
        if cand:
            band, score, source = severity.osv_severity(cand)
            if band != "unknown":
                return band, score, f"alias {alias} ({source})"
    return "unknown", None, "absent"

def osv_groups(records, ctx):
    out, seen, latest_cache = [], set(), {}
    alias_map = {r.get("id"): r for r in records}
    for rec in records:
        pkg = rec.get("package") or {}
        eco, name, ver = pkg.get("ecosystem"), pkg.get("name"), pkg.get("version")
        band, score, source = severity.osv_severity(rec)
        if band == "unknown":
            band, score, source = _alias_severity(rec, eco, alias_map, ctx)
        kind, scope, inv = _inventory_kind(rec, ctx)
        key = (rec.get("id"), eco, (name or "").lower(), ver)
        base = {"analyzer": "osv", "key": f"{rec.get('id')}:{eco}/{name}@{ver}", "advisory": rec.get("id"),
                "aliases": rec.get("aliases"), "package": name, "ecosystem": eco, "version": ver,
                "inventory": inv, "inventory_kind": kind, "scope": scope, "severity": band, "score": score,
                "severity_source": source, "summary": rec.get("summary"), "count": 1}
        if kind == "locked" and eco == "npm" and hasattr(ctx, "fetch") and posixpath.basename(inv) == "package-lock.json":
            text = ctx.fetch(inv)
            if text:
                base["dependency_paths"] = [" > ".join(c) for c in manifests.npm_dependency_chains(text, name)]
        own = _own_affected(rec, eco, name)
        if (not own or rec.get("affected_truncated")) and ctx is not None:
            full = ctx.src.osv_vuln(eco, rec.get("id"))
            if full:
                own = _own_affected(full, eco, name)
                base["advisory_refetched"] = True
        fixed = sorted({e["fixed"] for a in own for r in a.get("ranges") or []
                        for e in r.get("events") or [] if "fixed" in e}, key=lambda v: (versions.key(eco, v) is None, str(versions.key(eco, v) or v)))
        base["fixed_versions"] = fixed
        if key in seen:
            out.append(dict(base, disposition="duplicate", rationale="same advisory, package and version counted from another inventory"))
            continue
        seen.add(key)
        if scope == "dev_only" and not str(rec.get("id", "")).startswith("MAL-"):
            out.append(dict(base, disposition="not_applicable", applicability="not_installed_by_default",
                            rationale=f"{name} is only in the lockfile's development groups; installing the project does not install it "
                                      "(exact uv resolution of the statically declared runtime dependencies does not include it)"))
            continue
        if rec.get("withdrawn"):
            out.append(dict(base, disposition="false_positive", rationale="advisory withdrawn"))
            continue
        if kind in ("range", "transitive") and ctx is not None:
            ck = (eco, (name or "").lower())
            if ck not in latest_cache:
                latest_cache[ck] = ctx.latest_allowed(eco, name)
            latest, how = latest_cache[ck]
            base["default_install_version"] = latest
            base["default_install_basis"] = how
            hit = versions.affected(eco, latest, own) if latest else None
            if hit is False:
                out.append(dict(base, disposition="not_applicable", applicability="not_affected_at_default_install",
                                rationale=f"reported {ver} is not what a default install gets; {how} is {latest}, outside the affected range"
                                          + ("; transitive constraint from parent packages not verified" if kind == "transitive" and "uv" not in how else "")))
                continue
            if hit is None:
                disp = "unresolved" if band in MATERIAL | {"unknown"} else "nonblocking_concern"
                out.append(dict(base, disposition=disp, applicability="unknown",
                                rationale=f"could not determine whether the default install version is affected ({how})"))
                continue
            applicable_ver = latest
        else:
            applicable_ver = ver
        base["applicable_version"] = applicable_ver
        if scope in ("build_time", "optional"):
            disp = "unresolved" if band == "critical" else "nonblocking_concern"
            why = f"{scope.replace('_', '-')} dependency {name} {applicable_ver} is affected"
        elif scope == "unknown":
            disp = "unresolved" if band in MATERIAL | {"unknown"} else "nonblocking_concern"
            why = "dependency scope could not be established"
        elif str(rec.get("id", "")).startswith("MAL-"):
            disp, why = "material_risk", f"malicious-package advisory for {name} {applicable_ver}, the version {_install_phrase('resolved' if 'uv' in base.get('default_install_basis', '') else kind)}"
        elif _kev_hit(rec, ctx):
            disp, why = "material_risk", f"{band} advisory listed in CISA KEV (known exploited) affects {name} {applicable_ver}, the version {_install_phrase('resolved' if 'uv' in base.get('default_install_basis', '') else kind)}"
        elif band in MATERIAL:
            disp, why = "probable_material", f"{band} advisory affects {name} {applicable_ver}, the version {_install_phrase('resolved' if 'uv' in base.get('default_install_basis', '') else kind)}; exploitability in this program not established"
        elif band == "unknown":
            disp, why = "unresolved", "applicable but severity unavailable"
        else:
            disp, why = "nonblocking_concern", f"{band} advisory applies to {name} {applicable_ver}"
        usage = getattr(ctx, "usage", None)
        if disp in ("material_risk", "probable_material") and usage is not None and usage.available:
            uk = (eco, (name or "").lower())
            if uk not in ctx.usage_cache:
                ctx.usage_cache[uk] = usage.importers(eco, name)
            hits = ctx.usage_cache[uk]
            base["direct_importers"] = hits
            why += f"; imported directly by runtime code ({', '.join(hits[:3])})" if hits else "; no direct import found in runtime code (indirect use possible)"
        if fixed:
            why += f"; fixed in {', '.join(fixed[-3:])}"
        else:
            why += "; no fixed release published"
        out.append(dict(base, disposition=disp, applicability="applicable", rationale=why))
    return out

def skill_groups(issues, origin):
    out = []
    for issue in issues:
        sev = str(issue.get("severity", "")).upper()
        band = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}.get(sev, "unknown")
        if band in MATERIAL:
            disp, why = "probable_material", "SkillSpector high/critical instruction risk"
        elif band == "unknown":
            disp, why = "unresolved", "severity unavailable"
        elif band == "medium":
            disp, why = "nonblocking_concern", f"{issue.get('category')}: {issue.get('finding')}"
        else:
            disp, why = "nonblocking_concern", "low-severity instruction pattern"
        loc = issue.get("location") or {}
        out.append({"analyzer": "skillspector", "key": f"{origin}:{issue.get('id')}:{loc.get('start_line')}",
                    "rule": issue.get("id"), "category": issue.get("category"), "file": origin,
                    "lines": [loc.get("start_line")], "count": 1, "severity": band, "severity_source": "skillspector",
                    "confidence": issue.get("confidence"), "context": "runtime", "disposition": disp, "rationale": why})
    return out

def declared_dependency_check(ctx, src):
    """When OSV produced no inventory, query OSV for each declared PyPI dependency (required and
    optional extras) at the version a default install would choose. Returns (groups, info)."""
    out, checked, unavailable, checked_list = [], 0, [], []
    names = [(n, "runtime", ctx.declared[n]) for n in sorted(ctx.declared)]
    names += [(n, "optional", ctx.optional[n]) for n in sorted(ctx.optional) if n not in ctx.declared]
    if ctx.resolved:
        names += [(n, "transitive", []) for n in sorted(ctx.resolved) if n not in ctx.declared and n not in ctx.optional]
    for name, scope, specs in names:
        if scope == "optional":
            releases = src.releases("PyPI", name)
            spec = ",".join(s for s, _, _ in specs if s)
            latest = versions.pypi_allowed(spec, releases) if releases else None
            how = f"newest PyPI release satisfying '{spec or 'any'}' (optional extra)"
        else:
            latest, how = ctx.latest_allowed("PyPI", name)
        if latest is None:
            unavailable.append(name)
            continue
        vulns, via = src.osv_query("PyPI", name, latest)
        if vulns is None:
            unavailable.append(name)
            continue
        checked += 1
        checked_list.append({"package": name, "version": latest, "scope": scope, "advisories": len(vulns), "osv_source": via})
        for v in vulns:
            rec = dict(v, package={"name": name, "version": latest, "ecosystem": "PyPI"})
            band, score, source = severity.osv_severity(rec)
            if scope == "optional":
                disp = "unresolved" if band == "critical" else "nonblocking_concern"
            else:
                disp = {"critical": "probable_material", "high": "probable_material", "unknown": "unresolved"}.get(band, "nonblocking_concern")
                if str(v.get("id", "")).startswith("MAL-") or _kev_hit(v, ctx):
                    disp = "material_risk"
            out.append({"analyzer": "osv-declared", "key": f"{v.get('id')}:PyPI/{name}@{latest}", "advisory": v.get("id"),
                        "package": name, "ecosystem": "PyPI", "version": latest,
                        "inventory_kind": "transitive" if scope == "transitive" else "range",
                        "inventory": sorted({f for _, f, _ in specs}) or ["uv resolution"],
                        "scope": "runtime" if scope == "transitive" else scope, "severity": band, "score": score,
                        "severity_source": source, "osv_source": via, "count": 1, "disposition": disp,
                        "applicability": "applicable", "rationale": f"default-install release {latest} is affected ({how})"})
    return out, {"dependencies_declared": len(names), "resolution": ctx.resolution_note,
                 "resolved_packages": len(ctx.resolved or {}), "checked": checked, "unavailable": unavailable,
                 "packages": checked_list}

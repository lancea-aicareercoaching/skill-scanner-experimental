"""Static dependency-manifest parsing. Text only; nothing is resolved by running code."""
import json, posixpath, re, tomllib

def pep503(name):
    return re.sub(r"[-_.]+", "-", name).lower()

REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([^;#]*)(;[^#]*)?")
KNOWN = {
    "PyPI": ("requirements.txt", "pyproject.toml", "setup.cfg", "Pipfile.lock", "poetry.lock", "uv.lock", "pdm.lock"),
    "npm": ("package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"),
    "other": ("go.mod", "go.sum", "Cargo.lock", "Cargo.toml", "Gemfile.lock", "composer.lock", "pom.xml",
              "build.gradle", "build.gradle.kts", "packages.lock.json", "mix.lock", "pubspec.lock"),
}
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "Pipfile.lock", "poetry.lock", "uv.lock",
             "pdm.lock", "go.sum", "Cargo.lock", "Gemfile.lock", "composer.lock", "packages.lock.json", "mix.lock", "pubspec.lock"}
SKIP_DIRS = {"node_modules", ".git", "vendor", "third_party", "dist", "build", ".venv", "venv"}

def is_manifest(path):
    from . import paths
    base = posixpath.basename(path)
    if any(part in SKIP_DIRS for part in path.split("/")[:-1]) or paths.classify(path) in paths.NON_RUNTIME:
        return False
    return base in {n for v in KNOWN.values() for n in v} or bool(re.fullmatch(r"requirements[\w.-]*\.(txt|in)", base))

def parse_requirements(fetch, path, seen=None, depth=0):
    """Return {name: [(specifier, file, marker)]} following -r/-c includes (bounded)."""
    seen = seen if seen is not None else set()
    out = {}
    if path in seen or depth > 6:
        return out
    seen.add(path)
    text = fetch(path)
    if text is None:
        return out
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^-(r|c)\s+(\S+)|^--(requirement|constraint)[ =](\S+)", line)
        if m:
            inc = m.group(2) or m.group(4)
            target = posixpath.normpath(posixpath.join(posixpath.dirname(path), inc))
            if not target.startswith(".."):
                for k, v in parse_requirements(fetch, target, seen, depth + 1).items():
                    out.setdefault(k, []).extend(v)
            continue
        if line.startswith("-") or "://" in line or line.startswith("."):
            continue
        r = REQ_LINE.match(line)
        if r:
            out.setdefault(pep503(r.group(1)), []).append((r.group(3).strip(), path, (r.group(4) or "").lstrip(";").strip()))
    return out

def parse_pyproject(text, path):
    out, optional = {}, {}
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return out, optional
    proj = data.get("project", {})
    for dep in proj.get("dependencies", []) or []:
        r = REQ_LINE.match(dep)
        if r:
            out.setdefault(pep503(r.group(1)), []).append((r.group(3).strip(), path, (r.group(4) or "").lstrip(";").strip()))
    for extra, deps in (proj.get("optional-dependencies") or {}).items():
        for dep in deps:
            r = REQ_LINE.match(dep)
            if r:
                optional.setdefault(pep503(r.group(1)), []).append((r.group(3).strip(), path, "extra:" + extra))
    poetry = data.get("tool", {}).get("poetry", {})
    for name, spec in (poetry.get("dependencies") or {}).items():
        if name.lower() != "python":
            out.setdefault(pep503(name), []).append((spec if isinstance(spec, str) else spec.get("version", ""), path, "poetry"))
    return out, optional

def parse_package_lock(text):
    """{(name, version): {"dev": bool, "optional": bool}} from lockfile v2/v3."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return {}
    out = {}
    for key, meta in (data.get("packages") or {}).items():
        if not key or "node_modules/" not in key:
            continue
        name = key.rsplit("node_modules/", 1)[-1]
        entry = out.setdefault((name, meta.get("version")), {"dev": True, "optional": True})
        entry["dev"] = entry["dev"] and bool(meta.get("dev") or meta.get("devOptional"))
        entry["optional"] = entry["optional"] and bool(meta.get("optional"))
    return out

def npm_dependency_chains(text, name, limit=3, max_depth=10):
    """Shortest parent chains (root first) that pull `name` into a package-lock.json v2/v3 tree."""
    try:
        pk = json.loads(text).get("packages") or {}
    except ValueError:
        return []
    def pname(path):
        return path.split("node_modules/")[-1] if path else "<root>"
    parents = {}
    for path, meta in pk.items():
        for field in ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies" if not path else "_"):
            for dep in (meta.get(field) or {}):
                parents.setdefault(dep, set()).add(pname(path) + (" (dev)" if field == "devDependencies" else ""))
    out, frontier = [], [[name]]
    seen = {name}
    for _ in range(max_depth):
        nxt = []
        for chain in frontier:
            for p in sorted(parents.get(chain[0].replace(" (dev)", ""), [])):
                if p.startswith("<root>"):
                    out.append(["<root>" + p[6:]] + chain)
                    if len(out) >= limit:
                        return out
                elif p not in seen:
                    seen.add(p)
                    nxt.append([p] + chain)
        frontier = nxt
        if not frontier:
            break
    return out

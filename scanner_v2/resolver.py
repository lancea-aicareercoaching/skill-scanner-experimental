"""Resolve declared Python dependencies to an exact lock with uv, without building anything.

The requirement list is synthesised from parsed manifest entries (name, specifier, marker) so no
candidate file is handed to a tool and no local/editable/VCS requirement is followed.
`--no-build` means only published wheel metadata is used: no setup.py of the candidate or of any
third-party package is executed. Output is a {name: version} map for one target environment.
"""
import os, re, shutil, subprocess, tempfile
from . import manifests

TARGET = {"python": "3.12", "platform": "x86_64-manylinux_2_28"}
SAFE_SPEC = re.compile(r"^[A-Za-z0-9<>=!~.,* +-]*$")
SAFE_MARKER = re.compile(r"^[A-Za-z0-9_ <>=!~.,'\"()+-]*$")

def _lines(declared):
    out = []
    for name, specs in sorted(declared.items()):
        parts = [s for s, _, _ in specs if s and SAFE_SPEC.match(s)]
        markers = {m for _, _, m in specs if m and not m.startswith(("extra:", "poetry")) and SAFE_MARKER.match(m)}
        line = name + (" " + ",".join(sorted(set(parts))) if parts else "")
        if len(markers) == 1:
            line += " ; " + markers.pop()
        out.append(line)
    return out

def resolve(declared, label="runtime"):
    uv = shutil.which("uv")
    if not uv:
        return None, "uv not available in this environment"
    lines = _lines(declared)
    if not lines:
        return {}, "no declared Python dependencies"
    with tempfile.TemporaryDirectory() as tmp:
        req = os.path.join(tmp, "requirements.in")
        open(req, "w").write("\n".join(lines) + "\n")
        p = subprocess.run([uv, "pip", "compile", req, "--no-build", "--python-version", TARGET["python"],
                            "--python-platform", TARGET["platform"], "--no-header", "--no-annotate", "--quiet",
                            "--index-url", "https://pypi.org/simple", "--no-config"],
                           capture_output=True, text=True, timeout=600, cwd=tmp, env=dict(os.environ, UV_NO_CACHE="0"))
    if p.returncode != 0:
        return None, "uv resolution failed: " + (p.stderr.strip().splitlines() or ["unknown error"])[-1][:300]
    pins = {}
    for line in p.stdout.splitlines():
        m = re.match(r"^([A-Za-z0-9._-]+)(?:\[[^\]]*\])?==([^\s;]+)", line.strip())
        if m:
            pins[manifests.pep503(m.group(1))] = m.group(2)
    return pins, f"uv {label} resolution for Python {TARGET['python']} on {TARGET['platform']} (wheel metadata only, nothing built)"

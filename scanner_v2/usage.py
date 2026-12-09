"""Static usage evidence: does runtime code import a dependency directly? Text search only."""
import posixpath, re
from . import paths

KNOWN_MODULES = {"pillow": ["PIL"], "python-jose": ["jose"], "pyyaml": ["yaml"], "beautifulsoup4": ["bs4"],
                 "scikit-learn": ["sklearn"], "opencv-python": ["cv2"], "python-multipart": ["multipart", "python_multipart"],
                 "attrs": ["attr", "attrs"], "protobuf": ["google.protobuf"], "python-docx": ["docx"], "pyjwt": ["jwt"],
                 "python-dateutil": ["dateutil"], "msgpack-python": ["msgpack"], "pycryptodome": ["Crypto"]}
PY_EXT, JS_EXT = {".py", ".pyw"}, {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}

def module_names(ecosystem, package):
    n = package.lower()
    if ecosystem != "PyPI":
        return [package]
    if n in KNOWN_MODULES:
        return KNOWN_MODULES[n]
    base = re.sub(r"^(python-|py-)", "", n)
    return sorted({n.replace("-", "_"), base.replace("-", "_")})

class UsageIndex:
    def __init__(self, src, repo, commit, tree, max_files=6000):
        self.files = []
        if tree is None:
            return
        for p in tree:
            ext = posixpath.splitext(p)[1].lower()
            if (ext in PY_EXT or ext in JS_EXT) and paths.classify(p) not in paths.NON_RUNTIME and "node_modules/" not in p:
                self.files.append(p)
        self.files = self.files[:max_files]
        self.src, self.repo, self.commit, self._text = src, repo, commit, {}

    @property
    def available(self):
        return bool(self.files)

    def _read(self, p):
        if p not in self._text:
            self._text[p] = self.src.source_file(self.repo, self.commit, p) or ""
        return self._text[p]

    def importers(self, ecosystem, package, limit=5):
        if not self.files:
            return None
        if ecosystem == "PyPI":
            mods = "|".join(re.escape(m) for m in module_names(ecosystem, package))
            rx = re.compile(rf"^\s*(?:from\s+(?:{mods})(?:\.[\w.]+)?\s+import|import\s+(?:{mods})\b)", re.M)
            files = [p for p in self.files if p.endswith((".py", ".pyw"))]
        else:
            rx = re.compile(r"""(?:from\s+|require\(\s*|import\(\s*|import\s+)['"]""" + re.escape(package) + r"""(?:/[^'"]*)?['"]""")
            files = [p for p in self.files if not p.endswith((".py", ".pyw"))]
        hits = []
        for p in files:
            if rx.search(self._read(p)):
                hits.append(p)
                if len(hits) >= limit:
                    break
        return hits

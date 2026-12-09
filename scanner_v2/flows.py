"""Investigation packets for CodeQL results: where the tainted value comes from, where it lands,
the steps in between, and which guard calls appear on the path.

Read-only over the pinned checkout (text only). Guard hits are hints for a reviewer, never a
disposition on their own: a finding changes state only through a cited review ledger.
"""
import ast, collections, re
from . import paths

GUARD_PATTERNS = [
    (r"\.relative_to\(|is_relative_to\(|commonpath\(", "path containment check"),
    (r"\.resolve\(\)|realpath\(|abspath\(", "path canonicalisation"),
    (r"secure_filename\(|basename\(", "filename normalisation"),
    (r"\bin\s+\w*(names|allowed|registry|kb_names|ALLOW\w*)\b|list_knowledge_bases\(", "allow-list membership"),
    (r"re\.(fullmatch|match)\(|\.isalnum\(|\.isidentifier\(", "format validation"),
    (r"raise HTTPException\(status_code=40[34]", "rejects request (403/404)"),
]

def _rule(run, res):
    if res.get("ruleId"):
        return res["ruleId"]
    r = res.get("rule") or {}
    return r.get("id")

def _loc(l):
    p = (l.get("location") or l).get("physicalLocation") or {}
    return paths.strip_prefix(p.get("artifactLocation", {}).get("uri", "")), (p.get("region") or {}).get("startLine")

class Packets:
    def __init__(self, sarif_docs, read_file):
        self.read = read_file
        self._lines, self._funcs = {}, {}
        self.results = []
        for doc in sarif_docs:
            for run in doc.get("runs", []):
                for res in run.get("results", []):
                    self.results.append((_rule(run, res), res))

    def lines(self, path):
        if path not in self._lines:
            t = self.read(path)
            self._lines[path] = t.splitlines() if t is not None else None
        return self._lines[path]

    def snippet(self, path, line, before=0, after=0):
        ls = self.lines(path)
        if not ls or not line:
            return None
        return "\n".join(ls[max(0, line - 1 - before): line + after])

    def functions(self, path):
        if path not in self._funcs:
            ls = self.lines(path)
            funcs = []
            if ls and path.endswith(".py"):
                src = "\n".join(ls)
                try:
                    tree = ast.parse(src)
                except SyntaxError:
                    tree = None
                for node in ast.walk(tree) if tree else []:
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        decos = [ast.get_source_segment(src, d) or "" for d in node.decorator_list]
                        funcs.append({"name": node.name, "start": node.lineno, "end": node.end_lineno,
                                      "route": next((d for d in decos if re.search(r"\.(get|post|put|delete|patch|websocket|api_route)\(", d)), None)})
            self._funcs[path] = funcs
        return self._funcs[path]

    def enclosing_function(self, path, line):
        if not line:
            return None
        best = None
        for f in self.functions(path):
            if f["start"] <= line <= f["end"] and (best is None or f["start"] > best["start"]):
                best = f
        return best

    def source_kind(self, path, line, fn):
        text = self.snippet(path, line) or ""
        if fn and fn.get("route"):
            return "http_route_parameter"
        if re.search(r"sys\.argv|argparse|click\.|typer\.", text):
            return "command_line"
        if re.search(r"os\.environ|getenv", text):
            return "environment"
        return "remote_flow_source"

    def guards(self, path, start, end):
        ls = self.lines(path) or []
        hits = []
        for i in range(max(1, start), min(len(ls), end) + 1):
            for pat, label in GUARD_PATTERNS:
                if re.search(pat, ls[i - 1]):
                    hits.append({"path": path, "line": i, "kind": label, "text": ls[i - 1].strip()[:160]})
        return hits

    def packet(self, rule, file, line):
        """All flows for results of `rule` whose primary location is file:line."""
        flows = []
        for r, res in self.results:
            if r != rule:
                continue
            f, l = _loc(res["locations"][0])
            if (f, l) != (file, line):
                continue
            for cf in res.get("codeFlows", []):
                for tf in cf.get("threadFlows", []):
                    steps = [_loc(x) for x in tf.get("locations", [])]
                    if steps:
                        flows.append(steps)
        sources = collections.OrderedDict()
        for steps in flows:
            sf, sl = steps[0]
            if (sf, sl) in sources:
                continue
            fn = self.enclosing_function(sf, sl)
            g = []
            for f2, l2 in dict.fromkeys(steps):
                fn2 = self.enclosing_function(f2, l2)
                if fn2:
                    g += self.guards(f2, fn2["start"], fn2["end"])
            seen = set(); guards = []
            for h in g:
                k = (h["path"], h["line"])
                if k not in seen:
                    seen.add(k); guards.append(h)
            sources[(sf, sl)] = {"path": sf, "line": sl, "text": (self.snippet(sf, sl) or "").strip()[:200],
                                 "kind": self.source_kind(sf, sl, fn), "handler": fn,
                                 "steps": [{"path": a, "line": b} for a, b in dict.fromkeys(steps)][:40],
                                 "guard_hints": guards[:25]}
        return {"rule": rule, "sink": {"path": file, "line": line, "text": (self.snippet(file, line) or "").strip()[:200]},
                "flows": len(flows), "sources": list(sources.values())}

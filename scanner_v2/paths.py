"""Classify where a finding lives. Path-based only; recorded as evidence, never as proof of safety."""
import re

RULES = [
    ("test", re.compile(r"(^|/)(tests?|testing|__tests__|spec|specs|e2e|fixtures?|testdata|test_data)(/|$)|(^|/)(test_[^/]+|[^/]+_test)\.py$|\.(test|spec)\.[jt]sx?$", re.I)),
    ("example", re.compile(r"(^|/)(examples?|samples?|demos?|tutorials?|playground)(/|$)", re.I)),
    ("docs", re.compile(r"(^|/)(docs?|documentation)(/|$)", re.I)),
    ("benchmark", re.compile(r"(^|/)(bench|benchmarks?|perf)(/|$)", re.I)),
    ("build_tooling", re.compile(r"(^|/)(scripts?|tools?|ci|\.github|build_tools|hack)(/|$)|(^|/)(noxfile\.py|conftest\.py|vite\.config\.[jt]s|webpack\.config\.[jt]s)$", re.I)),
    ("vendored", re.compile(r"(^|/)(vendor|third_party|node_modules)(/|$)|\.min\.js$", re.I)),
]
NON_RUNTIME = {"test", "example", "docs", "benchmark", "vendored"}

def strip_prefix(uri):
    uri = uri or ""
    for marker in ("candidate/",):
        if marker in uri:
            uri = uri.split(marker, 1)[1]
    return uri.lstrip("/")

def classify(path):
    for name, rx in RULES:
        if rx.search(path):
            return name
    return "runtime"

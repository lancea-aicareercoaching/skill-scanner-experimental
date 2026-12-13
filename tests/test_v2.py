import json, pathlib, sys, tempfile, unittest
ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "pipeline"))
from scanner_v2 import decide, investigate, severity, versions, engine
from scanner_v2.sources import Sources

class Severity(unittest.TestCase):
    def test_cvss31_known_scores(self):
        self.assertEqual(severity.cvss3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(severity.cvss3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"), 9.1)
        self.assertEqual(severity.cvss3_base("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"), 6.1)
        self.assertEqual(severity.cvss3_base("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:N"), 0.0)
    def test_ghsa_moderate_label(self):  # V1 mapped MODERATE to unknown
        self.assertEqual(severity.osv_severity({"database_specific": {"severity": "MODERATE"}})[0], "medium")
    def test_codeql_metadata_fallback(self):  # V1 lost all CodeQL severities
        self.assertEqual(severity.codeql_severity({"rule": "py/path-injection"})[:3], ("high", 7.5, "high"))
        self.assertEqual(severity.codeql_severity({"rule": "no/such-rule"})[0], "unknown")

class Ranges(unittest.TestCase):
    A = [{"package": {"ecosystem": "PyPI", "name": "x"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.10.2"}]}]}]
    def test_affected(self):
        self.assertTrue(versions.affected("PyPI", "3.9.5", self.A))
        self.assertFalse(versions.affected("PyPI", "3.10.2", self.A))
        self.assertFalse(versions.affected("PyPI", "3.14.5", self.A))
    def test_last_affected(self):
        a = [{"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"last_affected": "3.5.0"}]}]}]
        self.assertTrue(versions.affected("PyPI", "3.5.0", a))
    def test_truncated_ranges_unknown(self):
        self.assertIsNone(versions.affected("PyPI", "9.9", [{"ranges": [], "versions": [], "versions_truncated": True}]))
    def test_allowed(self):
        self.assertEqual(versions.pypi_allowed(">=3.9.4,<4", ["3.9.4", "3.14.5", "4.0.0", "3.15.0rc1"]), "3.14.5")
    def test_npm_semver(self):
        a = [{"ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "3.4.13"}]}]}]
        self.assertTrue(versions.affected("npm", "3.4.0", a)); self.assertFalse(versions.affected("npm", "3.4.13", a))

def g(disp, analyzer="codeql", sev="high"):
    return {"analyzer": analyzer, "key": disp + analyzer, "severity": sev, "disposition": disp, "rationale": ""}

class Decision(unittest.TestCase):
    def rec(self, groups, cov=()):
        return decide.recommend(groups, list(cov))["recommendation"]
    def test_precedence(self):
        self.assertEqual(self.rec([g("material_risk"), g("unresolved")]), "Do not install")
        self.assertEqual(self.rec([g("probable_material"), g("nonblocking_concern")]), "Proceed with caution")
        self.assertEqual(self.rec([g("nonblocking_concern", sev="medium")]), "Okay to install with caution")
        self.assertEqual(self.rec([dict(g("nonblocking_concern"), scope="build_time")]), "Okay to install with caution")
        self.assertEqual(self.rec([g("nonblocking_concern")]), "Proceed with caution")  # unreviewed high = material unresolved
        self.assertEqual(self.rec([g("confirmed_risk", sev="medium")]), "Okay to install with caution")
        self.assertEqual(self.rec([g("not_applicable"), g("duplicate"), g("false_positive")]), "Okay to install")
    def test_material_gap_never_okay(self):
        self.assertEqual(self.rec([], [{"check": "codeql", "material": True, "status": "gap"}]), "Proceed with caution")
    def test_nonmaterial_gap_is_caution(self):
        self.assertEqual(self.rec([], [{"check": "osv_transitive", "material": False, "status": "limitation"}]), "Okay to install with caution")
    def _pub(self, rec_key, state="needs_review", flags=None, policy="bounded-advisory-v2"):
        dv = {"status": "screened_no_pattern_matches", "flags": flags or [], "archive_sha256": "a" * 64}
        dd = {"scan_id": "scan-x", "source_commit": "c" * 40, "archive_sha256": "a" * 64, "policy": policy, "status": "advisory_eligible"}
        if flags:
            dv["status"] = "review_required"
        result = {"request_id": "scan-x", "source_commit": "c" * 40, "state": state, "distribution_verification": dict(dv, distribution_decision=dd)}
        return decide.publication({"recommendation_key": rec_key, "recommendation": rec_key}, result, {})["status"]
    def test_publication_gate(self):
        self.assertEqual(self._pub("okay", state="review_required"), "advisory_eligible")  # V1 rejected clean scans
        self.assertEqual(self._pub("okay_with_caution"), "advisory_eligible_with_warnings")
        self.assertEqual(self._pub("proceed_with_caution"), "held_investigation_required")
        self.assertEqual(self._pub("do_not_install"), "blocked_security")
        self.assertEqual(self._pub("okay", flags=[{"path": "x", "reason": "potential credential material"}]), "blocked_integrity")
        self.assertEqual(self._pub("okay", policy="bounded-advisory-v1"), "held_licence_review")

class Osv(unittest.TestCase):
    class Ctx:
        def __init__(self, kev=None):
            self.declared, self.optional, self.locks, self.usage, self.usage_cache = {}, {}, {}, None, {}
            class S:
                def kev(s): return kev
                def osv_vuln(s, e, i): return None
            self.src = S()
    def rec(self, **kw):
        r = {"id": "GHSA-1", "aliases": ["CVE-1"], "package": {"name": "lib", "version": "1.0.0", "ecosystem": "npm"},
             "inventory": {"path": "/x/candidate/package-lock.json"}, "database_specific": {"severity": "HIGH"},
             "affected": [{"package": {"ecosystem": "npm", "name": "lib"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}]}]}
        r.update(kw); return r
    def test_locked_high_is_probable_not_confirmed(self):
        self.assertEqual(investigate.osv_groups([self.rec()], self.Ctx())[0]["disposition"], "probable_material")
    def test_kev_is_material(self):
        self.assertEqual(investigate.osv_groups([self.rec()], self.Ctx(kev={"CVE-1"}))[0]["disposition"], "material_risk")
    def test_malicious_package_is_material(self):
        self.assertEqual(investigate.osv_groups([self.rec(id="MAL-2026-1")], self.Ctx())[0]["disposition"], "material_risk")
    def test_withdrawn_and_duplicate(self):
        out = investigate.osv_groups([self.rec(withdrawn="2026-01-01"), self.rec(id="GHSA-2"), self.rec(id="GHSA-2")], self.Ctx())
        self.assertEqual([o["disposition"] for o in out], ["false_positive", "probable_material", "duplicate"])

class Codeql(unittest.TestCase):
    def test_context(self):
        recs = [{"rule": "py/path-injection", "has_code_flow": True, "locations": [{"physicalLocation": {"artifactLocation": {"uri": p}}}]}
                for p in ("candidate/tests/test_a.py", "candidate/app/server.py", "candidate/scripts/x.py")]
        self.assertEqual([x["disposition"] for x in investigate.codeql_groups(recs)], ["not_applicable", "probable_material", "nonblocking_concern"])

class Sarif(unittest.TestCase):
    def test_rules_in_extensions(self):
        import v2_scan
        with tempfile.TemporaryDirectory() as t:
            d = pathlib.Path(t); (d / "sarif").mkdir()
            run = {"tool": {"driver": {"name": "CodeQL", "rules": []},
                            "extensions": [{"name": "codeql/python-queries", "rules": [
                                {"id": "py/x", "properties": {"security-severity": "7.5", "precision": "high"}}]}]},
                   "results": [{"ruleId": "py/x", "rule": {"id": "py/x", "index": 0, "toolComponent": {"index": 0}}, "message": {"text": "m"}}]}
            (d / "sarif" / "python.sarif").write_text(json.dumps({"runs": [run]}))
            r = v2_scan.sarif_records(d)[0]
            self.assertEqual((r["security_severity"], r["precision"]), ("7.5", "high"))

class SkillScan(unittest.TestCase):
    def test_clean_skill_okay_and_incomplete_caution(self):
        with tempfile.TemporaryDirectory() as t:
            d = pathlib.Path(t)
            res = {"request_id": "scan-skill-0001", "target_kind": "ai_skill", "state": "no_findings", "skill_path": "s",
                   "inspection": {"is_complete": True}}
            (d / "result.json").write_text(json.dumps(res)); (d / "report.json").write_text(json.dumps({"issues": [], "skill": {}}))
            self.assertEqual(engine.assess(t, Sources(offline=True))["decision"]["recommendation"], "Okay to install")
            res["inspection"] = {"is_complete": False}
            (d / "result.json").write_text(json.dumps(res))
            self.assertEqual(engine.assess(t, Sources(offline=True))["decision"]["recommendation"], "Proceed with caution")

if __name__ == "__main__":
    unittest.main()


class EvidenceReviewTests(unittest.TestCase):
    """Ledger rules added for evidence-based resolution."""

    class Src:
        def __init__(self, files):
            self.files = files
        def source_file(self, repo, commit, path):
            return self.files.get(path)

    def _group(self, **kw):
        g = {"analyzer": "codeql", "key": "py/path-injection@a.py", "rule": "py/path-injection", "file": "a.py",
             "severity": "high", "disposition": "probable_material", "flow_sources": ["r.py:1", "r.py:5"]}
        g.update(kw)
        return g

    def test_all_flow_sources_must_be_reviewed(self):
        from scanner_v2 import review
        src = self.Src({"r.py": "def h(name):\n    check(name)\n"})
        cite = [{"path": "r.py", "lines": [2, 2], "contains": "check(name)"}]
        g = self._group()
        led = {"source_commit": "c", "entries": [{"key": g["key"], "disposition": "false_positive", "rationale": "guarded",
                                                    "evidence": cite, "sources_reviewed": ["r.py:1"]}]}
        applied, rejected = review.apply([g], led, src, "o/r", "c")
        self.assertEqual(applied, [])
        self.assertIn("not reviewed", rejected[0]["reason"])
        led["entries"][0]["sources_reviewed"] = ["r.py:1", "r.py:5"]
        applied, rejected = review.apply([g], led, src, "o/r", "c")
        self.assertEqual(applied, [g["key"]])
        self.assertEqual(g["disposition"], "false_positive")

    def test_citation_needs_quoted_text(self):
        from scanner_v2 import review
        src = self.Src({"r.py": "x = 1\n"})
        g = self._group(flow_sources=[])
        led = {"source_commit": "c", "entries": [{"key": g["key"], "disposition": "false_positive", "rationale": "r",
                                                    "evidence": [{"path": "r.py", "lines": [1, 1]}]}]}
        _, rejected = review.apply([g], led, src, "o/r", "c")
        self.assertIn("without quoted text", rejected[0]["reason"])

    def test_confirmed_material_without_mitigation_blocks(self):
        g = self._group(disposition="confirmed_risk")
        self.assertEqual(decide.recommend([g], [])["recommendation"], "Do not install")

    def test_confirmed_material_with_cited_mitigation_is_proceed_with_caution(self):
        g = self._group(disposition="confirmed_risk", mitigation={"text": "bind to localhost", "evidence": []})
        d = decide.recommend([g], [])
        self.assertEqual(d["recommendation"], "Proceed with caution")
        self.assertEqual(d["required_mitigations"][0]["mitigation"], "bind to localhost")

    def test_assessed_severity_sets_materiality(self):
        g = self._group(disposition="confirmed_risk", assessed_severity="low")
        self.assertEqual(decide.recommend([g], [])["recommendation"], "Okay to install with caution")

    def test_reviewer_raised_finding_enters_assessment(self):
        from scanner_v2 import review
        src = self.Src({"s.py": 'host="0.0.0.0"\n'})
        groups = []
        led = {"source_commit": "c", "entries": [], "additional_findings": [
            {"id": "exposure", "title": "listens on all interfaces", "severity": "high", "disposition": "confirmed_risk",
             "rationale": "default bind", "evidence": [{"path": "s.py", "lines": [1, 1], "contains": '0.0.0.0'}]}]}
        applied, rejected = review.apply(groups, led, src, "o/r", "c")
        self.assertEqual(applied, ["review:exposure"])
        self.assertEqual(decide.recommend(groups, [])["recommendation"], "Do not install")

    def test_npm_dependency_chain(self):
        from scanner_v2 import manifests
        lock = json.dumps({"packages": {"": {"dependencies": {"a": "1"}, "devDependencies": {"d": "1"}},
                                         "node_modules/a": {"dependencies": {"b": "1"}},
                                         "node_modules/b": {}, "node_modules/d": {"dependencies": {"b": "1"}}}})
        chains = manifests.npm_dependency_chains(lock, "b")
        self.assertIn("<root> > a > b", [" > ".join(c) for c in chains])
        self.assertIn("<root> (dev) > d > b", [" > ".join(c) for c in chains])

    def test_resolver_requirement_lines_are_sanitised(self):
        from scanner_v2 import resolver
        lines = resolver._lines({"click": [(">=8", "pyproject.toml", None)],
                                 "evil": [("; rm -rf /", "requirements.txt", None)],
                                 "tomli": [("", "pyproject.toml", "python_version < '3.11'")]})
        self.assertIn("click >=8", lines)
        self.assertIn("evil", lines)
        self.assertIn("tomli ; python_version < '3.11'", lines)


class VerdictTests(unittest.TestCase):
    def test_three_way_verdict(self):
        g = {"analyzer": "osv", "key": "k", "severity": "medium", "disposition": "nonblocking_concern"}
        self.assertEqual(decide.recommend([g], [])["verdict"], "Install")
        self.assertEqual(decide.recommend([], [])["verdict"], "Install")
        g2 = dict(g, severity="high", disposition="probable_material")
        self.assertEqual(decide.recommend([g2], [])["verdict"], "Proceed with caution")
        g3 = dict(g, severity="high", disposition="material_risk")
        self.assertEqual(decide.recommend([g3], [])["verdict"], "Do not install")

    def test_verdict_card_lists_mitigations(self):
        g = {"analyzer": "review", "key": "review:x", "rule": "exposed", "severity": "high",
             "disposition": "confirmed_risk", "mitigation": {"text": "bind to 127.0.0.1", "evidence": []}}
        d = {"decision": decide.recommend([g], []), "ledger": [g]}
        card = decide.verdict_card(d)
        self.assertEqual(card["verdict"], "Proceed with caution")
        self.assertEqual(card["before_use"], ["bind to 127.0.0.1"])


class DevOnlyLockTests(unittest.TestCase):
    def test_dev_only_lock_package_is_not_applicable(self):
        class Ctx:
            static_runtime_declaration = True
            resolved = {}
            optional = {}
            locks = {}
            declared = {}
        rec = {"id": "GHSA-x", "package": {"ecosystem": "PyPI", "name": "virtualenv", "version": "20.0"},
               "inventory": {"path": "uv.lock"}, "database_specific": {"severity": "HIGH"},
               "affected": [{"package": {"ecosystem": "PyPI", "name": "virtualenv"}, "ranges": []}]}
        g = investigate.osv_groups([rec], Ctx())[0]
        self.assertEqual(g["disposition"], "not_applicable")
        mal = dict(rec, id="MAL-2026-1")
        self.assertNotEqual(investigate.osv_groups([mal], Ctx())[0]["disposition"], "not_applicable")

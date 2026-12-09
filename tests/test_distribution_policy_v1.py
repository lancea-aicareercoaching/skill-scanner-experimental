# Copied from team-skill-review@917eb9fd (V1 licence policy regression tests), path adjusted only.
import hashlib
import json
import pathlib
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "pipeline"))
from distribution_policy import classify, derive_decision, blob_id, file_digest, REFERENCES

class DistributionPolicyTests(unittest.TestCase):
    def setUp(self):
        self.references = json.loads(REFERENCES.read_text())["licenses"]
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.archive = pathlib.Path(self.temp.name) / "source.zip"

    def make_archive(self, content, name="LICENSE"):
        with zipfile.ZipFile(self.archive,"w") as z:
            if content is not None:
                z.writestr("test-repo/"+name,content)
            z.writestr("test-repo/README.md","test fixture")
        raw = content.encode() if content is not None else None
        return {"scan_id":"scan-test-12345678","source_commit":"a"*40,
                "repository":"example/project","status":"screened_no_pattern_matches",
                "flags":[],"archive_sha256":file_digest(self.archive),
                "license_files":[name] if raw is not None else [],
                "license_blob_ids":{name:blob_id(raw)} if raw is not None else {},
                "limitations":["Bounded static screening only"]}

    def test_standard_permissive_licenses(self):
        for ident in ("MIT","Apache-2.0","BSD-2-Clause","BSD-3-Clause","ISC"):
            with self.subTest(ident=ident):
                evidence=self.make_archive(self.references[ident], "COPYING.txt")
                decision=derive_decision(evidence,self.archive)
                self.assertEqual(decision["status"],"advisory_eligible")
                self.assertEqual(decision["license"],ident)
                self.assertEqual(decision["license_file"],"COPYING.txt")

    def test_mit_copyright_variation(self):
        text=self.references["MIT"].replace("MIT License","The MIT License (MIT)",1).replace("<year> <copyright holders>","2018 Example Author",1)
        evidence=self.make_archive(text)
        self.assertEqual(derive_decision(evidence,self.archive)["license"],"MIT")

    def test_modified_terms_hold(self):
        for text in (self.references["MIT"]+"\nRedistribution prohibited.", "MIT", "Custom terms: no distribution"):
            evidence=self.make_archive(text)
            self.assertEqual(derive_decision(evidence,self.archive)["status"],"review_required")

    def test_copyleft_needs_obligations_review(self):
        for ident in ("GPL-2.0-only","GPL-3.0-only","LGPL-2.1-only","LGPL-3.0-only","MPL-2.0"):
            evidence=self.make_archive(self.references[ident])
            decision=derive_decision(evidence,self.archive)
            self.assertEqual(decision["license"],ident)
            self.assertEqual(decision["status"],"review_required")

    def test_missing_license(self):
        evidence=self.make_archive(None)
        self.assertEqual(derive_decision(evidence,self.archive)["status"],"review_required")

    def test_flagged_and_mismatched_archives_rejected(self):
        evidence=self.make_archive(self.references["MIT"])
        evidence["flags"]=[{"reason":"potential credential material"}]
        with self.assertRaises(ValueError):
            derive_decision(evidence,self.archive)
        evidence["flags"]=[]
        evidence["archive_sha256"]="0"*64
        with self.assertRaises(ValueError):
            derive_decision(evidence,self.archive)

    def test_license_blob_mismatch_rejected(self):
        evidence=self.make_archive(self.references["MIT"])
        evidence["license_blob_ids"]["LICENSE"]="0"*40
        with self.assertRaises(ValueError):
            derive_decision(evidence,self.archive)

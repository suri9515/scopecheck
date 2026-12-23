import json
import tempfile
import unittest
from pathlib import Path
from lab import authorize, evaluate, failures, publish


class PolicyTests(unittest.TestCase):
    def test_complete_matrix(self):
        rows = evaluate()
        self.assertEqual(len(rows), 36)
        self.assertEqual(len({(r["role"], r["relation"], r["action"]) for r in rows}), 36)

    def test_known_discrepancies(self):
        bad = failures(evaluate(), "before")
        self.assertEqual(len(bad), 4)
        self.assertTrue(all(r["before"] and not r["expected"] for r in bad))

    def test_corrected_policy(self):
        self.assertEqual(failures(evaluate(), "after"), [])

    def test_deny_all_is_detected(self):
        self.assertEqual(len(failures(evaluate(lambda *_: False), "after")), 10)

    def test_unknown_inputs(self):
        for case in [("manager","own","export"),("unknown","own","read"),("manager","unknown","edit")]:
            self.assertFalse(authorize(*case))

    def test_external_boundary(self):
        self.assertFalse(any(r["after"] for r in evaluate() if r["relation"] == "external"))

    def test_non_boolean(self):
        with self.assertRaises(TypeError):
            evaluate(lambda *_: "deny")

    def test_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            publish(evaluate(), Path(d))
            self.assertEqual(json.loads(Path(d,"decisions.json").read_text(encoding="utf8")), evaluate())
            self.assertEqual(Path(d,"report.html").read_text(encoding="utf8").count("<td "), 216)

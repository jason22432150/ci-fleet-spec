import copy
import datetime
import importlib.util
import pathlib
import unittest

spec = importlib.util.spec_from_file_location("review", pathlib.Path(__file__).with_name("review-rust-advisory.py"))
review = importlib.util.module_from_spec(spec)
spec.loader.exec_module(review)

def fixture():
    return {
        "database": {"advisory-count": 1597, "last-commit": "a" * 40},
        "settings": {"ignore": [], "target_arch": [], "target_os": [], "severity": None},
        "vulnerabilities": {"found": False, "count": 0, "list": []},
        "warnings": {"unmaintained": [{
            "kind": "unmaintained", "package": {"name": "chrono", "version": "0.4.45"},
            "advisory": {"id": "RUSTSEC-2026-0543", "informational": "unmaintained"},
        }]},
    }

class ReviewTests(unittest.TestCase):
    def classify(self, report, status=1, sha=review.LOCK_SHA, date=datetime.date(2026, 12, 4)):
        return review.classify(report, sha, status, date)

    def test_exact_candidate_only_not_approval(self):
        self.assertIn("NOT APPROVED", self.classify(fixture()))

    def test_expired(self):
        self.assertIn("expired", self.classify(fixture(), date=review.REVIEW_UNTIL))

    def test_vulnerability_blocks_even_same_advisory(self):
        r = fixture()
        r["vulnerabilities"] = {"found": True, "count": 1, "list": [{"advisory": {"id": review.ADVISORY}}]}
        self.assertIn("BLOCK", self.classify(r))

    def test_warning_mutations(self):
        for field, value in [("id", "RUSTSEC-2026-9999"), ("informational", "unsound")]:
            r = fixture()
            r["warnings"]["unmaintained"][0]["advisory"][field] = value
            self.assertIn("BLOCK", self.classify(r))
        r = fixture()
        r["warnings"]["unmaintained"][0]["package"]["version"] = "0.4.46"
        self.assertIn("BLOCK", self.classify(r))
        r = fixture()
        r["warnings"]["unmaintained"].append(copy.deepcopy(r["warnings"]["unmaintained"][0]))
        self.assertIn("BLOCK", self.classify(r))

    def test_invalid_scan(self):
        with self.assertRaises(ValueError):
            self.classify(fixture(), sha="wrong")
        with self.assertRaises(ValueError):
            self.classify(fixture(), status=0)
        with self.assertRaises(ValueError):
            self.classify(fixture(), status=2)
        r = fixture()
        r["settings"]["ignore"] = [review.ADVISORY]
        with self.assertRaises(ValueError):
            self.classify(r)
        r = fixture()
        r["vulnerabilities"]["count"] = 1
        with self.assertRaises(ValueError):
            self.classify(r)

    def test_clean_only_when_scanner_succeeds(self):
        r = fixture()
        r["warnings"] = {}
        self.assertIn("CLEAN", self.classify(r, status=0))
        with self.assertRaises(ValueError):
            self.classify(r)

    def test_duplicate_json_rejected(self):
        with self.assertRaises(ValueError):
            review.unique([("count", 0), ("count", 1)])

if __name__ == "__main__":
    unittest.main(verbosity=2)

"""Synthetic report/projection regressions; hosted scanner evidence is separate."""
import copy
import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("probe", Path(__file__).with_name("probe-chrono-resolver.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.report = {"database": {"advisory-count": 1, "last-commit": "a" * 40},
                       "settings": {"ignore": [], "target_arch": [], "target_os": [], "severity": None},
                       "lockfile": {"dependency-count": 395},
                       "vulnerabilities": {"found": False, "count": 0, "list": []},
                       "warnings": {}}

    def test_clean(self):
        self.assertEqual(probe.verify_clean_report(self.report, 0, 395), "a" * 40)

    def test_fail_closed(self):
        for key, value in (("ignore", ["RUSTSEC-2026-0543"]), ("target_os", ["linux"]),
                           ("severity", "high")):
            report = copy.deepcopy(self.report)
            report["settings"][key] = value
            with self.subTest(key=key), self.assertRaises(SystemExit):
                probe.verify_clean_report(report, 0, 395)
        for status, count in ((1, 395), (0, 394)):
            with self.assertRaises(SystemExit):
                probe.verify_clean_report(self.report, status, count)
        for key, value in (("warnings", {"unmaintained": [{}]}),
                           ("vulnerabilities", {"found": True, "count": 1, "list": [{}]})):
            report = copy.deepcopy(self.report)
            report[key] = value
            with self.subTest(key=key), self.assertRaises(SystemExit):
                probe.verify_clean_report(report, 0, 395)

    def test_projection(self):
        original = (Path(__file__).resolve().parents[1] / "scripts" / "chrono-original.Cargo.lock").read_bytes()
        old = probe.packages(original)
        blocks = original.decode().split("[[package]]")
        kept = [blocks[0]]
        for block in blocks[1:]:
            p = probe.tomllib.loads("[[package]]" + block)["package"][0]
            key = (p["name"], p["version"], p.get("source", "local"))
            if key == ("serde_with", probe.VERSION, probe.REGISTRY):
                block = block.replace('source = "' + probe.REGISTRY + '"\n', "")
                block = block.replace('checksum = "' + probe.CRATE_SHA + '"\n', "")
                block = block.replace(' "chrono",\n', "")
            elif key in probe.EXPECTED_REMOVED:
                continue
            kept.append(block)
        candidate = "[[package]]".join(kept).encode()
        projected = probe.packages(probe.audit_projection(candidate, original))
        self.assertNotIn(("chrono", "0.4.45", probe.REGISTRY), projected)
        record = projected[("serde_with", probe.VERSION, probe.REGISTRY)]
        self.assertEqual(record["checksum"], probe.CRATE_SHA)
        self.assertNotIn("chrono", record["dependencies"])
        self.assertEqual(len(projected), len(old) - 5)
        with self.assertRaises(SystemExit):
            probe.audit_projection(original, original)


if __name__ == "__main__":
    unittest.main()

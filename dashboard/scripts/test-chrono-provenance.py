"""Offline synthetic provenance checks; not a substitute for hosted resolution."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("probe", Path(__file__).with_name("probe-chrono-resolver.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)

MANIFEST = '''[features]
alloc = [
    "chrono_0_4?/alloc",
    "other?/alloc",
]
std = [
    "chrono_0_4?/clock",
    "chrono_0_4?/std",
]
'''


class ProvenanceTests(unittest.TestCase):
    def test_exact_manifest_delta(self):
        changed, entries = probe.rewrite_manifest(MANIFEST)
        self.assertEqual(set(entries), probe.EXPECTED_FORWARDING)
        self.assertEqual(probe.tomllib.loads(changed)["features"],
                         {"alloc": ["other?/alloc"], "std": []})

    def test_missing_or_extra_forwarding_rejected(self):
        for raw in (MANIFEST.replace('    "chrono_0_4?/clock",\n', ""),
                    MANIFEST.replace('    "chrono_0_4?/clock",',
                                     '    "chrono_0_4?/clock",\n    "chrono_0_4?/serde",')):
            with self.subTest(raw=raw), self.assertRaises(SystemExit):
                probe.rewrite_manifest(raw)

    def test_pinned_inventory_rejects_drift(self):
        baseline = {"Cargo.toml": (1, "a" * 64)}
        changed = {"Cargo.toml": (1, "b" * 64)}
        with patch.object(probe, "CANDIDATE_FILE_COUNT", 1), \
                patch.object(probe, "UPSTREAM_INVENTORY_SHA", probe.inventory_digest(baseline)), \
                patch.object(probe, "PATCHED_INVENTORY_SHA", probe.inventory_digest(changed)):
            probe.verify_inventory_identity(baseline, patched=False)
            probe.verify_inventory_identity(changed, patched=True)
            for inventory, patched in ((changed, False), (baseline, True), ({}, False)):
                with self.subTest(inventory=inventory, patched=patched), self.assertRaises(SystemExit):
                    probe.verify_inventory_identity(inventory, patched=patched)

    def test_pinned_lock_rejects_byte_drift(self):
        raw = b"reviewed lock\n"
        with patch.object(probe, "CANDIDATE_LOCK_SHA", probe.hashlib.sha256(raw).hexdigest()):
            probe.verify_lock_identity(raw)
            with self.assertRaises(SystemExit):
                probe.verify_lock_identity(raw + b"\n")

    def test_inventory_is_path_and_content_sensitive(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            (folder / "Cargo.toml").write_bytes(b"manifest")
            (folder / "src").mkdir()
            f = folder / "src" / "lib.rs"
            f.write_bytes(b"one")
            baseline = probe.inventory_digest(probe.file_inventory(folder))
            f.write_bytes(b"two")
            self.assertNotEqual(probe.inventory_digest(probe.file_inventory(folder)), baseline)
            f.write_bytes(b"one")
            self.assertEqual(probe.inventory_digest(probe.file_inventory(folder)), baseline)
            f.rename(f.with_name("other.rs"))
            self.assertNotEqual(probe.inventory_digest(probe.file_inventory(folder)), baseline)


if __name__ == "__main__":
    unittest.main()

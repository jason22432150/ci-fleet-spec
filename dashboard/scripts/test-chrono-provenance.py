"""Offline synthetic provenance checks; not a substitute for hosted resolution."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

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

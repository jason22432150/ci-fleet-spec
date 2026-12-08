"""Synthetic ELF header checks; native CI still verifies real linked binaries."""
import importlib.util
import pathlib
import struct
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("verify_native", pathlib.Path(__file__).with_name("verify-native-binary.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ElfTests(unittest.TestCase):
    def check(self, kind=3, machine=62, entry=4096, version=1, magic=b"\x7fELF\x02\x01\x01"):
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "fixture"
            b = bytearray(256)
            b[:7] = magic
            struct.pack_into("<HHIQ", b, 16, kind, machine, version, entry)
            p.write_bytes(b)
            module.inspect(p, "x86_64-unknown-linux-gnu")

    def test_pie_and_executable(self):
        self.check()
        self.check(kind=2)

    def test_wrong_machine(self):
        with self.assertRaises(SystemExit):
            self.check(machine=183)

    def test_not_executable(self):
        for args in ({"entry": 0}, {"kind": 1}, {"version": 0}, {"magic": b"BADFILE"}):
            with self.subTest(args=args), self.assertRaises(SystemExit):
                self.check(**args)


if __name__ == "__main__":
    unittest.main()

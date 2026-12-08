"""Policy regression fixtures only; no driver or network activity."""
import copy
from pathlib import Path
import runpy
import unittest

probe = runpy.run_path(str(Path(__file__).with_name("windows-driver-preflight.py")))


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.inventory = dict(actual_loaded_runtime_verified=False, driver_provenance_approved=False,
                              driver_launched=False, runtime_ipc_csp_verified=False)
        for name, pin in (("runtime_candidates", probe["RUNTIME"]), ("driver_candidates", probe["DRIVER"])):
            self.inventory[name] = [dict(path=pin[0], sha256=pin[1], signer_thumbprint=pin[2],
                                         version=probe["VERSION"], signature_status="Valid",
                                         signer="Microsoft Corporation", valid_microsoft_signature=True)]
        self.expected = [(42, "127.0.0.1", 12345), (42, "::1", 12346)]

    def test_pins(self):
        result = probe["verify_pins"](self.inventory, probe["IMAGE_VERSION"])
        self.assertTrue(result["reviewed_file_pins_matched"])
        self.assertFalse(result["driver_launched"])

    def test_pin_drift(self):
        for key, value in (("sha256", "A" * 64), ("version", "158.0.4370.46"),
                           ("signature_status", "NotSigned"), ("signer_thumbprint", "B" * 40),
                           ("path", r"C:\Other\msedgedriver.exe")):
            with self.subTest(key=key):
                inventory = copy.deepcopy(self.inventory)
                inventory["driver_candidates"][0][key] = value
                with self.assertRaises(RuntimeError):
                    probe["verify_pins"](inventory, probe["IMAGE_VERSION"])
        with self.assertRaises(RuntimeError):
            probe["verify_pins"](self.inventory, "different")

    def test_ambiguous_or_unapproved(self):
        for values in ([], self.inventory["driver_candidates"] * 2):
            inventory = dict(self.inventory, driver_candidates=values)
            with self.assertRaises(RuntimeError):
                probe["verify_pins"](inventory, probe["IMAGE_VERSION"])
        with self.assertRaises(RuntimeError):
            probe["verify_pins"](dict(self.inventory, driver_launched=True), probe["IMAGE_VERSION"])

    def test_exact_listeners(self):
        probe["verify_listeners"](self.expected + [(55, "0.0.0.0", 80)], {42}, self.expected)

    def test_reject_listener_drift(self):
        for rows in (
            self.expected[:1], self.expected * 2,
            self.expected + [(42, "127.0.0.1", 12347)],
            self.expected + [(42, "0.0.0.0", 12345)],
            self.expected + [(42, "::", 12345)],
            self.expected + [(55, "::1", 12345)],
            [(55, "127.0.0.1", 12345), self.expected[1]],
        ):
            with self.subTest(rows=rows), self.assertRaises(RuntimeError):
                probe["verify_listeners"](rows, {42}, self.expected)

    def test_cleanup(self):
        probe["verify_probe_cleanup"]([(55, "0.0.0.0", 80)], 42, {12345, 12346})
        for rows in ([(42, "::1", 12346)], [(55, "::1", 12345)]):
            with self.assertRaises(RuntimeError):
                probe["verify_probe_cleanup"](rows, 42, {12345, 12346})


if __name__ == "__main__":
    unittest.main()

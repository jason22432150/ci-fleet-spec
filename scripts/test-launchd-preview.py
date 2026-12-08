"""Validate the preview contract without querying or modifying host accounts."""
import importlib.util
import pathlib
import plistlib
import subprocess
import sys
import unittest

SCRIPT = pathlib.Path(__file__).with_name("launchd-preview.py")
spec = importlib.util.spec_from_file_location("preview", SCRIPT)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)

class LaunchdPreviewTests(unittest.TestCase):
    def test_fixed_roles_and_separation(self):
        controller = module.validate("controller", module.encode("controller"))
        agent = module.validate("agent", module.encode("agent"))
        for key in ("Label", "UserName", "GroupName", "ProgramArguments", "WorkingDirectory"):
            self.assertNotEqual(controller[key], agent[key])
        for role, value, user in [("controller", controller, "_cifleetctl"),
                                  ("agent", agent, "_cifleetagent")]:
            self.assertEqual(value, {
                "Label": "com.cifleet.preview." + role,
                "ProgramArguments": ["/Library/Application Support/CI-Fleet/service-preview/unimplemented/" + role],
                "WorkingDirectory": "/Library/Application Support/CI-Fleet/service-preview/unimplemented/" + role + "-state",
                "UserName": user, "GroupName": user, "Umask": 63,
                "Disabled": True, "RunAtLoad": False, "KeepAlive": False,
            })
            self.assertNotIn(value["UserName"], ("root", "cifleet", "staff", "wheel"))
            self.assertEqual(module.encode(role), module.encode(role))

    def test_no_activation_or_privileged_mutation(self):
        for role in module.ROLES:
            for key, value in [
                ("Disabled", False), ("RunAtLoad", True), ("KeepAlive", True),
                ("UserName", "root"), ("GroupName", "wheel"), ("UserName", "cifleet"),
                ("Umask", 0), ("Umask", True),
                ("ProgramArguments", ["/bin/sh", "-c", "true"]),
                ("WorkingDirectory", "/tmp"), ("EnvironmentVariables", {"TOKEN":"synthetic"}),
                ("Sockets", {}), ("MachServices", {}), ("WatchPaths", ["/tmp"]),
                ("StandardOutPath", "/tmp/unsafe"), ("StartInterval", 1),
            ]:
                mutated = module.preview(role)
                mutated[key] = value
                with self.subTest(role=role,key=key), self.assertRaises(ValueError):
                    module.validate(role, plistlib.dumps(mutated))

    def test_reject_noncanonical_or_wrong_role(self):
        raw = module.encode("controller")
        for candidate in [raw + b"\n", b"", plistlib.dumps(module.preview("controller"), fmt=plistlib.FMT_BINARY),
                          raw.replace(b"<key>Disabled</key>", b"<key>Disabled</key><false/><key>Disabled</key>")]:
            with self.assertRaises(ValueError):
                module.validate("controller", candidate)
        with self.assertRaises(ValueError):
            module.validate("agent", raw)
        for role in ["root", "../controller", "runner", "all-in-one"]:
            with self.assertRaises(ValueError):
                module.encode(role)

    def test_command_stdout_only(self):
        for role in module.ROLES:
            result = subprocess.run([sys.executable, str(SCRIPT), role], capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stderr, b"")
            self.assertEqual(result.stdout, module.encode(role))
        result = subprocess.run([sys.executable, str(SCRIPT), "runner"], capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, b"")

if __name__ == "__main__":
    unittest.main(verbosity=2)

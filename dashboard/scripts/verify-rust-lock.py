"""Verify exact reviewed CI #155 Cargo.lock bytes before compiling.

Committed dependency identity gate; does not attest package authors or security.
"""
import hashlib
import pathlib
import re
import tomllib

EXPECTED_SHA256 = "bb80969d9618c7a3e1d4c78db852d7c66a2cef3b666afc0f98d1dec7b6caf8ac"
path = pathlib.Path("Cargo.lock")
raw = path.read_bytes()
if len(raw) != 101507 or hashlib.sha256(raw).hexdigest() != EXPECTED_SHA256:
    raise SystemExit("unexpected Cargo.lock bytes")
lock = tomllib.loads(raw.decode("utf-8"))
packages = lock["package"]
if lock["version"] != 4 or len(packages) != 400:
    raise SystemExit("unexpected dependency graph")
roots = [p for p in packages if "source" not in p]
if len(roots) != 1 or roots[0]["name"] != "cifleet-desktop" or roots[0]["version"] != "0.0.1":
    raise SystemExit("unexpected local package")
if sorted(roots[0]["dependencies"]) != ["tauri", "tauri-build"]:
    raise SystemExit("unexpected direct dependencies")
for p in packages:
    if "source" not in p:
        continue
    if p["source"] != "registry+https://github.com/rust-lang/crates.io-index" or not re.fullmatch(r"[0-9a-f]{64}", p.get("checksum", "")):
        raise SystemExit("unexpected registry or checksum")
for name, version in (("tauri", "2.13.0"), ("tauri-build", "2.8.0")):
    if [p["version"] for p in packages if p["name"] == name] != [version]:
        raise SystemExit("unexpected framework version")
print("Verified exact CI #155 Cargo.lock: 399 registry dependencies, version 4")

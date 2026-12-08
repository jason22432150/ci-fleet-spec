"""Strict dual audit of the actual adopted application lock."""
import hashlib
import os
from pathlib import Path
import runpy
import sys
import tempfile

p = runpy.run_path(str(Path(__file__).with_name("probe-chrono-resolver.py")))
project = Path(__file__).resolve().parents[1] / "src-tauri"
original = (project.parent / "scripts" / "chrono-original.Cargo.lock").read_bytes()
candidate = (project / "Cargo.lock").read_bytes()
p["require"](hashlib.sha256(original).hexdigest() == p["LOCK_SHA"], "Original lock drift")
p["verify_lock_identity"](candidate)
p["verify_candidate"](p["packages"](original), p["packages"](candidate))
with tempfile.TemporaryDirectory(prefix="cifleet-adopt-audit-") as tmp:
    p["scan_candidate"](Path(sys.argv[1]).resolve(strict=True), project, Path(tmp), dict(os.environ), original, candidate)
print("PASS: strict dual audit of adopted application lock")

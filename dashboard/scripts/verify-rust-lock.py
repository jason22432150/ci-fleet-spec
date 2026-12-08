"""Verify adopted lock and exact local source before and after native builds."""
import runpy
from pathlib import Path
import hashlib
import tomllib

project = Path(__file__).resolve().parents[1] / "src-tauri"
p = runpy.run_path(str(Path(__file__).with_name("probe-chrono-resolver.py")))
original = (project.parent / "scripts" / "chrono-original.Cargo.lock").read_bytes()
raw = (project / "Cargo.lock").read_bytes()
p["require"](hashlib.sha256(original).hexdigest() == p["LOCK_SHA"], "Original lock drift")
p["verify_lock_identity"](raw)
p["verify_candidate"](p["packages"](original), p["packages"](raw))
p["require"](len(p["packages"](raw)) == 395, "Unexpected package count")
p["require"](tomllib.loads((project / "Cargo.toml").read_text(encoding="utf-8"))["patch"] == {"crates-io": {"serde_with": {"path": "../serde_with-3.25.0"}}}, "Unexpected patch mapping")
crate = project.parent / "serde_with-3.25.0"
p["require"](crate.is_dir() and not crate.is_symlink(), "Missing or redirected adopted source")
p["verify_inventory_identity"](p["file_inventory"](crate), patched=True)
print("PASS: exact adopted Cargo.lock and patched source inventory")

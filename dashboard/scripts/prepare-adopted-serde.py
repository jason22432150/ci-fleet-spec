"""Materialize the exact reviewed patch; never overwrite an existing source."""
import runpy
from pathlib import Path
import tempfile
import urllib.request

p = runpy.run_path(str(Path(__file__).with_name("probe-chrono-resolver.py")))
root = Path(__file__).resolve().parents[1]
dest = root / "serde_with-3.25.0"
if dest.exists() or dest.is_symlink():
    p["require"](dest.is_dir() and not dest.is_symlink(), "Unexpected source destination")
    p["verify_inventory_identity"](p["file_inventory"](dest), patched=True)
else:
    with tempfile.TemporaryDirectory(prefix="cifleet-adopt-", dir=root) as tmp:
        with urllib.request.urlopen("https://static.crates.io/crates/serde_with/serde_with-3.25.0.crate", timeout=30) as response:
            archive = response.read(p["LIMIT"] + 1)
        crate, _ = p["materialize"](archive, Path(tmp))
        crate.rename(dest)
p["verify_inventory_identity"](p["file_inventory"](dest), patched=True)
print("PASS: reviewed source materialized")

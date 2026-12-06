"""Disposable resolver experiment; never an application dependency or audit waiver."""
import copy
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
import urllib.request

VERSION = "3.25.0"
LOCK_SHA = "bb80969d9618c7a3e1d4c78db852d7c66a2cef3b666afc0f98d1dec7b6caf8ac"
CRATE_SHA = "56cb1ca7c93ae63d6439b5250f6b6b040f7e121f32e5dd2f5d523dd4149b3204"
PREFIX = "chrono_0_4?/"
LIMIT = 16 * 1024 * 1024


def require(ok, msg):
    if not ok:
        raise SystemExit(msg)


def rewrite_manifest(raw):
    before = tomllib.loads(raw)
    expected = copy.deepcopy(before)
    changes = []
    for name, values in expected["features"].items():
        removed = [v for v in values if v.startswith(PREFIX)]
        if removed:
            changes.extend((name, v) for v in removed)
            expected["features"][name] = [v for v in values if v not in removed]
    require(changes, "No weak chrono forwarding found")
    # Published Cargo manifests use one quoted feature entry per line.
    after, count = re.subn(r'^\s*"chrono_0_4\?/[^"\n]+",\s*$', '', raw, flags=re.M)
    require(count == len(changes) and tomllib.loads(after) == expected,
            "Manifest transformation changed unexpected fields")
    return after, changes


def packages(raw):
    items = tomllib.loads(raw.decode("utf-8"))["package"]
    result = {(p["name"], p["version"], p.get("source", "local")): p for p in items}
    require(len(result) == len(items), "Duplicate package identity")
    return result


def main():
    project = Path(__file__).resolve().parents[1] / "src-tauri"
    original = (project / "Cargo.lock").read_bytes()
    require(hashlib.sha256(original).hexdigest() == LOCK_SHA, "Unexpected application lock")
    old = packages(original)
    registry = "registry+https://github.com/rust-lang/crates.io-index"
    key = ("serde_with", VERSION, registry)
    require(old[key]["checksum"] == CRATE_SHA, "Unexpected serde_with checksum")
    with tempfile.TemporaryDirectory(prefix="cifleet-chrono-probe-") as tmp:
        root = Path(tmp)
        app = root / "app"
        app.mkdir()
        for name in ("Cargo.toml", "Cargo.lock", "build.rs"):
            shutil.copyfile(project / name, app / name)
        shutil.copytree(project / "src", app / "src")
        with urllib.request.urlopen(
            "https://static.crates.io/crates/serde_with/serde_with-3.25.0.crate", timeout=30
        ) as response:
            archive = response.read(LIMIT + 1)
        require(len(archive) <= LIMIT and hashlib.sha256(archive).hexdigest() == CRATE_SHA,
                "Unverified crate archive")
        folder = "serde_with-" + VERSION
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tf:
            members = tf.getmembers()
            require(len(members) <= 4096 and sum(m.size for m in members) <= 64 * LIMIT,
                    "Unexpected archive size")
            require(all((m.isfile() or m.isdir()) and
                        (m.name == folder or m.name.startswith(folder + "/")) for m in members),
                    "Unexpected archive member")
            tf.extractall(root, members=members, filter="data")
        manifest = root / folder / "Cargo.toml"
        after, changes = rewrite_manifest(manifest.read_text(encoding="utf-8"))
        print("EXPERIMENTAL weak feature forwarding removed:", changes, flush=True)
        manifest.write_text(after, encoding="utf-8")
        with (app / "Cargo.toml").open("a", encoding="utf-8") as stream:
            stream.write('\n[patch.crates-io]\nserde_with = { path = "../serde_with-3.25.0" }\n')
        env = dict(os.environ, CARGO_HOME=str(root / "cargo-home"),
                   CARGO_REGISTRIES_CRATES_IO_PROTOCOL="sparse", CARGO_TERM_COLOR="never")
        subprocess.run(["cargo", "+1.100.1", "update", "-p", "serde_with@3.25.0",
                        "--precise", VERSION], cwd=app, env=env, check=True, timeout=180)
        new = packages((app / "Cargo.lock").read_bytes())
        added, removed = sorted(new.keys() - old.keys()), sorted(old.keys() - new.keys())
        changed = sorted(k for k in new.keys() & old.keys() if new[k] != old[k])
        print("EXPERIMENTAL added:", added, "removed:", removed, "changed:", changed, flush=True)
        require(added == [("serde_with", VERSION, "local")] and key in removed,
                "Unexpected new dependency identity or patch not selected")
        require(all(k[0] != "chrono" for k in new), "Candidate still contains chrono")
        # No registry checksum/version changes; retained registry packages may only
        # lose dependency edges, never gain new ones.
        for k in changed:
            a, b = dict(old[k]), dict(new[k])
            old_edges, new_edges = set(a.pop("dependencies", [])), set(b.pop("dependencies", []))
            require(a == b and new_edges <= old_edges, "Unexpected retained package mutation")
        require((project / "Cargo.lock").read_bytes() == original, "Application lock changed")
        print("EXPERIMENT PASS: chrono absent from scratch lock; no production approval", flush=True)


if __name__ == "__main__":
    main()

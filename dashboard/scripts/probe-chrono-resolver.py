"""Disposable resolver experiment; never an application dependency or audit waiver."""
import argparse
import copy
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.request

VERSION = "3.25.0"
LOCK_SHA = "bb80969d9618c7a3e1d4c78db852d7c66a2cef3b666afc0f98d1dec7b6caf8ac"
CRATE_SHA = "56cb1ca7c93ae63d6439b5250f6b6b040f7e121f32e5dd2f5d523dd4149b3204"
PREFIX = "chrono_0_4?/"
LIMIT = 16 * 1024 * 1024
TARGETS = ("x86_64-unknown-linux-gnu", "aarch64-apple-darwin",
           "x86_64-apple-darwin", "x86_64-pc-windows-msvc")
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
EXPECTED_REMOVED = {
    ("serde_with", VERSION, REGISTRY),
    ("chrono", "0.4.45", REGISTRY),
    ("android_system_properties", "0.1.7", REGISTRY),
    ("iana-time-zone", "0.1.65", REGISTRY),
    ("iana-time-zone-haiku", "0.1.2", REGISTRY),
    ("num-traits", "0.2.19", REGISTRY),
}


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


def verify_candidate(old, new):
    added = set(new) - set(old)
    removed = set(old) - set(new)
    changed = {k for k in new.keys() & old.keys() if new[k] != old[k]}
    local = ("serde_with", VERSION, "local")
    upstream = ("serde_with", VERSION, REGISTRY)
    require(added == {local} and removed == EXPECTED_REMOVED and not changed,
            "Candidate differs from CI #250 reviewed dependency delta")
    expected = dict(old[upstream])
    expected.pop("source")
    expected.pop("checksum")
    expected["dependencies"] = [d for d in expected["dependencies"]
                                if d != "chrono"]
    require(new[local] == expected, "Unexpected local serde_with lock entry")
    require(all(k[0] != "chrono" for k in new), "Candidate still contains chrono")


def inspect_targets(app, env):
    for target in TARGETS:
        result = subprocess.run(
            ["cargo", "+1.100.1", "tree", "--locked", "--target", target,
             "--edges", "normal,build,dev", "--prefix", "none", "--format", "{p} {f}"],
            cwd=app, env=env, check=True, text=True, encoding="utf-8",
            capture_output=True, timeout=180)
        lines = result.stdout.splitlines()
        require(any(line.startswith("cifleet-desktop v0.0.1") for line in lines),
                "Missing application root")
        parents = [line for line in lines if line.startswith("serde_with v3.25.0 ")]
        require(parents and all("chrono_0_4" not in line for line in parents),
                "Missing candidate serde_with or activated chrono feature")
        require(not any(line.startswith("chrono v") for line in lines),
                "Unexpected selected chrono dependency")
        print("CANDIDATE GRAPH PASS:", target, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-build", choices=TARGETS,
                        help="Link the isolated candidate on its matching prepared native runner")
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[1] / "src-tauri"
    original = (project / "Cargo.lock").read_bytes()
    require(hashlib.sha256(original).hexdigest() == LOCK_SHA, "Unexpected application lock")
    old = packages(original)
    key = ("serde_with", VERSION, REGISTRY)
    require(old[key]["checksum"] == CRATE_SHA, "Unexpected serde_with checksum")
    with tempfile.TemporaryDirectory(prefix="cifleet-chrono-probe-") as tmp:
        root = Path(tmp)
        app = root / "app"
        app.mkdir()
        for name in ("Cargo.toml", "Cargo.lock", "build.rs"):
            shutil.copyfile(project / name, app / name)
        shutil.copytree(project / "src", app / "src")
        if args.native_build:
            shutil.copyfile(project / "tauri.conf.json", app / "tauri.conf.json")
            shutil.copytree(project / "icons", app / "icons")
            shutil.copytree(project.parent / "dist", root / "dist")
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
        verify_candidate(old, new)
        candidate = (app / "Cargo.lock").read_bytes()
        if args.native_build:
            # No compiled output or registry cache is shared with the regular build.
            target = args.native_build
            env["CARGO_TARGET_DIR"] = str(root / "target")
            host = subprocess.run(["rustc", "+1.100.1", "-vV"], cwd=app, env=env,
                                  check=True, text=True, encoding="utf-8",
                                  capture_output=True, timeout=30).stdout.splitlines()
            require("host: " + target in host, "Candidate native runner mismatch")
            inspect_targets(app, env)
            subprocess.run(["cargo", "+1.100.1", "build", "--locked", "--target", target],
                           cwd=app, env=env, check=True, timeout=1200)
            exe = "cifleet-desktop.exe" if target.endswith("windows-msvc") else "cifleet-desktop"
            binary = root / "target" / target / "debug" / exe
            subprocess.run([sys.executable, str(project.parent / "scripts" / "verify-native-binary.py"),
                            target, str(binary)], check=True, timeout=30)
            require((app / "Cargo.lock").read_bytes() == candidate,
                    "Candidate lock changed during native build")
            print("CANDIDATE NATIVE LINK PASS:", target, "no launch or release", flush=True)
        require((project / "Cargo.lock").read_bytes() == original, "Application lock changed")
        print("EXPERIMENT PASS: chrono absent from scratch lock; no production approval", flush=True)


if __name__ == "__main__":
    main()

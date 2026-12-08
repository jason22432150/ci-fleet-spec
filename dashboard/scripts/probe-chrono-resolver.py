"""Disposable resolver experiment; never an application dependency or audit waiver."""
import argparse
import copy
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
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
# Reviewed independently on all four hosted native targets in CI #255.
UPSTREAM_INVENTORY_SHA = "4f0bcc85c7bd640649d507d1d5b262cf88a2ae0f540a462b05d39a3591f74654"
PATCHED_INVENTORY_SHA = "8289c376437fac23ece4f4d2f01956fb998ce84df097f15d575aedc732dff591"
CANDIDATE_LOCK_SHA = "9f4f9634dbd86a0eb7a205b614478fa150635f6e5a87167cc40f1546028c521d"
CANDIDATE_FILE_COUNT = 171
PREFIX = "chrono_0_4?/"
EXPECTED_FORWARDING = {
    ("alloc", "chrono_0_4?/alloc"),
    ("std", "chrono_0_4?/clock"),
    ("std", "chrono_0_4?/std"),
}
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
    require(len(changes) == len(EXPECTED_FORWARDING) and set(changes) == EXPECTED_FORWARDING,
            "Unexpected weak chrono forwarding delta")
    # Published Cargo manifests use one quoted feature entry per line.
    after, count = re.subn(r'^\s*"chrono_0_4\?/[^"\n]+",\s*$', '', raw, flags=re.M)
    require(count == len(changes) and tomllib.loads(after) == expected,
            "Manifest transformation changed unexpected fields")
    return after, changes


def file_inventory(folder):
    result = {}
    for p in sorted(folder.rglob("*")):
        require(not p.is_symlink(), "Unexpected symlink in crate")
        if p.is_dir():
            continue
        require(p.is_file(), "Unexpected nonregular crate member")
        relative = p.relative_to(folder).as_posix()
        result[relative] = (p.stat().st_size, hashlib.sha256(p.read_bytes()).hexdigest())
    require("Cargo.toml" in result, "Missing crate manifest")
    return result


def inventory_digest(inventory):
    return hashlib.sha256(json.dumps(inventory, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=True).encode("ascii")).hexdigest()


def verify_inventory_identity(inventory, *, patched):
    expected = PATCHED_INVENTORY_SHA if patched else UPSTREAM_INVENTORY_SHA
    require(len(inventory) == CANDIDATE_FILE_COUNT and inventory_digest(inventory) == expected,
            "Source inventory differs from CI #255 reviewed identity")


def verify_lock_identity(raw):
    require(hashlib.sha256(raw).hexdigest() == CANDIDATE_LOCK_SHA,
            "Candidate lock differs from CI #268 reviewed identity")


def materialize(archive, root):
    require(len(archive) <= LIMIT and hashlib.sha256(archive).hexdigest() == CRATE_SHA,
            "Unverified crate archive")
    folder = "serde_with-" + VERSION
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tf:
        members = tf.getmembers()
        require(len(members) <= 4096 and sum(m.size for m in members) <= 64 * LIMIT,
                "Unexpected archive size")
        names = set()
        for member in members:
            name = member.name.rstrip("/") if member.isdir() else member.name
            parts = PurePosixPath(name).parts
            require((member.isfile() or member.isdir()) and parts
                    and parts[0] == folder and "\\" not in name
                    and all(part not in ("", ".", "..") and ":" not in part for part in parts)
                    and name == "/".join(parts), "Unexpected archive member")
            require(name.casefold() not in names, "Duplicate or case-colliding archive member")
            names.add(name.casefold())
        tf.extractall(root, members=members, filter="data")
    crate = root / folder
    before = file_inventory(crate)
    verify_inventory_identity(before, patched=False)
    manifest = crate / "Cargo.toml"
    patched, changes = rewrite_manifest(manifest.read_bytes().decode("utf-8"))
    print("EXPERIMENTAL weak feature forwarding removed:", changes, flush=True)
    manifest.write_bytes(patched.encode("utf-8"))
    after = file_inventory(crate)
    require(before.keys() == after.keys()
            and {p for p in before if before[p] != after[p]} == {"Cargo.toml"},
            "Unexpected crate source modification")
    verify_inventory_identity(after, patched=True)
    print("CANDIDATE SOURCE INVENTORY:", len(after), "upstream", inventory_digest(before),
          "patched", inventory_digest(after), flush=True)
    return crate, after


def resolve_candidate(project, root, original, env):
    app = root / "app"
    app.mkdir()
    for name in ("Cargo.toml", "build.rs"):
        shutil.copyfile(project / name, app / name)
    (app / "Cargo.lock").write_bytes(original)
    shutil.copytree(project / "src", app / "src")
    require(tomllib.loads((app / "Cargo.toml").read_text(encoding="utf-8"))["patch"] == {"crates-io": {"serde_with": {"path": "../serde_with-3.25.0"}}}, "Unexpected adopted manifest patch")
    subprocess.run(["cargo", "+1.100.1", "update", "-p", "serde_with@3.25.0",
                    "--precise", VERSION], cwd=app, env=env, check=True, timeout=180)
    subprocess.run(["cargo", "+1.100.1", "update", "-p", "serde_json@1.0.154",
                    "--precise", "1.0.157"], cwd=app, env=env, check=True, timeout=180)
    raw = (app / "Cargo.lock").read_bytes()
    verify_candidate(packages(original), packages(raw))
    verify_lock_identity(raw)
    return app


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
    old_json = ("serde_json", "1.0.154", REGISTRY)
    new_json = ("serde_json", "1.0.157", REGISTRY)
    macro = ("cssparser-macros", "0.7.1", REGISTRY)
    require(added == {local, new_json} and removed == EXPECTED_REMOVED | {old_json}
            and changed == {macro}, "Candidate differs from reviewed dependency delta")
    expected_json = dict(old[old_json], version="1.0.157",
                         checksum="debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc")
    require(new[new_json] == expected_json, "Unexpected serde_json record")
    expected_macro = dict(old[macro])
    require(expected_macro["dependencies"] == ["quote", "syn 3.0.10"],
            "Unexpected original macro edge")
    expected_macro["dependencies"] = ["quote", "syn 2.0.119"]
    require(new[macro] == expected_macro, "Unexpected macro edge")
    expected = dict(old[upstream])
    expected.pop("source")
    expected.pop("checksum")
    expected["dependencies"] = [d for d in expected["dependencies"]
                                if d != "chrono"]
    require(new[local] == expected, "Unexpected local serde_with lock entry")
    require(all(k[0] != "chrono" for k in new), "Candidate still contains chrono")


def audit_projection(candidate, original):
    old, new = packages(original), packages(candidate)
    verify_candidate(old, new)
    local = ("serde_with", VERSION, "local")
    upstream = ("serde_with", VERSION, REGISTRY)
    # A separate advisory-input representation, not a valid build lock or a
    # claim that the modified crate has the original registry checksum.
    text = candidate.decode("utf-8")
    blocks = text.split("[[package]]")
    matches = []
    for i, block in enumerate(blocks[1:], 1):
        record = tomllib.loads("[[package]]" + block)["package"][0]
        if (record["name"], record["version"], record.get("source", "local")) == local:
            matches.append(i)
    require(len(matches) == 1, "Missing unique candidate package")
    i = matches[0]
    marker = 'version = "' + VERSION + '"\n'
    require(blocks[i].count(marker) == 1, "Unexpected candidate version field")
    blocks[i] = blocks[i].replace(marker, marker + 'source = "' + REGISTRY + '"\n'
                                  + 'checksum = "' + old[upstream]["checksum"] + '"\n', 1)
    projected = "[[package]]".join(blocks).encode("utf-8")
    expected = dict(new)
    replacement = dict(expected.pop(local))
    replacement.update(source=REGISTRY, checksum=old[upstream]["checksum"])
    expected[upstream] = replacement
    require(packages(projected) == expected, "Advisory projection changed unexpected records")
    return projected


def unique_json(pairs):
    out = {}
    for k, v in pairs:
        require(k not in out, "Duplicate audit report field")
        out[k] = v
    return out


def verify_clean_report(report, status, count):
    require(status == 0, "Candidate scanner did not succeed")
    db = report["database"]
    require(type(db["advisory-count"]) is int and db["advisory-count"] > 0
            and isinstance(db["last-commit"], str)
            and re.fullmatch(r"[0-9a-f]{40}", db["last-commit"]),
            "Missing verified advisory database metadata")
    settings = report["settings"]
    require(settings["ignore"] == [] and settings["target_arch"] == []
            and settings["target_os"] == [] and settings["severity"] is None,
            "Filtered candidate advisory scan")
    require(type(report["lockfile"]["dependency-count"]) is int
            and report["lockfile"]["dependency-count"] == count,
            "Candidate scan dependency count mismatch")
    v = report["vulnerabilities"]
    require(v["found"] is False and type(v["count"]) is int and v["count"] == 0
            and v["list"] == [], "Candidate vulnerability reported")
    warnings = report["warnings"]
    require(type(warnings) is dict and all(type(x) is list and not x for x in warnings.values()),
            "Candidate warning reported")
    return db["last-commit"]


def scan_candidate(tool, app, root, env, original, candidate):
    projected = audit_projection(candidate, original)
    projection = root / "advisory-projection.Cargo.lock"
    projection.write_bytes(projected)
    # Use the same scanner binary and database cache for both complete scans.
    # No ignore flags, severity thresholds or target filters.
    revisions = []
    for name, path in (("actual", app / "Cargo.lock"), ("registry-projection", projection)):
        result = subprocess.run([str(tool), "audit", "--file", str(path),
                                 "--deny", "warnings", "--json"],
                                cwd=root, env=env, capture_output=True, timeout=180)
        require(len(result.stdout) <= 8 * 1024 * 1024, "Oversized audit report")
        # Preserve bounded, escaped diagnostic evidence before strict validation.
        # Never print arbitrary advisory descriptions, URLs or scanner stderr.
        print("CANDIDATE SCANNER:", name, "exit", result.returncode,
              "stdout bytes", len(result.stdout), "stderr bytes", len(result.stderr), flush=True)
        report = json.loads(result.stdout, object_pairs_hook=unique_json)
        if result.returncode != 0:
            def diagnostic_item(item):
                package = item.get("package") or {}
                advisory = item.get("advisory") or {}
                return {key: str(value)[:128] for key, value in (
                    ("package", package.get("name")), ("version", package.get("version")),
                    ("advisory", advisory.get("id")), ("kind", item.get("kind")))}
            if isinstance(report, dict):
                database = report.get("database") or {}
                vulnerabilities = report.get("vulnerabilities") or {}
                warnings = report.get("warnings") or {}
                evidence = {
                    "database": str(database.get("last-commit"))[:128],
                    "vulnerability_count": vulnerabilities.get("count"),
                    "vulnerabilities": [diagnostic_item(x) for x in vulnerabilities.get("list", [])[:50]],
                    "warnings": {str(k)[:128]: [diagnostic_item(x) for x in v[:50]]
                                 for k, v in list(warnings.items())[:20]},
                }
                print("CANDIDATE SCANNER FAILURE EVIDENCE:", json.dumps(evidence, ensure_ascii=True), flush=True)
        revision = verify_clean_report(report, result.returncode, len(packages(candidate)))
        revisions.append(revision)
        print("CANDIDATE ADVISORY CLEAN:", name, revision, flush=True)
    require(len(set(revisions)) == 1, "Advisory database changed between scans")
    require((app / "Cargo.lock").read_bytes() == candidate
            and projection.read_bytes() == projected, "Audit input changed")
    print("CANDIDATE DUAL AUDIT PASS: diagnostic only; no production approval", flush=True)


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


def linux_runtime(project, root, binary):
    require(sys.platform == "linux" and os.getuid() != 0
            and os.environ.get("CI") == "true"
            and os.environ.get("GITHUB_ACTIONS") == "true",
            "Hosted unprivileged Linux runtime experiment only")
    # Reuse the unchanged baseline smoke scripts and their fixed relative
    # executable path in a separate scratch dashboard. Never swap binaries
    # in the checked-out tree. Copy the exact linked candidate for testing.
    dashboard = root / "runtime-dashboard"
    destination = dashboard / "src-tauri" / "target" / "debug" / "cifleet-desktop"
    destination.parent.mkdir(parents=True)
    shutil.copy2(binary, destination)
    digest = hashlib.sha256(binary.read_bytes()).digest()
    require(hashlib.sha256(destination.read_bytes()).digest() == digest,
            "Candidate executable copy mismatch")
    env = dict(os.environ)
    for name in ("CIFLEET_SYNTHETIC_STATUS", "CIFLEET_REJECTED_STATUS"):
        fixture = Path(env[name]).resolve(strict=True)
        require(fixture.is_file(), "Missing synthetic CLI fixture")
        env[name] = str(fixture)
    scripts = project.parent / "scripts"
    for smoke, timeout in (("linux-webview-smoke.py", 300),
                           ("linux-native-lifecycle.py", 180)):
        print("CANDIDATE RUNTIME BEGIN:", smoke, flush=True)
        subprocess.run(["dbus-run-session", "--", "xvfb-run", "-a", "-s",
                        "-screen 0 1280x900x24", sys.executable, str(scripts / smoke)],
                       cwd=dashboard, env=env, check=True, timeout=timeout)
        require(hashlib.sha256(destination.read_bytes()).digest() == digest
                and hashlib.sha256(binary.read_bytes()).digest() == digest,
                "Candidate executable changed during runtime smoke")
        print("CANDIDATE RUNTIME PASS:", smoke, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-build", choices=TARGETS,
                        help="Link the isolated candidate on its matching prepared native runner")
    parser.add_argument("--audit-tool", type=Path, help="Run strict candidate and upstream-identity advisory scans")
    parser.add_argument("--linux-runtime", action="store_true",
                        help="Run unchanged Linux smoke suites on the isolated linked binary")
    parser.add_argument("--windows-runtime", action="store_true",
                        help="Run hosted Windows native candidate lifecycle smoke")
    parser.add_argument("--reproduce", action="store_true",
                        help="Resolve a second independent copy and compare exact candidate inputs")
    parser.add_argument("--export-lock", type=Path, help="Export independently reproduced Cargo lock for reviewed adoption")
    args = parser.parse_args()
    require(not args.export_lock or args.reproduce, "Lock export requires independent reproduction")
    require(not args.reproduce or not (args.native_build or args.audit_tool),
            "Reproduction mode must be isolated from build and audit")
    require(not args.linux_runtime or args.native_build == "x86_64-unknown-linux-gnu",
            "Runtime experiment requires a native Linux build")
    require(not args.windows_runtime or args.native_build == "x86_64-pc-windows-msvc",
            "Windows runtime experiment requires a native Windows build")
    require(not (args.audit_tool and args.native_build), "Select one experiment mode")
    project = Path(__file__).resolve().parents[1] / "src-tauri"
    production = (project / "Cargo.lock").read_bytes()
    verify_lock_identity(production)
    original = (project.parent / "scripts" / "chrono-original.Cargo.lock").read_bytes()
    require(hashlib.sha256(original).hexdigest() == LOCK_SHA, "Unexpected application lock")
    old = packages(original)
    key = ("serde_with", VERSION, REGISTRY)
    require(old[key]["checksum"] == CRATE_SHA, "Unexpected serde_with checksum")
    with tempfile.TemporaryDirectory(prefix="cifleet-chrono-probe-") as tmp:
        root = Path(tmp)
        with urllib.request.urlopen(
            "https://static.crates.io/crates/serde_with/serde_with-3.25.0.crate", timeout=30
        ) as response:
            archive = response.read(LIMIT + 1)
        crate, source_inventory = materialize(archive, root)
        env = dict(os.environ, CARGO_HOME=str(root / "cargo-home"),
                   CARGO_REGISTRIES_CRATES_IO_PROTOCOL="sparse", CARGO_TERM_COLOR="never")
        app = resolve_candidate(project, root, original, env)
        if args.native_build:
            shutil.copyfile(project / "tauri.conf.json", app / "tauri.conf.json")
            shutil.copytree(project / "icons", app / "icons")
            shutil.copytree(project.parent / "dist", root / "dist")
        new = packages((app / "Cargo.lock").read_bytes())
        added, removed = sorted(new.keys() - old.keys()), sorted(old.keys() - new.keys())
        changed = sorted(k for k in new.keys() & old.keys() if new[k] != old[k])
        print("EXPERIMENTAL added:", added, "removed:", removed, "changed:", changed, flush=True)
        verify_candidate(old, new)
        candidate = (app / "Cargo.lock").read_bytes()
        print("CANDIDATE LOCK SHA256:", hashlib.sha256(candidate).hexdigest(), flush=True)
        if args.reproduce:
            other = root / "independent"
            other.mkdir()
            other_crate, other_inventory = materialize(archive, other)
            other_env = dict(env, CARGO_HOME=str(other / "cargo-home"))
            other_app = resolve_candidate(project, other, original, other_env)
            require(other_inventory == source_inventory
                    and file_inventory(other_crate) == source_inventory,
                    "Reproduced crate differs")
            require((other_app / "Cargo.lock").read_bytes() == candidate,
                    "Independent Cargo resolution differs")
            print("CANDIDATE REPRODUCTION PASS: identical source inventory and lock bytes", flush=True)
        if args.audit_tool:
            scan_candidate(args.audit_tool.resolve(strict=True), app, root, env, original, candidate)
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
            print("CANDIDATE NATIVE LINK PASS:", target, "no release", flush=True)
            if args.linux_runtime:
                linux_runtime(project, root, binary)
                require((app / "Cargo.lock").read_bytes() == candidate,
                        "Candidate lock changed during runtime smoke")
            if args.windows_runtime:
                digest = hashlib.sha256(binary.read_bytes()).digest()
                subprocess.run([sys.executable, str(project.parent / "scripts" / "windows-native-lifecycle.py"),
                                str(binary)], check=True, timeout=240)
                require(hashlib.sha256(binary.read_bytes()).digest() == digest,
                        "Candidate executable changed during Windows runtime")
                require((app / "Cargo.lock").read_bytes() == candidate,
                        "Candidate lock changed during Windows runtime")
                print("CANDIDATE RUNTIME PASS: windows-native-lifecycle.py", flush=True)
                subprocess.run([sys.executable, str(project.parent / "scripts" / "windows-contained-lifecycle.py"),
                                str(binary)], check=True, timeout=240)
                require(hashlib.sha256(binary.read_bytes()).digest() == digest,
                        "Candidate executable changed during contained runtime")
                require((app / "Cargo.lock").read_bytes() == candidate,
                        "Candidate lock changed during contained runtime")
                print("CANDIDATE CONTAINMENT PASS: windows-contained-lifecycle.py", flush=True)
                subprocess.run([sys.executable, "-I", "-S",
                                str(project.parent / "scripts" / "windows-debugger-discovery.py"),
                                str(binary)], check=True, timeout=240)
                require(hashlib.sha256(binary.read_bytes()).digest() == digest,
                        "Candidate executable changed during debugger discovery")
                require((app / "Cargo.lock").read_bytes() == candidate,
                        "Candidate lock changed during debugger discovery")
                print("CANDIDATE DEBUGGER DISCOVERY PASS", flush=True)
        require(file_inventory(crate) == source_inventory, "Candidate source changed during experiment")
        verify_inventory_identity(file_inventory(crate), patched=True)
        verify_lock_identity((app / "Cargo.lock").read_bytes())
        print("CANDIDATE PINNED IDENTITY PASS: reviewed CI #268 inputs", flush=True)
        require((project / "Cargo.lock").read_bytes() == production == candidate, "Application lock differs from independently generated lock")
        if args.export_lock:
            with args.export_lock.open("xb") as output:
                output.write(candidate)
            verify_lock_identity(args.export_lock.read_bytes())
            print("ADOPTION INPUT EXPORT PASS: exact generated lock; not yet installed", flush=True)
        print("EXPERIMENT PASS: chrono absent from scratch lock; no production adoption", flush=True)


if __name__ == "__main__":
    main()

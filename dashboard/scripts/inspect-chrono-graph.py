"""Observe locked Cargo feature-selected graphs, without waiving advisories.

Run on each corresponding native hosted target after successful build.
Lock membership and downloaded crates do not establish active compilation.
"""
import subprocess
import sys
import tomllib
from pathlib import Path

TARGETS = {
    "x86_64-unknown-linux-gnu", "aarch64-apple-darwin",
    "x86_64-apple-darwin", "x86_64-pc-windows-msvc",
}

def require(ok, message):
    if not ok:
        raise SystemExit(message)

def tree(target, *extra):
    result = subprocess.run(
        ["cargo", "+1.100.1", "tree", "--locked", "--target", target,
         "--color", "never", "--charset", "ascii", *extra],
        check=True, text=True, encoding="utf-8", capture_output=True, timeout=120,
    )
    return result.stdout

def main():
    # Hosted Windows redirects stdout to a legacy code page by default.
    # Preserve complete diagnostic output rather than replacing characters.
    sys.stdout.reconfigure(encoding="utf-8", errors="strict")
    require(len(sys.argv) == 2 and sys.argv[1] in TARGETS, "Unexpected native target")
    target = sys.argv[1]
    lock = tomllib.loads(Path("Cargo.lock").read_text(encoding="utf-8"))
    packages = lock["package"]
    chrono = [p for p in packages if p["name"] == "chrono"]
    require(len(chrono) == 1 and chrono[0]["version"] == "0.4.45",
            "Reviewed chrono lock identity changed")
    parents = sorted((p["name"], p["version"]) for p in packages
                     if any(d == "chrono" or d.startswith("chrono ")
                            for d in p.get("dependencies", [])))
    require(parents == [("serde_with", "3.25.0")], "Reviewed lock dependency edge changed")
    print(f"LOCK: serde_with 3.25.0 -> chrono 0.4.45 ({target})", flush=True)

    # Include normal/build/dev edges for conservative exposure evidence.
    # Cargo tree's feature-unified view is an approximation, not proof of
    # every compiled unit. A positive result requires path review.
    output = tree(target, "--edges", "normal,build,dev", "--prefix", "none",
                  "--format", "{p}")
    lines = output.splitlines()
    require(any(line.startswith("cifleet-desktop v0.0.1") for line in lines),
            "Missing desktop graph root")
    require(any(line.startswith("serde_with v3.25.0") for line in lines),
            "Missing expected parent in selected graph")
    matches = [line for line in lines if line.startswith("chrono v")]
    print(f"SELECTED_GRAPH: {target} chrono_entries={len(matches)}", flush=True)
    if matches:
        print(tree(target, "--edges", "normal,build,dev", "--invert", "chrono@0.4.45"),
              flush=True)
        raise SystemExit("chrono activated: maintenance review required")
    print("REVIEW: chrono absent from selected default graph; no exception granted",
          flush=True)

    # Record parent feature edges, including build and dev dependencies.
    print("SERDE_WITH_FEATURES:", flush=True)
    features = tree(target, "--edges", "features", "--invert", "serde_with@3.25.0")
    require("serde_with v3.25.0" in features, "Missing parent feature evidence")
    print(features, flush=True)
    require('serde_with feature "chrono_0_4"' not in features,
            "chrono integration feature activated")
    print(f"PASS: locked chrono absent from selected graph and parent feature tree ({target})",
          flush=True)


if __name__ == "__main__":
    main()

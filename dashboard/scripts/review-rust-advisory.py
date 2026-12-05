"""Diagnostic-only classification of the current locked RustSec report.

This is not an advisory exception or a replacement for cargo-audit's exit
status. The caller MUST retain the strict scanner's result.
"""
import datetime
import hashlib
import json
import pathlib
import sys

LOCK_SHA = "bb80969d9618c7a3e1d4c78db852d7c66a2cef3b666afc0f98d1dec7b6caf8ac"
ADVISORY = "RUSTSEC-2026-0543"
REVIEW_UNTIL = datetime.date(2027, 1, 3)

def require(ok, message):
    if not ok:
        raise ValueError(message)

def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "Duplicate JSON field")
        result[key] = value
    return result

def classify(report, lock_sha, status, today):
    require(lock_sha == LOCK_SHA, "Unreviewed lock identity")
    require(type(report) is dict, "Invalid report")
    require(type(status) is int and status in (0, 1), "Unexpected scanner exit")
    db = report["database"]
    require(type(db["advisory-count"]) is int and db["advisory-count"] > 0,
            "Missing advisory database")
    require(type(db["last-commit"]) is str and len(db["last-commit"]) >= 40,
            "Missing database revision")
    settings = report["settings"]
    require(settings["ignore"] == [] and settings["target_arch"] == []
            and settings["target_os"] == [] and settings["severity"] is None,
            "Filtered advisory scan")
    vulnerabilities = report["vulnerabilities"]
    count = vulnerabilities["count"]
    require(type(count) is int and count >= 0
            and type(vulnerabilities["list"]) is list
            and len(vulnerabilities["list"]) == count
            and vulnerabilities["found"] is (count > 0), "Inconsistent vulnerability report")
    warnings = report["warnings"]
    require(type(warnings) is dict and all(type(v) is list for v in warnings.values()),
            "Invalid warnings")
    findings = [(kind, item) for kind, items in warnings.items() for item in items]
    if count:
        return "BLOCK: vulnerability reported"
    if not findings:
        require(status == 0, "Scanner failed without findings")
        return "CLEAN: no reported findings"
    if len(findings) != 1:
        return "BLOCK: multiple warning findings"
    kind, item = findings[0]
    package = item.get("package") or {}
    advisory = item.get("advisory") or {}
    if not (kind == item.get("kind") == "unmaintained"
            and package.get("name") == "chrono" and package.get("version") == "0.4.45"
            and advisory.get("id") == ADVISORY
            and advisory.get("informational") == "unmaintained"):
        return "BLOCK: unexpected warning identity"
    require(status == 1, "Strict scanner did not deny known warning")
    if today >= REVIEW_UNTIL:
        return "BLOCK: candidate review window expired"
    return "REVIEW CANDIDATE: exact lock-only maintenance advisory; NOT APPROVED"

def main():
    require(len(sys.argv) == 4, "Usage: report lock scanner-status")
    report_path, lock_path = map(pathlib.Path, sys.argv[1:3])
    require(report_path.stat().st_size <= 8 * 1024 * 1024, "Oversized audit report")
    report = json.loads(report_path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    lock = pathlib.Path(lock_path).read_bytes()
    result = classify(report, hashlib.sha256(lock).hexdigest(), int(sys.argv[3]),
                      datetime.datetime.now(datetime.timezone.utc).date())
    print(result, flush=True)
    # Safe fixed fields only, not arbitrary advisory text or URLs.
    print("RustSec DB revision:", report["database"]["last-commit"], flush=True)
    print("Strict scanner exit:", sys.argv[3], flush=True)
    print("No waiver applied", flush=True)

if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, AttributeError, OSError):
        raise SystemExit("BLOCK: invalid or incomplete RustSec review evidence") from None

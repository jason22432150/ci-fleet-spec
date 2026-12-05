"""Hosted-only black-box rejection tests of the actual diagnostic CLI.

All data is synthetic. No production paths, secrets, services or network.
"""
import os
import pathlib
import subprocess
import sys

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def main():
    require(os.environ.get("CI") == "true" and os.environ.get("GITHUB_ACTIONS") == "true",
            "Hosted synthetic tests only")
    require(len(sys.argv) == 4, "Usage: CLI CHECKPOINT REJECTED_OUTPUT")
    cli, checkpoint, rejected = map(pathlib.Path, sys.argv[1:])
    cli = cli.resolve(strict=True)
    checkpoint = checkpoint.resolve(strict=True)
    require(checkpoint.stat().st_size <= 65536, "Unexpected synthetic checkpoint size")
    raw = checkpoint.read_bytes()
    args = ["checkpoint-status", "--generation", "synthetic-private-generation", "--revision", "5"]
    status_error = b"historical checkpoint status unavailable\n"
    usage = b"usage: cifleet-inspect checkpoint-status --generation ID --revision N < checkpoint.json\n"
    cases = [
        ("wrong generation", [*args[:2], "synthetic-private-other", *args[3:]], raw, 1, status_error),
        ("wrong revision", [*args[:-1], "6"], raw, 1, status_error),
        ("noncanonical checkpoint", args, raw + b"\n", 1, status_error),
        ("truncated checkpoint", args, raw[:-1], 1, status_error),
        ("malformed input", args, b"synthetic-private-malformed", 1, status_error),
        ("empty input", args, b"", 1, status_error),
        ("oversized input", args, b" " * ((32 << 20) + 1), 1, b"checkpoint input unavailable\n"),
        ("missing revision", args[:3], raw, 2, usage),
        ("unknown flag", args + ["--synthetic-private-flag"], raw, 2, usage),
        ("extra operand", args + ["synthetic-private-path"], raw, 2, usage),
    ]
    for name, argv, data, code, expected in cases:
        result = subprocess.run([str(cli), *argv], input=data, capture_output=True, timeout=15)
        require(result.returncode == code, name + ": wrong exit code")
        require(result.stdout == b"", name + ": unexpected stdout")
        require(result.stderr == expected, name + ": unexpected or sensitive diagnostic")
        require(b"synthetic-private-" not in result.stderr, name + ": leaked identity")
        if name == "wrong generation":
            # Exact bytes from a real failed process, not a hand-written stand-in.
            with rejected.open("xb") as output:
                output.write(result.stdout)
        print("PASS: CLI rejected " + name + " without output or identity leakage", flush=True)

if __name__ == "__main__":
    main()

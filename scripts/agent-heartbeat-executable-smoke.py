"""Run the actual disposable executable; no real Agent credentials."""
import json
import os
import pathlib
import subprocess
import sys

def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)

exe = str(pathlib.Path(sys.argv[1]).resolve())
env = {**os.environ, "CI": "true", "GITHUB_ACTIONS": "true"}
for args, e in [(["--controller"], {**env, "CI": "false"}),
                (["--unknown"], env), (["--agent"], env)]:
    denied = subprocess.run([exe, *args], env=e, input=b"",
                            capture_output=True, timeout=10)
    require(denied.returncode == 1 and not denied.stdout and
            denied.stderr.splitlines() == [b"agent fixture unavailable"], "guard")
result = subprocess.run([exe, "--controller"], env=env, input=b"",
                        capture_output=True, timeout=40)
require(result.returncode == 0 and not result.stderr, "controller fixture failed")
require(json.loads(result.stdout) == {"phase": "fixture_complete",
        "agent_a": "revoked", "agent_b": "online", "admission_allowed": False},
        "aggregate result")
print("PASS: independent controller executable and two agent subprocesses, loopback mTLS, revocation isolation")

resource = subprocess.run([exe, "--controller-resources"], env=env, input=b"",
                          capture_output=True, timeout=40)
require(resource.returncode == 0 and not resource.stderr, "resource controller failed")
require(json.loads(resource.stdout) == {"phase": "fixture_complete",
        "agent_a": "revoked", "agent_b": "online", "admission_allowed": False,
        "initial_estimated_slots": 3}, "resource aggregate result")
print("PASS: standalone authenticated resource reports, shared host ceiling three, revocation blocks estimate")

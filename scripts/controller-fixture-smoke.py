"""Owned disposable subprocess smoke; no production DB or host service."""
from contextlib import closing
import json
import os
import pathlib
import queue
import sqlite3
import subprocess
import sys
import tempfile
import threading

def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)

def record(phase, count):
    return {"phase": phase, "sessions": count, "live_ready": False,
            "admission_allowed": False}

def run(executable):
    with tempfile.TemporaryDirectory(prefix="cifleet-controller-smoke-") as tmp:
        env = os.environ.copy()
        env.update(CI="true", GITHUB_ACTIONS="true",
                   CIFLEET_CONTROLLER_FIXTURE_DIR=tmp)
        db = pathlib.Path(tmp) / "controller-fixture.db"
        children = []
        def spawn():
            p = subprocess.Popen([executable], env=env, stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            children.append(p)
            return p
        def waiting(p, count):
            q = queue.Queue()
            threading.Thread(target=lambda: q.put(p.stdout.readline(4096)),
                             daemon=True).start()
            require(json.loads(q.get(timeout=10)) ==
                    record("fixture_waiting_uncommitted", count), "waiting record")
        def inspect(count):
            with closing(sqlite3.connect(db.resolve().as_uri()+"?mode=ro", uri=True,
                                         timeout=2)) as conn:
                require(conn.execute("SELECT sessions FROM controller_fixture_v1").fetchall()
                        == [(count,)], "committed session count")
        try:
            denied = subprocess.run([executable], env={**env, "CI": "false"},
                                    input=b"", capture_output=True, timeout=10)
            require(denied.returncode == 1 and denied.stdout == b"" and
                    denied.stderr.splitlines() == [b"controller fixture unavailable"]
                    and not db.exists(), "non CI denial")
            for count in (1, 2):
                p = spawn()
                waiting(p, count)
                contender = subprocess.run([executable], env=env, input=b"S",
                                           capture_output=True, timeout=10)
                require(contender.returncode == 1 and contender.stdout == b"" and
                        contender.stderr.splitlines() == [b"controller fixture unavailable"],
                        "second process denial")
                out, err = p.communicate(input=b"S", timeout=10)
                require(p.returncode == 0 and not err and
                        json.loads(out) == record("fixture_stopped_committed", count),
                        "normal stop")
                inspect(count)
            p = spawn()
            waiting(p, 3)
            p.kill()
            p.communicate(timeout=10)
            require(p.returncode != 0, "forced fixture termination")
            inspect(2)
            p = spawn()
            waiting(p, 3)
            out, err = p.communicate(input=b"S", timeout=10)
            require(p.returncode == 0 and not err and
                    json.loads(out) == record("fixture_stopped_committed", 3),
                    "restart after forced exit")
            inspect(3)
        finally:
            for p in children:
                if p.poll() is None:
                    p.kill()
                p.communicate(timeout=10)
    print("PASS: controller subprocess guard, contention, stop/reopen, forced-exit rollback, recovery and temporary directory cleanup")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(2)
    run(str(pathlib.Path(sys.argv[1]).resolve()))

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


def run_fresh_short(executable):
    def expected(phase, revision):
        return {"phase": phase, "revision": revision, "live_ready": False,
                "admission_allowed": False}
    for forced in (False, True):
        with tempfile.TemporaryDirectory(prefix="cifleet-short-smoke-") as tmp:
            os.chmod(tmp, 0o700)
            root = pathlib.Path(tmp)
            db = root / "controller.db"
            marker = root / "controller.owner"
            env = {**os.environ, "CI": "true", "GITHUB_ACTIONS": "true",
                   "CIFLEET_CONTROLLER_FIXTURE_DIR": tmp}
            argv = [executable, "--fresh-short"]
            def inspect(revision, phase):
                # Independent real write-lock acquisition without modifying
                # any row. This proves no writer transaction is held.
                with closing(sqlite3.connect(db.resolve().as_uri()+"?mode=rw",
                                             uri=True, timeout=0)) as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        require(conn.execute(
                            "SELECT revision,phase FROM controller_state_v1"
                            ).fetchall() == [(revision, phase)], "persisted phase")
                    finally:
                        conn.rollback()
            def denied():
                attempt = subprocess.run(argv, env=env, input=b"",
                                         capture_output=True, timeout=10)
                require(attempt.returncode == 1 and not attempt.stdout and
                        attempt.stderr.splitlines() == [b"controller fixture unavailable"],
                        "fresh-short competing owner not denied")
                require(marker.read_bytes() == b"cifleet-disposable-fixture-v1\n",
                        "reservation changed")
            p = subprocess.Popen(argv, env=env, stdin=subprocess.PIPE,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                q = queue.Queue()
                threading.Thread(target=lambda: q.put(p.stdout.readline(4096)),
                                 daemon=True).start()
                require(json.loads(q.get(timeout=10)) ==
                        expected("fixture_waiting_committed", 1), "short waiting record")
                require(marker.read_bytes() == b"cifleet-disposable-fixture-v1\n",
                        "reservation missing")
                inspect(1, "waiting")
                denied()
                inspect(1, "waiting")
                if forced:
                    p.kill()
                    out, err = p.communicate(timeout=10)
                    require(p.returncode != 0 and not out, "forced exit")
                    inspect(1, "waiting")
                else:
                    out, err = p.communicate(input=b"S", timeout=10)
                    require(p.returncode == 0 and not err and
                            json.loads(out) == expected("fixture_stopped_committed", 2),
                            "short graceful stop")
                    inspect(2, "stopped")
                denied()
                inspect(1 if forced else 2, "waiting" if forced else "stopped")
            finally:
                if p.poll() is None:
                    p.kill()
                p.communicate(timeout=10)
    print("PASS: fresh-short subprocess committed waiting, free writer lock, contention, stop/forced exit, retained reservation and cleanup")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(2)
    executable = str(pathlib.Path(sys.argv[1]).resolve())
    run(executable)
    run_fresh_short(executable)

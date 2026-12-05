"""Direct hosted POSIX process signal smoke. No launchd/systemd registration."""
import json
import os
import pathlib
import queue
import signal
import subprocess
import sys
import threading

def require(ok,message):
    if not ok:
        raise RuntimeError(message)

def main():
    require(os.name == "posix" and os.environ.get("CI") == "true" and
            os.environ.get("GITHUB_ACTIONS") == "true", "Hosted POSIX only")
    require(len(sys.argv) == 2, "Missing probe binary")
    app = pathlib.Path(sys.argv[1]).resolve(strict=True)
    env = {"PATH": "/usr/bin:/bin", "CI": "true", "GITHUB_ACTIONS": "true"}
    expected = lambda phase: {"phase": phase, "controller_ready": False, "admission_allowed": False}
    denied = subprocess.run([str(app)], env={"PATH": "/usr/bin:/bin"},
                            capture_output=True, timeout=5)
    require(denied.returncode == 2 and denied.stdout == b"" and
            denied.stderr == b"hosted offline lifecycle probe only\n",
            "Non-CI invocation not rejected")
    print("PASS: service probe rejects non-CI invocation", flush=True)
    for sig in (signal.SIGTERM, signal.SIGINT):
        child = subprocess.Popen([str(app)], env=env, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, start_new_session=True)
        records = queue.Queue()
        def read_records():
            for line in child.stdout:
                records.put(line)
            records.put(None)
        reader = threading.Thread(target=read_records, daemon=True)
        reader.start()
        try:
            require(json.loads(records.get(timeout=5)) == expected("waiting"),
                    "Unexpected waiting state")
            require(child.poll() is None, "Probe exited before stop")
            child.send_signal(sig)
            require(child.wait(timeout=5) == 0, "Probe failed normal signal exit")
            require(json.loads(records.get(timeout=5)) == expected("stopped"),
                    "Unexpected stopped state")
            require(records.get(timeout=5) is None and child.stderr.read(4096) == b"",
                    "Extra lifecycle output")
            print("PASS: offline foreground probe normal " + sig.name + " exit 0", flush=True)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
            reader.join(timeout=5)
            child.stdout.close()
            child.stderr.close()

if __name__ == "__main__":
    main()

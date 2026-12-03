"""Verify one real audit/inotify match using a temporary path-scoped audit rule."""
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from sentinel import Audit, AUDIT_LOG


def main():
    with tempfile.TemporaryDirectory(prefix="sentinel-live-audit-") as folder:
        root = Path(folder)
        fixture = root / "fixture"
        fixture.touch(mode=0o600)
        rule = [str(fixture), "-p", "wa", "-k", "sentinel_sh"]
        subprocess.run(["auditctl", "-w", *rule], check=True)
        try:
            with subprocess.Popen(["inotifywait", "-e", "close_write", "--format", "%e", str(root)],
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE) as observer:
                try:
                    for line in observer.stderr:
                        if b"Watches established." in line:
                            break
                    else:
                        raise RuntimeError("inotify watches were not established")
                    code = ("import pathlib,sys,time; time.sleep(2); "
                            "pathlib.Path(sys.argv[1]).write_bytes(b'fixture'); time.sleep(6)")
                    with subprocess.Popen([sys.executable, "-c", code, str(fixture)]) as writer:
                        try:
                            event = observer.communicate(timeout=5)[0]
                            observed = time.time()
                            assert b"CLOSE_WRITE" in event
                            deadline = time.monotonic() + 4
                            while True:
                                attribution = Audit(AUDIT_LOG).attribute(fixture, observed, {"write"})
                                if any(c["pid"] == writer.pid and c["operation_match"]
                                       for c in attribution["candidates"]) or time.monotonic() >= deadline:
                                    break
                                time.sleep(0.05)
                            print(attribution)
                            assert attribution["status"] == "candidate"
                            assert any(c["identity"] and c["identity"]["pid"] == writer.pid
                                       and c["identity"]["start_ticks"] > 0 and c["operation_match"]
                                       for c in attribution["candidates"])
                        finally:
                            writer.terminate()
                finally:
                    if observer.poll() is None:
                        observer.terminate()
        finally:
            subprocess.run(["auditctl", "-W", *rule], check=True)


if __name__ == "__main__":
    main()

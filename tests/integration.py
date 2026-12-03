"""Live scenarios confined to a fresh private fixture owned by this process."""
import gzip
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

SENTINEL = Path(__file__).resolve().parents[1] / "sentinel"


def wait_for(path, predicate):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        for line in path.read_bytes().splitlines(keepends=True):
            if line.endswith(b"\n"):
                event = json.loads(line)
                if predicate(event):
                    return event
        time.sleep(0.025)
    raise AssertionError(f"expected watcher output did not arrive: {path.read_text()[-3000:]}")


def main():
    with tempfile.TemporaryDirectory(prefix="sentinel-phase1-") as directory:
        lab = Path(directory)
        assert lab.parent == Path(tempfile.gettempdir()).resolve()
        assert lab.stat().st_uid == os.getuid() and lab.stat().st_mode & 0o777 == 0o700
        root = lab / "watched"
        root.mkdir()
        assert root.resolve().parent == lab.resolve()
        backups = root / "backups"
        backups.mkdir()
        sources = [root / f"document-{i}" for i in range(8)]
        sources[0] = root / "document\nwith-newline"
        for path in sources:
            path.write_bytes(b"synthetic fixture\n" * 1024)
        cfg = lab / "config.json"
        cfg.write_text(json.dumps({"root": str(root), "state": str(lab / "state"),
                                   "audit_log": str(lab / "missing-audit.log")}))
        cmd = [str(SENTINEL), "--config", str(cfg)]

        def run(*args):
            return json.loads(subprocess.check_output([*cmd, *args], text=True))

        run("init")
        output = lab / "watch.jsonl"
        with output.open("wb") as stream:
            child = subprocess.Popen([*cmd, "watch"], stdout=stream)
            try:
                wait_for(output, lambda event: event["kind"] == "watch_ready")
                assert run("status")["watching"]
                for path in sources:
                    shutil.copyfile(path, backups / path.name)
                    with gzip.open(backups / (path.name + ".gz"), "wb") as archive:
                        archive.write(path.read_bytes())
                wait_for(output, lambda event: event.get("path") == f"backups/{sources[-1].name}.gz")
                assert run("incidents") == []
                time.sleep(5.1)

                start = time.time_ns()
                for path in sources:
                    path.write_bytes(os.urandom(16384))
                behavior = wait_for(output, lambda event: event.get("rule") == "behavioral_correlation")
                assert behavior["signals"]["entropy_rise_paths"] >= 4
                assert run("status")["canary_intact"]
                inspected = run("inspect", behavior["id"])
                assert [event["seq"] for event in inspected["evidence"]] == behavior["evidence"]
                assert any(e["path"] == sources[0].name for e in inspected["evidence"])
                assert all(e["attribution"]["status"] == "unavailable" for e in inspected["evidence"])
                replay = run("replay", behavior["id"], "--json")
                assert replay["status"] == "matched" and replay == run("replay", behavior["id"], "--json")
                assert run("verify", "--incident", behavior["id"], "--json")["verified"]
                timeline = run("timeline", behavior["id"], "--json")["events"]
                assert any(row["kind"] == "watch_session" for row in timeline)
                assert run("explain", behavior["id"], "--json")["signals"] == behavior["signals"]

                renamed = root / "renamed-document"
                sources[-1].rename(renamed)
                wait_for(output, lambda event: event.get("path") == renamed.name and "rename" in event["operations"])
                renamed.unlink()
                wait_for(output, lambda event: event.get("path") == renamed.name and "delete" in event["operations"])

                canary_start = time.time_ns()
                (root / ".sentinel-canary").write_bytes(b"fixture canary tamper")
                canary = wait_for(output, lambda event: event.get("rule") == "canary_integrity")
                assert run("replay", canary["id"], "--json")["status"] == "matched"
                assert len(run("incidents")) == 2
                verified = run("verify")
                assert verified["verified"]
                print(f"Behavioral detection latency: {(behavior['time_ns'] - start) / 1e6:.3f} ms")
                print(f"Canary detection latency: {(canary['time_ns'] - canary_start) / 1e6:.3f} ms")
                print(f"Verified event records: {verified['records']}")
            finally:
                child.terminate()
                child.wait(timeout=10)


if __name__ == "__main__":
    main()

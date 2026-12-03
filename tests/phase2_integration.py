"""Response tests use only registered workers and a dedicated temporary directory."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import signal
import shutil
import subprocess
import tempfile

from integration import SENTINEL, wait_for


def exercise(lab):
    root = lab / "watched"
    root.mkdir()
    auth = lab / "sshd.log"
    auth.touch(mode=0o600)
    data = {"root": str(root), "state": str(lab / "state"),
            "policy": {"auth_log": str(auth), "ssh_threshold": 3, "ssh_window": 10}}
    cfg = lab / "config.json"
    cfg.write_text(json.dumps(data))
    cmd = [str(SENTINEL), "--config", str(cfg)]

    def run(*args, ok=True):
        call = subprocess.run([*cmd, *map(str, args)], capture_output=True, text=True, timeout=10)
        assert (call.returncode == 0) == ok, call.stderr
        return json.loads(call.stdout) if ok else call.stderr

    def launch_watch(output):
        with output.open("wb") as stream:
            child = subprocess.Popen([*cmd, "watch"], stdout=stream)
        try:
            wait_for(output, lambda event: event["kind"] == "watch_ready")
        except BaseException:
            child.terminate()
            child.wait(timeout=10)
            raise
        return child

    def stopped(pid):
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "T"

    run("init")
    assert run("policy")["mode"] == "observe"
    controls = run("audit")["controls"]
    assert len(controls) >= 15
    assert {r["outcome"] for r in controls} <= {"PASS", "FAIL", "NOT_APPLICABLE", "ERROR"}

    worker = subprocess.Popen([*cmd, "lab", "worker"], stdout=subprocess.PIPE, text=True)
    watcher = None
    try:
        identity = json.loads(worker.stdout.readline())
        assert identity["pid"] == worker.pid
        assert "policy" in run("contain", "--worker", worker.pid, ok=False)
        data["policy"]["mode"] = "guard"
        cfg.write_text(json.dumps(data))
        assert "scope" in run("contain", "--worker", os.getpid(), ok=False)
        watcher = launch_watch(lab / "first-watch.jsonl")
        action = run("contain", "--worker", worker.pid)
        action_id = action["action"]["id"]
        assert stopped(worker.pid)
        assert run("status")["pending_recovery"][0]["id"] == action_id
        assert "outstanding" in run("contain", "--worker", worker.pid, ok=False)
        watcher.terminate()
        watcher.wait(timeout=10)
        watcher = None
        assert stopped(worker.pid)

        # A fresh CLI invocation recovers after the watcher has exited.
        recovered = run("recover", action_id)
        assert recovered == run("recover", action_id)
        assert not stopped(worker.pid) and run("status")["pending_recovery"] == []
        print(f"Live pidfd stop: {action['latency_ns'] / 1e6:.3f} ms")
        print(f"Live pidfd recovery: {recovered['latency_ns'] / 1e6:.3f} ms")

        data["policy"]["mode"] = "enforce"
        cfg.write_text(json.dumps(data))
        output = lab / "second-watch.jsonl"
        watcher = launch_watch(output)
        with auth.open("a") as stream:
            stream.write("Connection from 192.0.2.9 port 40001 on 192.0.2.10 port 2222\n")
            for i, source in enumerate(("192.0.2.9", "192.0.2.8", "192.0.2.9", "192.0.2.9")):
                stream.write(f"Failed password for invalid user fixture from {source} port {40001+i} ssh2\n")
        wait_for(output, lambda event: event["kind"] == "network_indicator")
        ssh = wait_for(output, lambda event: event.get("rule") == "ssh_brute_force")
        assert ssh["source_ip"] == "192.0.2.9"
        assert run("replay", ssh["id"], "--json")["status"] == "matched"
        assert len(run("inspect", ssh["id"])["evidence"]) == 3
        wait_for(output, lambda event: event.get("incident_id") == ssh["id"]
                 and event["kind"] == "response_skipped")

        canary = root / ".sentinel-canary"
        with canary.open("ab") as stream:
            stream.write(b"synthetic tamper fixture")
        incident = wait_for(output, lambda event: event.get("rule") == "canary_integrity")
        skipped = wait_for(output, lambda event: event.get("incident_id") == incident["id"]
                           and event["kind"] == "response_skipped")
        assert "attribution" in skipped["reason"]
        assert not stopped(worker.pid)
        assert run("verify")["verified"]
        print("SSH source isolation, connection indicator and automatic response refusal passed")
    finally:
        if watcher is not None:
            watcher.terminate()
            watcher.wait(timeout=10)
        if worker.poll() is None:
            worker.send_signal(signal.SIGCONT)
            worker.terminate()
            worker.wait(timeout=10)


def live_behavior(lab, metrics_json=False, synthetic_dataset=False):
    root = lab / "watched"
    if synthetic_dataset:
        root.mkdir(mode=0o700)
        for index in range(8):
            (root / f"document-{index}.txt").write_bytes(b"synthetic response fixture\n" * 256)
    else:
        dataset = SENTINEL.parent / ".sentinel-lab" / "dataset"
        shutil.copytree(dataset, root, ignore=shutil.ignore_patterns(".sentinel-canary"))
    cfg = lab / "config.json"
    cfg.write_text(json.dumps({"root": str(root), "state": str(lab / "state"),
                               "policy": {"mode": "enforce", "behavioral_min_mutations": 3}}))
    cmd = [str(SENTINEL), "--config", str(cfg)]

    def run(*args):
        return json.loads(subprocess.check_output([*cmd, *args], timeout=10))

    run("init")
    rule = [str(root), "-p", "wa", "-k", "sentinel_sh"]
    subprocess.run(["auditctl", "-w", *rule], check=True)
    log = lab / "watch.jsonl"
    try:
        with log.open("wb") as stream, subprocess.Popen([*cmd, "watch"], stdout=stream) as watcher:
            try:
                wait_for(log, lambda event: event["kind"] == "watch_ready")
                with subprocess.Popen([*cmd, "lab", "worker", "--exercise"],
                                      stdout=subprocess.PIPE, text=True) as worker:
                    try:
                        identity = json.loads(worker.stdout.readline())
                        incident = wait_for(log, lambda event: event.get("rule") == "behavioral_correlation")
                        incident_id = incident["id"]
                        outcome = wait_for(log, lambda event: (
                            event["kind"] == "contained" and event["action"]["incident_id"] == incident_id
                            or event["kind"] == "response_skipped" and event["incident_id"] == incident_id))
                        if metrics_json and outcome["kind"] != "contained":
                            detail = run("inspect", incident_id)
                            observed = [event for line in log.read_bytes().split(b"\n")[:-1]
                                        if (event := json.loads(line))["kind"] == "file"
                                        and event["source"] == "inotify"]
                            rechecks = [row["attribution"] for row in detail["response"]
                                        if row["kind"] == "attribution_recheck"]
                            matched = {(c["audit_time"], c["serial"]) for result in rechecks
                                       for c in result["candidates"] if c["operation_match"]}
                            print(json.dumps({"outcome": outcome, "worker": identity,
                                              "inotify_observations_at_capture": len(observed),
                                              "incident_evidence_count": len(detail["evidence"]),
                                              "recheck_statuses": Counter(result["status"] for result in rechecks),
                                              "distinct_operation_matching_audit_events": len(matched),
                                              "evidence": detail, "ledger": run("verify")}), flush=True)
                        assert outcome["kind"] == "contained", outcome
                        action = outcome["action"]
                        assert action["automatic"] and action["identity"] == identity
                        status = Path(f"/proc/{worker.pid}/status")
                        assert "State:\tT" in status.read_text()
                        detail = run("inspect", incident_id)
                        assert len(action["authorization"]["qualifying_evidence"]) >= 3
                        assert any(r["kind"] == "attribution_recheck" and r["attribution"]["status"] == "verified"
                                   for r in detail["response"])
                        recovered = run("recover", action["id"])
                        assert recovered == run("recover", action["id"])
                        assert "State:\tT" not in status.read_text()
                        assert run("status")["pending_recovery"] == [] and run("verify")["verified"]
                        first_event = min(r["observed_ns"] for r in detail["evidence"])
                        measurements = {
                            "Detection from first observed event": incident["time_ns"] - first_event,
                            "Incident to confirmed stop": outcome["time_ns"] - incident["time_ns"],
                            "Stop actuation": outcome["latency_ns"],
                            "Recovery actuation": recovered["latency_ns"],
                        }
                        if metrics_json:
                            print(json.dumps({"timings_ns": measurements, "incident_id": incident_id,
                                              "action_id": action["id"], "evidence": detail,
                                              "recovery": recovered, "ledger": run("verify")}))
                        else:
                            for label, latency in measurements.items():
                                print(f"{label}: {latency / 1e6:.3f} ms")
                    finally:
                        if worker.poll() is None:
                            worker.send_signal(signal.SIGCONT)
                            worker.terminate()
            finally:
                watcher.terminate()
    finally:
        subprocess.run(["auditctl", "-W", *rule], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--live-behavior", action="store_true")
    parser.add_argument("--metrics-json", action="store_true")
    parser.add_argument("--synthetic-dataset", action="store_true")
    args = parser.parse_args()
    if (args.metrics_json or args.synthetic_dataset) and not args.live_behavior:
        parser.error("--metrics-json and --synthetic-dataset require --live-behavior")
    with tempfile.TemporaryDirectory(prefix="sentinel-phase2-") as folder:
        path = Path(folder)
        assert path.stat().st_uid == os.getuid() and path.stat().st_mode & 0o777 == 0o700
        if args.live_behavior:
            live_behavior(path, args.metrics_json, args.synthetic_dataset)
        else:
            exercise(path)

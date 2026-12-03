"""Bounded live auditd shadow study. Review before using --authorize-audit."""
import argparse
from collections import Counter
from contextlib import contextmanager, nullcontext
import csv
import hashlib
import json
import os
from pathlib import Path
import random
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from benchmark import REPO, complete_rows, environment, wait_for, watcher_resources
from forensic import digest, replay_alerts
from independent_workloads import validate_lab
from phase2 import identity_key, process_identity
from research_containment import stop_child
from sentinel import AUDIT_LOG, CANARY, Audit, Ledger

VERSIONS = ["v1", "v2.1"]
SCENARIOS = {"audit-probes": 5501, "dense-text": 5502, "sparse-text": 5503, "editor-save": 5504}
AUDITCTL = "/usr/sbin/auditctl"
BARRIER = ".shadow-study-barrier"
ERRORS = (OSError, ValueError, KeyError, RuntimeError, StopIteration, subprocess.SubprocessError)
WRITER = """
import json, os, pathlib, random, sys, time
root = pathlib.Path(sys.argv[1])
rng = random.Random(int(sys.argv[2]))
print(json.dumps({"kind":"writer_ready", "pid":os.getpid()}), flush=True)
if sys.stdin.readline().strip() != "go":
    sys.exit(1)
time.sleep(2)
print(json.dumps({"kind":"workload_started", "time_ns":time.time_ns()}), flush=True)
name = sys.argv[3]
if name == "audit-probes":
    for index in range(2):
        (root / f"origin-{index}").rename(root / f"moved-{index}")
    (root / "delete-probe").unlink()
    (root / "write-probe").write_bytes(b"w" * 1024)
elif name in {"dense-text", "sparse-text"}:
    for index in range(6 if name == "dense-text" else 3):
        (root / f"page-{index}.txt").write_bytes(rng.randbytes(8192))
        time.sleep(0.03)
elif name == "editor-save":
    for index in range(6):
        scratch = root / f"buffer-{index}.stage"
        scratch.write_bytes(b"benign text edit" * 512)
        scratch.replace(root / f"page-{index}.txt")
else:
    sys.exit("unknown workload")
print(json.dumps({"kind":"workload_complete", "time_ns":time.time_ns()}), flush=True)
sys.stdin.readline()
"""


def auditctl(*args):
    return subprocess.check_output([AUDITCTL, *args], text=True, stderr=subprocess.PIPE, timeout=5)


def audit_status():
    return {key: int(value) for line in auditctl("-s").splitlines()
            if len(words := line.split()) == 2
            for key, value in [words] if key in {"enabled", "pid", "lost", "backlog"} and value.isdigit()}


def mentions_rule(listing, root):
    return any(str(root) in shlex.split(line) for line in listing.splitlines())


def save_json(path, data):
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


@contextmanager
def scoped_audit_rule(root, artifact):
    validate_lab(root)
    before = auditctl("-l")
    if mentions_rule(before, root):
        raise ValueError("the disposable root already has an audit rule")
    status = audit_status()
    if status.get("enabled") != 1 or not status.get("pid"):
        raise ValueError("requires running auditd with mutable audit rules")
    audit_file = AUDIT_LOG.stat()
    if not stat.S_ISREG(audit_file.st_mode) or audit_file.st_uid != 0 or audit_file.st_mode & 0o022:
        raise ValueError("requires a trusted root-owned audit log")
    rule = [str(root), "-p", "wa", "-k", "sentinel_sh"]
    report = {"install_argv": [AUDITCTL, "-w", *rule], "remove_argv": [AUDITCTL, "-W", *rule],
              "before": status, "rules_before_sha256": digest(before),
              "installed": False, "cleanup_verified": False}
    save_json(artifact, report)
    try:
        auditctl("-w", *rule)
        report["installed"] = True
        yield report
    finally:
        try:
            try:
                # The install may have committed even if its command timed out.
                auditctl("-W", *rule)
            except subprocess.CalledProcessError:
                if mentions_rule(auditctl("-l"), root):
                    raise
            after = auditctl("-l")
            final_status = audit_status()
            report.update(after=final_status, rules_after_sha256=digest(after),
                          cleanup_verified=before == after and not mentions_rule(after, root))
            if "lost" in status and "lost" in final_status:
                report["system_audit_lost_delta"] = final_status["lost"] - status["lost"]
            if not report["cleanup_verified"]:
                raise ValueError("audit listing differs after removing the scoped rule")
        except ERRORS as error:
            report["cleanup_error"] = str(error)
            raise
        finally:
            save_json(artifact, report)


def fixture(root, name, seed):
    root.mkdir(mode=0o700)
    (root / CANARY).write_bytes(random.Random(seed).randbytes(64))
    expected = Counter()

    def expect(path, operation="write"):
        expected[path, operation] += 1

    if name == "audit-probes":
        for index in range(2):
            old, new = f"origin-{index}", f"moved-{index}"
            (root / old).write_bytes(b"probe" * 256)
            expect(old, "rename")
            expect(new, "rename")
        for path, operation in (("delete-probe", "delete"), ("write-probe", "write")):
            (root / path).write_bytes(b"probe" * 256)
            expect(path, operation)
    else:
        for index in range(3 if name == "sparse-text" else 6):
            dest = f"page-{index}.txt"
            (root / dest).write_bytes(b"benign text edit" * 512)
            if name == "editor-save":
                scratch = f"buffer-{index}.stage"
                expect(scratch)
                expect(scratch, "rename")
                expect(dest, "rename")
            else:
                expect(dest)
    validate_lab(root)
    return expected


def matches_writer(attribution, identity):
    if attribution.get("status") == "verified":
        return attribution.get("identity") == identity
    return any(candidate.get("identity") == identity and candidate.get("operation_match") is True
               for candidate in attribution.get("candidates", []))


def audit_evidence(window, expected, root, audit_path, identity, live, artifact):
    rows = [row for row in window if row["kind"] == "file" and row["source"] == "inotify"
            and any((row["path"], op) in expected for op in row["operations"])]
    evidence = [{"seq": row["seq"], "path": row["path"], "operations": row["operations"],
                 "observed_ns": row["observed_ns"], "live": row["attribution"]} for row in rows]
    if live:
        audit = Audit(audit_path)
        # Rechecks diagnose delayed delivery. They never feed the detectors or change the ledger.
        time.sleep(0.3)
        for row in evidence:
            row["recheck"] = audit.attribute(root / row["path"], row["observed_ns"] / 1e9, row["operations"])
            row["rechecked_ns"] = time.time_ns()
    save_json(artifact, evidence)

    def counts(field):
        observations = [row[field] for row in evidence if field in row]
        return {"statuses": dict(Counter(item["status"] for item in observations)),
                "writer_matches": sum(matches_writer(item, identity) for item in observations),
                "verified_writer_matches": sum(item["status"] == "verified" and matches_writer(item, identity)
                                               for item in observations),
                "unexpected_verified": sum(item["status"] == "verified" and not matches_writer(item, identity)
                                           for item in observations)}

    return {"live": counts("live"), "recheck": counts("recheck")}


def evaluate_records(rows, expected, ready, barrier, started):
    session = next(row for row in rows if row["kind"] == "watch_session")
    if session.get("shadow_detectors") != VERSIONS or ready["mode"] != "observe":
        raise ValueError("watcher did not start in the fixed observe-only configuration")
    blocked = {"incident", "worker", "containment_intent", "contained", "containment_error",
               "response_skipped", "recovered", "recovery_error"}
    if any(row["kind"] in blocked for row in rows):
        raise ValueError("shadow emitted a response-capable record")
    window = [row for row in rows if ready["seq"] < row["seq"] < barrier["seq"]]
    batches = [row for row in window if row["kind"] == "shadow_alerts"]
    by_seq = {row["seq"]: row for row in window}
    observed = Counter((row["path"], op) for row in window
                       if row["kind"] == "file" and row["source"] == "inotify" for op in row["operations"])
    lost = expected - observed
    coverage = [row for row in window if row["kind"] == "coverage"
                and row["reason"] in {"periodic", "inotify_queue_overflow", "inotify_stream_closed"}]
    for batch in batches:
        if (set(batch["alerts"]) - set(VERSIONS) or set(batch["processing_ns"]) != set(VERSIONS)
                or batch["decision_agreement"] != (len(batch["alerts"]) == len(VERSIONS))):
            raise ValueError("invalid shadow version or agreement metadata")
        trigger = batch["trigger_seq"]
        for alert in batch["alerts"].values():
            if trigger not in alert["evidence"] or any(
                    seq >= batch["seq"] or by_seq.get(seq, {}).get("kind") != "file"
                    for seq in alert["evidence"]):
                raise ValueError("invalid shadow alert evidence references")
    profiles = [row for row in rows if row["kind"] == "shadow_profile"]
    versions = {}
    for version in VERSIONS:
        live = [row for row in batches if version in row["alerts"]]
        replayed = list(replay_alerts(window, session, version=version))
        first = live[0] if live else None
        versions[version] = {
            "alerts": len(live),
            "first_observation_latency_ns": by_seq[first["trigger_seq"]]["observed_ns"] - started if first else None,
            "first_persisted_alert_latency_ns": first["time_ns"] - started if first else None,
            "replay_matches": replayed == [{"trigger_seq": row["trigger_seq"], **row["alerts"][version]}
                                           for row in live],
        }
    reasons = []
    if lost or coverage:
        reasons.append("missing expected inotify events or watcher coverage reset")
    if not all(row["replay_matches"] for row in versions.values()):
        reasons.append("live/offline alert or evidence divergence")
    if len(profiles) != 1:
        reasons.append("watcher resource profile missing")
    elif (set(profiles[0]["detectors"]) != set(VERSIONS)
          or len({measure["events"] for measure in profiles[0]["detectors"].values()}) != 1):
        reasons.append("shadow detectors reported unequal input counts")
    if any(value is not None and value < 0 for row in versions.values()
           for value in (row["first_observation_latency_ns"], row["first_persisted_alert_latency_ns"])):
        reasons.append("recorded latency has a negative clock difference")
    return window, {"status": "inconclusive" if reasons else "ok", "reasons": reasons,
                    "expected_events": sum(expected.values()), "observed_expected_events": sum((expected & observed).values()),
                    "missing_events": [{"path": path, "operation": op, "count": count}
                                       for (path, op), count in sorted(lost.items())],
                    "coverage": coverage, "alert_batches": len(batches),
                    "disagreed_batches": sum(not row["decision_agreement"] for row in batches),
                    "trial_alert_agreement": len({bool(row["alerts"]) for row in versions.values()}) == 1,
                    "detectors": versions, "profile": profiles[0] if len(profiles) == 1 else None,
                    "no_response_records": True}


def run_trial(name, seed, output, live):
    output.mkdir(mode=0o700)
    result = {"scenario": name, "seed": seed, "status": "failed"}
    with tempfile.TemporaryDirectory(prefix="sentinel-benchmark-shadow-", delete=not live) as directory:
        lab = Path(directory)
        root, state = lab / "watched", lab / "state"
        audit_path = AUDIT_LOG if live else lab / "absent-audit.log"
        cfg = lab / "config.json"
        data = {"root": str(root), "state": str(state), "audit_log": str(audit_path),
                "policy": {"mode": "observe"}, "shadow_detectors": VERSIONS}
        save_json(cfg, data)
        save_json(output / "config.json", data)
        command = [str(REPO / "sentinel"), "--config", str(cfg)]
        ledger = Ledger(state)
        watch_log, writer_log = output / "watch.jsonl", output / "writer.jsonl"
        audit_rule = output / "audit-rule.json"
        try:
            expected = fixture(root, name, seed)
            subprocess.run([*command, "init"], check=True, timeout=10, capture_output=True)
            with scoped_audit_rule(root, audit_rule) if live else nullcontext():
                with (watch_log.open("wb") as watch_out, writer_log.open("wb") as writer_out,
                      (output / "watch.stderr").open("wb") as errors):
                    started = time.monotonic_ns()
                    watcher = subprocess.Popen([*command, "watch"], stdout=watch_out, stderr=errors)
                    writer = None
                    try:
                        ready = wait_for(watch_log, lambda row: row["kind"] == "watch_ready", watcher)
                        validate_lab(root)
                        writer_command = [sys.executable, "-I", "-c", WRITER, str(root), str(seed), name]
                        result["writer_argv"] = writer_command
                        writer = subprocess.Popen(writer_command,
                                                  stdin=subprocess.PIPE, stdout=writer_out, stderr=errors, text=True)
                        announced = wait_for(writer_log, lambda row: row["kind"] == "writer_ready", writer)
                        identity = identity_key(process_identity(writer.pid))
                        if not identity or announced["pid"] != identity["pid"]:
                            raise ValueError("could not identify spawned lab writer")
                        result["writer_identity"] = identity
                        writer.stdin.write("go\n")
                        writer.stdin.flush()
                        wait_for(writer_log, lambda row: row["kind"] == "workload_complete", writer)
                        (root / BARRIER).write_bytes(b"finish")
                        barrier = wait_for(watch_log, lambda row: row.get("path") == BARRIER
                                           and "write" in row["operations"], watcher)
                        result["watcher_resources"] = watcher_resources(watcher.pid, started)
                        stop_child(watcher)
                        if watcher.returncode not in (0, 130):
                            raise ValueError(f"watcher exited with {watcher.returncode}")
                        start_event = next(row for row in complete_rows(writer_log) if row["kind"] == "workload_started")
                        rows = list(ledger.records())
                        result.update(ledger_head=ledger.head, ledger_records=ledger.seq, ledger_verified=True,
                                      writer_start_ns=start_event["time_ns"])
                        window, metrics = evaluate_records(rows, expected, ready, barrier, start_event["time_ns"])
                        result.update(metrics)
                        result["attribution"] = audit_evidence(window, expected, root, audit_path, identity, live,
                                                               output / "attribution.json")
                        if identity_key(process_identity(writer.pid)) != identity:
                            raise ValueError("lab writer identity changed during attribution")
                        if any(row["unexpected_verified"] for row in result["attribution"].values()):
                            raise ValueError("unexpected verified actor on a planned writer operation")
                    finally:
                        try:
                            stop_child(watcher)
                        finally:
                            if writer is not None:
                                stop_child(writer)
        except ERRORS as error:
            result.update(status="failed", reason=str(error))
            if isinstance(error, subprocess.CalledProcessError) and error.stderr:
                result["stderr"] = (error.stderr.decode(errors="replace")
                                    if isinstance(error.stderr, bytes) else error.stderr)
        finally:
            if ledger.path.is_file():
                shutil.copyfile(ledger.path, output / "events.jsonl")
            if audit_rule.is_file():
                result["audit_rule"] = json.loads(audit_rule.read_text())
            if live and not result.get("audit_rule", {}).get("cleanup_verified"):
                result["status"] = "failed"
            if result["status"] == "ok" and result.get("audit_rule", {}).get("system_audit_lost_delta", 0):
                result["status"] = "inconclusive"
                result["reasons"].append("system audit loss counter changed during the trial")
            if live:
                if audit_rule.is_file() and not result["audit_rule"]["cleanup_verified"]:
                    result["retained_lab_for_cleanup"] = str(lab)
                else:
                    shutil.rmtree(lab)
            save_json(output / "trial.json", result)
    return result


def reports(directory, results, live):
    counts = Counter(row["status"] for row in results)
    probes = next(row for row in results if row["scenario"] == "audit-probes")
    audit = probes.get("attribution", {})
    live_verified = audit.get("live", {}).get("verified_writer_matches", 0)
    delayed_verified = audit.get("recheck", {}).get("verified_writer_matches", 0)
    validation = ("not_requested" if not live else "live_verified" if live_verified else
                  "recheck_only" if delayed_verified else "unverified")
    data = {"mode": "authorized_live" if live else "unprivileged_simulation", "trial_statuses": dict(counts),
            "audit_validation": validation, "environment": environment(), "trials": results,
            "study_source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "all_rules_restored": all(row.get("audit_rule", {}).get("cleanup_verified") for row in results)
            if live else None}
    save_json(directory / "run.json", data)
    fields = ("scenario", "seed", "status", "version", "alerts", "first_observation_latency_ns",
              "first_persisted_alert_latency_ns", "replay_matches", "expected_events", "observed_expected_events",
              "disagreed_batches", "live_verified_writer", "recheck_verified_writer", "cpu_ns", "wall_ns",
              "shared_peak_rss_kib")
    with (directory / "trials.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for trial in results:
            for version in VERSIONS:
                values = trial | trial.get("detectors", {}).get(version, {})
                profile = trial.get("profile") or {}
                values |= profile.get("detectors", {}).get(version, {})
                values.update(version=version, shared_peak_rss_kib=profile.get("shared_peak_rss_kib"),
                              live_verified_writer=trial.get("attribution", {}).get("live", {}).get("verified_writer_matches"),
                              recheck_verified_writer=trial.get("attribution", {}).get("recheck", {}).get("verified_writer_matches"))
                writer.writerow({field: values.get(field) for field in fields})
    lines = ["# Shadow audit study", "", f"Mode {data['mode']}. Audit validation {validation}.", "",
             "| Fixture | Status | V1 alerts | V2.1 alerts | Inotify observed / expected | Disagreed triggers |",
             "| --- | --- | ---: | ---: | --- | ---: |"]
    for row in results:
        alerts = [str(row.get("detectors", {}).get(version, {}).get("alerts", "—")) for version in VERSIONS]
        lines.append(f"| {row['scenario']} | {row['status']} | {' | '.join(alerts)} | "
                     f"{row.get('observed_expected_events', '—')} / {row.get('expected_events', '—')} | "
                     f"{row.get('disagreed_batches', '—')} |")
    lines.extend(["", f"Isolated-probe verified author matches at observation: {live_verified}.",
                  f"Isolated-probe verified author matches at recheck: {delayed_verified}.",
                  f"Rules restored: {data['all_rules_restored']}.",
                  "Rechecks are diagnostic and never change detector input or ledger records.", "",
                  "| Fixture | Version | First persisted alert (ms) | Detector CPU (ms) | Shared peak RSS (KiB) |",
                  "| --- | --- | ---: | ---: | ---: |"])
    for row in results:
        for version, detector in row.get("detectors", {}).items():
            profile = row.get("profile") or {}
            latency = detector["first_persisted_alert_latency_ns"]
            cpu = profile.get("detectors", {}).get(version, {}).get("cpu_ns")
            timing = [f"{value / 1e6:.3f}" if value is not None else "—" for value in (latency, cpu)]
            lines.append(f"| {row['scenario']} | {version} | {' | '.join(timing)} | "
                         f"{profile.get('shared_peak_rss_kib', '—')} |")
    lines.extend(["", "See per-trial JSON for attribution provenance, failed checks, and rule cleanup."])
    (directory / "report.md").write_text("\n".join(lines) + "\n")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorize-audit", action="store_true", help="review and authorize a temporary scoped audit rule")
    parser.add_argument("--output", type=Path, default=REPO / ".sentinel-lab" / "shadow-audit")
    args = parser.parse_args()
    if args.authorize_audit and os.geteuid() != 0:
        parser.error("--authorize-audit requires authentication in the Ubuntu lab terminal")
    output = args.output.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory = Path(tempfile.mkdtemp(prefix="run-", dir=output))

    def interrupt(_signal, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupt)
    print(f"Results directory: {directory}", flush=True)
    results = []
    halted = False
    for name, seed in SCENARIOS.items():
        if halted:
            results.append({"scenario": name, "seed": seed, "status": "skipped",
                            "reason": "earlier audit rule cleanup was not verified"})
            continue
        trial = run_trial(name, seed, directory / name, args.authorize_audit)
        results.append(trial)
        halted = "retained_lab_for_cleanup" in trial
    data = reports(directory, results, args.authorize_audit)
    print(json.dumps({key: data[key] for key in ("mode", "trial_statuses", "audit_validation", "all_rules_restored")}))
    if (any(row["status"] != "ok" for row in results)
            or args.authorize_audit and (data["audit_validation"] != "live_verified" or not data["all_rules_restored"])):
        raise SystemExit(1)


if __name__ == "__main__":
    main()

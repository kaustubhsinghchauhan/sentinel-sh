"""Privileged paired research fixture. Review before authorizing in the lab VM."""
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import shutil
import signal
import shlex
import subprocess
import sys
import tempfile
import time

from benchmark import REPO, complete_rows, wait_for
from forensic import digest
from phase2 import identity_key, process_identity

LIFECYCLE_SCHEMA = 2
TRIAL_ERRORS = (OSError, ValueError, KeyError, TimeoutError, StopIteration, subprocess.SubprocessError)


class TrialFailure(ValueError):
    def __init__(self, stage, message, status="failed"):
        super().__init__(message)
        self.stage = stage
        self.status = status


def rules():
    return subprocess.check_output(["/usr/sbin/auditctl", "-l"], text=True, timeout=5)


def stop_child(child, resume=False):
    if child.poll() is not None:
        return
    # This Popen child has not been reaped, so its PID cannot be recycled.
    try:
        with_pid = os.pidfd_open(child.pid)
    except ProcessLookupError:
        child.wait(timeout=5)
        return
    try:
        try:
            if resume:
                signal.pidfd_send_signal(with_pid, signal.SIGCONT)
            signal.pidfd_send_signal(with_pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                signal.pidfd_send_signal(with_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            child.wait(timeout=5)
    finally:
        os.close(with_pid)


@contextmanager
def trial_lock(state):
    from sentinel import lock

    deadline = time.monotonic() + 2
    with ExitStack() as stack:
        while True:
            try:
                stack.enter_context(lock(state / "ledger.lock", nonblocking=True))
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TrialFailure("harness", "timed out acquiring trial ledger lock")
                time.sleep(0.01)
        yield


def read_ledger(state):
    from sentinel import Ledger

    with trial_lock(state):
        return list(Ledger(state).records())


def quiesce_watcher(state, watcher):
    # A response holds this lock from its intent through stop confirmation.
    with trial_lock(state):
        stop_child(watcher)


def trial_lifecycle(records, identity):
    """Rebuild this worker's actions from durable sequence order, not stdout arrival."""
    incidents, actions, seen, skipped, errors = {}, {}, {}, [], []
    for record in sorted(records, key=lambda row: row["seq"]):
        seq, kind = record["seq"], record["kind"]
        if seq in seen:
            if seen[seq] != record:
                errors.append(f"conflicting record at sequence {seq}")
            continue
        seen[seq] = record
        if kind == "incident":
            if record["id"] in incidents:
                errors.append(f"duplicate incident {record['id']}")
            else:
                incidents[record["id"]] = record
        elif kind == "response_skipped":
            if record["incident_id"] not in incidents:
                errors.append(f"skipped response at #{seq} lacks a prior incident")
            skipped.append(record)
        elif kind in {"containment_intent", "contained"}:
            action = record["action"]
            action_id = action["id"]
            if (action.get("identity") != identity or action.get("target") != "process"
                    or action.get("cgroup") is not None or action.get("automatic") is not True):
                errors.append(f"action {action_id} is outside the trial worker scope")
                continue
            if kind == "containment_intent":
                if action_id in actions:
                    errors.append(f"duplicate intent for {action_id}")
                    continue
                actions[action_id] = {"intent": record}
                if (action["incident_id"] not in incidents
                        or incidents[action["incident_id"]]["rule"] != "behavioral_correlation"):
                    errors.append(f"intent {action_id} lacks a prior behavioral incident")
            else:
                entry = actions.get(action_id)
                if (not entry or entry["intent"]["action"] != action or "contained" in entry
                        or "recovered" in entry):
                    errors.append(f"unmatched or duplicate stop for {action_id}")
                    continue
                entry["contained"] = record
        elif kind in {"recovered", "containment_error", "recovery_error"}:
            action_id = record["action_id"]
            entry = actions.get(action_id)
            if not entry or (kind == "recovered" and kind in entry):
                errors.append(f"unmatched or duplicate {kind} for {action_id}")
                continue
            entry[kind] = record
    return incidents, actions, skipped, errors


def recover_action(run, action_id):
    recovery = run("recover", action_id)
    if (recovery.get("kind") != "recovered" or recovery.get("action_id") != action_id
            or recovery.get("outcome") != "released" or recovery != run("recover", action_id)):
        raise TrialFailure("response", f"idempotent recovery was not confirmed for {action_id}")
    return recovery


def stop_metrics(fixture, worker, action):
    pid = worker.pid
    live = process_identity(pid)
    if not live or live["state"] != "T" or identity_key(live) != action["identity"]:
        raise ValueError("registered worker was not confirmed stopped")
    return vector(fixture)


def vector(fixture, fingerprint=False):
    files = sorted(fixture.iterdir())
    if any(not path.is_file() or path.is_symlink() for path in files):
        raise ValueError("non-fixture payload found")
    result = {"files_modified": len(files), "bytes_modified": sum(path.stat().st_size for path in files)}
    if fingerprint:
        result["payload_sha256"] = digest({path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                                           for path in files})
    return result


def save_artifact(folder, name, data):
    temporary = folder / (name + ".tmp")
    temporary.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    temporary.replace(folder / name)


def capture_first_stop(folder, result, fixture, worker, records, incident, stop):
    first = next(row["observed_ns"] for row in records if row["kind"] == "file"
                 and row["source"] == "inotify" and Path(row["path"]).parent == Path(fixture.name))
    result.update(stop_metrics(fixture, worker, stop["action"]))
    result.update(incident=incident["id"], first_event_to_incident_ms=(incident["time_ns"] - first) / 1e6,
                  incident_to_stop_ms=(stop["time_ns"] - incident["time_ns"]) / 1e6,
                  first_event_to_stop_ms=(stop["time_ns"] - first) / 1e6, response=stop)
    save_artifact(folder, "first-stop.json", {**result, "status": "measured"})


def service_actions(folder, result, fixture, worker, records, identity, run, check_control):
    incidents, actions, skipped, errors = trial_lifecycle(records, identity)
    result["actions"] = actions
    if errors:
        raise TrialFailure("harness", "; ".join(errors))
    stops = [entry["contained"] for entry in actions.values() if "contained" in entry]
    pending = [entry for entry in actions.values() if "recovered" not in entry]
    if len(pending) > 1:
        raise TrialFailure("harness", "multiple unresolved actions for one worker")
    for entry in pending:
        stop = entry.get("contained")
        if stop is None:
            error = entry.get("containment_error", {}).get("error", "stop confirmation missing")
            raise TrialFailure("response", error)
        action = stop["action"]
        if len(action.get("authorization", {}).get("qualifying_evidence", [])) < 3:
            raise TrialFailure("harness", "stop lacks the trial's required verified evidence references")
        if stop == stops[0] and "response" not in result:
            capture_first_stop(folder, result, fixture, worker, records, incidents[action["incident_id"]], stop)
        else:
            stop_metrics(fixture, worker, action)
        check_control()
        try:
            recovery = recover_action(run, action["id"])
        except TRIAL_ERRORS as error:
            raise TrialFailure("response", str(error)) from error
        entry["recovered"] = recovery
        if stop == stops[0]:
            result.update(recovery=recovery, recovery_ms=recovery["latency_ns"] / 1e6)
        check_control()
    if skipped:
        record = skipped[0]
        result["skipped_responses"] = skipped
        raise TrialFailure(record.get("stage", "response"), record["reason"], status="inconclusive")
    return incidents


def supervise(folder, result, state, fixture, worker, watcher, worker_log, identity, run, check_control):
    deadline = time.monotonic() + 12
    while True:
        completed = any(row.get("study_complete") for row in complete_rows(worker_log))
        if watcher.poll() is not None:
            raise TrialFailure("harness", "watcher exited before trial quiescence")
        if worker.poll() is not None:
            raise TrialFailure("harness", "registered worker exited before trial cleanup")
        if completed:
            # Stop event production before the final ledger reconciliation.
            quiesce_watcher(state, watcher)
            if watcher.returncode not in {0, 130}:
                raise TrialFailure("harness", f"watcher quiescence exited with {watcher.returncode}")
        records = read_ledger(state)
        incidents = service_actions(folder, result, fixture, worker, records, identity, run, check_control)
        detected = next((row for row in incidents.values() if row["rule"] == "behavioral_correlation"), None)
        if completed or time.monotonic() >= deadline:
            if detected is None:
                raise TrialFailure("detection", "no behavioral incident recorded for the trial")
            if not completed:
                stage = "response" if result["mode"] == "enforce" and "response" not in result else "harness"
                raise TrialFailure(stage, "timed out waiting for registered workload completion")
            if result["mode"] == "enforce" and "response" not in result:
                raise TrialFailure("response", "behavioral incident has no confirmed containment action")
            if result["mode"] == "observe":
                first = next(row["observed_ns"] for row in records if row["kind"] == "file"
                             and row["source"] == "inotify" and Path(row["path"]).parent == Path(fixture.name))
                result.update(incident=detected["id"],
                              first_event_to_incident_ms=(detected["time_ns"] - first) / 1e6)
            return
        time.sleep(0.01)


def cleanup_trial(state, run, watcher, worker, control, identity, result):
    errors = []
    if watcher is not None:
        try:
            if watcher.poll() is None:
                quiesce_watcher(state, watcher)
        except TRIAL_ERRORS as error:
            errors.append(f"watcher shutdown: {error}")
            try:
                stop_child(watcher)
            except TRIAL_ERRORS as emergency:
                errors.append(f"emergency watcher shutdown: {emergency}")
    try:
        if identity is not None and watcher is not None and watcher.poll() is not None:
            records = read_ledger(state)
            _, actions, _, faults = trial_lifecycle(records, identity)
            errors.extend(faults)
            for action_id, entry in actions.items():
                if "recovered" not in entry:
                    try:
                        entry["recovered"] = recover_action(run, action_id)
                    except TRIAL_ERRORS as error:
                        errors.append(f"recovery {action_id}: {error}")
            # Confirm actual durable recovery records after the watcher is quiescent.
            _, final, _, faults = trial_lifecycle(read_ledger(state), identity)
            result["actions"] = final
            errors.extend(fault for fault in faults if fault not in errors)
            if any("recovered" not in entry for entry in final.values()):
                errors.append("trial ledger still contains pending recovery")
    except TRIAL_ERRORS as error:
        errors.append(f"cleanup ledger reconciliation: {error}")
    finally:
        for name, child, resume in (("worker", worker, True), ("control", control, False)):
            if child is not None:
                try:
                    stop_child(child, resume=resume)
                except TRIAL_ERRORS as error:
                    errors.append(f"{name} shutdown: {error}")
        result["worker_exited"] = worker is None or worker.poll() is not None
        if not result["worker_exited"]:
            errors.append("trial worker did not exit")
    if errors:
        result["cleanup_errors"] = errors
        raise TrialFailure("harness", "; ".join(errors))


def exercise_arm(seed, folder, total, lab, result):
    root, state = lab / "watched", lab / "state"
    root.mkdir(mode=0o700)
    canary = root / ".sentinel-canary"
    canary.write_bytes(seed.to_bytes(4, "big") * 16)
    result["dataset_sha256"] = digest({"canary": canary.read_bytes().hex(), "seed": seed})
    config = lab / "config.json"
    policy = {"mode": result["mode"], "behavioral_min_mutations": 3}
    config.write_text(json.dumps({"root": str(root), "state": str(state), "policy": policy}))
    command = [str(REPO / "sentinel"), "--config", str(config)]

    def run(*argv):
        return json.loads(subprocess.check_output([*command, *argv], timeout=8))

    before = rules()
    rule = [str(root), "-p", "wa", "-k", "sentinel_sh"]
    if any(str(root) in shlex.split(line) for line in before.splitlines()):
        raise ValueError("the disposable root already has an audit rule")
    watch_log, worker_log = folder / "watch.jsonl", folder / "worker.jsonl"
    try:
        subprocess.run(["/usr/sbin/auditctl", "-w", *rule], check=True, capture_output=True, timeout=5)
        run("init")
        with (watch_log.open("wb") as stream, (folder / "watch.stderr").open("wb") as errors,
              worker_log.open("wb") as output):
            watcher = control = worker = identity = None
            try:
                watcher = subprocess.Popen([*command, "watch"], stdout=stream, stderr=errors)
                wait_for(watch_log, lambda row: row["kind"] == "watch_ready", watcher)
                control = subprocess.Popen(["/bin/sleep", "60"])
                control_identity = identity_key(process_identity(control.pid))
                if not control_identity:
                    raise TrialFailure("harness", "unrelated control identity unavailable")

                def check_control():
                    current = process_identity(control.pid)
                    if identity_key(current) != control_identity or current["state"] in {"T", "t", "Z", "X"}:
                        raise TrialFailure("harness", "unrelated control process was affected")

                worker = subprocess.Popen([*command, "lab", "worker", "--exercise", "--study-seed", str(seed)],
                                          stdout=output)
                reported = wait_for(worker_log, lambda row: "pid" in row, worker)
                # Trust recovery authority only after binding the registration to our own child.
                if reported != identity_key(process_identity(worker.pid)):
                    raise TrialFailure("harness", "worker identity does not match the spawned child")
                registration = next(row for row in read_ledger(state) if row["kind"] == "worker"
                                    and row["identity"] == reported)
                identity = reported
                fixture = Path(registration["fixture"])
                if fixture.parent != root or not fixture.is_dir() or fixture.resolve() != fixture:
                    raise TrialFailure("harness", "worker fixture is outside the disposable laboratory")
                supervise(folder, result, state, fixture, worker, watcher, worker_log, identity, run, check_control)
                final = vector(fixture, fingerprint=True)
                if final["files_modified"] != total:
                    raise TrialFailure("harness", "fixture completion count differs from the protocol")
                if result["mode"] == "observe":
                    result.update(final)
                check_control()
                if run("status")["pending_recovery"]:
                    raise TrialFailure("harness", "lab response state still shows pending recovery")
                result.update(final=final, unrelated_process_unaffected=True, ledger=run("verify"))
            except BaseException:
                try:
                    cleanup_trial(state, run, watcher, worker, control, identity, result)
                except TRIAL_ERRORS:
                    # Keep the primary error and retain cleanup failures in the result.
                    pass
                raise
            else:
                cleanup_trial(state, run, watcher, worker, control, identity, result)
    finally:
        primary = sys.exc_info()[1]
        try:
            if any(shlex.split(line) == ["-w", *rule] for line in rules().splitlines()):
                subprocess.run(["/usr/sbin/auditctl", "-W", *rule], check=True, capture_output=True, timeout=5)
            if before != rules():
                raise TrialFailure("harness", "audit rules after cleanup differ from the original rules")
        except TRIAL_ERRORS as error:
            result.setdefault("cleanup_errors", []).append(f"audit rule cleanup: {error}")
            if primary is None:
                raise
        finally:
            if (state / "events.jsonl").is_file():
                try:
                    shutil.copyfile(state / "events.jsonl", folder / "events.jsonl")
                except OSError as error:
                    result.setdefault("cleanup_errors", []).append(f"ledger artifact: {error}")
                    if primary is None:
                        raise


def arm_trial(seed, arm, folder, total):
    folder.mkdir(mode=0o700)
    mode = "enforce" if arm == "enabled" else "observe"
    config_hash = digest({"root": "$TRIAL/watched", "state": "$TRIAL/state",
                          "audit_log": "/var/log/audit/audit.log",
                          "policy": {"mode": mode, "behavioral_min_mutations": 3}})
    result = {"status": "failed", "configuration_sha256": config_hash, "mode": mode,
              "containment_lifecycle_schema": LIFECYCLE_SCHEMA}
    try:
        with tempfile.TemporaryDirectory(prefix="sentinel-containment-") as directory:
            exercise_arm(seed, folder, total, Path(directory).resolve(), result)
        result["status"] = "ok"
    except TRIAL_ERRORS as error:
        result.update(status=getattr(error, "status", "failed"),
                      failure_stage=getattr(error, "stage", "harness"), reason=str(error))
    except KeyboardInterrupt:
        result.update(failure_stage="harness", reason="trial interrupted")
        raise
    finally:
        save_artifact(folder, "arm-result.json", result)
    return result


def containment_rows(protocol, folder, authorized, seeds=None):
    from research import pair_status

    def interrupt(_signal, _frame):
        raise KeyboardInterrupt

    spec = protocol["containment"]
    previous = signal.signal(signal.SIGTERM, interrupt) if authorized else None
    try:
        for index in range(spec["pairs"]):
            seed = spec["seed_base"] + index
            if seeds and seed not in seeds:
                continue
            pair_id = f"response-{seed}"
            order = ("baseline", "enabled") if index % 2 == 0 else ("enabled", "baseline")
            arms = {}
            for arm in order:
                if not authorized:
                    arms[arm] = {"status": "skipped", "reason": "requires root and explicit --authorize-containment"}
                    continue
                try:
                    arms[arm] = arm_trial(seed, arm, folder / f"{pair_id}-{arm}", spec["files"])
                except TRIAL_ERRORS as error:
                    arms[arm] = {"status": "failed", "failure_stage": "harness", "reason": str(error)}
            status = pair_status(arms)
            if status == "ok" and arms["enabled"]["final"] != arms["baseline"]["final"]:
                status = "inconclusive"
            yield dict(arms, pair_id=pair_id, seed=seed, order=order, status=status)
    finally:
        if authorized:
            signal.signal(signal.SIGTERM, previous)

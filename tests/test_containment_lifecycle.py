import json
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from phase2 import identity_key, process_identity
from research_containment import (TrialFailure, cleanup_trial, recover_action, service_actions,
                                  stop_child, supervise, trial_lifecycle)


def timeline(seed, identity):
    second = {70044: (120, 137, 138), 70052: (123, 142, 143)}[seed]
    rows = [{"seq": 7, "kind": "file", "source": "inotify", "path": "fixture/one",
             "observed_ns": 1}]
    for index, (incident_seq, intent_seq, stop_seq) in enumerate(((23, 40, 41), second), 1):
        incident = {"seq": incident_seq, "kind": "incident", "rule": "behavioral_correlation",
                    "id": f"incident-{index}", "time_ns": incident_seq}
        action = {"id": f"action-{index}", "incident_id": incident["id"], "identity": identity,
                  "automatic": True, "target": "process", "authorization": {"qualifying_evidence": [1, 2, 3]}}
        rows.extend([incident, {"seq": intent_seq, "kind": "containment_intent", "action": action},
                     {"seq": stop_seq, "kind": "contained", "action": action, "time_ns": stop_seq}])
        if index == 1:
            rows.append({"seq": 59, "kind": "recovered", "action_id": action["id"],
                         "outcome": "released", "latency_ns": 200_000})
    return rows


class ContainmentLifecycle(unittest.TestCase):
    def test_repeated_failure_timelines_recover_the_second_action_after_quiescence(self):
        identity = {"pid": 123, "start_ticks": 456}
        for seed in (70044, 70052):
            with self.subTest(seed=seed), tempfile.TemporaryDirectory() as directory:
                folder = Path(directory)
                fixture = folder / "fixture"
                fixture.mkdir()
                worker_log = folder / "worker.jsonl"
                worker_log.write_text('{"study_complete": true}\n')
                rows = timeline(seed, identity)
                watcher = Mock(returncode=130)
                watcher.poll.return_value = None
                worker = Mock()
                worker.poll.return_value = None
                first_stop = rows[3]
                result = {"mode": "enforce", "files_modified": 10, "bytes_modified": 1234,
                          "response": first_stop, "recovery": rows[4]}
                release = {"seq": rows[-1]["seq"] + 1, "kind": "recovered",
                           "action_id": "action-2", "outcome": "released", "latency_ns": 200_000}
                order = []

                def quiesce(*_):
                    order.append("quiesce")
                    watcher.poll.return_value = 130

                def run(command, action_id):
                    order.append((command, action_id))
                    return release

                with (patch("research_containment.quiesce_watcher", side_effect=quiesce),
                      patch("research_containment.read_ledger", return_value=list(reversed(rows)) + [rows[-1]]),
                      patch("research_containment.stop_metrics", return_value={})):
                    supervise(folder, result, folder, fixture, worker, watcher, worker_log, identity, run, Mock())
                self.assertEqual(order, ["quiesce", ("recover", "action-2"), ("recover", "action-2")])
                self.assertEqual(result["actions"]["action-1"]["recovered"], rows[4])
                self.assertEqual(result["actions"]["action-2"]["recovered"], release)
                self.assertIs(result["response"], first_stop)
                self.assertEqual(result["bytes_modified"], 1234)

    def test_missing_stop_and_foreign_or_conflicting_records_are_explicit(self):
        identity = {"pid": 123}
        rows = timeline(70044, identity)
        foreign = dict(rows[-2], seq=200, action=rows[-2]["action"] | {"id": "foreign", "identity": {"pid": 900}})
        duplicate = dict(rows[-2], seq=201)
        orphan = dict(rows[-1], seq=202, action=rows[-1]["action"] | {"id": "orphan"})
        _, actions, _, errors = trial_lifecycle(rows[:-1] + [foreign, duplicate, orphan], identity)
        self.assertNotIn("foreign", actions)
        self.assertNotIn("orphan", actions)
        self.assertNotIn("contained", actions["action-2"])
        self.assertEqual(len(errors), 3)

    def test_two_live_stops_do_not_wait_for_completion_and_preserve_the_first_snapshot(self):
        identity = {"pid": 123}
        records = timeline(70052, identity)
        first_release = records[4]
        second_release = dict(first_release, seq=144, action_id="action-2")
        run = Mock(side_effect=[first_release, first_release, second_release, second_release])
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            watcher, worker = Mock(returncode=130), Mock()
            watcher.poll.return_value = worker.poll.return_value = None
            result = {"mode": "enforce"}
            with (patch("research_containment.complete_rows", side_effect=[[], [], [{"study_complete": True}]]),
                  patch("research_containment.quiesce_watcher") as quiesce,
                  patch("research_containment.read_ledger",
                        side_effect=[records[:4], records, records + [second_release]]),
                  patch("research_containment.stop_metrics", side_effect=[
                      {"files_modified": 10, "bytes_modified": 1234}, {"files_modified": 32, "bytes_modified": 7000}])):
                supervise(folder, result, folder, folder / "fixture", worker, watcher,
                          folder / "worker.jsonl", identity, run, Mock())
            self.assertEqual([c.args for c in run.call_args_list],
                             [("recover", "action-1")] * 2 + [("recover", "action-2")] * 2)
            quiesce.assert_called_once()
            self.assertEqual(result["bytes_modified"], 1234)
            self.assertEqual(result["recovery"], first_release)
            self.assertEqual(result["actions"]["action-2"]["recovered"], second_release)

    def test_recovery_uses_the_action_id_and_rejects_conflicting_retries(self):
        release = {"kind": "recovered", "action_id": "action-2", "outcome": "released"}
        run = Mock(return_value=release)
        self.assertEqual(recover_action(run, "action-2"), release)
        self.assertEqual([call.args for call in run.call_args_list], [("recover", "action-2")] * 2)
        with self.assertRaisesRegex(TrialFailure, "idempotent"):
            recover_action(Mock(return_value=release), "action-1")
        with self.assertRaisesRegex(TrialFailure, "idempotent"):
            recover_action(Mock(side_effect=[release, dict(release, seq=999)]), "action-2")

    def test_first_stop_snapshot_survives_recovery_timeout(self):
        identity = {"pid": 123}
        records = timeline(70044, identity)[:4]
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            result = {}
            with (patch("research_containment.stop_metrics", return_value={"files_modified": 10,
                                                                          "bytes_modified": 1234}),
                  self.assertRaises(TrialFailure) as raised):
                service_actions(folder, result, folder / "fixture", Mock(), records, identity,
                                Mock(side_effect=subprocess.TimeoutExpired("recover", 8)), Mock())
            self.assertEqual(raised.exception.stage, "response")
            snapshot = json.loads((folder / "first-stop.json").read_text())
            self.assertEqual(snapshot["bytes_modified"], 1234)
            self.assertEqual(snapshot["response"]["action"]["id"], "action-1")

    def test_attribution_skip_and_missing_stop_are_separate_failure_stages(self):
        identity = {"pid": 123}
        records = timeline(70044, identity)
        with self.assertRaises(TrialFailure) as attribution:
            service_actions(None, {}, None, None, records[:2] + [
                {"seq": 25, "kind": "response_skipped", "incident_id": "incident-1",
                 "stage": "attribution", "reason": "insufficient verified mutations"}], identity, Mock(), Mock())
        self.assertEqual((attribution.exception.stage, attribution.exception.status),
                         ("attribution", "inconclusive"))
        with self.assertRaises(TrialFailure) as response:
            service_actions(None, {}, None, None, records[:3], identity, Mock(), Mock())
        self.assertEqual(response.exception.stage, "response")

    def test_watcher_crash_and_recovery_timeout_reap_only_the_owned_worker(self):
        # Children are disposable and started here. No audit or root access is used.
        worker = subprocess.Popen(["/bin/sleep", "30"])
        unrelated = subprocess.Popen(["/bin/sleep", "30"])
        watcher = subprocess.Popen(["/bin/false"])
        try:
            self.assertEqual(watcher.wait(timeout=5), 1)
            identity = identity_key(process_identity(worker.pid))
            worker.send_signal(signal.SIGSTOP)
            deadline = time.monotonic() + 2
            while process_identity(worker.pid)["state"] != "T":
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.01)
            rows = timeline(70052, identity)[:-1]
            result = {}
            with (patch("research_containment.read_ledger", return_value=rows),
                  self.assertRaisesRegex(TrialFailure, "pending recovery")):
                cleanup_trial(Path("."), Mock(side_effect=subprocess.TimeoutExpired("recover", 8)),
                              watcher, worker, None, identity, result)
            self.assertTrue(result["worker_exited"])
            self.assertIsNotNone(worker.poll())
            self.assertIsNone(unrelated.poll())
            self.assertNotEqual(process_identity(unrelated.pid)["state"], "T")
        finally:
            stop_child(worker, resume=True)
            stop_child(unrelated)

    def test_cleanup_recovers_crash_between_intent_and_stop_confirmation(self):
        identity = {"pid": 123}
        rows = timeline(70044, identity)[:-1]
        release = {"seq": 138, "kind": "recovered", "action_id": "action-2", "outcome": "released"}
        watcher = Mock()
        watcher.poll.return_value = 130
        result = {}
        run = Mock(return_value=release)
        with patch("research_containment.read_ledger", side_effect=[rows, rows + [release]]):
            cleanup_trial(Path("."), run, watcher, None, None, identity, result)
        self.assertEqual(result["actions"]["action-2"]["recovered"], release)
        self.assertNotIn("contained", result["actions"]["action-2"])

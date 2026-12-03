from contextlib import nullcontext
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from detection import make_detector
from forensic import replay_alerts
from phase2 import Response, settings
from research import V2_PROTOCOL, accuracy_design
from sentinel import config


def mark(digest, entropy, blocks=None):
    data = {"sha256": digest, "entropy": entropy, "bytes": 8192}
    if blocks:
        data["sample_blocks"] = blocks
    return data


def event(seq, path, flags, operations, before=None, after=None, seconds=None, attribution=None):
    return {"seq": seq, "kind": "file", "source": "inotify", "path": path, "event_flags": flags,
            "operations": operations, "baseline": before, "current": after,
            "entropy_delta": after["entropy"] - before["entropy"] if before and after else None,
            "detector_ns": int((seq / 100 if seconds is None else seconds) * 1e9),
            "attribution": attribution or {"status": "missing"}}


class DetectorV2Tests(unittest.TestCase):
    def alerts(self, rows, version):
        return list(replay_alerts(rows, {"detector_version": version}))

    def test_calibration_and_evaluation_hold_out_both_families_and_seeds(self):
        protocol = json.loads(V2_PROTOCOL.read_text())
        development = list(accuracy_design(protocol, "calibration"))
        held_out = list(accuracy_design(protocol, "evaluation"))
        self.assertTrue(all(row["detector_comparison"] for _, row in development + held_out))
        self.assertFalse({seed for seed, _ in development} & {seed for seed, _ in held_out})
        self.assertFalse({row["id"] for _, row in development} & {row["id"] for _, row in held_out})
        self.assertEqual(len([row for _, row in held_out if row["label"] == "malicious"]), 72)
        self.assertEqual(len([row for _, row in held_out if row["label"] == "benign"]), 72)

    def atomic(self, new_entropy):
        rows = []
        for index in range(6):
            seq = index * 3 + 1
            scratch = f"private/staged-{index}"
            rows.extend([event(seq, scratch, ["CLOSE_WRITE"], ["write"]),
                         event(seq + 1, scratch, ["MOVED_FROM"], ["rename"]),
                         event(seq + 2, f"private/chapter-{index}", ["MOVED_TO"], ["rename"],
                               mark("old", 4.2), mark("new", new_entropy))])
        return rows

    def test_atomic_save_with_no_content_signal_is_not_a_v2_burst(self):
        rows = self.atomic(3.7)
        self.assertTrue(self.alerts(rows, "v1"))
        self.assertFalse(self.alerts(rows, "v2"))

    def test_atomic_replacement_with_entropy_rise_remains_detectable(self):
        rows = self.atomic(7.9)
        alert, = self.alerts(rows, "v2")
        self.assertEqual(alert["signals"]["probable_atomic_replacement_paths"], 3)
        self.assertEqual(alert["evidence"], list(range(1, 10)))

    def test_binary_changes_require_multiple_blocks_and_multiple_existing_paths(self):
        before = mark("old", 7.99, ["a", "b", "c", "d"])
        replaced = mark("new", 7.99, ["x", "y", "z", "d"])
        patched = mark("patched", 7.98, ["x", "b", "c", "d"])
        changes = lambda after: [event(index, f"cache-{index}", ["CLOSE_WRITE"], ["write"], before, after)
                                for index in range(1, 7)]
        self.assertFalse(self.alerts(changes(replaced), "v1"))
        self.assertTrue(self.alerts(changes(replaced), "v2"))
        self.assertFalse(self.alerts(changes(patched), "v2"))
        self.assertFalse(self.alerts(changes(replaced)[:4], "v2"))
        self.assertFalse(self.alerts(changes(mark("legacy-new", 7.99)), "v2"))

    def test_sparse_writes_accumulate_with_distinct_targets_and_expire(self):
        def trial(paths, spacing):
            return [event(i + 1, path, ["CLOSE_WRITE"], ["write"],
                          mark("old", 4.2), mark("new", 7.9), seconds=spacing * i)
                    for i, path in enumerate(paths)]

        spaced = trial(["a", "b", "c"], 4)
        self.assertFalse(self.alerts(spaced, "v1"))
        self.assertTrue(self.alerts(spaced, "v2"))
        self.assertFalse(self.alerts(trial(["a", "a", "b"], 4), "v2"))
        self.assertFalse(self.alerts(trial(["a", "b", "c"], 11), "v2"))
        reset = {"seq": 3, "kind": "coverage", "reason": "periodic"}
        self.assertFalse(self.alerts(spaced[:2] + [reset, spaced[2]], "v2"))

    def test_verified_mutation_groups_do_not_combine_two_actors(self):
        rows = []
        before = mark("old", 4)
        for index in range(6):
            path = f"file-{index}"
            rows.append(event(index * 2 + 1, path, ["CLOSE_WRITE"], ["write"], before, before))
            rows.append(event(index * 2 + 2, path, ["MOVED_FROM"], ["rename"], before,
                              attribution={"status": "verified", "identity": {"pid": index % 2,
                                                                              "start_ticks": 1}}))
        self.assertFalse(self.alerts(rows, "v2"))
        for row in rows:
            if row["attribution"]["status"] == "verified":
                row["attribution"]["identity"]["pid"] = 42
        alert, = self.alerts(rows, "v2")
        self.assertEqual(alert["signals"]["verified_sensor_actor"]["pid"], 42)

    def test_v2_observe_only_and_old_v2_incident_cannot_authorize_response(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            watched = root / "watched"
            watched.mkdir()
            cfg = root / "config.json"
            cfg.write_text(json.dumps({"root": str(watched), "state": str(root / "state"),
                                       "detector_version": "v2", "policy": {"mode": "enforce"}}))
            with self.assertRaisesRegex(ValueError, "requires observe mode"):
                config(cfg)
            audit = Mock()
            incident = {"kind": "incident", "id": "sample", "time_ns": time.time_ns(), "detector_version": "v2"}
            response = Response({"state": root, "policy": settings({"mode": "guard"})},
                                lambda: nullcontext(([incident], Mock())), Path("/test/sentinel.py"), audit)
            with self.assertRaisesRegex(ValueError, "observe-only"):
                response.contain(incident_id="sample")
            audit.assert_not_called()
        self.assertIsNotNone(make_detector("v1"))

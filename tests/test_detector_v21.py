from contextlib import nullcontext
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from benchmark import wave_bytes
from detection_v21 import format_hint
from forensic import replay_alerts
from phase2 import Response, settings
from research import V21_PROTOCOL, accuracy_design
from sentinel import config, fingerprint
from test_detector_v2 import event, mark


def sample(inode, changed=False, header=None, entropy=4.2):
    return mark("new" if changed else "old", entropy, list("wxyz" if changed else "abcd")) | {
        "file_identity": [5, inode], "format_hint": header}


def rename_trace(reversed_endpoints=False, missing=None, wrong_inode=False, same_content=False):
    rows = []
    for index in range(3):
        seq = index * 5 + 1
        old, new = f"sub/original-{index}", f"sub/destination-{index}"
        inode = index + 1
        before = sample(inode)
        origin = event(seq, old, ["MOVED_FROM"], ["rename"], before)
        target = event(seq + 3, new, ["MOVED_TO"], ["rename"], after=sample(inode + 10 if wrong_inode else inode))
        if reversed_endpoints:
            target, origin = (target | {"seq": seq, "detector_ns": seq * 10_000_000},
                              origin | {"seq": seq + 3, "detector_ns": (seq + 3) * 10_000_000})
        rows.extend(row for row in (origin, target) if missing not in row["event_flags"])
        if not reversed_endpoints and not missing:
            rows.extend([origin | {"seq": seq + 1}, event(seq + 2, "other/meta", ["ATTRIB"], ["attribute"])])
        rows.append(event(seq + 4, new, ["CLOSE_WRITE"], ["write"],
                          after=before if same_content else sample(inode, changed=True, entropy=7.96)))
    return sorted(rows, key=lambda row: row["seq"])


class DetectorV21Tests(unittest.TestCase):
    def alerts(self, rows, version="v2.1"):
        return list(replay_alerts(rows, {"detector_version": version}))

    def test_ordered_rename_before_write_resolves_origin_across_interleaving(self):
        rows = rename_trace()
        self.assertFalse(self.alerts(rows, "v2"))
        alert, = self.alerts(rows)
        self.assertEqual(alert["signals"]["rename_before_overwrite_paths"], 3)
        self.assertEqual(alert["evidence"], [1, 4, 5, 6, 9, 10, 11, 14, 15])

    def test_missing_reversed_or_identity_conflicting_rename_does_not_infer_origin(self):
        for kwargs in ({"reversed_endpoints": True}, {"missing": "MOVED_FROM"}, {"missing": "MOVED_TO"},
                       {"wrong_inode": True}, {"same_content": True}):
            with self.subTest(kwargs=kwargs):
                self.assertFalse(self.alerts(rename_trace(**kwargs)))
        rows = rename_trace()
        for row in rows:
            if row.get("baseline"):
                row["baseline"].pop("file_identity", None)
        self.assertFalse(self.alerts(rows))

    def test_duplicate_move_endpoints_do_not_extend_origin_window_or_add_targets(self):
        rows = rename_trace()
        for row in rows:
            if "CLOSE_WRITE" in row["event_flags"]:
                row["detector_ns"] += 5_100_000_000
        # An already paired destination appearing again cannot extend the association.
        for index in range(3):
            destination = next(row for row in rows if row["path"] == f"sub/destination-{index}"
                               and "MOVED_TO" in row["event_flags"])
            rows.append(destination | {"seq": 100 + index, "detector_ns": destination["detector_ns"] + 5_050_000_000})
        for seq, row in enumerate(sorted(rows, key=lambda item: item["detector_ns"]), 1):
            row["seq"] = seq
        self.assertFalse(self.alerts(rows))

    def binary(self, count, header="wave", after_header="wave", diverse=False):
        return [event(index, (f"d{index % 2}/target-{index}.{'dat' if index % 2 else 'wav'}"
                              if diverse else f"uniform/target-{index}.wav"), ["CLOSE_WRITE"], ["write"],
                      sample(index, header=header, entropy=7.97),
                      sample(index, changed=True, header=after_header, entropy=7.98))
                for index in range(1, count + 1)]

    def test_header_preserving_refresh_and_opaque_refresh_need_additional_context(self):
        for header in ("wave", None):
            with self.subTest(header=header):
                rows = self.binary(8, header=header, after_header=header)
                self.assertTrue(self.alerts(rows, "v2"))
                self.assertFalse(self.alerts(rows))
        self.assertTrue(self.alerts(self.binary(8, header=None, after_header=None, diverse=True)))

    def test_two_targets_require_both_recognized_header_losses_and_content_change(self):
        rows = self.binary(2, after_header=None)
        self.assertFalse(self.alerts(rows, "v2"))
        alert, = self.alerts(rows)
        self.assertEqual(alert["signals"]["format_loss_paths"], 2)
        self.assertFalse(self.alerts(rows[:1]))
        self.assertFalse(self.alerts(self.binary(2, header=None, after_header=None)))
        rows[-1]["current"].pop("format_hint")
        self.assertFalse(self.alerts(rows))

    def test_live_fingerprint_records_stat_identity_and_sample_header(self):
        import random
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "asset.data"
            source.write_bytes(wave_bytes(random.Random(10), 8192))
            before = fingerprint(root, source.name, blocks=True, context=True)
            self.assertEqual(before["format_hint"], "wave")
            self.assertEqual(format_hint(source.read_bytes()), "wave")
            moved = root / "moved.data"
            source.rename(moved)
            after = fingerprint(root, moved.name, blocks=True, context=True)
            self.assertEqual(before["file_identity"], after["file_identity"])
            self.assertNotIn("format_hint", fingerprint(root, moved.name, blocks=True))

    def test_v21_cannot_authorize_containment_even_after_mode_change(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            watched = root / "watched"
            watched.mkdir()
            cfg = root / "config.json"
            cfg.write_text(json.dumps({"root": str(watched), "state": str(root / "state"),
                                       "detector_version": "v2.1", "policy": {"mode": "enforce"}}))
            with self.assertRaisesRegex(ValueError, "requires observe mode"):
                config(cfg)
            audit = Mock()
            incident = {"kind": "incident", "id": "v21", "time_ns": time.time_ns(), "detector_version": "v2.1"}
            response = Response({"state": root, "policy": settings({"mode": "enforce"})},
                                lambda: nullcontext(([incident], Mock())), Path("/test/sentinel.py"), audit)
            with self.assertRaisesRegex(ValueError, "observe-only"):
                response.contain(incident_id="v21", automatic=True)
            audit.assert_not_called()

    def test_protocol_reproduces_a_family_and_seed_disjoint_corpus(self):
        data = json.loads(V21_PROTOCOL.read_text())
        development = list(accuracy_design(data, "calibration"))
        held_out = list(accuracy_design(data, "evaluation"))
        self.assertEqual(held_out, list(accuracy_design(data, "evaluation")))
        self.assertEqual(len(held_out), 120)
        self.assertFalse({seed for seed, _ in development} & {seed for seed, _ in held_out})
        self.assertFalse({row["id"] for _, row in development} & {row["id"] for _, row in held_out})
        self.assertTrue(all(row["detector_versions"] == ["v1", "v2", "v2.1"] for _, row in held_out))

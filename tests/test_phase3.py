import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from benchmark import csv_trials, markdown, seed_dataset, summarize, workload
from detection import VARIANTS
from forensic import describe, detector_fingerprint
from sentinel import Ledger


class Phase3(unittest.TestCase):
    def test_replay_divergence_and_legacy_context(self):
        with tempfile.TemporaryDirectory() as folder:
            ledger = Ledger(Path(folder))
            ledger.append("watch_session", replay_schema=1, detector_sha256=detector_fingerprint(),
                          ssh_policy={"ssh_window": 60, "ssh_threshold": 5})
            record = ledger.append("file", path=".sentinel-canary", current={"sha256": "changed"},
                                   baseline={"sha256": "original"}, source="inotify")
            ledger.append("incident", id="test", rule="canary_integrity", path=".sentinel-canary",
                          evidence=[record["seq"]])
            rows = list(ledger.records())
            one = describe("replay", rows, "test")
            self.assertEqual(one["status"], "matched")
            self.assertEqual(one, describe("replay", rows, "test"))

            # A valid chain can still disagree with the installed detector.
            ledger.append("incident", id="unexpected", rule="behavioral_correlation",
                          signals={}, evidence=[record["seq"]])
            divergent = describe("replay", list(ledger.records()), "unexpected")
            self.assertEqual(divergent["status"], "diverged")
            self.assertIsNone(divergent["differences"][0]["replayed"])
            legacy = [dict(row) for row in rows]
            legacy[0]["kind"] = "watch_ready"
            self.assertEqual(describe("replay", legacy, "test")["status"], "inconclusive")

    def test_incident_verification_rejects_missing_reference_and_modified_record(self):
        with tempfile.TemporaryDirectory() as folder:
            ledger = Ledger(Path(folder))
            ledger.append("file", path="fixture")
            ledger.append("incident", id="wrong-ref", rule="canary_integrity", evidence=[99])
            with self.assertRaisesRegex(ValueError, "references"):
                describe("verify", list(ledger.records()), "wrong-ref")
            original = ledger.path.read_bytes()
            ledger.path.write_bytes(original.replace(b'"fixture"', b'"altered"'))
            with self.assertRaisesRegex(ValueError, "ledger verification failed"):
                list(ledger.records())

    def test_seeded_reset_reproduces_initial_and_final_bytes(self):
        with tempfile.TemporaryDirectory() as folder:
            signatures = []
            for replicate in ("first", "repeat"):
                root = Path(folder) / replicate
                files, rng = seed_dataset(root, 8, 101)
                initial = [hashlib.sha256(file.read_bytes()).hexdigest() for file in files]
                operations = workload(root, files, rng, "entropy")
                final = [hashlib.sha256(file.read_bytes()).hexdigest() for file in files]
                signatures.append((initial, operations, final))
            self.assertEqual(signatures[0], signatures[1])
            self.assertNotEqual(signatures[0][0], signatures[0][2])

    def test_baseline_comparison_excludes_unscored_trials_and_duplicate_seeds(self):
        def row(scenario, label, baseline, full, status="ok"):
            variants = {variant: {"alerts": [1] if (full if variant == "full" else baseline) else [],
                                  "first_observed_latency_ns": 1_000_000}
                        for variant in VARIANTS}
            return {"scenario": scenario, "seed": 101, "status": status, "label": label, "variants": variants}

        run = {"id": "first", "split": "evaluation", "manifest_sha256": "manifest",
               "environment": {"os": "test"}, "started_ns": 1,
               "trials": [row("malicious", "malicious", False, True), row("benign", "benign", False, False),
                          row("lost", "malicious", False, False, "inconclusive")]}
        summary = summarize([run, run | {"id": "repeat", "started_ns": 2}], "evaluation")
        group = summary["groups"][0]
        self.assertEqual(group["trials"], {"ok": 2, "inconclusive": 1})
        self.assertEqual(group["variants"]["full"]["recall"]["denominator"], 1)
        self.assertEqual(group["variants"]["full"]["delta_vs_canary_only"]["recall"], 1)
        self.assertIsNone(group["variants"]["canary-only"]["precision"])
        self.assertIn("95% Wilson", markdown(summary))
        self.assertIn("inconclusive", csv_trials([run]))
        self.assertEqual(summarize([run], "calibration")["groups"], [])

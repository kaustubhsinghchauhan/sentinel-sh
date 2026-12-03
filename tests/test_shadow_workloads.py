import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from benchmark import trial
from independent_workloads import IndependentWorkload, validate_lab
from research import INDEPENDENT_PROTOCOL, accuracy_design
from sentinel import Ledger, config


def scenario(recipe, files=1):
    return {"id": recipe, "label": "benign", "workload": recipe, "files": files,
            "profile": {"delay": 0}, "independent": True,
            "detector_comparison": True, "detector_versions": ["v1", "v2", "v2.1"]}


class ShadowWorkloads(unittest.TestCase):
    def test_shadow_configuration_rejects_response_modes_and_ambiguous_selection(self):
        with tempfile.TemporaryDirectory() as directory:
            lab = Path(directory)
            root = lab / "watched"
            root.mkdir()
            path = lab / "config.json"
            default = {"root": str(root), "state": str(lab / "state"), "shadow_detectors": ["v1", "v2.1"]}
            path.write_text(json.dumps(default))
            self.assertEqual(config(path)["policy"]["mode"], "observe")
            options = ({"policy": {"mode": "enforce"}}, {"policy": {"mode": "guard"}},
                       {"policy": {"auth_log": str(lab / "auth")}}, {"detector_version": "v1"},
                       {"shadow_detectors": ["v1", "v1"]}, {"shadow_detectors": ["v1", "unknown"]})
            for option in options:
                with self.subTest(option=option):
                    path.write_text(json.dumps(default | option))
                    with self.assertRaises(ValueError):
                        config(path)

    def test_symlinks_and_hard_links_are_rejected_before_any_command(self):
        with tempfile.TemporaryDirectory(prefix="sentinel-benchmark-") as directory:
            with tempfile.TemporaryDirectory() as outside:
                lab = Path(directory)
                root = lab / "watched"
                output = lab / "results"
                output.mkdir()
                unrelated = Path(outside) / "unrelated"
                unrelated.write_text("outside fixture")
                workload = IndependentWorkload(root, 1, scenario("canary-write"), output)
                for link in (lambda path: path.symlink_to(unrelated), lambda path: os.link(unrelated, path)):
                    path = root / "link"
                    link(path)
                    with self.assertRaisesRegex(ValueError, "non-private fixture"):
                        workload.run()
                    path.unlink()
                    self.assertEqual(unrelated.read_text(), "outside fixture")
                    self.assertFalse((output / "commands.json").exists())
                with self.assertRaisesRegex(ValueError, "disposable"):
                    validate_lab(Path(outside))
        self.assertFalse(lab.exists())

    def test_independent_fixture_hash_is_reproducible_for_seeded_archive(self):
        hashes = []
        for _ in range(2):
            with tempfile.TemporaryDirectory(prefix="sentinel-benchmark-") as directory:
                lab = Path(directory)
                output = lab / "results"
                output.mkdir()
                workload = IndependentWorkload(lab / "watched", 101, scenario("extract", 5), output)
                hashes.append(workload.dataset_hash)
        self.assertEqual(hashes[0], hashes[1])

    def test_live_shadow_canary_replays_all_versions_without_response(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            result = trial(scenario("canary-write"), 77, output)
            if result["status"] == "skipped":
                self.skipTest(result["reason"])
            self.assertEqual(result["status"], "ok", result)
            rows = list(Ledger(output).records())
            alert, = [row for row in rows if row["kind"] == "shadow_alerts"]
            self.assertEqual(set(alert["alerts"]), {"v1", "v2", "v2.1"})
            self.assertTrue(alert["decision_agreement"])
            self.assertTrue(all(version["rule"] == "canary_integrity" for version in alert["alerts"].values()))
            self.assertTrue(all(row["kind"] not in {"incident", "contained", "containment_intent",
                                                    "response_skipped", "recovered"} for row in rows))
            self.assertTrue(result["shadow_profile"]["shared_peak_rss_kib"] > 0)
            self.assertEqual(result["audit_attribution"], {"unavailable": 1})

    def test_manifest_is_reproducible_and_uses_independent_recipes(self):
        data = json.loads(INDEPENDENT_PROTOCOL.read_text())
        design = list(accuracy_design(data, "evaluation"))
        self.assertEqual(design, list(accuracy_design(data, "evaluation")))
        self.assertEqual(len(design), 56)
        self.assertEqual(len({seed for seed, _ in design}), 56)
        self.assertTrue(all(spec["independent"] for _, spec in design))

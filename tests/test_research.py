import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from detection import VARIANTS
from research import PROTOCOL, accuracy_design, accuracy_summary, paired_summary
from research_containment import containment_rows


class Research(unittest.TestCase):
    def test_design_uses_disjoint_seeds_and_distinct_parameter_draws(self):
        protocol = json.loads(PROTOCOL.read_text())
        calibration = list(accuracy_design(protocol, "calibration"))
        evaluation = list(accuracy_design(protocol, "evaluation"))
        self.assertEqual(evaluation, list(accuracy_design(protocol, "evaluation")))
        self.assertFalse({seed for seed, _ in calibration} & {seed for seed, _ in evaluation})
        for label in ("malicious", "benign"):
            subset = [(seed, spec) for seed, spec in evaluation if spec["label"] == label]
            self.assertEqual(len(subset), 120)
            self.assertEqual(len({spec["id"] for _, spec in subset}), 12)
            self.assertEqual(len({json.dumps(spec, sort_keys=True) for _, spec in subset}), 120)

    def test_accuracy_excludes_failures_and_resamples_whole_families(self):
        def trial(family, label, detected, status="ok"):
            variant = {"alerts": [{}] if detected else [], "first_observed_latency_ns": 1_000_000}
            return {"scenario": family, "label": label, "status": status,
                    "variants": dict.fromkeys(VARIANTS, variant)}

        trials = [trial("easy", "malicious", True)] * 3 + [trial("hard", "malicious", False)] * 3
        trials += [trial("noisy", "benign", True), trial("quiet", "benign", False)]
        trials += [trial("quiet", "benign", False, "failed")]
        summary = accuracy_summary(trials)
        full = summary["variants"]["full"]
        self.assertEqual(full["f1"], 0.6)
        self.assertEqual(full["recall"]["denominator"], 6)
        self.assertEqual(full["cluster_ci95"]["recall"], [0, 1])
        self.assertEqual(summary["trial_statuses"]["failed"], 1)
        self.assertEqual(summary["families"]["quiet"]["variants"]["full"]["tn"], 1)

    def test_paired_effect_excludes_invalid_pairs_and_preserves_direction(self):
        pairs = [
            {"status": "ok", "enabled": {"bytes": 10}, "baseline": {"bytes": 30}},
            {"status": "ok", "enabled": {"bytes": 5}, "baseline": {"bytes": 15}},
            {"status": "inconclusive", "enabled": {"bytes": 0}, "baseline": {"bytes": 99}},
        ]
        result = paired_summary(pairs, [("avoided", "bytes", -1)])
        self.assertEqual(result["paired_differences"]["avoided"]["p50"], 15)
        self.assertEqual(result["paired_differences"]["avoided"]["median_ci95"], [10, 20])

    def test_unauthorized_containment_records_all_pairs_without_execution(self):
        protocol = json.loads(PROTOCOL.read_text())
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            pairs = list(containment_rows(protocol, folder, False))
            self.assertEqual(len(pairs), 30)
            self.assertTrue(all(row["status"] == "skipped" for row in pairs))
            self.assertEqual(list(folder.iterdir()), [])
            selected = list(containment_rows(protocol, folder, False, {70044, 70052}))
            self.assertEqual([row["seed"] for row in selected], [70044, 70052])
            self.assertTrue(all(row["order"] == ("enabled", "baseline") for row in selected))

"""Preregistered accuracy, paired response, and paired observer-overhead studies."""
from collections import Counter, defaultdict
import csv
import json
import math
import os
from pathlib import Path
import random
import statistics
import subprocess
import time
import uuid

from benchmark import REPO, VARIANTS, environment, save_run, trial, wilson
from forensic import detector_fingerprint, digest

PROTOCOL = REPO / "benchmarks" / "research-v1.json"
V2_PROTOCOL = REPO / "benchmarks" / "detector-v2.json"
V21_PROTOCOL = REPO / "benchmarks" / "detector-v21.json"
INDEPENDENT_PROTOCOL = REPO / "benchmarks" / "independent-workloads.json"
PROTOCOLS = {"research-v1": PROTOCOL, "detector-v2": V2_PROTOCOL, "detector-v21": V21_PROTOCOL,
             "independent-v1": INDEPENDENT_PROTOCOL}
BOOTSTRAP_DRAWS = 2000
BOOTSTRAP_SEED = 202601


def add_arguments(commands):
    parser = commands.add_parser("research")
    parser.add_argument("experiment", choices=("accuracy", "overhead", "containment"))
    parser.add_argument("--split", choices=("calibration", "evaluation"), default="evaluation")
    parser.add_argument("--protocol", choices=PROTOCOLS, default="research-v1")
    parser.add_argument("--authorize-containment", action="store_true")
    parser.add_argument("--containment-seed", type=int, action="append",
                        help="run only this containment pair seed (repeatable)")


def accuracy_design(protocol, split):
    config = protocol["accuracy"]
    families = config["families"]
    comparison = isinstance(families, dict)
    versions = config.get("detector_versions", ["v1", "v2"])
    for index, family in enumerate(families[split] if comparison else families):
        if protocol.get("workload_source") == "independent":
            name, label, recipe, minimum, maximum, delay_ms = family
            for draw in range(config["draws"][split]):
                seed = config["seed_bases"][split] + index * 1000 + draw
                yield seed, {"id": name, "label": label, "workload": recipe,
                             "files": random.Random(seed).randint(minimum, maximum),
                             "profile": {"delay": delay_ms / 1000}, "independent": True,
                             "detector_comparison": True, "detector_versions": versions}
            continue
        (name, label, work, suffix, min_files, max_files,
         min_size, max_size, min_delay, max_delay, fixture) = family
        for draw in range(config["draws"][split]):
            seed = config["seed_bases"][split] + 1000 * index + draw
            rng = random.Random(seed)
            profile = {"suffix": suffix, "size": rng.randint(min_size, max_size),
                       "delay": rng.randint(min_delay, max_delay) / 1000,
                       "shuffle": True, "binary": fixture in {"binary", "mixed-binary"},
                       "touch_canary": fixture == "canary"}
            if fixture in {"wave", "mixed-binary"}:
                profile.update(wave=fixture == "wave", mixed_layout=fixture == "mixed-binary")
            spec = {"id": name, "label": label, "workload": work,
                    "files": rng.randint(min_files, max_files), "profile": profile}
            if comparison:
                spec["detector_comparison"] = True
                spec["detector_versions"] = versions
                profile.update(nested=True, staging=".stage")
            yield seed, spec


def counts(rows, variant):
    table = Counter((row["label"], bool(row["variants"][variant]["alerts"])) for row in rows)
    return table["malicious", True], table["benign", True], table["malicious", False], table["benign", False]


def proportions(table):
    tp, fp, fn, tn = table

    def fraction(numerator, denominator):
        return numerator / denominator if denominator else None

    return {"precision": fraction(tp, tp + fp), "recall": fraction(tp, tp + fn),
            "fpr": fraction(fp, fp + tn), "f1": fraction(2 * tp, 2 * tp + fp + fn)}


def percentile(values, q):
    ordered = sorted(values)
    position = (len(ordered) - 1) * q
    lo, hi = math.floor(position), math.ceil(position)
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (position - lo)


def interval(values):
    return [percentile(values, 0.025), percentile(values, 0.975)] if values else None


def distribution(values):
    if not values:
        return None
    rng = random.Random(BOOTSTRAP_SEED)
    simulations = [statistics.median(rng.choices(values, k=len(values))) for _ in range(BOOTSTRAP_DRAWS)]
    return {"n": len(values), "p50": statistics.median(values), "p90": percentile(values, 0.90),
            "p95": percentile(values, 0.95), "median_ci95": interval(simulations)}


def metrics(rows, variant):
    tp, fp, fn, tn = counts(rows, variant)
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "f1": proportions((tp, fp, fn, tn))["f1"],
            "precision": wilson(tp, tp + fp), "recall": wilson(tp, tp + fn), "fpr": wilson(fp, fp + tn)}


def accuracy_summary(trials, variants=VARIANTS, baseline_variant="canary-only"):
    families = defaultdict(list)
    for row in trials:
        families[row["scenario"]].append(row)
    scored = {key: [row for row in rows if row["status"] == "ok"] for key, rows in families.items()}
    all_ok = [row for rows in scored.values() for row in rows]
    strata = [[key for key, rows in scored.items() if rows and rows[0]["label"] == label]
              for label in ("malicious", "benign")]

    def latencies(rows, variant):
        return [row["variants"][variant]["first_observed_latency_ns"] / 1e6 for row in rows
                if row["label"] == "malicious" and row["variants"][variant]["alerts"]]

    result = {variant: metrics(all_ok, variant) for variant in variants}
    for variant, stats in result.items():
        live = latencies(all_ok, variant)
        stats["latency_ms"] = {"n": len(live), "p50": percentile(live, .5), "p90": percentile(live, .9),
                               "p95": percentile(live, .95)} if live else None
        stats["cluster_ci95"] = None
    if min(map(len, strata)) >= 2:
        rng = random.Random(BOOTSTRAP_SEED)
        simulations = {variant: defaultdict(list) for variant in variants}
        for _ in range(BOOTSTRAP_DRAWS):
            keys = [key for stratum in strata for key in rng.choices(stratum, k=len(stratum))]
            sample = [row for key in keys for row in scored[key]]
            baseline = proportions(counts(sample, baseline_variant))
            for variant, sim in simulations.items():
                rates = proportions(counts(sample, variant))
                for metric, value in rates.items():
                    if value is not None:
                        sim[metric].append(value)
                        if baseline[metric] is not None:
                            sim["delta_" + metric].append(value - baseline[metric])
                if values := latencies(sample, variant):
                    sim["median_latency_ms"].append(statistics.median(values))
        fixed_baseline = proportions(counts(all_ok, baseline_variant))
        for variant, sim in simulations.items():
            result[variant]["cluster_ci95"] = {key: interval(values) for key, values in sim.items()}
            result[variant]["delta_vs_" + baseline_variant.replace("-", "_")] = {
                key: value - fixed_baseline[key] if value is not None and fixed_baseline[key] is not None else None
                for key, value in proportions(counts(all_ok, variant)).items()}
    return {"trial_statuses": dict(Counter(row["status"] for row in trials)),
            "scored_families_per_label": dict(zip(("malicious", "benign"), map(len, strata))),
            "variants": result, "families": {
                key: {"label": rows[0]["label"], "statuses": dict(Counter(row["status"] for row in rows)),
                      "variants": {variant: metrics(scored[key], variant) for variant in variants}}
                for key, rows in families.items()}}


def paired_summary(pairs, differences, outcomes=()):
    accepted = [row for row in pairs if row["status"] == "ok"]
    return {"pair_statuses": dict(Counter(row["status"] for row in pairs)),
            "paired_differences": {name: distribution([
                (row["enabled"][field] - row["baseline"][field]) * scale
                for row in accepted if field in row["enabled"] and field in row["baseline"]])
                for name, field, scale in differences},
            "enabled_outcomes": {field: distribution([row["enabled"][field] for row in accepted
                                                      if field in row["enabled"]]) for field in outcomes}}


def capture_trial(spec, seed, folder, observe=True):
    folder.mkdir(mode=0o700)
    try:
        return trial(spec, seed, folder, observe=observe)
    except (OSError, ValueError, KeyError, TypeError, StopIteration, subprocess.SubprocessError) as error:
        return {"status": "failed", "reason": str(error), "seed": seed,
                "scenario": spec["id"], "label": spec["label"]}


def accuracy_rows(protocol, split, folder):
    for seed, spec in accuracy_design(protocol, split):
        outcome = capture_trial(spec, seed, folder / f"{spec['id']}-{seed}")
        yield outcome | {"parameters": spec, "trial_id": f"{spec['id']}-{seed}"}


def overhead_rows(protocol, folder):
    for load_index, (name, work, files, delay_ms, idle) in enumerate(protocol["overhead"]["loads"]):
        for index, seed in enumerate(protocol["overhead"]["seeds"]):
            pair_id = f"{name}-{seed}"
            spec = {"id": name, "label": "benign", "workload": work, "files": files,
                    "overhead": True, "failure": name == "watcher-exit",
                    "profile": {"size": 4096, "delay": delay_ms / 1000, "idle_seconds": idle}}
            order = ("baseline", "enabled") if (index + load_index) % 2 == 0 else ("enabled", "baseline")
            arms = {arm: capture_trial(spec, seed, folder / f"{pair_id}-{arm}", observe=arm == "enabled")
                    for arm in order}
            status = pair_status(arms)
            if name == "watcher-exit" and status == "inconclusive":
                status = "fault_observed"
            yield dict(arms, pair_id=pair_id, load=name, seed=seed, order=order, status=status, parameters=spec)


def pair_status(arms):
    states = {row["status"] for row in arms.values()}
    for status in ("failed", "skipped", "inconclusive"):
        if status in states:
            return status
    baseline, enabled = arms["baseline"], arms["enabled"]
    if baseline["dataset_sha256"] != enabled["dataset_sha256"]:
        return "inconclusive"
    return "ok"


def summarize_study(experiment, rows, comparison=False, versions=("v1", "v2")):
    if experiment == "accuracy":
        if comparison:
            baseline, candidate = versions[-2:]
            result = accuracy_summary(rows, versions, baseline)
            for label in ("malicious", "benign"):
                pairs = Counter(tuple(bool(row["variants"][version]["alerts"]) for version in (baseline, candidate))
                                for row in rows if row["status"] == "ok" and row["label"] == label)
                result.setdefault("paired_alerts", {})[label] = {
                    "neither": pairs[False, False], f"{baseline}_only": pairs[True, False],
                    f"{candidate}_only": pairs[False, True], "both": pairs[True, True]}
            return result
        return accuracy_summary(rows)
    if experiment == "containment":
        return paired_summary(rows, (("files_avoided", "files_modified", -1), ("bytes_avoided", "bytes_modified", -1)),
                              ("first_event_to_incident_ms", "incident_to_stop_ms", "first_event_to_stop_ms",
                               "recovery_ms", "files_modified", "bytes_modified"))
    groups = defaultdict(list)
    for row in rows:
        groups[row["load"]].append(row)
    return {name: paired_summary(pairs, (("workload_elapsed_delta_ms", "workload_duration_ns", 1e-6),
                                         ("workload_cpu_delta_ms", "workload_cpu_ns", 1e-6)),
                                 ("watcher_cpu_seconds", "watcher_peak_rss_kib", "observed_operations_per_second",
                                  "reconciliation_count", "event_drop_estimate")) for name, pairs in groups.items()}


def write_csv(folder, experiment, rows):
    flattened = []
    for row in rows:
        if experiment == "accuracy":
            common = {key: value for key, value in row.items() if key not in {"variants", "parameters"}}
            for variant, result in row.get("variants", {"": {}}).items():
                flattened.append(common | {"variant": variant, "alert_count": len(result["alerts"]) if result else None,
                                           "first_observed_latency_ns": result.get("first_observed_latency_ns")})
        else:
            for arm in ("baseline", "enabled"):
                flattened.append({"pair_id": row["pair_id"], "pair_status": row["status"], "arm": arm,
                                  "load": row.get("load"), "seed": row["seed"], **row[arm]})
    fields = sorted({key for row in flattened for key in row})
    with (folder / "trials.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows({key: json.dumps(value, sort_keys=True) if isinstance(value, (dict, list)) else value
                          for key, value in row.items()} for row in flattened)


def write_report(folder, run, summary):
    lines = [f"# Sentinel-Sh {run.get('protocol_name', 'research-v1')} · {run['experiment']}", "",
             "Synthetic trials in one Linux VM.", "",
             f"Split {run['split']}. Protocol hash {run['protocol_sha256']}.", "",
             f"Detector fingerprint {run['environment']['detector_sha256']}.", ""]
    if run["experiment"] == "accuracy":
        lines.extend([f"Trial statuses {summary['trial_statuses']}.", "",
                      "| Variant | TP | TN | FP | FN | Precision | Recall | FPR | F1 |",
                      "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"])
        for variant, row in summary["variants"].items():
            rates = [row[key]["value"] if row[key] is not None else None for key in ("precision", "recall", "fpr")]
            display = ["—" if value is None else f"{value:.3f}" for value in rates + [row["f1"]]]
            lines.append(f"| {variant} | {row['tp']} | {row['tn']} | {row['fp']} | {row['fn']} | "
                         + " | ".join(display) + " |")
        lines.extend(["", "See summary.json for family counts, conditional Wilson intervals,",
                      "family-cluster bootstrap intervals, and latency percentiles."])
    else:
        lines.extend(["The JSON summary reports paired effects, status counts, and bootstrap intervals.", "",
                      "```json", json.dumps(summary, indent=2, sort_keys=True), "```"])
    methodology = {"detector-v2": "DETECTOR_V2.md", "detector-v21": "DETECTOR_V21.md"}.get(
        run.get("protocol_name"), "RESEARCH.md")
    if run.get("protocol_name") == "independent-v1":
        methodology = "INDEPENDENT_WORKLOADS.md"
    lines.extend(["", f"See docs/{methodology} for hypotheses, metric definitions, and limitations."])
    (folder / "report.md").write_text("\n".join(lines) + "\n")


def execute(args):
    comparison = args.protocol != "research-v1"
    if comparison and args.experiment != "accuracy":
        raise ValueError("detector comparison protocols are for the accuracy study")
    protocol = json.loads(PROTOCOLS[args.protocol].read_text())
    versions = tuple(protocol["accuracy"].get("detector_versions", ["v1", "v2"]))
    independent = protocol.get("workload_source") == "independent"
    if independent and args.split != "evaluation":
        raise ValueError("the independent workload protocol contains evaluation only")
    if protocol["schema"] != 1:
        raise ValueError("unsupported research manifest schema")
    if args.experiment != "accuracy" and args.split != "evaluation":
        raise ValueError("calibration is available for accuracy only")
    if args.authorize_containment and args.experiment != "containment":
        raise ValueError("explicit authorization is available for the containment study only")
    seeds = set(args.containment_seed or ())
    spec = protocol.get("containment", {})
    if seeds and (args.experiment != "containment"
                  or not seeds.issubset(range(spec["seed_base"], spec["seed_base"] + spec["pairs"]))):
        raise ValueError("containment seeds must be registered in the containment protocol")
    run_id = uuid.uuid4().hex
    folder = args.output.resolve() / ("research-" + args.experiment) / run_id
    folder.mkdir(mode=0o700, parents=True)
    env = environment()
    env["study_runner_sha256"] = digest(Path(__file__).read_text())
    if comparison:
        from benchmark import NORMALIZED_CONFIG
        detector = {"shadow_detectors": versions} if independent else {"detector_version": versions[-1]}
        env["configuration_sha256"] = digest(NORMALIZED_CONFIG | detector)
    if independent:
        from independent_workloads import tool_versions
        env["independent_tools"] = tool_versions()
        env["workload_runner_sha256"] = digest(Path(__file__).with_name("independent_workloads.py").read_text())
    run = {"schema": 1, "id": run_id, "experiment": args.experiment, "split": args.split,
           "started_ns": time.time_ns(), "environment": env, "protocol": protocol,
           "protocol_sha256": digest(protocol), "protocol_name": args.protocol, "complete": False, "trials": []}
    save_run(folder, run)
    if args.experiment == "accuracy":
        rows = accuracy_rows(protocol, args.split, folder)
    elif args.experiment == "overhead":
        rows = overhead_rows(protocol, folder)
    else:
        from research_containment import LIFECYCLE_SCHEMA, containment_rows
        run["containment_lifecycle_schema"] = LIFECYCLE_SCHEMA
        run["containment_seeds"] = sorted(seeds) if seeds else None
        run["environment"]["containment_runner_sha256"] = digest(
            Path(__file__).with_name("research_containment.py").read_text())
        save_run(folder, run)
        rows = containment_rows(protocol, folder, args.authorize_containment and os.geteuid() == 0, seeds)
    for row in rows:
        run["trials"].append(row)
        save_run(folder, run)
    if detector_fingerprint() != env["detector_sha256"]:
        raise ValueError("detector changed during research run; results were retained without a summary")
    summary = summarize_study(args.experiment, run["trials"], comparison, versions)
    run["complete"] = True
    save_run(folder, run)
    (folder / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    write_csv(folder, args.experiment, run["trials"])
    write_report(folder, run, summary)
    print(json.dumps({"directory": str(folder), "outcomes": dict(Counter(row["status"] for row in run["trials"]))}))

"""Reproducible, observe-only filesystem benchmark and ablation reports."""
import argparse
from collections import Counter, defaultdict
import csv
import gzip
import hashlib
import io
import json
import math
import os
from pathlib import Path
import platform
import random
import re
import shutil
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
import uuid
import wave

from detection import CANARY, VARIANTS
from forensic import detector_fingerprint, digest, replay_alerts
from phase2 import settings

REPO = Path(__file__).resolve().parents[1]
MANIFEST = REPO / "benchmarks" / "scenarios.json"
DEFAULT_OUTPUT = REPO / ".sentinel-lab" / "benchmarks"
BARRIER = ".benchmark-barrier"
POLICY = {"mode": "observe"}
NORMALIZED_CONFIG = {"root": "$TRIAL/watched", "state": "$TRIAL/state",
                     "audit_log": "$TRIAL/no-audit.log", "policy": settings(POLICY)}


def manifest():
    data = json.loads(MANIFEST.read_text())
    if data["schema"] != 1:
        raise ValueError("unsupported scenario manifest version")
    ids = [row["id"] for row in data["scenarios"]]
    if (len(set(ids)) != len(ids) or any(not re.fullmatch(r"[a-z][a-z0-9-]*", name) for name in ids)
            or any(row["label"] not in {"malicious", "benign"} or not 1 <= row["files"] <= 100
                   for row in data["scenarios"])):
        raise ValueError("invalid benchmark scenarios")
    seeds = data["seeds"]["calibration"] + data["seeds"]["evaluation"]
    if len(set(seeds)) != len(seeds) or any(type(seed) is not int for seed in seeds):
        raise ValueError("benchmark seeds must be unique integers across splits")
    return data


def environment():
    def command(*args):
        try:
            result = subprocess.run(args, cwd=REPO, capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            return None
        return result.stdout.strip() if result.returncode == 0 else None

    packages = ("inotify-tools", "auditd", "nftables", "iproute2", "openssh-server")
    return {"os": platform.freedesktop_os_release().get("PRETTY_NAME", "unknown"),
            "kernel": platform.release(), "architecture": platform.machine(),
            "cpu": next((line.partition(":")[2].strip()
                         for line in Path("/proc/cpuinfo").read_text().splitlines()
                         if line.startswith(("model name", "Hardware"))), platform.processor() or None),
            "logical_cpus": os.cpu_count(), "python": platform.python_version(),
            "packages": {package: command("dpkg-query", "-W", "-f", "${Version}", package)
                         for package in packages},
            "git_commit": command("git", "rev-parse", "HEAD"),
            "git_dirty": dirty != "" if (dirty := command("git", "status", "--porcelain")) is not None else None,
            "detector_sha256": detector_fingerprint(),
            "runner_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "configuration_sha256": digest(NORMALIZED_CONFIG)}


def wave_bytes(rng, size):
    output = io.BytesIO()
    with wave.open(output, "wb") as stream:
        stream.setparams((1, 1, 8000, 0, "NONE", "not compressed"))
        stream.writeframes(rng.randbytes(size - 44))
    return output.getvalue()


def seed_dataset(root, count, seed, profile=None):
    root.mkdir(mode=0o700)
    for name in ("backup", "copies"):
        (root / name).mkdir()
    rng = random.Random(seed)
    profile = profile or {}
    suffix = profile.get("suffix", "txt")
    directory = root / "workspace" if profile.get("nested") else root
    if directory != root:
        directory.mkdir()
    alternate = root / "assets"
    if profile.get("mixed_layout"):
        alternate.mkdir()
    files = [
        (alternate / f"document-{index:02}.cache" if profile.get("mixed_layout") and index % 2
         else directory / f"document-{index:02}.{suffix}") for index in range(count)
    ]
    for file in files:
        token = f"{rng.getrandbits(64):016x}"
        line = {"csv": f"row,{token}\n", "py": f"# synthetic module {token}\n",
                "md": f"## Synthetic section {token}\n", "log": f"INFO fixture={token}\n"}.get(
                    suffix, f"synthetic document {token}\n").encode()
        size = profile.get("size", len(line) * 256)
        if profile.get("wave"):
            data = wave_bytes(rng, size)
        elif profile.get("binary"):
            data = rng.randbytes(size)
        elif suffix == "json":
            data = json.dumps({"fixture": token, "content": "x" * max(0, size - 48)}).encode().ljust(size)
        else:
            data = (line * (size // len(line) + 1))[:size]
        file.write_bytes(data)
    # Populate the canary before init so even its baseline bytes are reproducible.
    (root / CANARY).write_bytes(rng.randbytes(64))
    return files, rng


def workload(root, files, rng, name, profile=None):
    """Return the expected multiset of filesystem notifications."""
    expected = Counter()
    profile = profile or {}

    def mark(path, operation):
        expected[(str(path.relative_to(root)), operation)] += 1

    if name == "idle":
        time.sleep(profile["idle_seconds"])
    elif name == "canary":
        target = root / CANARY
        target.write_bytes(rng.randbytes(64))
        mark(target, "write")
    elif name == "archive":
        target = root / "bundle.tar"
        with tarfile.open(target, "w") as archive:
            for file in files:
                member = archive.gettarinfo(str(file), arcname=file.name)
                member.mtime = member.uid = member.gid = 0
                member.mode = 0o600
                member.uname = member.gname = ""
                with file.open("rb") as stream:
                    archive.addfile(member, stream)
        mark(target, "write")
    else:
        if profile.get("shuffle"):
            rng.shuffle(files)
        for index, file in enumerate(files):
            target = file
            if name == "compress":
                target = root / "backup" / (file.name + ".gz")
                target.write_bytes(gzip.compress(file.read_bytes(), mtime=0))
            elif name in {"backup", "copy"}:
                target = root / ("backup" if name == "backup" else "copies") / file.name
                (shutil.copy2 if name == "backup" else shutil.copyfile)(file, target)
            elif name == "develop":
                with file.open("ab") as stream:
                    stream.write(b"\n# synthetic development edit\n")
            elif name == "repack":
                file.write_bytes(gzip.compress(file.read_bytes(), mtime=0))
            elif name == "normalize":
                size = file.stat().st_size
                file.write_bytes((b"normalized fixture\n" * (size // 19 + 1))[:size])
            elif name == "wave-refresh":
                file.write_bytes(wave_bytes(rng, file.stat().st_size))
            elif name in {"entropy", "sparse-entropy", "binary-patch"}:
                size = profile.get("size", 16384)
                if name in {"sparse-entropy", "binary-patch"}:
                    with file.open("r+b") as stream:
                        stream.seek(size // 4)
                        stream.write(rng.randbytes(size // 2 if name == "sparse-entropy" else 64))
                else:
                    file.write_bytes(rng.randbytes(size))
            elif name in {"rename-first", "rename-preserve"}:
                target = file.with_suffix(".shifted")
                file.rename(target)
                mark(file, "rename")
                mark(target, "rename")
                target.write_bytes(target.read_bytes() if name == "rename-preserve" else rng.randbytes(profile["size"]))
            elif name in {"mutate", "rename", "delete", "atomic", "atomic-save", "mixed-mutations"}:
                line = b"synthetic replacement\n"
                size = profile.get("size", len(line) * 512)
                data = (line * (size // len(line) + 1))[:size]
                if name in {"atomic", "atomic-save"}:
                    target = file.with_name(file.name + profile.get("staging", ".swap"))
                    target.write_bytes(rng.randbytes(profile["size"]) if name == "atomic" else data)
                    target.replace(file)
                    mark(target, "rename")
                    mark(file, "rename")
                    mark(target, "write")
                    time.sleep(profile.get("delay", 0))
                    continue
                file.write_bytes(data)
                if name == "delete" or (name == "mixed-mutations" and index % 3 == 0):
                    file.unlink()
                    mark(file, "delete")
                    mark(file, "write")
                    time.sleep(profile.get("delay", 0))
                    continue
                if name == "mixed-mutations" and index % 3 == 1:
                    mark(file, "write")
                    time.sleep(profile.get("delay", 0))
                    continue
                renamed = file.with_suffix(".changed")
                file.rename(renamed)
                mark(file, "rename")
                mark(renamed, "rename")
                if name == "mutate":
                    renamed.unlink()
                    mark(renamed, "delete")
            else:
                raise ValueError(f"unknown workload: {name}")
            mark(target, "write")
            if profile.get("delay"):
                time.sleep(profile["delay"])
        if profile.get("touch_canary"):
            target = root / CANARY
            target.write_bytes(rng.randbytes(64))
            mark(target, "write")
    return expected


def complete_rows(path):
    return [json.loads(line) for line in path.read_bytes().splitlines(keepends=True) if line.endswith(b"\n")]


def wait_for(path, predicate, process):
    deadline = time.monotonic() + 12
    with path.open("rb") as stream:
        while time.monotonic() < deadline:
            offset = stream.tell()
            line = stream.readline()
            if line.endswith(b"\n"):
                row = json.loads(line)
                if predicate(row):
                    return row
                continue
            if process.poll() is not None:
                break
            stream.seek(offset)
            time.sleep(0.01)
    raise TimeoutError("watcher stopped or timed out waiting for benchmark event")


def watcher_resources(pid, started_ns):
    proc = Path("/proc") / str(pid)
    stat = (proc / "stat").read_text().rsplit(")", 1)[1].split()
    peak = next(line for line in (proc / "status").read_text().splitlines() if line.startswith("VmHWM:"))
    cpu = (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK")
    elapsed = (time.monotonic_ns() - started_ns) / 1e9
    return {"watcher_cpu_seconds": cpu, "watcher_cpu_percent": cpu / elapsed * 100,
            "watcher_peak_rss_kib": int(peak.split()[1]), "watcher_elapsed_seconds": elapsed}


def trial(scenario, seed, output, observe=True):
    from sentinel import Ledger

    result = {"scenario": scenario["id"], "label": scenario["label"], "seed": seed}
    if observe and not shutil.which("inotifywait"):
        return dict(result, status="skipped", reason="inotifywait unavailable")
    with tempfile.TemporaryDirectory(prefix="sentinel-benchmark-") as directory:
        lab = Path(directory)
        root = lab / "watched"
        state = lab / "state"
        profile = scenario.get("profile", {})
        independent = scenario.get("independent", False)
        if independent:
            from independent_workloads import IndependentWorkload
            harness = IndependentWorkload(root, seed, scenario, output)
            if harness.missing:
                return dict(result, status="skipped", reason="missing tools: " + ", ".join(harness.missing))
            result["dataset_sha256"] = harness.dataset_hash
            execute_workload = harness.run
        else:
            files, rng = seed_dataset(root, scenario["files"], seed, profile)
            result["dataset_sha256"] = digest({file.name: hashlib.sha256(file.read_bytes()).hexdigest()
                                               for file in sorted(files) + [root / CANARY]})

            def execute_workload():
                return workload(root, files, rng, scenario["workload"], profile)

        if not observe:
            start, cpu = time.monotonic_ns(), time.process_time_ns()
            expected = execute_workload()
            return dict(result, status="ok", workload_duration_ns=time.monotonic_ns() - start,
                        workload_cpu_ns=time.process_time_ns() - cpu, expected_count=sum(expected.values()))
        config = lab / "config.json"
        comparison = scenario.get("detector_comparison", False)
        versions = scenario.get("detector_versions", ("v1", "v2"))
        live_version = versions[-1]
        detector_config = {}
        if independent:
            detector_config["shadow_detectors"] = versions
        elif comparison:
            detector_config["detector_version"] = live_version
        config.write_text(json.dumps({"root": str(root), "state": str(state),
                                      "audit_log": str(lab / "no-audit.log"), "policy": POLICY,
                                      **detector_config}))
        command = [str(REPO / "sentinel"), "--config", str(config)]
        stdout = output / "watch.jsonl"
        try:
            subprocess.run([*command, "init"], check=True, timeout=10, capture_output=True)
            with stdout.open("wb") as stream, (output / "watch.stderr").open("wb") as errors:
                started_ns = time.monotonic_ns()
                with subprocess.Popen([*command, "watch"], stdout=stream, stderr=errors) as watcher:
                    try:
                        ready = wait_for(stdout, lambda row: row["kind"] == "watch_ready", watcher)
                        if scenario.get("failure"):
                            watcher.terminate()
                            watcher.wait(timeout=5)
                        monotonic_start = time.monotonic_ns()
                        cpu_start = time.process_time_ns()
                        start = time.time_ns()
                        expected = execute_workload()
                        end = time.time_ns()
                        duration = time.monotonic_ns() - monotonic_start
                        cpu = time.process_time_ns() - cpu_start
                        if scenario.get("failure"):
                            return dict(result, status="inconclusive", reasons=["deliberate watcher shutdown"],
                                        workload_duration_ns=duration, workload_cpu_ns=cpu,
                                        expected_count=sum(expected.values()), observed_count=0)
                        (root / BARRIER).write_bytes(b"end")
                        barrier = wait_for(stdout, lambda row: row.get("path") == BARRIER
                                           and "write" in row["operations"], watcher)
                        resources = watcher_resources(watcher.pid, started_ns)
                    finally:
                        if watcher.poll() is None:
                            watcher.terminate()
                        try:
                            watcher.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            watcher.kill()
                            watcher.wait()
            if watcher.returncode not in (0, 130):
                raise ValueError(f"watcher exited with {watcher.returncode}")
            rows = list(Ledger(state).records())
        except (OSError, ValueError, TimeoutError, subprocess.SubprocessError) as error:
            return dict(result, status="failed", reason=str(error))
        finally:
            if (state / "events.jsonl").is_file():
                shutil.copyfile(state / "events.jsonl", output / "events.jsonl")

        window = [row for row in rows if ready["seq"] < row["seq"] < barrier["seq"]]
        observed = Counter((row["path"], op) for row in window
                           if row["kind"] == "file" and row["source"] == "inotify" for op in row["operations"])
        for path, op in expected:
            if op == "write_or_rename":
                observed[path, op] = observed[path, "write"] + observed[path, "rename"]
        lost = expected - observed
        loss_records = [row["seq"] for row in window if row["kind"] == "coverage" and
                        row["reason"] in {"inotify_queue_overflow", "periodic", "inotify_stream_closed"}]
        if scenario.get("overhead"):
            return dict(result, status="inconclusive" if lost or loss_records else "ok",
                        reasons=["notification deficit or coverage reset"] if lost or loss_records else [],
                        workload_duration_ns=duration, workload_cpu_ns=cpu, expected_count=sum(expected.values()),
                        observed_count=sum((expected & observed).values()), event_drop_estimate=sum(lost.values()),
                        observed_operations=sum(observed.values()),
                        observed_operations_per_second=sum(observed.values()) * 1e9 / max(1, barrier["observed_ns"] - start),
                        reconciliation_count=sum(row["kind"] == "coverage" and row["reason"] in {
                            "periodic", "directory_topology_changed", "inotify_queue_overflow"} for row in window),
                        coverage_records=loss_records, ledger_head=rows[-1]["hash"], **resources)
        session = next(row for row in rows if row["kind"] == "watch_session")
        by_seq = {row["seq"]: row for row in rows}
        variants = {}
        for variant in versions if comparison else VARIANTS:
            cpu_start = time.process_time_ns()
            alerts = list(replay_alerts(window, session, version=variant) if comparison
                          else replay_alerts(window, session, variant))
            cpu_ns = time.process_time_ns() - cpu_start
            first = by_seq[alerts[0]["trigger_seq"]]["observed_ns"] if alerts else None
            variants[variant] = {"alerts": alerts, "first_observed_latency_ns": first - start if first else None,
                                 "ablation_cpu_ns": cpu_ns}
        recorded = [row for row in rows if row["kind"] == "incident" and row["evidence"]
                    and ready["seq"] < row["evidence"][-1] < barrier["seq"]]
        matches_live = [(row["rule"], row["evidence"]) for row in recorded] == [
            (row["rule"], row["evidence"]) for row in variants[live_version if comparison else "full"]["alerts"]]
        shadow = {}
        if independent:
            batches = [row for row in window if row["kind"] == "shadow_alerts"]
            profiles = [row for row in rows if row["kind"] == "shadow_profile"]
            if any(row["kind"] in {"incident", "containment_intent", "contained", "response_skipped", "recovered"}
                   for row in rows):
                raise ValueError("shadow comparison emitted a response-capable record")
            matches_live = session.get("shadow_detectors") == versions and all(
                [{"trigger_seq": row["trigger_seq"], **row["alerts"][version]} for row in batches
                 if version in row["alerts"]] == variants[version]["alerts"] for version in versions)
            shadow = {"shadow_alert_batches": len(batches),
                      "shadow_disagreements": sum(not row["decision_agreement"] for row in batches),
                      "shadow_profile": profiles[0] if len(profiles) == 1 else None,
                      "audit_attribution": dict(Counter(row["attribution"]["status"] for row in window
                                                       if row["kind"] == "file" and row["source"] == "inotify")),
                      "commands_artifact": "commands.json"}
        reasons = []
        if lost or loss_records:
            reasons.append("missing expected notifications or coverage reset")
        if not matches_live:
            reasons.append("full replay diverged from live detector")
        if independent and shadow["shadow_profile"] is None:
            reasons.append("shadow resource profile missing")
        live_latency = recorded[0]["time_ns"] - start if recorded else None
        if abs(end - start - duration) > 100_000_000 or end < start or any(
                              value["first_observed_latency_ns"] is not None
                              and value["first_observed_latency_ns"] < 0 for value in variants.values()
                              ) or (live_latency is not None and live_latency < 0):
            reasons.append("wall-clock timing inconsistent")
        return dict(result, status="inconclusive" if reasons else "ok", reasons=reasons,
                    workload_start_ns=start, workload_end_ns=end, workload_duration_ns=duration,
                    barrier_seq=barrier["seq"],
                    expected_notifications=[dict(path=path, operation=op, count=count)
                                            for (path, op), count in sorted(expected.items())],
                    missing_notifications=[dict(path=path, operation=op, count=count)
                                           for (path, op), count in sorted(lost.items())],
                    expected_count=sum(expected.values()), observed_count=sum((expected & observed).values()),
                    event_drop_estimate=sum(lost.values()), coverage_records=loss_records, **resources,
                    live_latency_ns=live_latency,
                    variants=variants, ledger_head=rows[-1]["hash"], **shadow)


def wilson(numerator, total):
    if not total:
        return None
    p = numerator / total
    z = 1.959963984540054
    scale = 1 + z * z / total
    center = (p + z * z / (2 * total)) / scale
    width = z * math.sqrt((p * (1 - p) + z * z / (4 * total)) / total) / scale
    return {"value": p, "numerator": numerator, "denominator": total,
            "ci95": [max(0, center - width), min(1, center + width)]}


def summarize(runs, split):
    groups = defaultdict(dict)
    incomplete = 0
    for run in sorted(runs, key=lambda value: (value["started_ns"], value["id"])):
        if run["split"] == split:
            if not run.get("complete", True):
                incomplete += 1
            key = (run["manifest_sha256"], digest(run["environment"]))
            for row in run["trials"]:
                groups[key][(row["scenario"], row["seed"])] = row
    output = []
    for (manifest_sha, env_sha), latest in sorted(groups.items()):
        scored = [row for row in latest.values() if row["status"] == "ok"]
        counts = dict(Counter(row["status"] for row in latest.values()))
        variants = {}
        for variant in VARIANTS:
            outcomes = Counter((row["label"], bool(row["variants"][variant]["alerts"])) for row in scored)
            tp, fp = outcomes["malicious", True], outcomes["benign", True]
            fn, tn = outcomes["malicious", False], outcomes["benign", False]
            latencies = [row["variants"][variant]["first_observed_latency_ns"] / 1e6 for row in scored
                         if row["label"] == "malicious" and row["variants"][variant]["alerts"]]
            variants[variant] = {"tp": tp, "fp": fp, "fn": fn, "tn": tn,
                                 "precision": wilson(tp, tp + fp), "recall": wilson(tp, tp + fn),
                                 "false_positive_rate": wilson(fp, fp + tn),
                                 "median_true_positive_observation_ms": statistics.median(latencies)
                                 if latencies else None}
        baseline = variants["canary-only"]
        for stats in variants.values():
            stats["delta_vs_canary_only"] = {
                metric: stats[metric]["value"] - baseline[metric]["value"]
                if stats[metric] is not None and baseline[metric] is not None else None
                for metric in ("precision", "recall", "false_positive_rate")}
        drops = [row["event_drop_estimate"] for row in latest.values() if "event_drop_estimate" in row]
        metrics = ("watcher_cpu_seconds", "watcher_cpu_percent", "watcher_peak_rss_kib", "live_latency_ns")
        resources = {metric: statistics.median(values) if (values := [
            row[metric] for row in scored if row.get(metric) is not None]) else None for metric in metrics}
        output.append({"manifest_sha256": manifest_sha, "environment_sha256": env_sha, "trials": counts,
                       "observed_drop_estimate_sum": sum(drops) if drops else None,
                       "resource_medians": resources, "variants": variants})
    return {"schema": 1, "split": split, "incomplete_runs": incomplete, "groups": output}


def markdown(summary):
    lines = [f"# Sentinel-Sh benchmark report ({summary['split']})", "",
             "Synthetic workloads only. Rates are per trial with 95% Wilson intervals.",
             "Inconclusive, failed, and skipped trials are excluded from classification metrics.", ""]
    if summary["incomplete_runs"]:
        lines.extend([f"Interrupted runs with partial observations: {summary['incomplete_runs']}", ""])
    for group in summary["groups"]:
        lines.extend([f"## Environment {group['environment_sha256']}", "",
                      f"Manifest hash {group['manifest_sha256']}", "",
                      f"Trial outcomes {json.dumps(group['trials'], sort_keys=True)}", "",
                      f"Expected-notification deficit {group['observed_drop_estimate_sum']}", "",
                      f"Watcher medians {json.dumps(group['resource_medians'], sort_keys=True)}", "",
                      "| Variant | TP | FP | FN | TN | Precision | Recall | FPR | Median TP observation (ms) |",
                      "| --- | ---: | ---: | ---: | ---: | --- | --- | --- | ---: |"])
        for variant, stats in group["variants"].items():
            def format_rate(metric):
                rate = stats[metric]
                return "—" if rate is None else (
                    f"{rate['value']:.3f} [{rate['ci95'][0]:.3f}, {rate['ci95'][1]:.3f}]")
            latency = stats["median_true_positive_observation_ms"]
            lines.append(f"| {variant} | {stats['tp']} | {stats['fp']} | {stats['fn']} | {stats['tn']} | "
                         f"{format_rate('precision')} | {format_rate('recall')} | "
                         f"{format_rate('false_positive_rate')} | "
                         f"{format(latency, '.3f') if latency is not None else '—'} |")
        lines.append("")
    if not summary["groups"]:
        lines.append("No recorded trials for this split.")
    return "\n".join(lines) + "\n"


def csv_trials(runs):
    columns = ("run", "split", "scenario", "seed", "label", "status", "reason", "variant", "alert_count",
               "first_observed_latency_ns", "live_latency_ns", "watcher_cpu_seconds", "watcher_cpu_percent",
               "watcher_peak_rss_kib", "event_drop_estimate", "ablation_cpu_ns")
    stream = io.StringIO()
    writer = csv.DictWriter(stream, fieldnames=columns)
    writer.writeheader()
    for run in runs:
        for trial_row in run["trials"]:
            for variant, row in trial_row.get("variants", {"": {}}).items():
                writer.writerow({key: value for key, value in (trial_row | row | {
                    "run": run["id"], "split": run["split"], "variant": variant,
                    "reason": trial_row.get("reason", "; ".join(trial_row.get("reasons", []))),
                    "alert_count": len(row["alerts"]) if "alerts" in row else None,
                }).items() if key in columns})
    return stream.getvalue()


def add_arguments(parser):
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="directory for benchmark artifacts")
    commands = parser.add_subparsers(dest="benchmark_command", required=True)
    commands.add_parser("list")
    from research import add_arguments as add_research_arguments
    add_research_arguments(commands)
    run = commands.add_parser("run")
    run.add_argument("scenario", help="scenario ID or all")
    run.add_argument("--split", choices=("calibration", "evaluation"), default="evaluation")
    run.add_argument("--seed", type=int, help="run one seed from the selected split")
    run.add_argument("--authorize-containment", action="store_true",
                     help="also run the separate privileged registered-worker lab fixture")
    commands.add_parser("compare").add_argument("--split", choices=("calibration", "evaluation"),
                                                 default="evaluation")
    commands.add_parser("report").add_argument("--split", choices=("calibration", "evaluation"),
                                                default="evaluation")


def network_snapshot():
    snapshots = {}
    ip = shutil.which("ip")
    for namespace in (None, "sentinel-attacker", "sentinel-victim"):
        key = namespace or "host"
        if not ip:
            snapshots[key] = {"status": "unavailable", "reason": "ip unavailable"}
            continue
        prefix = [ip, "netns", "exec", namespace] if namespace else []
        try:
            routes = {version: json.loads(subprocess.check_output(
                [*prefix, ip, f"-{version}", "-j", "route", "show", "table", "all"],
                stderr=subprocess.PIPE, timeout=3)) for version in (4, 6)}
            forwarding = subprocess.check_output(
                [*prefix, "/bin/cat", "/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"],
                stderr=subprocess.PIPE, timeout=3, text=True).splitlines()
            snapshots[key] = {"status": "observed", "ipv4_routes": routes[4], "ipv6_routes": routes[6],
                              "ipv4_forwarding": forwarding[0], "ipv6_forwarding": forwarding[1]}
        except (OSError, subprocess.SubprocessError) as error:
            stderr = getattr(error, "stderr", None)
            if isinstance(stderr, bytes):
                stderr = stderr.decode(errors="replace")
            snapshots[key] = {"status": "unavailable", "reason": stderr.strip() if stderr else str(error)}
    return snapshots


def containment_experiment(output):
    if os.geteuid() != 0:
        return {"status": "skipped", "reason": "requires root in the lab VM"}
    result = subprocess.run([sys.executable, str(REPO / "tests" / "phase2_integration.py"),
                             "--live-behavior", "--metrics-json", "--synthetic-dataset"],
                            capture_output=True, text=True)
    (output / "containment.stdout").write_text(result.stdout)
    (output / "containment.stderr").write_text(result.stderr)
    return ({"status": "ok", "result": json.loads(result.stdout)} if result.returncode == 0
            else {"status": "failed", "reason": "live fixture failed; see containment.stderr"})


def save_run(directory, run):
    temporary = directory / "run.json.tmp"
    temporary.write_text(json.dumps(run, indent=2, sort_keys=True) + "\n")
    temporary.replace(directory / "run.json")


def execute(args):
    if args.benchmark_command == "research":
        from research import execute as execute_research
        execute_research(args)
        return
    data = manifest()
    command = args.benchmark_command
    if command == "list":
        print(json.dumps(data, sort_keys=True, indent=2))
        return
    output = args.output.resolve()
    if command == "run":
        scenarios = [row for row in data["scenarios"] if args.scenario in ("all", row["id"])]
        if not scenarios:
            raise ValueError("unknown scenario; use sentinel benchmark list")
        seeds = data["seeds"][args.split]
        if args.seed is not None:
            if args.seed not in seeds:
                raise ValueError("seed is not registered for the selected split")
            seeds = [args.seed]
        run_id = uuid.uuid4().hex
        folder = output / run_id
        folder.mkdir(mode=0o700, parents=True)
        run = {"schema": 1, "id": run_id, "started_ns": time.time_ns(), "split": args.split,
               "manifest": data, "manifest_sha256": digest(data), "environment": environment(),
               "configuration": NORMALIZED_CONFIG, "network_before": network_snapshot(), "trials": [],
               "planned_trials": len(scenarios) * len(seeds), "complete": False}
        save_run(folder, run)
        for scenario in scenarios:
            for seed in seeds:
                artifacts = folder / f"{scenario['id']}-{seed}"
                artifacts.mkdir(mode=0o700)
                try:
                    row = trial(scenario, seed, artifacts)
                except (OSError, ValueError, KeyError, TypeError, StopIteration) as error:
                    row = {"scenario": scenario["id"], "label": scenario["label"], "seed": seed,
                           "status": "failed", "reason": str(error)}
                run["trials"].append(dict(row, artifacts=artifacts.name))
                save_run(folder, run)
        run["containment"] = {"status": "skipped", "reason": "no explicit authorization"}
        if args.authorize_containment:
            try:
                run["containment"] = containment_experiment(folder)
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                run["containment"] = {"status": "failed", "reason": str(error)}
        run["network_after"] = network_snapshot()
        run["network_comparison"] = {
            key: ("unavailable" if "unavailable" in {before["status"], run["network_after"][key]["status"]}
                  else "unchanged" if before == run["network_after"][key] else "changed")
            for key, before in run["network_before"].items()}
        run["complete"] = True
        save_run(folder, run)
        (folder / "trials.csv").write_text(csv_trials([run]))
        print(json.dumps({"run": run_id, "directory": str(folder),
                          "outcomes": dict(Counter(row["status"] for row in run["trials"]))}, sort_keys=True))
        if run["containment"]["status"] == "failed" or any(row["status"] == "failed" for row in run["trials"]):
            raise SystemExit(1)
        return
    runs = [json.loads(path.read_text()) for path in sorted(output.glob("*/run.json"))]
    summary = summarize(runs, args.split)
    if command == "compare":
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        output.mkdir(mode=0o700, parents=True, exist_ok=True)
        (output / f"summary-{args.split}.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
        (output / f"trials-{args.split}.csv").write_text(csv_trials([run for run in runs if run["split"] == args.split]))
        report = markdown(summary)
        (output / f"report-{args.split}.md").write_text(report)
        print(report, end="")

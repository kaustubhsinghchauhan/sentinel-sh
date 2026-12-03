# Phase 3 forensic replay and benchmark methodology

## Evidence and replay architecture

The live watcher writes a session record before startup reconciliation. It
records the replay schema, source fingerprints, effective configuration hash,
SSH correlation thresholds, and sensor provenance. File records include the
monotonic timestamp supplied to the filesystem detector. SSH records preserve
their original observation times and the authentication log generation used
to reset correlation after rotation or truncation.

`sentinel timeline` presents evidence, relevant coverage records, and linked
response actions in timestamp order, with the ledger sequence as the tie
breaker. `sentinel explain` shows recorded rule signals and evidence IDs with
their original audit attribution. Candidate details include audit serials,
executable and any available process identity. Missing, candidate, verified,
stale, and ambiguous observations remain distinct. Recheck decisions, freeze
intents, failures, and recoveries are linked to the incident separately.

`sentinel verify --incident` validates the full retained hash chain and the
incident's evidence references before reporting success. Verification covers
the retained data and its references. An independent saved ledger head and
record count are needed to detect replacement or truncation that leaves a
valid prefix. A damaged chain fails closed. An intact chain with insufficient
detector context can still be inspected.

`sentinel replay` consumes records in ledger sequence order from the recorded
session boundary. It calls the same filesystem detector, canary transition,
and SSH correlation code as the watcher, using the recorded clocks and reset
markers. It compares the target rule's alerts and evidence references
through the selected incident. Unexpected, missing, and changed alerts are
reported with their recorded and recomputed values. A same-version match
exits zero. Divergence or insufficient context exits nonzero. A source
fingerprint mismatch is reported even if the current detector happens to agree.

Replay models the recorded input stream. It does not reconstruct historical
filesystem contents, process lifetimes, missed kernel events, audit state,
or the state of the network. It reads a locked ledger snapshot when a lock
file exists. It neither opens live audit or SSH logs nor runs containment,
recovery, or nftables commands.

## Experimental design

The versioned manifest is [benchmarks/scenarios.json](../benchmarks/scenarios.json).
Calibration uses seeds 11 and 19. Evaluation uses 101, 103, and 107. The
published detector thresholds were held fixed for the reported runs. Treat
calibration as the only split for tuning future thresholds, and reserve
evaluation for the resulting fixed detector and protocol.

Each trial creates a fresh private temporary directory, initializes a seeded
synthetic dataset and canary, starts the production watcher in observe mode,
and waits for readiness before running the workload. Only fixture-generated
files are written, renamed, or deleted. The workload's final barrier write
delimits the observation interval and is excluded from scoring. The watcher
stops and the temporary directory is removed after every trial. The artifact
directory retains the raw hash-chain ledger, watcher output and diagnostics,
expectation counts, and results. Benchmark execution does not reuse or alter
the installed watcher state.

The three synthetic malicious scenarios touch a canary, overwrite documents
with high-entropy bytes without touching the canary, or combine writes,
renames, and deletes. Five benign controls exercise compression, backups,
tar creation, copying, and ordinary development edits. Labels identify the
scenario as a whole. An alert on any in-scope record makes that trial positive.

| Variant | Enabled inputs |
| --- | --- |
| Canary-only | Canary baseline divergence |
| File-rate-only | Distinct close-write paths in the production window |
| Canary-plus-entropy | Canary divergence and the production write-plus-entropy branch |
| Full behavioral | Canary divergence and both production behavioral branches |

The ablations use the same captured sensor input and production thresholds.
The runner checks that full offline results match the live detector for each
trial. It reports missing expected inotify notifications and explicit
coverage resets. The notification deficit is an estimate against the known
workload, since inotify can coalesce notifications and uninstrumented losses
cannot be counted.

## Measurement and exports

- **Live latency** starts immediately before the first workload operation and
  ends at the first live incident's recorded timestamp. The separate ablation
  latency ends at the observation timestamp of the triggering file record.
  Offline execution time is recorded separately using process CPU time.
- **Watcher resources** use Linux process CPU ticks and peak resident memory,
  sampled after the barrier and before termination. CPU percent divides the
  watcher CPU seconds by elapsed time from launch to sampling. These readings
  cover the watcher process, excluding the inotify child and the workload.
  Short trials have coarse CPU-tick resolution.
- **Classification** reports per-trial precision, recall, and false-positive
  rate with 95% Wilson intervals. A zero denominator is undefined. Results
  group by manifest and environment fingerprint and count only the latest
  repeat of each scenario and seed within a group. Individual attempts remain
  in the raw JSON and CSV. Failed, skipped, and inconclusive trials are
  reported separately. Seeds within a scenario share its workload design,
  so these intervals are descriptive for this suite.
- **Environment** includes OS, kernel, CPU architecture and available model,
  Python, relevant installed packages, Git commit and dirty status, and
  detector, runner, manifest, and normalized configuration hashes. Temporary
  paths are normalized in the benchmark fingerprint. Raw session hashes
  retain the effective per-trial config.
- **Network safety** uses read-only route and IPv4/IPv6 forwarding snapshots on
  the host and in the existing lab namespaces where available. Differences or
  unavailable access are recorded. Neither initialization nor teardown
  writes forwarding settings, routes, or firewall tables, so normal runs
  have no network changes to restore.

~~~bash
./sentinel benchmark --output .sentinel-lab/phase3-results run all --split calibration
./sentinel benchmark --output .sentinel-lab/phase3-results run all
./sentinel benchmark --output .sentinel-lab/phase3-results compare
./sentinel benchmark --output .sentinel-lab/phase3-results report --split calibration
./sentinel benchmark --output .sentinel-lab/phase3-results report
~~~

A specific seed from the selected split can be repeated with `--seed`.
Use `benchmark list` for scenario IDs. Each run stores `run.json` and
`trials.csv`. The report command also writes aggregate JSON, per-trial CSV,
and Markdown to the selected output directory.

The optional process experiment is separate from classification. In the
approved privileged lab VM it runs the existing registered-worker harness
with a freshly generated dataset, a temporary audit rule scoped to that
dataset, and explicit enforce policy. It captures detection, confirmed
pidfd stop, evidence, and repeat recovery measurements. Review the
fixture before explicitly authorizing it. This option does not run the
nftables test.

~~~bash
sudo ./sentinel benchmark --output .sentinel-lab/phase3-privileged run mutation-burst --seed 101 --authorize-containment
~~~

## Measured experiment

The final observe-mode study completed 16 calibration and 24 evaluation
trials. Every trial was scorable. The expected-notification deficit across
both runs was zero, and the full ablation agreed with the live alerts.
An independently repeated evaluation seed for the entropy burst reproduced
the dataset hash, expected operation counts, and variant classifications.

| Evaluation variant | TP | FP | FN | TN | Precision | Recall | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Canary-only | 3 | 0 | 6 | 15 | 1.000 | 0.333 | 0.000 |
| File-rate-only | 6 | 12 | 3 | 3 | 0.333 | 0.667 | 0.800 |
| Canary-plus-entropy | 6 | 0 | 3 | 15 | 1.000 | 0.667 | 0.000 |
| Full behavioral | 9 | 0 | 0 | 15 | 1.000 | 1.000 | 0.000 |

For the full detector, the 95% Wilson intervals were 0.701–1.000 for both
precision and recall and 0.000–0.204 for false-positive rate. Median live
alert latency was 1.395 ms. Median watcher CPU time was 0.020 s and median
peak RSS was 26,928 KiB. The generated Markdown and JSON retain intervals
and latency aggregates for every variant, and the CSV retains per-trial
measurements. These results concern the synthetic suite only.

The local raw results are under `.sentinel-lab/phase3-results/`, with run IDs
`b24af3938a134af391b069345f1c3e50` for calibration and
`004faa705fcf4d9281d3a374ca1d3df9` for evaluation. Git ignores that directory.
The benchmark did not request the privileged experiment. Route and forwarding
access was unavailable in this session, so no network equality result is
claimed. The VM operator's earlier privileged checks are tracked separately
in the [implementation plan](IMPLEMENTATION_PLAN.md).

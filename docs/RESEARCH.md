# Behavioral detection and response validation v1

## Questions and hypotheses

- **Accuracy.** On this held-out synthetic corpus, the full behavioral detector
  should recover more malicious-family trials than the canary-only baseline.
  It should flag fewer benign trials than the file-rate-only ablation.
- **Containment.** In matched authorized lab runs, automated containment should
  reduce the number of output files and payload bytes produced before the
  confirmed stop, relative to completing the same workload in observe mode.
- **Overhead.** Observing the same workload may increase workload elapsed and
  CPU time. The paired differences should be reported at each load, alongside
  watcher resources and notification deficits. Expected watcher exit and
  high-volume pressure are separate reliability conditions.

## Protocol and independence

The earlier Phase 3 evaluation used three seeds within each of eight scenario
designs. Fresh directories and distinct bytes reduced carryover, but repeating a
design did not create independent samples of real attacks or benign activity.
That small experiment was a functionality check and gives limited evidence
about generalization.

The [versioned protocol](../benchmarks/research-v1.json) fixes 12 malicious and
12 benign families. It uses two calibration draws and 10 held-out evaluation
draws per family, with disjoint seed bases. Each draw selects file count, size,
pacing, and deterministic bytes and operation order from its family bounds.
The corpus varies text, CSV, JSON, source files, and binary fixtures. It includes
overwrite, partial writes, atomic replacements, write-and-rename and
write-and-delete sequences, canary exposure, and benign compression, archive,
copy, backup and editor activity. The full detector uses the existing production
thresholds. No calibration result was used to alter those thresholds or
select evaluation families for this milestone. The runner fingerprints the
detector before and after the run and retains the full protocol with each run.

Each accuracy trial is a fresh dataset and watcher instance. All four ablations
see the same captured inotify stream and use the Phase 3 barrier and replay
cross-check. A trial is positive if the variant alerts on any event within that
trial. The seed-derived draws within a family share its scenario design, and
all trial runs share a single VM and host. They do not represent 240 independent
attack designs. Evaluation results therefore include both fixed-corpus rates
and family-cluster resampling. They do not establish real-malware coverage.

The paired overhead study uses four seeds per condition and alternates arm
order. Observer-on and observer-off arms start from identical dataset bytes,
pacing, and parameters. The idle condition holds the watcher past its first
periodic scan interval. Medium uses 64 paced writes, heavy uses 384 unpaced
write/rename/delete workloads, and pressure uses 1,600 such workloads. The
watcher-exit condition deliberately terminates only the disposable watcher
after readiness and before writes. It checks the expected absence of telemetry
and is excluded from the overhead effect estimates. The pressure condition
tests the offered load. It only establishes saturation if observed deficits
or coverage records support that finding.

## Metric definitions and intervals

- **Classification counts.** Let TP and FN be malicious trials with and without
  alerts, and FP and TN be benign trials with and without alerts. Precision is
  TP / (TP + FP). Recall is TP / (TP + FN). False-positive rate is
  FP / (FP + TN). F1 is 2 TP / (2 TP + FP + FN). Zero denominators are undefined.
  Failed, skipped, or inconclusive trials are tallied separately and excluded
  from both numerators and denominators. Family summaries report counts and
  the same denominators.
- **Classification uncertainty.** Wilson 95% binomial intervals use the
  relevant denominator and describe conditional trial proportions under a
  binomial model. They are not estimates over unseen scenario families. The
  primary family sensitivity analysis resamples whole scored families with
  replacement, separately within each label, keeping all scored draws from
  each selected family. It uses 2,000 deterministic draws and percentile
  endpoints at 2.5% and 97.5%. It applies the same resamples to all variants
  for paired deltas versus canary-only. It also estimates intervals for F1
  and median latency. Families with no scorable trials remain in the status
  report and do not generate bootstrap evidence.
- **Detection latency.** Ablation latency is the triggering record's
  observation timestamp minus the workload start timestamp. Latency results
  summarize detected malicious trials at the 50th, 90th, and 95th percentiles.
  The JSON retains individual values. Missed trials do not receive invented
  latency values. This conditioning makes cross-variant latency comparisons
  sensitive to which scenarios each variant detects.
- **Overhead.** For each valid pair, elapsed and driver CPU effects are
  observer-on minus observer-off. Elapsed uses a monotonic clock around
  workload execution and includes pacing. Driver CPU uses process CPU time.
  Watcher CPU is user plus system ticks divided by ticks per second. Peak RSS
  comes from the watcher's process status at the end of the observation
  window. The watcher metrics exclude its inotify child and the workload
  process. Observed throughput is the number of observed operation flags
  divided by seconds from workload start to barrier observation. The
  notification deficit is the positive difference between expected and
  observed counts, computed per path and operation and then summed. The
  reconciliation count includes recorded periodic differences, directory
  topology changes, and overflow coverage records. Clean periodic scans
  do not produce reconciliation records in the current watcher.
- **Containment timing and damage.** Let E be the first fixture inotify
  observation, I the recorded incident time, and S the success record written
  after the pidfd path confirms the stopped state. Report I − E, S − I, and
  S − E. Damage is the number of fixture outputs and the sum of their file
  sizes while the worker is stopped. An incomplete output counts at its
  actual size. The observe arm is sampled after completion. For each valid
  pair, avoided files or bytes equal observe-arm outcome minus stopped-arm
  outcome. Payload creation stands in for synthetic damage. These counts
  do not measure damage to existing documents or disk sectors.
- **Paired uncertainty.** Paired outcomes retain the signed difference for
  each matching seed. Report medians and p90/p95, with 95% percentile
  bootstrap intervals for medians using 2,000 pair-level resamples. The
  overhead sample of four pairs per condition makes its intervals exploratory.
  If no valid pairs exist, results are undefined.

## Privileged containment procedure

Review [the paired fixture](../lib/research_containment.py), the
[registered-worker path](../lib/phase2.py), and the protocol before authorizing
a privileged run. The study uses 30 matched seeds and alternates enforce and
observe order. Each arm starts with a private temporary directory and a
seeded canary. The same registered worker writes and renames 32 seeded
payload files with seeded delays. The observe arm uses actual auditd input
with the same scoped rule as the enforce arm.

The enforce arm is scorable only when the production path authorizes the
verified registered identity, confirms kernel state T, and successfully
recovers that same worker. The fixture checks an unrelated control process
during containment and after recovery. It also checks idempotent recovery,
hash-chain validity, and completion counts after release. A skipped response,
missing attribution, or failed recovery cannot count as successful containment.
The harness removes only its own temporary audit rule and compares the rule
listing with its pre-run snapshot. Neither arm changes forwarding, routes,
namespaces, or firewall tables.

Run the following from the repository root in the authorized Ubuntu VM,
where sudo can authenticate and auditd is active.

~~~bash
less lib/research_containment.py
less lib/phase2.py
less benchmarks/research-v1.json
sudo /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin ./sentinel benchmark \
    --output .sentinel-lab/research-v1 research containment --authorize-containment
~~~

Without explicit authorization and root, the command writes 30 skipped pairs
and performs no containment. Keep these outputs separate from the ordinary
observe-mode accuracy and overhead results.

## Reproduction and artifact handling

~~~bash
./sentinel benchmark --output .sentinel-lab/research-v1 research accuracy --split calibration
./sentinel benchmark --output .sentinel-lab/research-v1 research accuracy
./sentinel benchmark --output .sentinel-lab/research-v1 research overhead
~~~

Use sequential runs when measuring overhead. The runner retains each trial or
arm, its status, seed, ground-truth label or load, parameters, artifact path,
and measurements in a private run directory. Each directory contains
`run.json`, `trials.csv`, `summary.json`, and `report.md`. Raw watch and
evidence logs are kept alongside each trial. Results include the protocol,
detector and configuration fingerprints, Git commit and dirty status, OS,
kernel, architecture, and installed tools. The benchmark output under
`.sentinel-lab/` is ignored by Git. Published summaries should identify the
exact protocol and attached artifacts used to prepare them.

## Threats to validity

Shared rule windows, selected synthetic families, and one VM limit external
validity. The trial distribution and its labels are chosen by the benchmark,
including editor workloads whose operations resemble suspicious mutation
bursts. Neither classification prevalence nor false alarms per operational day
can be inferred. Wilson intervals assume binomial trials within the stated
denominator, while the family bootstrap is limited to the observed designs.
A degenerate bootstrap interval reflects no observed between-family variation,
with limited evidence about an unseen family. Inotify can coalesce events.
The deficit is a workload-specific estimate, and future load or filesystem
conditions can produce different results. VM CPU scheduling, virtual storage,
guest page cache, tick resolution, concurrent host tasks, and audit delivery
can affect latency and resource readings. The observer workload CPU excludes
sensor helpers and kernel work. The containment study only addresses paced
registered workers in the lab and makes no claim about arbitrary processes.

## Observed results

### A. Accuracy on held-out workloads

All 48 calibration and all 240 evaluation trials were scorable. The evaluation
contained 120 malicious and 120 benign trials. There were no expected-
notification deficits, failures, or inconclusive accuracy trials.

| Variant | TP | TN | FP | FN | Precision | Recall | FPR | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Canary-only | 20 | 120 | 0 | 100 | 1.000 | 0.167 | 0.000 | 0.286 |
| File-rate-only | 94 | 33 | 87 | 26 | 0.519 | 0.783 | 0.725 | 0.625 |
| Canary-plus-entropy | 56 | 120 | 0 | 64 | 1.000 | 0.467 | 0.000 | 0.636 |
| Full behavioral | 94 | 103 | 17 | 26 | 0.847 | 0.783 | 0.142 | 0.814 |

For the full detector, conditional Wilson 95% intervals were 0.768–0.902
for precision, 0.701–0.848 for recall, and 0.090–0.215 for FPR. Whole-family
bootstrap intervals were wider at 0.689–1.000, 0.550–0.967, and 0.000–0.342
respectively. Full-detector recall exceeded canary-only by 0.617, with a paired
family-bootstrap interval of 0.367–0.850. Observed false-positive rate also
fell relative to file-rate-only, from 0.725 to 0.142.

All 17 full-detector false positives came from benign atomic saves, including
10 of 10 bulk atomic-save trials and 7 of 10 editor atomic-save trials. It
missed every high-entropy binary overwrite and every few-targeted-writes
trial, plus two trials each in the JSON overwrite, partial overwrite, and
paced rename families. This identifies practical blind spots and a false-
alarm source without changing the detector thresholds.

For the 94 detected malicious trials, full-detector observation latency had
a median of 44.431 ms, p90 of 119.036 ms, and p95 of 420.885 ms. The
family-bootstrap 95% interval for the median was 20.708–69.264 ms. Pacing is
part of the elapsed time and contributes to the spread. The per-family
results and all ablation intervals are in the evaluation `summary.json`.

### B. Containment effectiveness

All 30 matched pairs were recorded as skipped. This session did not authorize
or run the root auditd experiment. There are no observations of paired damage
reduction, stop latency, unrelated-process safety during a live stop, or
recovery for this experiment. Earlier single-fixture live integration
results do not fill those gaps.

### C. Overhead and reliability

All 16 ordinary observer-on/off pairs were scorable. Each of the four
watcher-exit fault pairs executed its workload with no watcher present and
recorded no telemetry for its 64 expected writes. Those pairs were excluded
from overhead estimates.

| Condition | Valid pairs | Median workload elapsed delta (ms) | Paired bootstrap 95% interval (ms) | Median watcher CPU (s) | Median watcher peak RSS (KiB) | Median observed operations/s |
| --- | ---: | ---: | --- | ---: | ---: | ---: |
| Idle | 4 | 1.109 | −0.560–2.258 | 0.020 | 26,400 | 0 |
| Medium | 4 | −2.419 | −3.072–0.473 | 0.040 | 27,026 | 866 |
| Heavy | 4 | 1.285 | −0.661–2.027 | 0.220 | 27,742 | 9,195 |
| Pressure | 4 | 3.822 | 1.134–10.028 | 2.005 | 30,982 | 3,435 |

Driver CPU deltas, reconciliation counts, and per-arm values are in the
overhead JSON and CSV. There were no recorded reconciliation triggers or
expected-notification deficits in the scored trials. Every pressure arm
observed all 6,400 expected operation flags. Processing throughput was
lower than in the heavy condition, but this did not establish queue
saturation or a loss threshold. The medium elapsed-time interval includes
zero and the sample is too small to infer a speedup.

### Evidence disposition

The accuracy data support comparative claims on the selected synthetic
families. They are insufficient for a claim of reliable detection of unseen
or real-world ransomware, and the benign atomic-save findings rule out a
general low-false-positive claim. The paired overhead evidence describes
these specific VM loads. The paired containment effectiveness hypothesis
remains untested.

The recorded runs are under the ignored `.sentinel-lab/research-v1/` directory.

| Study | Run ID |
| --- | --- |
| Accuracy calibration | `355820beaf114b8cb2763f33e32f7939` |
| Accuracy evaluation | `f793a52753ad495fa71b31a0470e0db1` |
| Observer overhead | `c4da6cdf3ef240bd8595d3ced64cf052` |
| Containment authorization gate | `2bae03f5ac2b4df29e943080025c2871` |

The operator subsequently ran the authorized containment study. The separate
[containment results report](CONTAINMENT_RESULTS.md) verifies all 30 pairs,
documents the two lifecycle failures, and reports complete-case latency and
damage-reduction estimates.

### Repeated-action regression

The version 2 containment harness supervises the worker while it runs.
It reconciles the verified ledger by sequence, incident ID, and action ID
and recovers each confirmed stop of the registered worker. It archives the
first stopped snapshot before the first recovery. It shuts down the watcher
under the ledger lock before checking for late actions. A partial intent
from an interrupted response is eligible for cleanup only when it targets
the same registered worker. Catchable shutdown and exception paths attempt
scoped recovery and then resume and reap only the spawned trial worker.
A forced kill of the harness, kernel failure, or VM power loss can prevent
that cleanup from running.

New runs record `containment_lifecycle_schema: 2`. Per-arm artifacts include
`arm-result.json` with action histories and failure stages, and a
`first-stop.json` whenever a first-stop measurement was captured. The
original 30-pair evidence and confidence intervals remain historical.

Review the privileged harness and repeat only the two original failure seeds
in the authorized Ubuntu auditd lab. This command creates a separate output
directory and does not repeat the full study. Timing-dependent repeat stops
may differ between live runs. The unprivileged regression fixtures replay
both original stop–recover–stop patterns deterministically.

~~~bash
cd ~/sentinel-sh
less lib/research_containment.py
sudo /usr/bin/env PATH=/usr/sbin:/usr/bin:/sbin:/bin ./sentinel benchmark \
    --output .sentinel-lab/research-lifecycle-v2 research containment \
    --containment-seed 70044 --containment-seed 70052 --authorize-containment
~~~

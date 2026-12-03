# Detector v2 research validation

Detector v2 is an opt-in, observe-only candidate. Detector v1 remains the
default and the basis for the previously verified containment path.
The historical Detection Evaluation v1, the 30-pair containment study, and
the operator-confirmed two-seed lifecycle regression were preserved as
separate research evidence.

## What the retained v1 traces show

| Family | Recorded evidence and cause |
| --- | --- |
| Benign atomic saves | The editor trace at seed 113700 and bulk save trace at seed 114700 each reached six write paths and ten rename paths with zero entropy rises. Each save wrote a scratch file and renamed it over an existing document. The live ingestion normalized both move endpoints to `rename`, and v1 counted scratch writes and both names towards its mutation rule. This caused all 17 Evaluation v1 false positives. |
| High-entropy binary overwrites | The binary-overwrite family was missed in all ten trials. At seed 95700, writes remained at roughly 7.98 bits per byte before and after the overwrite, even though the sample hashes changed. There were no rename/delete events. V1 did not use changed samples without an entropy increase. |
| Few-targeted-writes | The family used two to five targets and was missed in all ten trials. Seed 97700 wrote three existing documents with measured entropy rises of 3.63–3.72 bits per byte. V1 rejected the burst at the six-distinct-write gate. |

The production sensor calculates Shannon entropy over at most the first
64 KiB of a regular file. It checks that the file was stable while read.
The canary is separately verified against its full-content hash and its saved
fingerprint. Auditd contributes timestamped, path-matched syscall evidence.
It may provide a live process identity for verified rename/delete attribution.
Write candidates and missing, ambiguous, stale, or unavailable attribution
are never promoted to verified process evidence.

## Versioned design and evidence

- V2 records raw inotify event flags alongside the normalized operations.
  Potential replacements are adjacent move-from and move-to records within
  100 ms in the same directory, from a recently written, non-baseline path to
  a baseline destination. Conflicting verified actors prevent the association.
  The current inotifywait stream provides no rename cookie. This is a
  conservative temporal association and does not prove a syscall pairing.
  A likely replacement's destination can still count as a strong content
  change. Scratch writes and both rename names are not counted as three
  independent file mutations.
- The sparse content branch counts at least three distinct comparable-size
  baseline paths with a changed sample hash and an entropy rise of at least
  1.5 bits per byte within 20 seconds. Comparable size is within 12.5% of the
  baseline. The binary branch requires five distinct same-size paths within
  the same window, both samples at least 7.5 bits per byte, and at least three
  of four changed sample-block hashes on each path. It never alerts on high
  entropy alone. The block summaries are of the same bounded sample already
  read by the live sensor. They cannot see changes outside that sample.
- The mutation branch requires six distinct baseline paths each written then
  observed moving away or being deleted within five seconds. Only the
  original baseline path contributes for that sequence. If a mutation event
  has verified process attribution, it contributes to that actor's group.
  Unverified events form a separate observational group, which can combine
  events from multiple processes. A prior write establishes temporal context,
  not proof that the actor of the later mutation performed the write.
- The canary rule is unchanged. Both detectors honor recorded coverage resets.
  V1 remains available through the default configuration and historical
  replay. The replay session and incident carry the detector version, and
  the report retains rule and source fingerprints. Historical traces without
  a version tag select v1. A different historical source fingerprint still
  causes replay to report uncertainty about exact version equivalence.
- The v2 configuration requires observe mode. Guard/enforce mode remains
  available on v1 under its existing authorization defaults. Stored v2
  incidents also cannot authorize containment after a config change.
  The Phase 2 process identity, audit verification, stop, and recovery checks
  were retained.

To try v2 in a disposable observe-mode watch, set `"detector_version": "v2"`
in its Sentinel configuration. Initialize a **separate state directory**
to collect v2 baseline block fingerprints. A v1 baseline remains readable,
but its absent block summaries do not qualify for the v2 binary branch.

## Development calibration

The [protocol](../benchmarks/detector-v2.json) fixes disjoint development and
held-out family lists and different seed ranges. Development uses four draws
per family. The final calibration corpus had 20 malicious and 24 benign
scorable trials.

| Development variant | TP | TN | FP | FN |
| --- | ---: | ---: | ---: | ---: |
| V1 | 12 | 20 | 4 | 8 |
| V2 | 19 | 20 | 4 | 1 |

V2 eliminated the four editor-batch alerts and detected all four binary
overwrite trials. All four v2 false positives were benign full binary
refreshes. Neither version alerted on the small binary patches. To choose
a sparse minimum using development evidence, I replayed those same 44
traces with all other settings fixed:

| Minimum entropy-rise targets | TP | TN | FP | FN |
| --- | ---: | ---: | ---: | ---: |
| 2 | 20 | 16 | 8 | 0 |
| 3 | 19 | 20 | 4 | 1 |
| 4 | 18 | 20 | 4 | 2 |

Three targets recovered one more detection than four with the same false-
positive count. Two targets recovered one further detection at the cost of
four benign small-export alerts. This sensitivity check informed the
three-target freeze. The benign full binary refresh remains an indistinguishable
lookalike under the available observations. No file-name or process-name
allowlist was derived from the benchmark.

The final detector fingerprint was frozen before evaluation as
`f166a705a3085ee8ff6b39a744982977e830175b506bcc11d3904f1dbb09ab23`.
The held-out manifest fingerprint is
`9e164bd778f7118b879f87493587b8a4c3f8c1f2f264067dc428e6f278cf16be`.
The private freeze record includes the parameters and development sweep.

## Evaluation procedure

Each held-out trial runs a separate versioned workload in a fresh private
directory and captures one inotify trace with v2 sampling. Both v1 and v2
replay that **same trace**. The runner verifies that v2 replays the recorded
live v2 alerts and reports event deficits or divergence as inconclusive.
The v1 row is a baseline comparison on the common trace, which is distinct
from re-running the historical v1 benchmark or comparing unpaired live
latencies. The held-out set has eight parameter draws for each of nine
malicious and nine benign families. It includes staggered three-target writes,
two-file overwrites, partial overwrites, rename-before-write, mixed mutations,
editor and generated-binary lookalikes, and ordinary backups/exports.

The output provides TP, TN, FP, FN, precision, recall, FPR, and F1 on the
scorable subset, class-specific paired discordances, and per-family counts.
Wilson intervals describe conditional binomial trial proportions. The
2,000-draw paired bootstrap resamples whole scenario families within each
label, retaining their member traces and applying the same resample to both
versions. This accounts for shared family designs, although all families are
synthetic and executions share one VM. See [statistical definitions](RESEARCH.md#metric-definitions-and-intervals).

~~~bash
./sentinel benchmark --output .sentinel-lab/detector-v2-development-final \
    research accuracy --protocol detector-v2 --split calibration
./sentinel benchmark --output .sentinel-lab/detector-v2-heldout \
    research accuracy --protocol detector-v2 --split evaluation
~~~

The default output is private and ignored by Git. The raw results include
the individual ledger, replayed alerts for each detector, expected operation
counts, per-family outcomes, and environment fingerprints. New runs receive
new run IDs and do not replace historical results.

## Held-out results

All 144 trials were scorable, with 72 per label. There were no failed or
inconclusive trials, no expected-notification deficits, and no differences
between live v2 alerts and v2 replay. All 144 retained ledger heads and all
288 version-by-trial CSV rows were checked. The three-target staggered
trials had observed write spans of 5.263–5.695 seconds and all eight alerted
under v2.

| Detector | TP | TN | FP | FN | Precision | Recall | FPR | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| V1 | 48 | 56 | 16 | 24 | 75.00% | 66.67% | 22.22% | 0.706 |
| V2 | 56 | 64 | 8 | 16 | 87.50% | 77.78% | 11.11% | 0.824 |

| Paired outcome | Neither | V1 only | V2 only | Both |
| --- | ---: | ---: | ---: | ---: |
| Malicious trials alerted | 8 | 8 | 16 | 40 |
| Benign trials alerted | 48 | 16 | 8 | 0 |

The v2–v1 differences were **+11.11 percentage points in recall** (paired
family-bootstrap 95% CI −22.22 to +44.44), **−11.11 points in FPR**
(−44.44 to +22.22), **+12.50 points in precision** (−22.87 to +44.44), and
**+0.118 in F1** (−0.170 to +0.427). The intervals cross zero. These results
identify trade-offs on the measured corpus without establishing that v2
generalizes better to other families. For v2 alone, the conditional Wilson
95% intervals were 77.23–93.53% for precision, 66.91–85.83% for recall, and
5.74–20.42% for FPR. Full intervals for both versions and individual
family results are in `summary.json`.

| Held-out family | Label | V1 alerts / 8 | V2 alerts / 8 |
| --- | --- | ---: | ---: |
| held-build-source-updates | benign | 0 | 0 |
| held-cache-repack | benign | 0 | 0 |
| held-canary-after-payload | malicious | 8 | 8 |
| held-export-archive | benign | 0 | 0 |
| held-format-on-save | benign | 8 | 0 |
| held-generated-asset-refresh | benign | 0 | 8 |
| held-index-binary-replace | malicious | 0 | 8 |
| held-index-header-patch | benign | 0 | 0 |
| held-partial-segment-overwrite | malicious | 8 | 8 |
| held-rename-before-overwrite | malicious | 8 | 0 |
| held-role-mixed-mutations | malicious | 8 | 8 |
| held-rotating-copy | benign | 0 | 0 |
| held-stage-and-replace | malicious | 8 | 8 |
| held-targeted-spaced | malicious | 0 | 8 |
| held-text-in-place-cleanup | benign | 0 | 0 |
| held-two-file-replace | malicious | 0 | 0 |
| held-workspace-reformat | benign | 8 | 0 |
| held-write-delete-sweep | malicious | 8 | 8 |

The 16 v1 atomic-save false positives became true negatives under v2. The
eight benign full asset refreshes became v2 false positives. Those same-size
multi-block binary writes share the key observations with malicious binary
overwrites. V2 eliminated all eight misses in the high-entropy index-replace
family and all eight misses in the staggered three-target family. Both
versions missed all eight two-file replacements. V2 also regressed on all
eight rename-before-overwrite trials. The production trace sees a move out of
the baseline path **before** a write, and the subsequent write is under a
new path without a baseline sample. The v2 write-then-disrupt path cannot
credit that reversed order. No thresholds or rules were changed after
reviewing the held-out results.

The local development run is
`.sentinel-lab/detector-v2-development-final/research-accuracy/71d3910c62424ba393bb6ed2828cb662/`.
It predates the final held-out staggered timing in the manifest. The
calibration families and their seeds were unchanged at freeze. The
held-out run is
`.sentinel-lab/detector-v2-heldout/research-accuracy/416c7bf705df4c82868579f1707e25f6/`.

## Validation and recommendation

ShellCheck, 9 Bats tests, 37 Python tests, both ordinary integration suites,
and SSH configuration validation passed. The tests cover benign and malicious
atomic replacements, sample-block changes, sparse-window expiry, independent
process groups, and the v2 response refusal even after changing configuration.
A new v2 incident replayed with exact alert and evidence agreement. A retained
v1 incident recomputed with no differences and reported inconclusive exact
version verification because its historical source fingerprint differed.

Keep v2 in observe mode for further research. Prioritize rename-before-write
coverage and measure benign binary regenerations under broader file and actor
mixes before considering a default change. The existing two-file blind spot,
temporal move association without cookies, bounded samples, coverage resets,
and incomplete actor visibility also limit conclusions. These measurements
apply to labeled synthetic work in one environment and do not establish
performance against real ransomware. The privileged live audit check was
unavailable to this session. The v1 containment path passed its ordinary
scope, identity, stop/recovery, and response-refusal regression tests. The
privileged study was not rerun and v2 response remains disabled.

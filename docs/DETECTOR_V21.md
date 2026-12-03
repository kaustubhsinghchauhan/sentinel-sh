# Detector v2.1 validation

V2.1 is opt-in for observation. V1 remains the default and the only version
allowed to authorize response. The v2 held-out evaluation is historical
development evidence here. It was inspected before design and is excluded
from the independent v2.1 evaluation.

## Audit of the recorded failures

I verified the retained v2 ledgers for the three named families. The
two-file family contains eight trials with two target files **each**.

| Family | Example from the historical ledger | Rule interaction |
| --- | --- | --- |
| Rename before overwrite | Seed 5923100 recorded a baseline `document-06.csv` departure, a `document-06.shifted` arrival, then a close-write at that destination. The destination had no path baseline. | V2's mutation branch requires write before disruption on a baseline path. Its content branch could not associate the destination write with the origin baseline. V1 counted the aggregate writes and rename endpoints without requiring this association. |
| Benign full binary refresh | Seed 5914100 recorded 25,951-byte assets replaced at equal size with all four sample hashes changed. Example entropy deltas range from −0.0014 to +0.0007. The malicious binary replacement trace at seed 5918100 had the same inotify operation shape and all four samples changed. | V2's same-size, high-entropy branch fired after five distinct replacements. The recorded feature classes did not distinguish the benign refresh and malicious rewrite. |
| Two-file replacement | Seed 5920100 recorded two equal-size, 6,807-byte replacements with four changed blocks and entropy increases of 3.7127 and 3.8863 bits per byte. | The entropy rule required three targets in v2 and the v1 write gate required six. Neither had separate corroboration for a two-target alert. |

## V2.1 design

The v2.1 watcher retains raw event direction and extends the bounded sample
fingerprint with the observed device/inode pair and a shallow file header hint.
These are production observations from the same file descriptor and sample
used for v2 hashes and entropy. No file contents or benchmark labels enter
the detector. Supported header signatures are WAVE, PNG, ZIP, gzip, and PDF.
A hint is neither format validation nor knowledge of a legitimate application.

- **Ordered rename lineage.** A baseline-origin departure can be linked to a
  destination with no path baseline only after a matching device/inode arrival
  within 100 ms. An unambiguous forward match can survive interleaved events.
  A following write must arrive within five seconds with the same file identity.
  The detector then evaluates the change against the origin baseline and counts
  the origin once. Known conflicting verified actors, missing observations, and
  ambiguous matches do not establish lineage. Time limits, invalidation, and
  duplicate suppression prevent indefinite propagation. The device/inode and
  event sequence are corroboration, not a kernel rename cookie or proof of who
  wrote the file.
- **Binary overwrite context.** An opaque same-size, high-entropy replacement
  burst still needs five distinct qualifying paths. It also needs path context
  spanning at least two directories and two suffixes. The suffixes are grouped
  for diversity, never used as allowlisted names. Recognized header loss also
  offers separate corroboration. Consequently an opaque homogeneous refresh
  can stay quiet, but an opaque homogeneous attack with those same features can
  stay quiet too. A diverse legitimate rebuild can still alert.
- **Low-volume corroboration.** The additional two-target branch requires two
  strong v2 overwrite signals plus the loss of a recognized baseline header on
  each target. A missing metadata field does not count as header loss. The
  existing three-target entropy, five-target binary volume, and six-target
  disruption thresholds were not lowered. A legitimate application that strips
  or converts two file headers can trigger this signal.
- The canary, sampled entropy, existing mutation rate evidence, coverage reset
  behavior, and audit verification are retained. A v2.1 incident cannot
  authorize containment even if configuration is later changed to v1 guard or
  enforce mode. Historical v1 and v2 use their own logic during replay. A
  historical source fingerprint mismatch still limits exact version
  verification.

V2.1 is configured using `"detector_version": "v2.1"` with observe mode.
Initialize a separate baseline and state directory for the new context
fields. V2 and v1 baselines remain readable, but an older baseline cannot
supply an inode or recognized header it did not record.

## Development and freeze

The [new versioned protocol](../benchmarks/detector-v21.json) separates
development and evaluation by **both** family and seed. The calibration set
contains 48 scorable trials. Before freezing evaluation, the three versions
were compared on the same live development traces.

| Development version | TP | TN | FP | FN | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| V1 | 12 | 16 | 8 | 12 | 0.545 |
| V2 | 12 | 12 | 12 | 12 | 0.500 |
| V2.1 | 20 | 16 | 8 | 4 | 0.769 |

V2.1 recovered all four shift-before-write cases and four two-wave-target
cases that v2 missed. It suppressed eight binary-refresh alerts. The four
mixed opaque rebuilds and four benign PCM exports remained or became false
positives, and the four opaque two-target replacements stayed undetected.
Those development lookalikes were deliberately retained in the protocol
design rather than hidden by a whitelist.

The detector and protocol were frozen before the evaluation run. Their SHA-256
fingerprints were respectively
`c9b7bacc107460eda2a3a7bb83dbad013f17a061f6a30c985f45f2ac8f6707a0` and
`2de24553da1357f384890dfed01dde55204f542b79e499685105c4badc0d4b3b`.
The private freeze record preserves the thresholds and development run ID.

## Independent evaluation protocol

The held-out set has ten families and six parameter draws **per label**.
Families use different workload templates and schedules, seeded contents,
and fresh fixture directories. The corpus includes real synthetic PCM
containers, opaque rebuilds, mixed directory layouts, rename-before-write,
targeted overwrites, and deliberately ambiguous benign header-removing cases.
Every trial runs the v2.1 observer against a disposable dataset and evaluates
v1, v2, and v2.1 offline on the **same captured ledger**. The study compares
the live v2.1 alerts with their replayed equivalents and reports coverage
resets, missing expected notifications, or divergence as inconclusive.
The workload is the unit of scoring and draws within a family are correlated.

Wilson intervals describe conditional trial proportions. The comparison
resamples whole scenario families within each label, pairing the detector
outcomes on every sampled trace. The 2,000-resample percentile intervals
compare v2.1 with v2, whose regressions are the subject of this milestone.
Those intervals apply to the represented family designs and this environment.
They do not estimate real ransomware coverage.

~~~bash
./sentinel benchmark --output .sentinel-lab/detector-v21-development \
    research accuracy --protocol detector-v21 --split calibration
./sentinel benchmark --output .sentinel-lab/detector-v21-heldout \
    research accuracy --protocol detector-v21 --split evaluation
~~~

Run results are local and Git-ignored. The JSON, CSV, watcher output, and
ledger artifacts include individual trial statuses, alerts, and reproducibility
metadata. Historic v1/v2 and containment outputs were left in place.

## Independent results

All 120 trials were scorable, with 60 per label. There were no expected
notification deficits, failed trials, or inconclusive trials. All 120
ledger heads and 360 version-by-trial CSV records were checked.

| Detector | TP | TN | FP | FN | Precision | Recall | FPR | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| V1 | 30 | 48 | 12 | 30 | 71.43% | 50.00% | 20.00% | 0.588 |
| V2 | 42 | 42 | 18 | 18 | 70.00% | 70.00% | 30.00% | 0.700 |
| V2.1 | 48 | 48 | 12 | 12 | 80.00% | 80.00% | 20.00% | 0.800 |

| Paired alert outcome | Neither | V2 only | V2.1 only | Both |
| --- | ---: | ---: | ---: | ---: |
| Malicious | 6 | 6 | 12 | 36 |
| Benign | 36 | 12 | 6 | 6 |

V2.1 versus v2 improved recall by 10 percentage points, with a paired
family-bootstrap 95% interval of −20.00 to +40.25 points. FPR changed by
−10 points (−40.00 to +20.00), precision by +10 points (−18.18 to +37.50),
and F1 by +0.100 (−0.167 to +0.372). Versus v1, recall increased by
30 points (0 to +60.00) and FPR was unchanged (−40.00 to +40.00).
V2.1's conditional Wilson intervals were 68.22–88.17% for both precision
and recall, and 11.83–31.78% for FPR. Conditional trial intervals do not
replace the paired family intervals.

| Held-out family | Label | V1 alerts / 6 | V2 alerts / 6 | V2.1 alerts / 6 |
| --- | --- | ---: | ---: | ---: |
| independent-atomic-config-replace | malicious | 6 | 6 | 6 |
| independent-binary-index-correction | benign | 0 | 0 | 0 |
| independent-canary-with-payload | malicious | 6 | 6 | 6 |
| independent-cross-tree-page-rewrite | malicious | 0 | 6 | 6 |
| independent-editor-swap-series | benign | 6 | 0 | 0 |
| independent-export-doc-bundle | benign | 0 | 0 | 0 |
| independent-file-slice-overwrite | malicious | 6 | 6 | 6 |
| independent-homogeneous-page-rewrite | malicious | 0 | 6 | 0 |
| independent-incidence-mixed-damage | malicious | 6 | 6 | 6 |
| independent-inplace-log-repack | benign | 0 | 0 | 0 |
| independent-mixed-library-regenerate | benign | 0 | 6 | 6 |
| independent-move-and-touch | benign | 6 | 0 | 0 |
| independent-opaque-index-refresh | benign | 0 | 6 | 0 |
| independent-paced-text-targets | malicious | 0 | 6 | 6 |
| independent-raw-audio-migration | benign | 0 | 0 | 6 |
| independent-shift-rewrite-sweep | malicious | 6 | 0 | 6 |
| independent-two-untyped-targets | malicious | 0 | 0 | 0 |
| independent-two-valid-wave-edits | benign | 0 | 0 | 0 |
| independent-two-wave-targets | malicious | 0 | 0 | 6 |
| independent-voice-track-batch | benign | 0 | 6 | 0 |

Observed gains over v2 were six recovered rename-before-overwrite alerts
and six recovered two-target WAVE-replacement alerts. All six legitimate
header-preserving batch WAVE refreshes and six uniform opaque index
refreshes stopped alerting. The six heterogeneous legitimate rebuilds
still alerted, and all six legitimate raw-audio migrations became new
false positives. The six opaque two-target attacks remained undetected, and
the six homogeneous malicious page rewrites that v2 caught now stayed quiet.
The mixed-tree binary attacks, atomic malicious replacements, paced text
targets, canary incidents, partial overwrites, and mixed mutations stayed
detectable. These are new corpus results. They do not retroactively rescore the
older 144-trial evaluation.

The development run is
`.sentinel-lab/detector-v21-development/research-accuracy/6372da6f81a94d8382f53afbb60f5dee/`.
The held-out run is
`.sentinel-lab/detector-v21-heldout/research-accuracy/fd8ade45b8cd4987b3234500e674245c/`.
It contains `summary.json` for the primary v2 comparison and
`comparison-vs-v1.json` for the supplemental paired comparison. The
additional summary uses the same retained trials and does not rerun the
workloads.

## Validation and promotion decision

ShellCheck, 9 Bats tests, 45 Python unit tests, both ordinary integration
suites, and SSH configuration validation passed. The ordered-lineage tests
include interleaving, duplicates, reversed and missing endpoints, conflicting
file identities, and uncertain baselines. The held-out run checked live/offline
v2.1 parity on every scorable trial. A retained v2.1 incident also verified and
matched through the offline CLI. Replaying the full historical 144-trace v2
dataset reproduced every recorded v1 and v2 ablation alert exactly.

**Keep v2.1 opt-in and observe-only.** It addresses the measured
rename-before-write blind spot and gives a narrow two-target signal, but
trades one opaque binary failure class for another. None of the paired
improvements versus v2 establishes superiority across unseen families.
Temporal move matching can fail when an endpoint is missed or delayed.
The first 64 KiB sample can miss changes elsewhere. Header hints and
directory/suffix diversity can be imitated by benign or malicious software.
No audited containment experiments were rerun. Live audit status requires
privileges unavailable to this session. The ordinary v1 integration tests
still exercise pidfd, scope, and recovery, and v2.1 is barred from response.

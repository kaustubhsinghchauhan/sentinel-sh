# Sentinel-Sh on Linux: Detection, first-stop containment, and forensic replay in a disposable VM

## Abstract and keywords

Sentinel-Sh observes filesystem changes, correlates behavioral signals, and
records evidence for replay. We consolidated four distinct evaluation corpora
and independently reproduced their confusion matrices from retained trial
records and ledger replay. On its 240-trial corpus, v1 detected 94 of 120
simulated malicious trials and alerted on 17 of 120 benign trials. V2 and v2.1
changed the balance of misses and false alarms in their paired comparisons.
The candidate-versus-predecessor confidence intervals for recall, false-positive
rate and F1 included or touched zero. In a separate authorized containment
study, 28 of 30 matched pairs were eligible for analysis. At first confirmed
stop, the enforce arms had produced 67.19% fewer fixture files and 67.84%
fewer bytes than matching completed observe arms. Both failed pairs had a
second stop pending after the first recovery. These results describe synthetic
behavior in one Linux VM and support continued observe-only evaluation of v2
and v2.1.

**Keywords:** Linux inotify, behavioral detection, auditd, pidfd, forensic
replay, paired experiments, cluster bootstrap.

## Research motivation and problem statement

Changes associated with ransomware can overlap ordinary backup, archive,
editor and data-conversion activity. The research asks whether bounded
filesystem evidence can distinguish some of those patterns, whether an
independently attributed response can interrupt a registered synthetic
worker, and whether the resulting decisions can be inspected and replayed.
SSH correlation and namespace filtering share parts of the runtime but are
outside the classification corpora below.

## Threat model and system scope

Files, event timing and filenames can be untrusted. The operator controls
the disposable VM, trusted checkout, private state, audit log, and lab
namespaces. Workload labels describe generated fixture behavior. The studies
used no live malware, production data, or network attacks. A same-UID state
writer, a malicious privileged operator, or mutable namespace/cgroup
authority can invalidate trust assumptions. Only v1 can authorize a response,
and observe is the default. [Security audit](SECURITY_AUDIT.md)

## Architecture and detector generations

The Bash launcher starts a Python watcher. Recursive inotify supplies
events, periodic reconciliation checks persistent state, and baseline
comparison computes content hashes and sample entropy. Regular file samples
are bounded, with a full hash for the canary. The ledger records sensor
inputs, attribution and incidents with sequence numbers and chained hashes.
Live shadow mode sends the same file evidence record to each selected
detector. Its alerts cannot actuate a response.

- **V1** combines six distinct writes in five seconds with four entropy
  rises of at least 1.5 bits per byte or six distinct renamed/deleted paths.
  Canary changes are a separate signal. The ablations isolate which signals
  contribute to the observed classifications. [V1 implementation](../lib/detection.py)
- **V2** adds a sparse content branch for three comparable-size paths over
  20 seconds, and a five-path branch for strong same-size binary changes
  measured by block hashes. It distinguishes likely editor replacements
  and considers ordered write-then-mutation evidence on baseline paths.
  Temporal association has no inotify rename cookie. [V2 design](DETECTOR_V2.md#versioned-design-and-evidence)
- **V2.1** adds forward move lineage corroborated by device/inode, path
  diversity for opaque binary bursts, and a two-target route requiring
  strong content change with recognized header loss. Header signatures
  are shallow hints. Conflicts and gaps can prevent lineage from qualifying.
  [V2.1 design](DETECTOR_V21.md#v21-design)

Process response rechecks live identity and eligible audit evidence,
persists an intent, then uses a pidfd to stop the registered worker.
Recovery is action-specific. This is a lab response path with the
constraints in the [operations manual](OPERATIONS.md).

## Research questions and hypotheses

| Question | Expected observation |
| --- | --- |
| Does v1 correlation add information? | The full detector finds more simulated malicious trials than canary-only and alerts on fewer benign trials than file-rate-only. |
| How do v2 and v2.1 change errors on paired traces? | Sparse and binary features recover some v1 misses. Lineage and header context recover or suppress some v2 outcomes, with possible new errors. |
| Does first-stop intervention interrupt fixture output? | With verified attribution, matched enforce arms produce fewer files and bytes before their first stop than completed observe arms. |
| What coverage and resource cost is observable? | Expected-operation deficits, resets and watcher resource use vary with the offered workload. Measure the watcher-exit control separately. |
| Can decisions be audited? | Retained inputs reproduce alert and evidence references, and ledger corruption or broken references cause verification to fail. |

## Experimental environment and reproducibility

The main retained studies recorded Ubuntu 26.04 LTS, AArch64 with four
logical CPUs, kernel `7.0.0-44-generic`, and Python 3.14.4. The main runs
declared base commit `8d6d504f3c1b05f68d07091af0ecb3ccd4f16d1e` with dirty
worktrees. The Phase 3 pilot declared `f2e88ad215a5fd3cde4d011c45a68ce9641d48e4`
plus local changes. The commit IDs alone cannot reconstruct those revisions.
Saved manifests were hash-checked. Retained v2, v2.1 and independent freeze
fingerprints match the corresponding evaluation metadata. Matching metadata
and replay establish internal consistency. The exact dirty source trees and
the execution environment cannot be reconstructed from those hashes alone.
The [reproduction guide](REPRODUCIBILITY.md) gives run IDs, seeds and commands.

## Dataset design, calibration and held-out methodology

| Corpus | Development | Held-out evaluation and unit |
| --- | --- | --- |
| Phase 3 pilot | 16 trials | 24 trials across eight shared designs and distinct seeds. A functionality study. |
| Research v1 | 48 trials, two draws per family | 240 trials, 10 draws in each of 24 families, balanced by label. The family designs are shared with calibration. The seed draws are disjoint. |
| V2 | 44 trials in 11 development families | 144 trials, eight draws in each of 18 distinct held-out families, balanced by label. |
| V2.1 | 48 trials in 12 development families | 120 trials, six draws in each of 20 distinct held-out families, balanced by label. |
| Independent Linux tools | Separate recipe smoke check, outside scoring | 56 evaluation-only trials, four draws per family across six behavioral-simulation and eight benign tool families. |

The v2 development sweep informed the frozen sparse-content rule. V2.1
development informed the lineage and content corroboration design. The
independent protocol starts from frozen detectors. It builds inputs and
invokes fixed tool recipes independently of the earlier workload generator.
The pilot and v1 ablations replay the same per-trial inputs. The v2/v2.1
comparisons run the candidate live and replay every version on that trace.
The tool study runs all versions together in shadow mode and checks replay.

One alert within the scored window makes a trial positive. Expected
operations form a path-and-operation contract. A deficit, coverage reset or
replay disagreement can make a trial inconclusive. Classifications use
scorable trials. A failed, skipped or inconclusive trial contributes to
status counts and is excluded from the confusion matrix. All requested
evaluation trials were scorable.

Precision is TP/(TP+FP), recall is TP/(TP+FN), FPR is FP/(FP+TN), and F1
is 2TP/(2TP+FP+FN). A zero denominator is undefined. Tables round metrics
to three decimals and keep the corpora separate.

## Detection v1 evaluation — 240 trials

| Detector | TP | TN | FP | FN | Precision | Recall | FPR | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Canary-only | 20 | 120 | 0 | 100 | 1.000 | 0.167 | 0.000 | 0.286 |
| File-rate-only | 94 | 33 | 87 | 26 | 0.519 | 0.783 | 0.725 | 0.625 |
| Canary-plus-entropy | 56 | 120 | 0 | 64 | 1.000 | 0.467 | 0.000 | 0.636 |
| Full behavioral | 94 | 103 | 17 | 26 | 0.847 | 0.783 | 0.142 | 0.814 |

The full detector gained 61.67 percentage points of recall over canary-only
(paired family 95% CI +36.67 to +85.00 points) and had 70 fewer false positives
than file-rate-only on these traces. All 17 false positives were benign
atomic saves. The high-entropy binary overwrite and few-targeted-writes
families were missed in all ten trials each. [V1 results](RESEARCH.md#observed-results)

## Detector v2 comparison — 144 trials

| Detector | TP | TN | FP | FN | Precision | Recall | FPR | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| V1 | 48 | 56 | 16 | 24 | 0.750 | 0.667 | 0.222 | 0.706 |
| V2 | 56 | 64 | 8 | 16 | 0.875 | 0.778 | 0.111 | 0.824 |

V2 detected all eight staggered targeted-write and eight high-entropy
index-replacement trials that v1 missed. It stopped alerting on the 16
benign atomic-save trials, flagged eight benign asset refreshes, and missed
all eight rename-before-overwrite cases detected by v1. Both missed all
eight two-file replacements. [V2 held-out results](DETECTOR_V2.md#held-out-results)

## Detector v2.1 comparison — 120 trials

| Detector | TP | TN | FP | FN | Precision | Recall | FPR | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| V1 | 30 | 48 | 12 | 30 | 0.714 | 0.500 | 0.200 | 0.588 |
| V2 | 42 | 42 | 18 | 18 | 0.700 | 0.700 | 0.300 | 0.700 |
| V2.1 | 48 | 48 | 12 | 12 | 0.800 | 0.800 | 0.200 | 0.800 |

V2.1 recovered six rename-before-overwrite and six two-target WAVE trials
missed by v2. It suppressed six benign header-preserving audio and six
uniform opaque-index false positives, while six benign raw-audio migrations
became false positives. Six homogeneous malicious page rewrites became
misses, and six untyped two-target trials remained misses.
[V2.1 held-out results](DETECTOR_V21.md#independent-results)

## Independent Linux-tool evaluation — 56 trials

| Detector | TP | TN | FP | FN | Precision | Recall | FPR | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| V1 | 16 | 16 | 16 | 8 | 0.500 | 0.667 | 0.500 | 0.571 |
| V2 | 16 | 20 | 12 | 8 | 0.571 | 0.667 | 0.375 | 0.615 |
| V2.1 | 20 | 28 | 4 | 4 | 0.833 | 0.833 | 0.125 | 0.833 |

The benign side includes build, archive overlay, rsync, package payload
staging, staged saves and audio and binary-cache operations. The simulated
side uses separately constructed file recipes. All recorded commands
returned zero. V2 and v2.1 agreed on 36 of 56 trial classifications. Of
68 triggers with any alert, 64 had a disagreement among the three
versions at that trigger. Trigger and trial agreement measure different
things. V2.1 still alerted on four benign raw-audio exports and missed
four homogeneous binary rewrite simulations detected by v2.
[Independent study](INDEPENDENT_WORKLOADS.md#observed-results)

## Matched containment effectiveness — 28 of 30 pairs

The archived, authorized v1 study used 30 matched seeds with one registered
32-output worker. Each pair compared the completed observe arm with the
enforce arm at its first confirmed stop. The outcome counts fixture files
and the actual bytes present then, including partial files. The 30 observe
arms completed. Twenty-eight enforce arms supplied complete successful
records, including confirmed stop and recovery. Both failed enforce arms
are excluded from first-stop effects and primary latency estimates.

| Outcome, 28 valid pairs | Observe at completion | Enforce at first stop | Avoided at first stop | Relative reduction, paired 95% CI |
| --- | ---: | ---: | ---: | --- |
| Files | 896 | 294 | 602 | 67.19% [66.63%, 67.75%] |
| Bytes | 6,068,142 | 1,951,398 | 4,116,744 | 67.84% [66.26%, 69.51%] |

The estimand is 1 − sum(enforce first stop)/sum(observe completion).
The intervals use 20,000 paired percentile resamples with seed 202601
and recompute the ratio of sums on each draw. Median paired differences
were 21.5 files [21, 22] and 148,000.5 bytes [140,844.8, 151,767.0], using
2,000 pair-level percentile resamples. These are complete-case estimates
for this worker and policy. After recovery, the worker resumed and the 28
valid pairs had matching final payload fingerprints. First-stop reduction
therefore describes a reversible interruption of synthetic output.
[Containment analysis](CONTAINMENT_RESULTS.md#damage-comparison)

## Original lifecycle failures and corrected regression

Seeds **70044** and **70052** each had a verified stop and release followed by
a second recorded stop of the same worker. Their first stops and recoveries
are at sequence 41 and 59 in the respective enforce ledgers. The second stops
are at sequence 138 and 143, respectively. Neither had a second recorded
recovery. The original harness tracked the first action and its pending-action
assertion exposed the second. The failed arm records omit first-stop file
and byte snapshots. Event counts cannot recover those measurements.

The revised harness stores the first snapshot, reconciles every action linked
to its registered worker, and quiesces the watcher before its final pending
check. The operator-reported live regression for the two seeds passed
**2/2**. The historical run directory exists with restricted access.
Phase 4.3 verified the original failure ledgers and ran the ordinary
lifecycle tests, but could not inspect the corrected live outputs. The
corrected regression does not replace the two original failures or alter
the denominator of 28. [Original failures](CONTAINMENT_RESULTS.md#failure-analysis),
[Harness correction](RESEARCH.md#repeated-action-regression)

## Detection and response latency

Detection values below end at the first triggering observation and start at
the recorded workload start. They are conditional on detected simulated
malicious trials. Misses have undefined latency. Values include workload
pacing, and detectors in the same corpus can detect different trial subsets.

| Corpus and detector | Detected trials | Median (ms) | p90 (ms) | p95 (ms) |
| --- | ---: | ---: | ---: | ---: |
| Research v1, full | 94 | 44.431 | 119.036 | 420.885 |
| V2 corpus, v1 | 48 | 84.245 | 220.435 | 296.209 |
| V2 corpus, v2 | 56 | 70.681 | 5,283.159 | 5,479.802 |
| V2.1 corpus, v1 | 30 | 71.693 | 283.844 | 364.694 |
| V2.1 corpus, v2 | 42 | 101.798 | 1,460.271 | 1,725.700 |
| V2.1 corpus, v2.1 | 48 | 99.639 | 1,362.277 | 1,681.853 |
| Tool corpus, v1 | 16 | 126.632 | 139.242 | 141.045 |
| Tool corpus, v2 | 16 | 44.373 | 57.075 | 59.268 |
| Tool corpus, v2.1 | 20 | 55.020 | 76.844 | 77.070 |

The family-bootstrap median intervals for the primary detectors in row
order by corpus were [20.708, 69.264], [49.524, 165.618], [25.864, 223.352],
and [1.094, 74.521] ms. The earlier Phase 3 pilot's full v1 median live
incident time was 1.395 ms over nine detected simulated malicious trials.
Its endpoint uses the incident timestamp, which precedes its ledger fsync.

| Containment endpoint, 28 valid pairs | Median (ms) | p90 (ms) | p95 (ms) | Median paired 95% CI (ms) |
| --- | ---: | ---: | ---: | --- |
| Observe, first observation to incident | 189.721 | 207.882 | 215.202 | [183.463, 195.428] |
| Enforce, first observation to incident | 195.097 | 208.469 | 213.445 | [184.696, 199.788] |
| Enforce, incident to confirmed stop | 184.581 | 192.828 | 193.277 | [181.854, 188.746] |
| Enforce, first observation to confirmed stop | 379.254 | 393.124 | 397.040 | [371.536, 385.194] |
| Enforce, recovery operation | 0.219 | 0.252 | 0.292 | [0.211, 0.233] |

Containment timing starts at the first fixture observation. The stop record
follows kernel confirmation. Recovery timing covers the operation itself and
excludes waiting for a recovery request. Median intervals use 2,000
pair-level percentile draws. [Historical timing endpoints](CONTAINMENT_RESULTS.md#latency-distributions)

## CPU, memory, and watcher coverage

The overhead study used four paired seeds per condition. Elapsed and driver
CPU differences subtract observer-off from observer-on. The intervals below
are 2,000 paired percentile resamples of the median. Watcher process
measurements exclude the inotify child and the driver process.

| Condition | Elapsed median delta and 95% CI (ms) | Driver CPU median delta and 95% CI (ms) | Watcher CPU median (s) | Peak RSS median (KiB) | Median observed ops/s |
| --- | --- | --- | ---: | ---: | ---: |
| Idle | 1.109 [−0.560, 2.258] | −0.011 [−0.042, 0.031] | 0.020 | 26,400 | 0 |
| Medium | −2.419 [−3.072, 0.473] | 0.867 [0.797, 1.124] | 0.040 | 27,026 | 866 |
| Heavy | 1.285 [−0.661, 2.027] | 1.924 [0.526, 2.224] | 0.220 | 27,742 | 9,195 |
| Pressure | 3.822 [1.134, 10.028] | 3.745 [1.131, 4.543] | 2.005 | 30,982 | 3,435 |

All 16 ordinary pairs were scorable, with the expected operation contract
satisfied. Each pressure trial observed all 6,400 planned operation flags.
The lower throughput under pressure cannot establish a saturation or loss
threshold. Four deliberate watcher-exit cases had no telemetry for their 64
expected writes each. They are excluded from overhead estimates. Four pairs
per condition and one host constrain the precision of these resource results.
[V1 overhead methods and results](RESEARCH.md#c-overhead-and-reliability)

Independent shadow profiling counted 1,077 timed calls per version,
including unscored barrier observations. Total detector thread CPU for
v1/v2/v2.1 was 9.128/6.179/9.716 ms, and wall time was
8.182/5.702/9.324 ms, with separate measurement boundaries. The shared
shutdown-profile peak RSS was 27,556 KiB median and 28,200 KiB maximum.
The pre-shutdown watcher CPU median was 0.030 s per trial. Shared memory
cannot be apportioned per detector from these measurements.

## Forensic replay and evidence-chain validation

Phase 4.3 read retained ledgers, compared stored heads, checked alert
references backward from their trigger, and replayed recorded inputs.
All 560 ledgers from the four requested accuracy evaluations reproduced
their version-specific alerts and evidence lists. Candidate live alerts
matched replay in the v1, v2 and v2.1 benchmark protocols. All three versions
matched their recorded shadow decisions in the tool corpus. The corresponding
CSV alert counts matched the trial records. The four ordinary shadow fixture
ledgers and all 60 original containment arm ledgers also verified. The
original containment CSV matched arm status and first-stop measurements where
present. Verified-attribution rechecks in its ledgers linked each stop to
the registered worker.

The separate Phase 3 pilot reproduced 16 calibration and 24 evaluation
ledgers and alert lists. An entropy-burst repeat (seed 101) matched its
dataset hash, planned and observed counts, and trial classifications.

| Phase 3 pilot evaluation variant | TP | TN | FP | FN | Precision | Recall | FPR | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Canary-only | 3 | 15 | 0 | 6 | 1.000 | 0.333 | 0.000 | 0.500 |
| File-rate-only | 6 | 3 | 12 | 3 | 0.333 | 0.667 | 0.800 | 0.444 |
| Canary-plus-entropy | 6 | 15 | 0 | 3 | 1.000 | 0.667 | 0.000 | 0.800 |
| Full behavioral | 9 | 15 | 0 | 0 | 1.000 | 1.000 | 0.000 | 1.000 |

Pilot full-detector Wilson 95% intervals were [0.701, 1.000] for precision
and recall and [0.000, 0.204] for FPR. The pilot shares designs across
its splits and is separate from the 240-trial evaluation.
[Phase 3 methods](PHASE3.md)

An unkeyed chain checks the internal consistency of retained records.
Someone able to replace an entire stream can rewrite its provenance or
truncate at a valid boundary. Low-level replay parity on retained inputs
also differs from exact historical version verification. The CLI can
mark replay inconclusive when the installed detector fingerprint differs
or session metadata is incomplete. No current live sensor was used to
replay historical decisions.

## Live inotify and auditd shadow validation

The ordinary inotify run recorded four successful fixtures and 33 of 33
planned operations. The detectors saw 37 profiled inputs each including
end barriers. Four ledger heads, alert lists and evidence references
replayed successfully. No response records were present. Audit attribution
was unavailable for all 33 planned observations by design.

| Fixture | Observed / expected | V1 alerts | V2.1 alerts | First triggering observation V1 / V2.1 (ms) |
| --- | --- | ---: | ---: | --- |
| Isolated audit probes | 6 / 6 | 0 | 0 | — / — |
| Dense text replacements | 6 / 6 | 1 | 1 | 156.771 / 62.165 |
| Sparse text replacements | 3 / 3 | 0 | 1 | — / 62.537 |
| Staged editor saves | 18 / 18 | 1 | 0 | 9.477 / — |

The operator later reported **4/4** successful authorized live auditd
shadow fixtures and restored audit rules. The earlier versioned shadow
report ends at the ordinary run. The separate authorized artifact directory
was unreadable to the Phase 4.3 account. Per-operation attribution, before
and after rule fingerprints, and kernel audit loss counters could not be
rechecked for that later run. Original watcher attribution and later
rechecks are distinct measurements. The shadow fixture count cannot estimate
general audit reliability or attribute system-wide loss.

[Shadow design and earlier results](SHADOW_AUDIT.md)

## Statistical uncertainty and threats to validity

Wilson score 95% intervals use the relevant trial denominator for precision,
recall and FPR. They describe conditional binomial variation. They do not
account for repeated draws sharing a family. The primary accuracy comparison
uses 2,000 label-stratified, whole-family percentile resamples (seed 202601),
retaining each family's scored trials and pairing detectors on the same
resample. F1 and differences use that family bootstrap. A nominal confidence
interval cannot account for unrepresented families or workloads.

| Corpus, primary detector | Wilson precision 95% CI | Wilson recall 95% CI | Wilson FPR 95% CI |
| --- | --- | --- | --- |
| V1 full | [0.768, 0.902] | [0.701, 0.848] | [0.090, 0.215] |
| V2 | [0.772, 0.935] | [0.669, 0.858] | [0.057, 0.204] |
| V2.1 | [0.682, 0.882] | [0.682, 0.882] | [0.118, 0.318] |
| Tool corpus, v2.1 | [0.641, 0.933] | [0.641, 0.933] | [0.050, 0.281] |

For comparison, the v1 full family intervals were [0.689, 1.000] for
precision, [0.550, 0.967] for recall, [0.000, 0.342] for FPR and
[0.646, 0.943] for F1.

| Within-corpus candidate minus comparator | Precision change (points) | Recall change (points) | FPR change (points) | F1 change |
| --- | --- | --- | --- | --- |
| V2 evaluation, v2 − v1 | +12.50 [−22.87, +44.44] | +11.11 [−22.22, +44.44] | −11.11 [−44.44, +22.22] | +0.118 [−0.170, +0.427] |
| V2.1 evaluation, v2.1 − v2 | +10.00 [−18.18, +37.50] | +10.00 [−20.00, +40.25] | −10.00 [−40.00, +20.00] | +0.100 [−0.167, +0.372] |
| V2.1 evaluation, v2.1 − v1 | +8.57 [−30.00, +48.89] | +30.00 [0.00, +60.00] | 0.00 [−40.00, +40.00] | +0.212 [−0.041, +0.502] |
| Tools, v2.1 − v2 | +26.19 [0.00, +60.00] | +16.67 [−33.33, +66.67] | −25.00 [−62.50, 0.00] | +0.218 [−0.167, +0.624] |
| Tools, v2.1 − v1 | +33.33 [−8.57, +70.00] | +16.67 [0.00, +50.00] | −37.50 [−87.50, +12.50] | +0.262 [0.000, +0.556] |

These are nominal 95% paired family intervals, without multiplicity
adjustment. Each listed interval includes or touches zero. The
represented families share one VM and the designed class ratios differ from
deployment prevalence. Precision depends on that mix. Containment resamples
matched seeds for one workload family and excludes failed arms. The
intervals cannot account for missing outcomes or deployment differences.
The results support observed within-corpus differences and leave
generalization uncertain.

## Negative results and known blind spots

Small or slow modifications, changes beyond the sampled data, and ambiguous
move sequences can evade observation or correlation. Benign bulk operations
can mimic the same rates, sampled content changes and header loss as a
simulated attack. Context that suppresses uniform benign refreshes also
suppresses some homogeneous damage patterns. The tool study illustrates
both errors with the raw-audio and opaque-rewrite families. Reconciliation
covers persistent state and cannot recover every original inotify event.
Expected-operation counts are lower bounds for selected outputs. Observing
them cannot establish zero loss, even with no recorded overflow. The latency
data condition on success and cannot express the impact of undetected trials.

## Security assumptions and current release blockers

The Phase 4.1 audit recorded 14 findings (0 critical, 4 high, 8 medium,
2 low), including privilege and state assumptions, cgroup membership
authority and evidence provenance. Phase 4.2 local ordinary checks passed.
Post-fix live auditd containment and rule restoration, nftables scope and
expiry, and the privileged SSH checks remain pending. Earlier authorized
runs used historical artifacts and do not close these checks. Hosted CI and
clean package provisioning remain pending. The optional freezer requires
a dedicated validation harness and enforced membership authority.
Untrusted multi-user deployment and external forensic claims require
privilege separation and independently authenticated evidence.
[Security audit](SECURITY_AUDIT.md),
[Operations manual](OPERATIONS.md),
[Release checklist](RELEASE_CHECKLIST.md)

## Discussion, conclusion and future work

V1 correlation gave a useful precision–recall trade-off against the
ablations on its own corpus. V2 and v2.1 exposed specific gains and regressions
in later paired evaluations. The limited number of families and ambiguous
benign lookalikes argue for keeping both candidates observe-only.
Authorized v1 containment interrupted output before a reversible stop in
a bounded matched experiment. Recovery allowed the workload to finish.
Further research should add independent hosts and artifact sets, broaden
benign coverage, measure telemetry loss with an independent instrument,
and evaluate lifecycle and attribution with an approved isolated harness.
The evidence supports lab experimentation with synthetic behaviors.

## Reproducibility appendix and references

### Calibration checks

These retained development configurations replayed to the following
classification tables. The v2 sweep alternatives in the freeze record were
development-only. Phase 4.3 checked their recorded counts and did not
recreate the alternate settings.

| Calibration corpus and detector | TP | TN | FP | FN | Precision | Recall | FPR | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Phase 3 pilot, full v1 | 6 | 10 | 0 | 0 | 1.000 | 1.000 | 0.000 | 1.000 |
| Research v1, full v1 | 20 | 21 | 3 | 4 | 0.870 | 0.833 | 0.125 | 0.851 |
| V2 development, v1 | 12 | 20 | 4 | 8 | 0.750 | 0.600 | 0.167 | 0.667 |
| V2 development, v2 | 19 | 20 | 4 | 1 | 0.826 | 0.950 | 0.167 | 0.884 |
| V2.1 development, v1 | 12 | 16 | 8 | 12 | 0.600 | 0.500 | 0.333 | 0.545 |
| V2.1 development, v2 | 12 | 12 | 12 | 12 | 0.500 | 0.500 | 0.500 | 0.500 |
| V2.1 development, v2.1 | 20 | 16 | 8 | 4 | 0.714 | 0.833 | 0.333 | 0.769 |

### References

- [Reproduction guide and evidence inventory](REPRODUCIBILITY.md)
- [GitHub-facing research summary](RESEARCH_SUMMARY.md)
- Versioned primary sources [Phase 3](PHASE3.md), [v1](RESEARCH.md),
  [v2](DETECTOR_V2.md), [v2.1](DETECTOR_V21.md),
  [independent workloads](INDEPENDENT_WORKLOADS.md),
  [containment analysis](CONTAINMENT_RESULTS.md), and [shadow validation](SHADOW_AUDIT.md).
- Wilson, E. B. (1927). *Probable Inference, the Law of Succession, and
  Statistical Inference*. Journal of the American Statistical Association,
  22(158), 209–212. [Original paper](https://www.jstor.org/stable/2276774)
- Efron, B. (1979). *Bootstrap Methods: Another Look at the Jackknife*.
  The Annals of Statistics, 7(1), 1–26. [Original paper](https://doi.org/10.1214/aos/1176344552)

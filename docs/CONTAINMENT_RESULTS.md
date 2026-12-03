# Privileged containment benchmark analysis

Run `dfe5a02517eb44e6979fc1f422d51e4a` evaluated 30 matched seeds of one
paced synthetic workload. **Twenty-eight pairs passed the full protocol.
Two failed the final pending-recovery check after a second automatic stop.**
The 28 valid pairs support a conditional reduction in fixture files and bytes
created by the first confirmed stop. They do not establish end-to-end response
reliability or effectiveness against real ransomware.

## Data and verification

The operator ran the authorized study in Ubuntu 26.04 on AArch64, kernel
`7.0.0-44-generic`, with auditd. The recorded Git commit is
`8d6d504f3c1b05f68d07091af0ecb3ccd4f16d1e` with a dirty worktree. The
detector fingerprint `575ce0fabd07a62b12e55f430fe3ebbb8ff1163d7e97784cccc65d479c7c763b`
matches the local source. The run records protocol SHA-256
`a6d3b4279fc9b663e292a2297d80ecd35b0dbb3b609b86e8de703b65e20fe296`.

I read the operator's private copy under `.sentinel-lab/containment-review.4ZO5G7Le/`.
I matched all 30 JSON pairs to their 60 CSV arm rows, verified all 60
retained ledger hash chains, and checked each watcher output record against its
ledger. Each worker report matched the registered identity and seed. Every recorded stop
used that identity and referenced verified attribution rechecks. Reported
ledger heads matched the verified heads for all 58 successful arms. The
complete-case summary reproduced the supplied `summary.json`. The source
artifacts and their private copy were left unchanged.

| Unit | Successful | Failed | Skipped | Inconclusive | Incomplete records |
| --- | ---: | ---: | ---: | ---: | ---: |
| Pairs | 28 | 2 | 0 | 0 | 0 |
| Observe arms | 30 | 0 | 0 | 0 | 0 |
| Enforce arms | 28 | 2 | 0 | 0 | 0 |

The two failed arm records are present but omit the damage snapshots and
other success-only fields. They are explicitly excluded from the paired effect
and primary latency estimates. An `ok` pair means both arms passed,
the seeded dataset and final payload fingerprints matched, and the enforce
arm confirmed stop, release, repeat recovery, and no pending action. A
`failed` pair means an arm raised an exception. It does not identify the
stage without the arm logs.

## Failure analysis

Both failed pairs used the same workload family as the successful pairs:
one registered worker writing and renaming 32 seeded synthetic payloads
with seeded pacing in a disposable directory. Both ran **enforce first,
observe second**. The enforce configuration used the system audit log and
`behavioral_min_mutations=3`. Its normalized configuration hash derived
from the harness is
`0ae3ba45ec7029632c8b7e397c7cb32e435f02e1fbc2a89ef3ce1ecbad378b4e`.
The observe arm used the same threshold and audit input with mode
`observe`, hash
`b9bf3b8dc70980529ae989498c3a897fb81d0f64a8a31d9f189c19dab4c8bb12`.
The per-session configuration hashes below come directly from each failed
enforce arm's ledger and include its disposable paths.

| Pair | Seed | Enforce session configuration SHA-256 | Recorded failure reason |
| --- | ---: | --- | --- |
| `response-70044` | 70044 | `94af07d7812ea7beb0e600b1a9c228ea90d8db8f3f06a193072c7ada50a800ff` | `lab response state still shows pending recovery` |
| `response-70052` | 70052 | `adcbfd5208edd5b3dae7a8ab35883c02c1126b6c9f72b858b189d34f6eea0336` | `lab response state still shows pending recovery` |

| Pair | First incident → confirmed stop → recorded release (sequence IDs) | Periodic reconciliation | Second incident → confirmed stop | Second action |
| --- | --- | --- | --- | --- |
| `response-70044` | 23 → 41 → 59 | 102, one differing path | 120 → 138 | `3eaff39f-39b9-4a19-b41a-193215130b94` |
| `response-70052` | 23 → 41 → 59 | 103, one differing path | 123 → 143 | `714c5ec4-71e8-401b-bd5b-a39b54adef19` |

The first actions each had five qualifying verified rechecks and a
`recovered` record with outcome `released`. Both worker logs contain
`study_complete`. The subsequent periodic reconciliation recorded a
difference, and the matching watcher code resets its behavioral detector on
that condition. New file evidence then produced a second incident. The
second stops had five and six qualifying verified rechecks respectively and
both targeted the original registered worker. Neither second action has a
`recovered` or recovery-error record.

This is a **response-lifecycle failure in the harness**. Initial detection,
attribution, containment, and first recovery all succeeded. The harness keeps
only the first action ID and retries recovery for that ID in its cleanup.
Its final pending-action assertion correctly caught the subsequent stop.
There is no recorded failed recovery attempt for either second action. The
cleanup code can send a direct SIGCONT before terminating its own fixture,
but that is not a recorded recovery of the pending action. These failed
pairs remain failures.

The exact missing measurements are in `run.json` and the corresponding
`trials.csv` rows: `trials[13].enabled` for seed 70044 and
`trials[21].enabled` for seed 70052 contain only `status` and `reason`.
In particular, the first-stop `files_modified`, `bytes_modified`, and
`final` snapshot are absent. The watcher ledgers do not provide a filesystem
snapshot at that instant, so those outcomes cannot be reconstructed from file
event counts. Their observe arms completed 32 files and 206,442 bytes and
32 files and 206,118 bytes respectively. The enforce ledgers do preserve
first-action timing (below) and the second-action evidence. No file in the
private copy was unreadable.

**Narrow correction for a future approved run:** Quiesce the disposable
watcher before the final pending-state check and reconcile every action ID
linked to that exact registered fixture. Recover outstanding actions through
the existing verified recovery path and record any additional stops as
separate lifecycle outcomes. Persist the first-stop snapshot and timestamps
before later assertions so a lifecycle failure retains its measurements.
Add a focused harness regression for a second stop after first recovery.
Keep the current failure assertion, detector thresholds, and authorization
checks. No code or outcome labels were changed in this analysis.

## Damage comparison

Each pair compares the observe arm at completion with its matched enforce
arm at the first confirmed stop. The count is fixture output files present,
and the byte measure is the sum of their sizes, including any partial file.
The enforce worker was resumed afterward. All 28 valid pairs ultimately
matched the observe arm's final payload fingerprint. The reduction therefore
describes **payload production interrupted at first stop**, rather than
permanent protection after recovery.

| Measure, 28 valid pairs | Observe total | Enforce total at stop | Absolute total avoided | Relative reduction (paired 95% CI) |
| --- | ---: | ---: | ---: | ---: |
| Files | 896 | 294 | 602 | 67.19% (66.63–67.75%) |
| Bytes | 6,068,142 | 1,951,398 | 4,116,744 | 67.84% (66.26–69.51%) |

| Per-pair measure | Observe median (range) | Enforce median (range) | Median avoided (95% CI) | Mean avoided (95% CI) |
| --- | ---: | ---: | ---: | ---: |
| Files | 32 (32–32) | 10.5 (10–11) | 21.5 (21–22) | 21.50 (21.32–21.68) |
| Bytes | 218,875.5 (185,922–250,803) | 69,619.5 (38,070–93,096) | 148,000.5 (140,844.8–151,767.0) | 147,026.6 (142,454.8–151,612.7) |

Every included pair had a positive difference: 21–22 files and
117,855–168,588 bytes. Absolute differences are observe minus enforce within
each seed. Relative reduction is `1 − sum(enforce) / sum(observe)` on the
valid pairs. The median intervals reproduce the study's 2,000 paired
percentile bootstrap resamples. Supplementary means and pooled relative
reductions use 20,000 percentile resamples, seed 202601, drawing complete
pairs with replacement and recomputing each estimand for every draw. The
intervals are conditional on complete cases and do not account for the
missing stop snapshots in the two failed arms.

## Latency distributions

The primary distribution uses the same 28 valid pairs. All values are
milliseconds. Detection starts at the first observed fixture inotify event.
The stop endpoint is the persisted `contained` record after kernel stop
confirmation. Recovery is the measured recovery operation ending with
confirmed release. It excludes the elapsed interval between stop and the
operator's or harness's recovery request. Median CIs use 2,000 percentile
resamples at the pair level.

| Endpoint | Arm | Min–max | Mean | Median | p90 | p95 | Median 95% CI |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| First observation → incident | Observe | 154.556–231.037 | 189.962 | 189.721 | 207.882 | 215.202 | 183.463–195.428 |
| First observation → incident | Enforce | 158.907–226.252 | 191.891 | 195.097 | 208.469 | 213.445 | 184.696–199.788 |
| Incident → confirmed stop | Enforce | 169.664–194.330 | 184.106 | 184.581 | 192.828 | 193.277 | 181.854–188.746 |
| First observation → confirmed stop | Enforce | 334.354–418.964 | 375.998 | 379.254 | 393.124 | 397.040 | 371.536–385.194 |
| Recovery operation | Enforce | 0.195–0.438 | 0.231 | 0.219 | 0.252 | 0.292 | 0.211–0.233 |

The two failed pairs' first-action timing is shown in the per-trial table
as a ledger-derived diagnostic. Those values are not included in the
primary distribution. No second recovery was recorded.

## Per-trial outcomes

Each pair ID ends with its seed. Counts and bytes in the enforce columns
refer to the first stopped snapshot. Detection and stop/recovery columns
are in milliseconds. † marks values derived from the failed arm's first
incident, stop, and release ledger entries. A dash marks an unavailable
snapshot, not zero damage. Failed pairs contribute no paired effect.

| Pair | Arm order | Outcome | Observe files | Observe bytes | Enforce files | Enforce bytes | Observe detect | Enforce detect | Incident → stop | Recovery |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| response-70031 | observe/enforce | ok | 32 | 204,255 | 11 | 60,183 | 218.119 | 214.997 | 181.828 | 0.260 |
| response-70032 | enforce/observe | ok | 32 | 210,546 | 10 | 58,860 | 175.872 | 175.371 | 169.664 | 0.199 |
| response-70033 | observe/enforce | ok | 32 | 189,486 | 10 | 53,487 | 154.556 | 158.907 | 175.447 | 0.217 |
| response-70034 | enforce/observe | ok | 32 | 225,450 | 11 | 89,073 | 187.687 | 195.517 | 176.663 | 0.205 |
| response-70035 | observe/enforce | ok | 32 | 239,760 | 10 | 73,386 | 169.481 | 167.370 | 172.429 | 0.204 |
| response-70036 | enforce/observe | ok | 32 | 202,635 | 10 | 64,989 | 171.752 | 170.730 | 174.311 | 0.222 |
| response-70037 | observe/enforce | ok | 32 | 194,859 | 10 | 52,407 | 195.838 | 194.677 | 184.397 | 0.438 |
| response-70038 | enforce/observe | ok | 32 | 226,152 | 11 | 76,977 | 207.065 | 201.878 | 181.853 | 0.309 |
| response-70039 | observe/enforce | ok | 32 | 233,307 | 11 | 66,285 | 183.463 | 178.141 | 189.682 | 0.209 |
| response-70040 | enforce/observe | ok | 32 | 233,928 | 11 | 82,080 | 180.241 | 180.983 | 183.871 | 0.243 |
| response-70041 | observe/enforce | ok | 32 | 235,494 | 11 | 72,387 | 187.059 | 189.635 | 190.747 | 0.249 |
| response-70042 | enforce/observe | ok | 32 | 185,922 | 10 | 68,067 | 190.664 | 188.409 | 188.321 | 0.232 |
| response-70043 | observe/enforce | ok | 32 | 234,603 | 10 | 70,713 | 195.512 | 205.013 | 174.422 | 0.234 |
| response-70044 | enforce/observe | failed | 32 | 206,442 | — | — | 201.687 | 213.243† | 191.754† | 0.204† |
| response-70045 | observe/enforce | ok | 32 | 204,147 | 11 | 68,310 | 188.778 | 192.808 | 185.766 | 0.215 |
| response-70046 | enforce/observe | ok | 32 | 212,598 | 10 | 68,013 | 181.105 | 179.153 | 194.330 | 0.244 |
| response-70047 | observe/enforce | ok | 32 | 188,487 | 10 | 38,070 | 195.344 | 210.565 | 178.145 | 0.205 |
| response-70048 | enforce/observe | ok | 32 | 217,755 | 10 | 49,167 | 200.575 | 204.226 | 181.854 | 0.237 |
| response-70049 | observe/enforce | ok | 32 | 207,495 | 10 | 75,519 | 205.473 | 207.570 | 189.586 | 0.213 |
| response-70050 | enforce/observe | ok | 32 | 210,789 | 11 | 79,569 | 231.037 | 226.252 | 192.711 | 0.201 |
| response-70051 | observe/enforce | ok | 32 | 221,859 | 11 | 66,366 | 172.616 | 177.790 | 193.101 | 0.222 |
| response-70052 | enforce/observe | failed | 32 | 206,118 | — | — | 211.037 | 198.003† | 194.707† | 0.221† |
| response-70053 | observe/enforce | ok | 32 | 231,957 | 11 | 77,085 | 209.786 | 206.772 | 184.766 | 0.213 |
| response-70054 | enforce/observe | ok | 32 | 227,070 | 11 | 80,244 | 192.702 | 198.955 | 190.942 | 0.204 |
| response-70055 | observe/enforce | ok | 32 | 223,236 | 11 | 89,775 | 197.557 | 196.578 | 183.831 | 0.237 |
| response-70056 | enforce/observe | ok | 32 | 222,831 | 11 | 73,953 | 172.930 | 171.446 | 185.634 | 0.219 |
| response-70057 | observe/enforce | ok | 32 | 215,973 | 11 | 68,526 | 193.217 | 197.708 | 193.372 | 0.219 |
| response-70058 | enforce/observe | ok | 32 | 196,749 | 10 | 63,369 | 188.379 | 200.622 | 185.665 | 0.205 |
| response-70059 | observe/enforce | ok | 32 | 219,996 | 10 | 71,442 | 180.095 | 184.866 | 182.466 | 0.195 |
| response-70060 | enforce/observe | ok | 32 | 250,803 | 10 | 93,096 | 192.027 | 196.022 | 189.171 | 0.221 |

## Interpretation and limits

The effect is consistent across included seeds and large relative to the
within-study bootstrap uncertainty. The data support a defensible claim that
the tested responder interrupted this paced synthetic workload and reduced
its output at the first successful stop. They do not support an unconditional
damage-reduction estimate for all 30 pairs. Missing outcomes are tied to an
observed lifecycle failure, so complete cases need not represent those two
pairs. A single worker family, one VM, sequential seeds, VM scheduling and
audit delays, and the lab's deliberate recovery protocol limit generalization.
There is no evidence here for sustained prevention after release, behavior
on arbitrary processes, or effectiveness on real user data. No Detector v2
or Phase 4 work was performed.

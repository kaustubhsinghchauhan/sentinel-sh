# Independent workload and shadow-mode validation

This study compares the existing v1, v2, and v2.1 detectors. None of their
rules or thresholds was changed. V1 stays the production default and retains
the existing containment policy. Shadow mode uses a read-only decision path
for all three detector versions.

## Independent protocol and safety

The [independent-v1 manifest](../benchmarks/independent-workloads.json) is
separate from the calibration and synthetic evaluation manifests. Its file
recipes do not call the previous synthetic dataset or workload generators.
It uses independently generated inputs and fixed Linux tool command sequences.
The 56 planned trials have four seeded parameter draws per family. Prior
calibration and synthetic results stay in their own reports. This protocol
contains evaluation only. A separate 14-family smoke check used seeds outside
the evaluation range to verify recipe execution and notification contracts.
It did not tune detector rules.

| Benign recipe | Operations used |
| --- | --- |
| C project build | GNU Make drives the native C compiler and archiver on generated C units. |
| Archive overlay | GNU tar extracts a seeded archive onto pre-existing fixture documents. The archive contains only generated regular files with relative member names. |
| Backup synchronization | Local rsync refreshes an existing replica from generated inputs. |
| Package payload staging | `dpkg-deb --build` creates a fixture package and `--extract` stages its payload. There is no package installation, repository access, or maintainer-script execution. |
| PCM conversion | Python's WAVE library reads seeded stereo PCM and writes a downmixed and decimated mono WAVE fixture. |
| Raw audio export | The same PCM input path writes raw samples over a fixture WAVE cache. The workload deliberately includes a legitimate header-loss lookalike. |
| Staged editor save | Coreutils `install` and `mv` implement write-to-scratch then rename-over-existing. This models the editor save path rather than launching a GUI editor. |
| Opaque binary maintenance | Coreutils `dd` refreshes generated same-size cache files in place. |

The six independently constructed behavior simulations use bounded fixture
operations with `dd`, `mv`, `unlink`, and `cp`: document extent
replacement, move followed by overwrite, homogeneous binary rewrite, two
typed-container replacements, write followed by deletion, and canary change.
They represent observable filesystem behavior only. There is no executable
malware or external attack capture. The benign opaque maintenance case and
malicious opaque rewrite case intentionally use observationally similar
operations. A detector without additional provenance cannot reliably
distinguish the labels on those traces.

Each trial creates a fresh caller-owned private temporary lab. Recipes use
generated absolute or lab-relative paths and a fixed tool path and locale.
They reject a non-lab destination, a writable-by-others lab, symlinks,
multiply linked files, and special files before tools run. Tools receive
private HOME and TMPDIR locations. Tracked command lines and expected
operations are generated from the fixture, without user-provided shell code.
The runner tears the temporary lab down even on a failed trial and retains
the out-of-tree result artifacts. This is a fixture boundary for trusted
tools and generated inputs. It is not an OS sandbox for untrusted build
scripts, archives, or concurrent same-UID modification.

## Shadow comparison

Use `"shadow_detectors": ["v1", "v2", "v2.1"]` in a filesystem-only
observe config and initialize a separate state directory to collect all
versions' baseline features. A shadow config cannot specify a primary
detector, an authentication log, or guard/enforce mode.

The watcher records one filesystem observation and feeds it to each detector
before moving on to the next observation. The versions are active together
on the same stream. Their calculations run serially in one watcher. A
`shadow_alerts` record lists the triggering sequence, versions that alerted,
rule evidence references, and whether all versions alerted at that trigger.
A missing entry means that version did not alert there. These records
carry no actionable incident ID. The shadow path has no response callback,
and the watcher rejects creation of an actionable incident in this mode.
Shadow does not issue a stop, account lock, or firewall action.

Per-version processing records use monotonic wall time around the detector
call and thread CPU time. The end-of-watch profile includes counts, summed
CPU and wall time, maximum per-input wall time, and the Linux watcher's
shared peak RSS. The profile covers the watcher session through shutdown
including barriers and any reconciliation observations. It cannot
attribute memory to each detector separately. The trial also records the
watcher process's total CPU and RSS before shutdown. The benchmark checks
alert and evidence parity by replaying each version from the retained
ledger, and rejects any actionable incident or response record.

## Scoring, loss accounting, and reproducibility

This study uses a separate confusion table per detector. An alert makes a
trial positive. Alert agreement at a triggering event and agreement on the
trial label are different measures, and neither is an independent new trial.
Unscorable runs are retained with a reason. For tool operations the event
expectation is a documented **lower bound** of expected paths and operations
at selected outputs. For example, a later archive result may be published
by a write or rename. Intermediate temporary files are observed when the
kernel reports them, but they are not assumed known in advance. Coverage
resets, deficits against the lower bound, or replay divergence make a trial
inconclusive. Zero deficit is not evidence of zero actual loss.

Wilson intervals describe conditional trial proportions. Paired percentile
intervals use 2,000 bootstraps over whole families within the two class
strata. Every detector sees the same resampled trials. Repeated draws within
a family and the shared VM limit independence. A comparison on this small
set cannot establish malware coverage or general operating rates. See
[definitions and statistical method](RESEARCH.md#metric-definitions-and-intervals).

Run the sealed protocol in a disposable Linux lab with the installed tools
listed in the manifest runner. Missing tools produce explicit skipped
trials.

~~~bash
./sentinel benchmark --output .sentinel-lab/independent-v1-evaluation \
    research accuracy --protocol independent-v1
~~~

Each run records the full manifest, file and input dataset hashes, package
and tool versions, environment and source fingerprints. Per-trial
`fixture.json` contains the planned invocations and tool environment,
`commands.json` contains executed argument vectors, working directories,
statuses, timings and output, and `events.jsonl` preserves the hash-chained
observations and shadow alerts. `trials.csv` and `summary.json` contain the
version comparisons and family results. Artifacts are local and ignored by
Git.

## Audit and privilege boundary

The ordinary study deliberately points to an absent audit log. Missing or
unavailable attribution is preserved in the source evidence and never
treated as verified. Unit tests exercise audit parsing and qualifying
identity evidence, but these runs do not validate live auditd delivery,
verified process scoping under production load, or containment. No
privileged commands ran. The separately reviewed
`sudo /usr/bin/python3 tests/live_audit.py` in the Ubuntu VM can validate the
shared audit adapter against its temporary file-scoped rule. It is a
single candidate-attribution test and does not demonstrate live verified
v2.1 shadow coverage. An authorized live shadow audit run remains separate.
The [bounded shadow audit study](SHADOW_AUDIT.md) provides a reviewed operator
command, cleanup checks, and unprivileged inotify and replay results.

## Observed results

Run `c59ee3c836a3456f8ea5992929747c88` completed all **56** trials.
There were 32 benign and 24 simulated malicious trials, with no skipped,
failed, or inconclusive cases. No trial had a deficit against its expected
notification lower bound. All tool commands returned zero. I verified all 56
ledger heads, the backwards evidence references in every alert, and all 168
version-by-trial CSV rows against the new run. Replaying the prior 144 v2 and
120 v2.1 traces reproduced every recorded detector alert and evidence list.

The pre-evaluation source and protocol fingerprints matched the run and
the checkout after evaluation:

- Detector and watcher source SHA-256
  `d1c3024f55c193836eda469eeeee80e45ec64e8df48733683261ad73ba7c614e`
- Independent manifest SHA-256
  `0bfe279869b3b725b21d8934b73fe187431c87b304a23c9ceb8f1305f0a74404`

| Detector | TP | TN | FP | FN | Precision | Recall | FPR | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| V1 | 16 | 16 | 16 | 8 | 50.00% | 66.67% | 50.00% | 0.571 |
| V2 | 16 | 20 | 12 | 8 | 57.14% | 66.67% | 37.50% | 0.615 |
| V2.1 | 20 | 28 | 4 | 4 | 83.33% | 83.33% | 12.50% | 0.833 |

| Paired comparison | Recall difference in points (95% CI) | FPR difference in points (95% CI) | F1 difference (95% CI) |
| --- | ---: | ---: | ---: |
| V2.1 minus V2 | +16.67 (−33.33 to +66.67) | −25.00 (−62.50 to 0.00) | +0.218 (−0.167 to +0.624) |
| V2.1 minus V1 | +16.67 (0.00 to +50.00) | −37.50 (−87.50 to +12.50) | +0.262 (0.000 to +0.556) |

The intervals include or touch zero. They support reporting the observed
differences on this corpus and leave the direction on new families uncertain.
The two comparisons use the same retained trials. The supplemental v1
comparison did not rerun any workloads.

| Family | Label | V1 alerts / 4 | V2 alerts / 4 | V2.1 alerts / 4 |
| --- | --- | ---: | ---: | ---: |
| simulation-canary-only | malicious | 4 | 4 | 4 |
| simulation-document-extent-replacement | malicious | 4 | 4 | 4 |
| simulation-homogeneous-cache-rewrite | malicious | 0 | 4 | 0 |
| simulation-move-then-write | malicious | 4 | 0 | 4 |
| simulation-two-container-replacements | malicious | 0 | 0 | 4 |
| simulation-write-delete-sequence | malicious | 4 | 4 | 4 |
| tool-c-project-build | benign | 0 | 0 | 0 |
| tool-deb-payload-extract | benign | 4 | 0 | 0 |
| tool-editor-staged-save | benign | 4 | 0 | 0 |
| tool-homogeneous-cache-refresh | benign | 0 | 4 | 0 |
| tool-pcm-downmix | benign | 0 | 4 | 0 |
| tool-pcm-raw-export | benign | 0 | 4 | 4 |
| tool-rsync-backup-refresh | benign | 4 | 0 | 0 |
| tool-tar-overlay-extract | benign | 4 | 0 | 0 |

V1 flagged archive overlays, rsync refreshes, package payload extraction and
staged saves. V2 reduced those alerts but flagged binary-cache maintenance and
PCM downmixes. V2.1 avoided those families' false positives and caught the
move-then-write and typed two-container simulations missed by v2. V2.1 still
flagged all four benign raw-audio exports and missed all four homogeneous
binary rewrites that v2 caught. The latter two results reproduce the known
trade-offs using independently constructed workloads.

### Shadow agreement and resource observations

There were 68 file triggers with at least one alert. All three versions
alerted at the same trigger in four cases. The other 64 triggers had a
disagreement. This trigger count includes cases in which detectors agreed on
the final trial label but triggered at different times.

On a per-trial basis, v2 and v2.1 agreed in 36/56 trials. Among malicious
trials, both alerted on 12, v2 alone on four, and v2.1 alone on eight.
Among benign trials, neither alerted on 20, both alerted on four, and v2
alone alerted on eight. No trial emitted an actionable incident or response.

| Version | Timed observations | Total detector wall time (ms) | Total detector CPU time (ms) | Maximum call wall time (µs) |
| --- | ---: | ---: | ---: | ---: |
| V1 | 1,077 | 8.182 | 9.128 | 78.875 |
| V2 | 1,077 | 5.702 | 6.179 | 122.500 |
| V2.1 | 1,077 | 9.324 | 9.716 | 120.542 |

Thread CPU and wall clocks have slightly different measurement boundaries. The
shared watcher peak RSS had a median of 27,556 KiB and a maximum of 28,200 KiB.
Median watcher CPU time was 0.030 s per trial. These microtimings describe
short instrumented calls in one shared watcher on this VM. They do not
establish standalone runtime or per-detector memory use.

There were 1,021 scored live inotify observations, all with unavailable
audit attribution by design. Live/offline alert and evidence parity held for
all three detectors in all 56 trials. The ordinary validation passed
ShellCheck, 9 Bats tests, 50 unit tests, both existing integration suites,
and sshd configuration validation. Additional tests check the shadow
observe-only gate, reproducible archive hashes, link refusal and temporary
lab cleanup, and an actual shadow canary watch with no response record.

The local artifacts are under
`.sentinel-lab/independent-v1-evaluation/research-accuracy/c59ee3c836a3456f8ea5992929747c88/`.
The primary paired results are in `summary.json`. The supplemental v1
comparison is in `comparison-vs-v1.json`.

**Recommendation:** Keep v2 and v2.1 observe-only. This independent run
identifies several useful reductions in alerts on real tool operations.
The unresolved raw-audio and opaque-rewrite cases, uncertain
family-level effects, and absent privileged shadow audit validation do
not justify promotion to enforcement. V1's existing lab response
authorization remains in place, independently of this study.

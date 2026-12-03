# Live auditd shadow validation

This bounded study compares v1 and v2.1 on one live filesystem event stream.
The watcher constructs one file evidence record and passes the same record
and sequence ID to both versions. It records non-actionable
`shadow_alerts` and a shared watcher profile. No response object is created by
the shadow watcher. The response API also refuses containment or recovery
when given a shadow configuration. The study fixes its configuration to
filesystem-only observe mode and never registers its writer as a lab worker.

## Fixtures and measurements

The runner creates four fresh private synthetic directories with fixed seeds.
It runs an owned Python writer that stays alive for attribution and never
touches the operator's dataset.

| Fixture | Workload |
| --- | --- |
| Audit probes | Two isolated renames, one deletion, and one write on distinct fixture paths |
| Dense text | Six replacements of existing low-entropy document fixtures |
| Sparse text | Three replacements of existing low-entropy document fixtures |
| Editor save | Six writes to scratch files followed by renames onto existing fixture documents |

The isolated rename and delete paths avoid contamination from recent
close-write matches at the same path. The writer waits two seconds before
operating so its process identity can meet the existing audit age check.
The study uses the production audit parser, which matches syscall operation
and path and validates live identity. A late recheck at the original
observation time is recorded separately in `attribution.json`. The recheck
retains PID, boot ID, start ticks, UID, executable, and available audit serial
and candidate information. It never updates the ledger or the detectors.
Writer-match counts include qualifying candidates when marked separately.
A live audit verification pass requires a verified writer match on at least
one isolated probe **in the original watcher evidence**. Recheck-only success
is labeled separately and is insufficient for that pass.

Expected coverage uses planned fixture paths and normalized operations. The
reported inotify count is the observed portion of that expected multiset.
Unplanned sensors and path events can appear in the ledger. An expected-event
deficit, a coverage reset, incomplete profiling, unequal input counts, or
replay mismatch makes the fixture inconclusive. In live mode, the before
and after system audit loss counters are recorded where available. A change
makes an otherwise successful trial inconclusive. The global audit loss
counter cannot identify whether the missing record belongs to this study.

Both detectors receive each scored input. The runner checks hash chains, alert
evidence references, version labels, trigger agreement, and offline parity.
It rejects response or actionable incident records. Worker origin is isolated
to the fresh fixture; there is no action authorization in the study.

The output records wall time from the writer's start stamp to the triggering
observation and to the recorded alert timestamp. A version that does not alert
has no latency value. Detector thread CPU and wall time measure detector calls.
Watcher process CPU and shared peak RSS cover the session, including sampling,
audit reading, and ledger work. They are resource measurements of the shared
observer. They do not isolate auditd's incremental overhead or individual
detector RSS. The alert timestamp is captured before its own ledger fsync.

## Privileged procedure and cleanup

Review `tests/lab_shadow_audit.py` in the Ubuntu lab before explicitly
authorizing its audit rule:

~~~bash
cd ~/sentinel-sh
less tests/lab_shadow_audit.py
sudo /usr/bin/python3 tests/lab_shadow_audit.py \
  --authorize-audit --output .sentinel-lab/shadow-audit-live
~~~

The runner requires a running auditd, mutable audit rules, and the trusted
root-owned system audit log. It installs one temporary rule only for the
current disposable directory and removes that exact rule before deleting
the directory. `audit-rule.json` records the installation and removal
arguments, before/after rule-list fingerprints and audit status. The study
checks that the temporary rule is absent and the original rule listing
matches. It never flushes or reconfigures the global ruleset. In-flight
failure or install timeout still attempts scoped removal. If cleanup
cannot be verified, it preserves the disposable directory, records the
error, and skips remaining fixtures. Catchable signals run cleanup.
An uncatchable kill or VM crash can prevent process and rule cleanup. In
that case inspect the printed result directory and its recorded scoped
removal arguments in the VM before removing any retained fixture.

Unprivileged use omits `--authorize-audit` and deliberately points the
watcher at an absent audit log. It collects real inotify and shadow evidence,
but generates no auditd measurements and does not attempt audit rule
installation or cleanup. Results are Git-ignored. Each run writes
`run.json`, `trials.csv`, `report.md`, and per-fixture JSON, writer output,
watcher output, and the raw evidence ledger.

## Observed unprivileged result

Run `run-m9xw9b1j` is under
`.sentinel-lab/shadow-audit-validation-final/`. All four fixtures completed.
The live inotify stream captured all 33 expected operations and no fixture
recorded a coverage reset. Both detectors received the same 37 profiled
inputs across the sessions, including the four end barriers. The alert
records reproduced exactly in replay. I checked all four ledger chains,
all eight CSV rows, the absence of response records, and the removal of
all four disposable directories.

| Fixture | V1 alerts | V2.1 alerts | Inotify observed / expected | First alert V1 / V2.1 (ms) |
| --- | ---: | ---: | --- | --- |
| Audit probes | 0 | 0 | 6 / 6 | — / — |
| Dense text | 1 | 1 | 6 / 6 | 156.771 / 62.165 |
| Sparse text | 0 | 1 | 3 / 3 | — / 62.537 |
| Editor save | 1 | 0 | 18 / 18 | 9.477 / — |

The versions agreed on the presence or absence of a trial alert in two of
four cases. All four alert-trigger records disagreed because both dense
alerts arrived at different sequence IDs. Detector CPU per fixture ranged
from 0.039 to 0.201 ms for v1 and from 0.060 to 0.262 ms for v2.1.
Watcher CPU was 0.030–0.060 s per fixture. Shared peak RSS was
26,184–27,180 KiB. These are small simulated-workload measurements with
real watcher processing and no audit log. They are not auditd performance
estimates.

All 33 planned observations reported audit attribution unavailable,
as expected for this configuration. No audit rule commands or security response
actions ran. In stubbed tests, the rule guard removed exactly its own rule
after a fixture failure and even after a simulated install timeout. The
non-root privileged invocation refused before setup. **Actual live auditd
matching, live attribution reliability, and real rule restoration have yet
to be measured with the reviewed privileged command above.**

ShellCheck, 9 Bats tests, 53 unit tests, both ordinary integration suites,
and sshd configuration validation passed.

# Phase 4.1 security audit

The [technical research report](RESEARCH_FINAL.md) distinguishes historical
experiments from post-fix validation. Use the [operations manual](OPERATIONS.md)
for lab setup and recovery.

The audited baseline is commit `81860e068cd9bcc1802281e6d9e169bc72803508`
on `phase4/security-release`. The tracked and untracked working tree was clean
before the audit. Ignored operator configuration and local evidence fell outside
the baseline and were left in place. The audit covered the Bash launcher,
Python CLI and policy schema, watch and response paths, forensic commands,
benchmark runners and manifests, and unit and lab harnesses. All line ranges
below refer to the Phase 4.1 working tree.

## Threat model and trust boundaries

| Boundary | Authority and data flow |
| --- | --- |
| Launcher and Python CLI | The launcher resolves the checkout and starts system Python. The process runs with the invoking UID. A sudo invocation grants the checkout, Python imports, configuration, and child tools the operator's elevated authority. |
| Operator configuration and state | Explicit JSON selects the watched root, state directory, sensor files and policy. The operator owns configuration, state, and their parent directories. A private live state directory holds the baseline, locks, serialized ledger, worker registrations and response intents. |
| Watched tree | Treat file content, names, and event timing as untrusted. Inotify and periodic snapshots produce evidence. A lab root may contain synthetic files only and must sit below a stable, operator-controlled directory. Restrict bind mounts, delegated mount operations and concurrent changes to lab directory topology. |
| Attribution sensors | Inotify identifies paths and operations. Auditd supplies candidate actors. Automatic process response requires the system audit log and fresh verified actor evidence. SSH response trusts a dedicated, operator-controlled auth log in the victim lab. Synthetic sensor inputs belong in unprivileged tests. |
| Kernel response | Pidfd signals are issued by the invoking UID. A cgroup freezer affects the whole subtree. The nftables helper enters a pinned victim network namespace and applies a batch there. Capabilities or root are needed for the respective kernel operations. |
| Forensics and benchmark outputs | Replay reads a ledger snapshot and recomputes detector decisions. Benchmarks create synthetic workloads in private temporary directories and persist summaries and evidence to operator-selected output. An imported ledger or run has untrusted contents even when its structure is internally consistent. |

The supported privileged lab is a disposable Linux VM with a dedicated auditd
setup, a system procfs tied to the process namespace, and distinct pre-verified
attacker and victim network namespaces with no management traffic. The existing
syscall maps cover native x86-64 and AArch64 for the listed operations. The VM
operator controls root, kernel and time settings, lab namespace handles, and any
cgroup used. Use an operator-controlled checkout and output parent directory,
a sanitized startup environment, and a private current working directory.
Ordinary observation and replay require no elevated authority. The ordinary
pidfd integration uses an unprivileged registered test child.

## Security invariants

- Observe is the default. Only v1 can authorize containment. V2, v2.1 and
  shadow comparisons stay observe-only. Detector thresholds remain unchanged.
- Process response requires a current registered worker, matching UID,
  executable, start ticks and boot ID, checked with a live pidfd held during
  actuation. Automatic response also requires the existing fresh audit checks.
  Missing, ambiguous, stale and candidate attribution carry no stop authority.
- Record and sync a containment intent before issuing a stop or block. Recovery
  is scoped to an action ID and its original target. A recovered action cannot
  resume a worker stopped by a later action.
- Preserve all unrelated host audit and firewall rules. The nftables target is
  the pinned lab victim namespace, and a block is limited to the selected source
  and SSH port. Kernel element expiry limits the lifetime of the drop.
- Replay is read-only and provides no actuation authority. Preserve original
  evidence and historical results. Report evidence gaps, failed checks, and
  unresolved intents explicitly.

## Severity-ranked findings

Severity reflects impact under the stated preconditions. Confirmed findings
follow from the audited code. Kernel-dependent behavior is identified separately
from the ordinary regression results.

| ID | Classification and source | Preconditions and impact | Fix, evidence and residual risk |
| --- | --- | --- | --- |
| H1 | **High · confirmed**. `sentinel:1–10` launcher and `lib/sentinel.py:682–690` `main`. | An elevated invocation inherits an unsafe executable search path or Python startup environment. The original launcher selected Bash, dirname and Python through PATH and allowed Python environment and user-site overrides. This could run code with the invoking privileges. | Pin Bash, dirname and Python, ignore Python environment and user-site settings, and set a system PATH in privileged CLI execution. Bats covers interpreter selection and Python environment overrides. The checkout and interpreter must be trusted. Bash startup, system Python hooks, dynamic loader settings and privileged harnesses launched directly still depend on the operator supplying a sanitized environment. |
| H2 | **High · confirmed**. `lib/phase2.py:328–383` `nft_action`, `nft_transaction`. | A valid pending action targets a same-name table in the victim namespace. Original install could reuse the table and original recovery deleted by name. It could change or delete unrelated rules in that namespace. | Use exclusive table creation with an action-specific ownership chain in the batch. Recovery checks the ownership chain and deletes by the inspected table handle. Reject caller and PID 1 network namespaces and scoped IPv6 inputs. Ordinary tests cover ownerless, matching, and mismatched markers, install failure propagation and read-only recovery after a missing table. The operator reported normal isolation, expiry and cleanup, plus live collision refusal and failed-batch rollback. See the release reconciliation below. The marker checks structure under trusted administration. An administrator with write authority in the victim namespace can duplicate an exact marker, so it cannot authenticate ownership against that administrator. Legacy ownerless tables require operator inspection. |
| H3 | **High · unverified concern and release blocker**. `lib/phase2.py:155–221,561–610` `exclusive_cgroup`, `cgroup_actuate`, `process_actuate`, `Response.recover`. | If a second actor can move a process into the configured cgroup or replace its path between membership inspection and freezer access, a freezer change could affect a different process or scope. The pidfd ties the target identity to the signal path. The freezer operates on a group. | Use the default pidfd path in the supported lab. The optional freezer requires exclusive control of membership and topology. A safe fix needs a kernel-backed ownership and migration design with an isolated lab test. Ordinary lifecycle tests do not exercise the freezer. |
| H4 | **High · accepted lab limitation and release blocker for untrusted deployment**. `lib/phase2.py:47–153,192–222,441–609` `process_identity`, `exact_worker`, `process_actuate`, `Response`; `lib/sentinel.py:177–250` `Ledger`. | A same-UID writer can influence worker registrations and mutable state. A privileged operator can also influence the host sensors and namespace configuration. An unkeyed hash chain cannot authenticate those inputs against their writer. | Keep code, parent directories, live state and privileged sensors under exclusive operator control. Live and imported evidence need separation at the deployment boundary. An independently authenticated state source or privilege-separated responder is required before supporting hostile co-tenants or untrusted configuration. |
| M1 | **Medium · confirmed**. `lib/phase2.py:441–531,561–609` `Response.contain`, `Response.recover`. | A caller constructs `Response` with a non-v1 configuration and an enforce policy, bypassing CLI validation. Manual worker and recovery paths previously had no detector guard. Malformed incident references could also be accepted as a set. | Require v1 at both API entry points and unique, integer, backward-only incident references. Unknown recovery targets fail closed. Ordinary tests cover non-v1 and shadow response refusal, replay references, and a valid v1 response. With a changed non-v1 config, recovery requires returning to the trusted v1 config. |
| M2 | **Medium · confirmed**. `lib/sentinel.py:83–123,149–250,388–421,653–678` `fingerprint`, `regular_file`, `Ledger`, `initialize`, `watch`, `forensic_command`. | Linked, substituted or special files at configured paths could be read, block the operator, or receive a ledger append through a hardlink. A same-size ledger replacement could go unnoticed by a cached reader. | Check opened descriptors for file type and link count, use no-follow and nonblocking opens, check live ledger inode and append size, and create the baseline temporary file exclusively. Live state must belong to the operator and be private. Tests cover symlinks, hardlinks, FIFOs, replacement and refusal to change an unrelated file. This assumes stable parent directories. Same-inode prefix rewrites are outside the cached reader's threat model. Multiple-link watched files now yield no fingerprint. |
| M3 | **Medium · confirmed**. `lib/phase2.py:85–128` `register_worker`, `exercise_fixture`. | A fixture path changes during the exercise delay. An original path-based write or rename could operate in the replacement tree. | Pin a private fixture directory descriptor and use relative exclusive creates and renames. Tests substitute the directory after open and reject a symlink. Directory creation and open still require trusted parents. A private fixture moved by an operator may still receive the rest of its writes by descriptor. |
| M4 | **Medium · confirmed**. `lib/research_containment.py:302–389` `exercise_arm` and `tests/lab_shadow_audit.py:83–119` `scoped_audit_rule`. | Installation times out or fails and the listing contains a different watch on the disposable root. The original cleanup could issue removal after substring detection or without confirming the exact rule. | Refuse pre-existing watches on the target, match the complete expected watch before removal, and verify the post-cleanup listing. Mocked coverage checks failure, a timeout after successful installation, and preservation of a differently keyed watch. Whole-rule admin concurrency is unsupported. SIGKILL, power loss, list failures and alternate output formatting may leave an owned rule for manual review. The standalone smoke harnesses use unique temporary paths and remove only their scoped watch after successful installation. |
| M5 | **Medium · confirmed and partially remediated**. `lib/sentinel.py:48–59,191–244,280–349,582–639` `config`, `Ledger`, `Audit.attribute`, `Watcher.run`. | Oversized or malformed input can consume resources or stall work. The original log reader accepted an incomplete trailing audit line, and the ledger accepted bool or float sequence fields with a valid chain. | Bound config to 64 KiB and ledger lines to 8 MiB. Check the ledger envelope, reject incomplete lines, bound audit tail reads, and bound incomplete watcher diagnostics. Verified audit candidates must agree on identity. Tests cover malformed and oversized records, special files, native AArch64 fixtures and watcher overflow reset. Total ledger size, baseline size, number of watched files, SSH sources, and replay cost still scale with input. |
| M6 | **Medium · accepted integrity limitation**. `lib/sentinel.py:177–250,653–678` `Ledger`, `forensic_command`; `lib/forensic.py:34–167` `provenance`, `incident_context`, `replay_incident`. | A party that can rewrite exported evidence can truncate it at a valid boundary, recompute the chain, or copy provenance fields. Replay can match a fabricated stream. Original files may also be lost after interrupted writes or storage failure. | Existing cooperative locks, fsync, reference validation and replay checks establish local consistency. Independently retained signed or authenticated heads and sensor provenance are needed for external evidentiary claims. Retain original exports and the original detector revision. A changed installed detector fingerprint may mark historical replay inconclusive even when alerts agree. |
| M7 | **Medium · unverified concern**. `lib/phase2.py:192–222,553–610` `process_actuate`, `Response.active`, `Response.recover`; `lib/research_containment.py:223–300` `supervise`, `cleanup_trial`. | An interruption after intent and before confirmation leaves uncertainty about actuation. If another actor stops the same worker in that interval, procfs state alone does not identify the owner of the stop. A reboot, crash, or damaged ledger can leave manual cleanup. | Recovery now avoids SIGCONT for an already-running worker and refuses traced or exiting workers. The ordinary suite covers retry, duplicate recovery, a control process, fresh CLI recovery and modeled repeated stop/recover plus interrupted intent. Exclusive operator supervision remains required. Recover the exact pending action under the original boot and config. |
| M8 | **Medium · accepted lab limitation**. `lib/benchmark.py:257–339,579–654` `trial`, `save_run`, `execute`; `lib/independent_workloads.py:62–110,233–254` `validate_lab`, `IndependentWorkload`. | A benchmark under elevated privileges uses output or source data selected by another user, or a concurrent actor mutates lab topology. Generated reports can overwrite existing report paths and fixture validation is a check before invoking tools, with no filesystem sandbox. | Run ordinary workloads unprivileged. Use fresh private output directories, synthetic inputs, and a private disposable VM for explicit privileged probes. Independent workloads use fixed tool resolution, a reduced environment and pre/post link checks. A deployment boundary that genuinely confines external tools and protects operator-supplied report paths is outside this patch. |
| L1 | **Low · confirmed**. `lib/forensic.py:18–19,200–224` `terminal_text`, `human_report`; `lib/sentinel.py:682–690,806–815` `main`. | A filename, ledger field, or error includes terminal controls. Human output could hide or spoof part of the report. Baselines and generated files could also inherit permissive modes. | Escape nonprinting characters in human reports and CLI errors, set a private CLI umask and create the baseline temp file with mode 0600. Regression checks newline and ESC handling. JSON output continues to expose paths, IPs, executables and IDs by design. Existing artifact permissions require operator inspection. |
| L2 | **Low · defense in depth**. `lib/sentinel.py:472–577` `poll_auth`, `reconcile`, `event`; `lib/phase2.py:230–326` `AuthMonitor`; `.gitignore:1–47`. | Sensor loss, delayed delivery, topologies that inotify misses, or evidence copied outside ignored paths can affect coverage or confidentiality. Auditd holds system-wide data. | Retain coverage records, detector reset on reported overflow, narrow mutation attribution and ignored evidence patterns. The auth parser records source and port and skips the username. No tracked file matched the current ignore rules. Operator-curated report exports still require access controls and review for embedded paths, usernames or secrets. |

**Findings totals** — 0 critical, 4 high, 8 medium, 2 low.

## Phase 4.1 verification matrix

| Privilege | Command | Phase 4.1 result |
| --- | --- | --- |
| Ordinary | `shellcheck sentinel` | Passed. Fixed an initial SC1007 warning. |
| Ordinary | `bats tests/cli.bats` | 10 passed. |
| Ordinary | `python3 -m unittest discover -s tests` | 63 passed, including mocked firewall ownership, audit cleanup and lifecycle. |
| Ordinary | `python3 tests/integration.py` | Passed filesystem detection, Unicode/path handling and ledger verification. |
| Ordinary | `python3 tests/phase2_integration.py` | Passed registered-child pidfd stop and idempotent recovery, SSH evidence, replay and automatic response refusal without verified attribution. |
| Ordinary | `python3 -m unittest discover -s tests -p test_phase3.py -v` | 4 passed, including invalid evidence references, altered records and legacy replay context. |
| Ordinary | `git diff --check` | Passed. |
| VM only | Real auditd attribution and exact rule restoration | Not run. |
| VM only | Automatic v1 containment with a synthetic dataset | Not run. |
| VM only | nftables isolation, expiry, cleanup and unaffected control listeners | Not run. |
| VM only | Cgroup freezer under exclusive membership and interruption | Not run. A dedicated, reviewed validation harness is still required. |

Initial implementation runs found a missing `private_state` import, a synthetic
audit stat lacking the newly checked metadata, and a worker argv check that
needed to recognize the launcher's exact `-Es` flag. Subsequent checks used the
corrected implementation.

### VM operator commands

Run each command separately from an operator-controlled copy of the audited
tree in the disposable VM. Use auditd with mutable rules, trusted system log
ownership and no concurrent host rule changes. Inspect the scripts before
running them. For audit scripts, independently compare
`sudo /usr/sbin/auditctl -l` before and after each run. The listing must be
restored exactly. Also capture `sudo /usr/sbin/auditctl -s` before and after
the v1 probe to compare the `lost` counter and `backlog` snapshots. Keep the
VM and private command output if a test fails or cleanup is uncertain. The
v1 metrics output includes the incident evidence and attribution rechecks
on an attribution refusal.

```sh
sudo /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
  /usr/bin/python3 -Es tests/live_audit.py
sudo /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
  /usr/bin/python3 -Es tests/phase2_integration.py --live-behavior --synthetic-dataset --metrics-json
sudo /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
  /usr/bin/python3 -Es tests/lab_shadow_audit.py --authorize-audit
```

For the dedicated SSH handshake, review the existing victim namespace and
confirm port 42222 is free. The harness binds to that namespace's loopback
and uses an ephemeral host key.

```sh
sudo /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
  /usr/bin/python3 -Es tests/lab_ssh.py --port 42222
```

For the firewall probe, set `SENTINEL_LAB_SOURCE` and `SENTINEL_LAB_VICTIM`
to the private IPv4 addresses assigned to the two existing lab namespaces.
Independently verify that the victim has no management traffic and that TCP
ports 42222 and 42223 are available there.

```sh
sudo /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
  /usr/bin/python3 -Es tests/lab_nft.py --execute \
  --source "${SENTINEL_LAB_SOURCE:?set the attacker lab IPv4 address}" \
  --victim "${SENTINEL_LAB_VICTIM:?set the victim lab IPv4 address}"
```

### H2 negative kernel validation

Review the [negative probe](../tests/lab_nft_negative.py) before running it.
Use the existing disposable lab namespaces with attacker `10.77.1.2` and
victim `10.77.2.2`. Keep the VM quiet and avoid concurrent ruleset and route
changes, since the script compares complete JSON snapshots, including handles.
Forwarding changes and active connections are unnecessary for this probe.

```sh
sudo /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C \
  /usr/bin/python3 -Es tests/lab_nft_negative.py --authorize-negative-nft
```

The probe exclusively creates a unique inert table with a distinct test-owned
marker. It expects production installation to refuse the collision and
production recovery to reject the mismatched marker. It then appends a valid
exclusive-create statement for the same existing table after the complete
production install for a second action. The expected error identifies the
conflicting table. The victim ruleset must match the fixture snapshot before
recovery, proving that no partial policy is visible after failure. Cleanup
checks the fixture marker and handle, and the final snapshots cover nftables
in all three namespaces and IPv4/IPv6 routes. Retain the exit status and
output. If cleanup or namespace ownership is uncertain, retain the VM and
inspect the printed table names and fixture marker before intervening.

## Phase 4.4 release reconciliation

The operator reports post-fix auditd operation matching, exact rule restoration,
verified v1 automatic stop and recovery with 50 records verified, 4/4 shadow
auditd fixtures with rules restored, and a dedicated SSH handshake. Saved
before/after audit-rule listings matched independently, and the saved v1
follow-up status snapshots reported zero lost events and zero backlog at both
sampling points. This does not establish complete event delivery.

For H2, the operator reports normal nftables blocking, expiry, connectivity
restoration, and cleanup. The saved normal ruleset captures matched
independently. The operator also reports that the negative kernel probe exited
0, refused the existing-table collision, rolled back the failed batch, and
preserved the original rulesets and routes. The negative kernel output and
route snapshots were unavailable for independent inspection. H2 and M4 are
mitigated within the trusted-administrator scope on the basis of this scoped
operator evidence and the ordinary regressions. See the
[release checklist](RELEASE_CHECKLIST.md) for evidence and the release condition.

H3 remains excluded. Keep the cgroup freezer unset or null and use pidfds.
H4 and the evidence-provenance limitation in M6 remain boundaries of the
release. Hostile multi-user use requires privilege separation. External
evidentiary claims require an independently authenticated anchor. The
[research report](RESEARCH_FINAL.md#negative-results-and-known-blind-spots)
describes detector blind spots, incomplete sensor coverage, and the limits
of the synthetic evidence.

# Sentinel-Sh v1.0 release-candidate checklist — Phase 4.4

**Decision: BLOCKED.** Ordinary validation passed on source revision
`91aa9c97d974590fc237f0d15312ebd5a411d40d` (`phase4/security-release`).
Post-fix privileged evidence and hosted CI results are outstanding. This
checklist records the candidate reviewed on 2026-12-04. It does not assign a
release tag.

The supported scope is a single-host Linux CLI administered by a trusted
operator. Observe is the default. V1 alone is eligible to authorize response,
with isolated synthetic workloads and dedicated network namespaces for the
privileged checks. V2, v2.1 and shadow mode are observe-only. Keep
`policy.cgroup` unset or null. The optional freezer remains in source and is
excluded from release use. The supported model requires trusted code, startup
environment, configuration, sensors and private live state.

## Release gates

| Status | Gate | Candidate evidence |
| --- | --- | --- |
| PASS | Clean checkout and dependency preflight | Detached local clone at the exact revision, clean before and after. As UID 1000 on Ubuntu 26.04 ARM64, kernel `7.0.0-44-generic`, Bash 5.3.9 and system Python 3.14.4, `./sentinel doctor --check` passed twice. A fresh synthetic filesystem integration run verified 33 ledger records. |
| PASS | Shell and CLI | `shellcheck sentinel` passed. `bats tests/cli.bats` passed 11/11. |
| PASS | Python and containment guards | `/usr/bin/python3 -m unittest discover -s tests -v` passed 63/63. Includes v1/v2/v2.1, shadow response refusal and lifecycle regressions. |
| PASS | Ordinary integrations | `/usr/bin/python3 tests/integration.py` passed with 33 verified records. `/usr/bin/python3 tests/phase2_integration.py` passed, including registered same-UID pidfd stop/recovery, SSH log correlation and automatic response refusal without verified attribution. |
| PASS | Focused replay and security tests | `/usr/bin/python3 -m unittest discover -s tests -p test_phase3.py -v` passed 4/4. The same command with `test_security.py` passed 9/9. Both suites are included in the 63 tests. |
| PASS | Documentation and rollback | Reviewed command forms against CLI/harness help, ran observe setup and investigation commands in disposable state, and checked repository links. Rollback preserves evidence and uses exact action IDs with the original trusted state. Checked 86 repository-relative links and anchors. Firewall rollback remains subject to the live firewall gate. |
| PASS | CI static validation | `actionlint` 1.7.12 with ShellCheck passed. The [GitHub-hosted labels](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) and [pinned checkout revision](https://github.com/actions/checkout/commit/3d3c42e5aac5ba805825da76410c181273ba90b1) are documented upstream. Workflow permissions are read-only and checkout disables credential persistence. |
| BLOCKED | Hosted CI and clean Ubuntu 24.04 provisioning | Neither hosted matrix leg has verified results for this candidate. The clean local clone used preinstalled packages and local package metadata. Require successful dependency provisioning and test execution on both matrix architectures. |
| PASS | Tracked content and reachable history | Reviewed all 4 reachable commits for private artifact paths, common credential formats and credential-bearing URLs. No matches found. No tracked path matched the current ignore rules. This is a scoped scan. Keep raw lab data private. |
| PASS | Historical research provenance | Rechecked 648 retained detection/pilot/calibration chains, replayed alerts and recalculated evaluation summaries, including their within-corpus intervals. Rechecked 16 scored overhead heads, 4 ordinary shadow heads and 60 containment arm chains from the private review copy. The 30-pair study still has 28 valid pairs and 2 failed harness lifecycles. First-stop reductions remain 67.19% files [66.63%, 67.75%] and 67.84% bytes [66.26%, 69.51%]. Historical operator-reported live runs are identified separately. |
| PASS | Dedicated SSH configuration | `/usr/bin/python3 tests/lab_ssh.py --config-only --port 42222` validated its ephemeral config as the regular user. |
| BLOCKED | Post-fix live auditd attribution and restoration | Operator probe matched operation and PID as a candidate. Saved audit-rule listings match byte-for-byte. Verified live mutation attribution remains pending. |
| BLOCKED | Post-fix automatic v1 stop/recovery | The post-fix operator run failed closed at attribution (incident `e3effcf6-dc1d-416d-a35f-a2816bbaad65`). Audit retained eight successful directory-FD-relative renames with bare endpoints and checkout CWD. The pinned-CWD fixture correction passed ordinary tests. Require a new live run with verified attribution, confirmed stop, idempotent recovery, ledger verification and rule restoration. |
| BLOCKED | Post-fix shadow audit watch ownership and cleanup | Require original and fresh attribution results, replay parity, absence of response actions, and exact before/after audit-rule restoration. |
| BLOCKED | Dedicated SSH namespace handshake | No post-fix namespace handshake evidence. The dedicated port and namespace require an operator run. |
| BLOCKED | Live nftables isolation, expiry and ownership | Operator reports a 10-second target block, unaffected controls, kernel expiry, cleanup, empty before/after ruleset diff, and restored forwarding values on the two lab veths. The collision and failed-batch kernel probe still needs an operator run. |
| SKIPPED | Excluded deployment models | Cgroup freezer, hostile multi-user deployments, production-wide prevention claims and externally authenticated forensic claims are outside this candidate scope. |

Retrospective audit analysis for the failed containment probe found 101 raw
records in 17 worker-keyed syscall events. The eight successful rename
events account for 56 of those records. Neither endpoint of any rename could
be resolved to the watched fixture from its recorded bare name and checkout
CWD. The response reported zero qualifying mutations. The failed incident
ledger and audit status snapshots were unavailable, so the observed file
count, live candidate count, backlog and lost deltas cannot be recovered
from the surviving records. The recovered lab path and audit PID were absent
at inspection. Saved before/after rule listings matched exactly.

## Security findings

IDs map to the [Phase 4.1 audit](SECURITY_AUDIT.md#severity-ranked-findings).
A fixed item refers to the reported behavior within the trusted-admin scope.

| ID | Disposition | Current evidence and residual risk |
| --- | --- | --- |
| H1 | Mitigated | Pinned interpreter paths, Python environment/user-site suppression and fixed privileged child PATH. Bats passed. Use a sanitized privileged startup environment and trusted checkout/system Python. |
| H2 | Blocked | Exclusive nft table creation and action-specific ownership marker, handle deletion, and host-namespace refusal are present. Mocked ownership, install failure and read-only missing-table recovery checks passed. Operator reported normal isolation, expiry and cleanup. Live collision refusal and atomic rollback remain outstanding. |
| H3 | Excluded | Optional freezer remains selectable by configuration. Supported operation requires null `policy.cgroup` and pidfd. Kernel cgroup membership and topology races remain unvalidated. |
| H4 | Accepted | Exclusive trusted-admin authority over live state and sensors is a deployment assumption. Private state and pidfd identity checks passed their ordinary regressions. A same-authority writer can influence evidence. |
| M1 | Fixed | Both response entry points enforce v1, shadow response is refused, and incident references are strictly typed, unique and backward-only. Security, detector and shadow tests passed. Recovery uses trusted v1 state/configuration. |
| M2 | Mitigated | Linked and special inputs and ledger inode replacement are covered by descriptor and regression checks. Stable parents and the cached ledger prefix remain operator trust assumptions. |
| M3 | Fixed | Fixture writes use a pinned private directory and exclusive relative opens. Substitution and symlink refusal tests passed. Stable parent directories remain required. |
| M4 | Blocked | Exact watch matching, refusal of a different existing watch and cleanup after an installation timeout passed mocked tests. Real restoration and auditctl output remain unverified. Abrupt termination can require operator inspection. |
| M5 | Mitigated | Bounded config, ledger records and audit tail, strict ledger envelope and diagnostic bounds. Malformed-input and reset tests passed. Total ledger, tree and replay costs remain input-dependent. |
| M6 | Accepted | Corruption and broken-reference tests passed. Internal chain consistency requires an independently authenticated anchor for external provenance or truncation detection. |
| M7 | Mitigated | Idempotent same-UID live recovery and ordinary interrupted-intent, stale-worker and repeat-action regressions passed. Kernel stop ownership across an interruption requires exclusive supervision and may require manual intervention. |
| M8 | Accepted | Ordinary workload validation and link checks passed. Use private disposable outputs and trusted tools. Privileged workload tools lack a filesystem sandbox. |
| L1 | Mitigated | Human reports escape control characters, CLI uses a private umask, and baseline creation uses a private temporary file. Tests passed. JSON and older evidence require private handling. |
| L2 | Mitigated | Overflow resets, coverage records, narrow attribution and ignore rules reduce risk. Ordinary overflow and coverage tests passed. Sensor omissions and accidental export disclosure remain possible. |

## Operator handoff

Use the reviewed [VM commands](SECURITY_AUDIT.md#vm-operator-commands)
from the exact candidate checkout. Record the revision, environment, each
command's exit status and its private output. Capture and compare the full
audit-rule listing around each audit probe. Capture relevant host and victim
namespace rules and routes before and after the nftables probe. Keep the
positive and control connectivity results and confirm the unique table is
absent after recovery. Use a disposable VM with no concurrent rule changes.
Historical artifacts remain private and separate.

After these gates pass, reassess the candidate and author release notes.

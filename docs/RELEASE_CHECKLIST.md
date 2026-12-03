# Sentinel-Sh v1.0 release-candidate checklist — Phase 4.4

**Decision: CONDITIONALLY READY** for the trusted-administrator lab scope.
The published candidate is `6f0f4738eb45941de2264f1b35aebfe49736f38e` on
`phase4/security-release`. Both hosted architecture jobs and the local
clean-checkout regression passed on that commit. The VM operator reports
all required post-fix probes passed. Before tagging, the release owner
must confirm that the privileged results apply to this exact commit and
accept operator attestation for the checks without independently reviewed
raw artifacts. This checklist does not authorize a tag or publication.

PASS denotes independently checked evidence. OPERATOR PASS denotes an operator-reported
result with any independently corroborated portion listed separately.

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
| PASS | Python and containment guards | `/usr/bin/python3 -m unittest discover -s tests -v` passed 65/65. Includes v1/v2/v2.1, shadow response refusal and lifecycle regressions. |
| PASS | Ordinary integrations | `/usr/bin/python3 tests/integration.py` passed with 33 verified records. `/usr/bin/python3 tests/phase2_integration.py` passed, including registered same-UID pidfd stop/recovery, SSH log correlation and automatic response refusal without verified attribution. |
| PASS | Focused replay and security tests | `/usr/bin/python3 -m unittest discover -s tests -p test_phase3.py -v` passed 4/4. The same command with `test_security.py` passed 11/11. Both suites are included in the 65 tests. |
| PASS | Documentation and rollback | Earlier candidate review exercised observe setup and investigation in disposable state. This reconciliation checked 97 repository-relative links and anchors. Rollback preserves evidence and uses exact action IDs with the original trusted state. Firewall rollback is covered by the operator-reported probes below. |
| PASS | CI static validation | `actionlint` 1.7.12 with ShellCheck passed. The [GitHub-hosted labels](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) and [pinned checkout revision](https://github.com/actions/checkout/commit/3d3c42e5aac5ba805825da76410c181273ba90b1) are documented upstream. Workflow permissions are read-only and checkout disables credential persistence. |
| PASS | Hosted CI and Ubuntu 24.04 dependency installation | [Run 47184112017](https://github.com/kaustubhsinghchauhan/sentinel-sh/actions/runs/47184112017) reports head SHA `6f0f4738eb45941de2264f1b35aebfe49736f38e`. [x86-64 job 144531164421](https://github.com/kaustubhsinghchauhan/sentinel-sh/actions/runs/47184112017/job/144531164421) and [ARM64 job 144531165038](https://github.com/kaustubhsinghchauhan/sentinel-sh/actions/runs/47184112017/job/144531165038) each succeeded, including dependency installation, preflight, ShellCheck, Bats, Python unit and integration tests, and replay/evidence checks. |
| PASS | Tracked content and reachable history | Reviewed all 4 reachable commits for private artifact paths, common credential formats and credential-bearing URLs. No matches found. No tracked path matched the current ignore rules. This is a scoped scan. Keep raw lab data private. |
| PASS | Historical research provenance | Rechecked 648 retained detection/pilot/calibration chains, replayed alerts and recalculated evaluation summaries, including their within-corpus intervals. Rechecked 16 scored overhead heads, 4 ordinary shadow heads and 60 containment arm chains from the private review copy. The 30-pair study still has 28 valid pairs and 2 failed harness lifecycles. First-stop reductions remain 67.19% files [66.63%, 67.75%] and 67.84% bytes [66.26%, 69.51%]. Historical operator-reported live runs are identified separately. |
| PASS | Dedicated SSH configuration | `/usr/bin/python3 tests/lab_ssh.py --config-only --port 42222` validated its ephemeral config as the regular user. |
| OPERATOR PASS | Post-fix live auditd attribution and restoration | Operator reports operation matching and exact rule restoration. Saved before/after rule listings independently compared equal. |
| OPERATOR PASS | Post-fix automatic v1 stop/recovery | Operator reports verified behavioral attribution, automatic stop, recovery and 50 verified evidence records. Saved follow-up audit status snapshots show `lost=0` and `backlog=0` before and after. The full 50-record ledger was unavailable for independent replay. |
| OPERATOR PASS | Post-fix shadow audit watch ownership and cleanup | Operator reports 4/4 passed and audit rules restored. The privileged run directory was unreadable to the reconciliation account. |
| OPERATOR PASS | Dedicated SSH namespace handshake | Operator reports a successful dedicated handshake. The local ordinary configuration-only check also passed. |
| OPERATOR PASS | Live nftables isolation, expiry and ownership | Operator reports normal blocking, expiry, restored connectivity and cleanup. Saved normal ruleset captures independently compared equal. The H2 negative kernel probe exited 0 according to the operator, with collision refusal, failed-batch rollback and preservation of original rulesets and routes. Negative-probe logs and route snapshots were unavailable for independent inspection. |
| SKIPPED | Excluded deployment models | Cgroup freezer, hostile multi-user deployments, production-wide prevention claims and externally authenticated forensic claims are outside this candidate scope. |

Retrospective audit analysis for the earlier failed containment probe found 101 raw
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
| H2 | Mitigated in scope | Exclusive table creation, ownership-marker check and handle deletion passed ordinary regressions. Operator reports normal isolation/cleanup and negative kernel collision/rollback passed. Namespace administration must be trusted. Legacy ownerless tables need operator inspection. |
| H3 | Excluded | Optional freezer remains selectable by configuration. Supported operation requires null `policy.cgroup` and pidfd. Kernel cgroup membership and topology races remain unvalidated. |
| H4 | Accepted | Exclusive trusted-admin authority over live state and sensors is a deployment assumption. Private state and pidfd identity checks passed their ordinary regressions. A same-authority writer can influence evidence. |
| M1 | Fixed | Both response entry points enforce v1, shadow response is refused, and incident references are strictly typed, unique and backward-only. Security, detector and shadow tests passed. Recovery uses trusted v1 state/configuration. |
| M2 | Mitigated | Linked and special inputs and ledger inode replacement are covered by descriptor and regression checks. Stable parents and the cached ledger prefix remain operator trust assumptions. |
| M3 | Fixed | Fixture writes use a pinned private directory and exclusive relative opens. Substitution and symlink refusal tests passed. Stable parent directories remain required. |
| M4 | Mitigated in scope | Mocked exact-rule cleanup tests passed. Operator reports live and shadow rule restoration, and saved live rule listings independently matched. Abrupt termination or concurrent rule changes can still require operator inspection. |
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

Record the privileged test revision and evidence acceptance before tagging.
[Draft v1.0 release notes](RELEASE_NOTES.md) cover the supported scope.

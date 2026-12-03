# Phase 4.2 release readiness

The candidate is the uncommitted `phase4/security-release` worktree based on
`81860e068cd9bcc1802281e6d9e169bc72803508` with the Phase 4.1 remediations.
This checklist applies to the tested worktree. The supported use is an
operator-controlled disposable Ubuntu lab with synthetic data. Observe is the
default. V1 alone can authorize containment. V2, v2.1 and shadow comparisons
are observe-only.

## Ordinary checks

| Status | Check | Result |
| --- | --- | --- |
| PASS | Fresh disposable checkout and smoke test | Cloned the local baseline into an empty temporary directory and applied the working changes without copying ignored settings, state or evidence. Preflight ran twice as a regular user. Filesystem integration initialized fresh state, watched a synthetic root and verified/replayed incidents. |
| PASS | Local interpreter and dependencies | Ubuntu 26.04 ARM64, Bash 5.3.9, system Python 3.14.4, and Ubuntu-provided inotify-tools, coreutils, tar, ShellCheck and Bats. No APT changes were needed on the pre-provisioned test VM. |
| PASS | ShellCheck and Bats | `shellcheck sentinel` and all 11 Bats cases passed, including missing watcher-tool refusal. |
| PASS | Python units and detector compatibility | All 63 tests passed. Includes v1/v2/v2.1 shadow coverage, v2/v2.1 response refusal, and mocked Phase 4.1 security and lifecycle checks. |
| PASS | Ordinary integrations | `tests/integration.py` and `tests/phase2_integration.py` passed. The latter stopped and recovered a same-UID registered test child. |
| PASS | Focused forensics and evidence integrity | 4 Phase 3 tests and 9 security tests passed in separate invocations, in addition to full-suite coverage. |
| PASS | Workflow validation | `actionlint` 1.7.12 with ShellCheck passed for `ci.yml`. Ubuntu 24.04 x86-64 and ARM64 runner labels and the pinned checkout revision were checked against GitHub documentation and upstream. Workflow permissions are read-only, checkout credentials are not persisted, and there is no artifact upload. |
| PASS | Working diff and evidence hygiene | `git diff --check` passed. The tracked files include no paths matched by the current ignore rules. Benchmark results and local evidence remain in place. |
| FAIL → PASS | Issues found during validation | `inotifywait --help` returns 1 on the local package. The preflight now accepts help exit codes 0 and 1 and validates the advertised options. An initial ARM runner label was outside the installed actionlint validator's label set. The final workflow targets the supported Ubuntu 24.04 ARM64 label and passes lint. |
| SKIPPED | GitHub-hosted execution | Both matrix legs are pending. Local tests and static lint are separate from a GitHub run. |
| SKIPPED | Fresh Ubuntu package provisioning | The fresh checkout reused already installed Ubuntu packages. The APT installation step has yet to run on a clean runner or VM for this candidate. |

## Privileged checks and release blockers

| Status | Check | Required evidence |
| --- | --- | --- |
| SKIPPED | Live audit/inotify attribution | Run `tests/live_audit.py` in the VM and compare audit rules before and after. |
| SKIPPED | Automatic v1 stop and recovery with trusted auditd | Run `tests/phase2_integration.py --live-behavior --synthetic-dataset` in the VM. |
| SKIPPED | Shadow auditd rule ownership, attribution and cleanup | Run `tests/lab_shadow_audit.py --authorize-audit` in the VM. |
| SKIPPED | Dedicated OpenSSH config and namespace handshake | Neither configuration-only validation nor the privileged `tests/lab_ssh.py --port 42222` handshake was repeated on this candidate. |
| SKIPPED | nftables isolation, expiry, cleanup and unaffected controls | Run the reviewed `tests/lab_nft.py` probe with approved private IPs and verify exact table ownership and restoration. Live partial-failure and ownership behavior remain open. |
| BLOCKED | Release of privileged auditd and nftables workflows as validated | Complete the relevant VM-only checks. Commands and prerequisites are in the [Phase 4.1 audit](SECURITY_AUDIT.md#vm-operator-commands). |
| BLOCKED | Cgroup freezer | Validation was skipped. Demonstrate exclusive ownership of membership and topology, including crash and interruption scenarios, before enabling this path. |
| BLOCKED | Hostile multi-user or production deployment | Requires authority separation and immutable trust boundaries for configuration, code, state, sensors and response. |
| BLOCKED | Externally authenticated forensic claims | Require an independently retained authenticated ledger anchor and corroborated sensor provenance. |

## Phase 4.1 carry-forward

| Findings | Outstanding constraints |
| --- | --- |
| H1, H4 | Keep the checkout, startup environment, Python and privileged tools trusted. Same-UID writers to live state or configuration remain outside the lab model. |
| H2, M4 | Live nft handle/ownership and audit rule cleanup still require VM evidence. A collision or failed cleanup must leave unrelated rules in place. Legacy ownerless tables need operator inspection. Uncatchable interruption, admin concurrency and audit listing failures can require manual investigation. |
| H3, M7 | Use pidfd with exclusive operator supervision of the registered worker. Intent/actuation interruption and external stops can leave uncertain recovery state. The optional cgroup freezer remains excluded. |
| M1, M2, M3 | Use v1 configuration and original trusted state for recovery. Keep parent directories stable. Covered file checks do not protect cached ledger prefixes from same-inode rewrites by a trusted writer. |
| M5, M6, L2 | Coverage remains limited by sensor loss, delays and unsupported operations. Total workload and evidence sizes can still exhaust resources. Internal chain verification does not authenticate origin or detect every truncation. Protect exports and monitor for loss. |
| M8, L1 | Use private output directories and run ordinary benchmarks without elevated privileges. External workload tools lack a filesystem sandbox. Review historical artifact modes and redact copies before distribution. |

Use the locally verified ARM64 configuration for ordinary lab evaluation.
Ubuntu 24.04 x86-64 and ARM64 are pending CI targets. Excluded uses include
cgroup containment, general-purpose endpoint deployments, production or shared
hosts, untrusted checkouts and sensor writers, and privileged response on
management networks. Synthetic detector results provide no general ransomware
coverage guarantee.

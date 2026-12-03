# Sentinel-Sh v1.0 release notes (draft)

Candidate `6f0f4738eb45941de2264f1b35aebfe49736f38e`. Publication is subject
to the revision and evidence sign-off in the [release checklist](RELEASE_CHECKLIST.md).

Sentinel-Sh is a Linux CLI for trusted administrators evaluating ransomware-like
filesystem behavior and SSH signals in a controlled lab. Observe is the default.
V1 alone can authorize containment under the lab policy. V2, v2.1 and shadow
comparisons stay observe-only. Keep the optional cgroup freezer disabled.

- Initialize a baseline, watch filesystem activity, inspect incidents, and
  verify or replay recorded evidence. The [operations manual](OPERATIONS.md)
  covers recovery and evidence handling.
- V1 supports reversible pidfd containment of a registered synthetic worker
  after verified attribution. The dedicated network lab supports scoped,
  expiring SSH source blocks and action-specific firewall cleanup.
- Ordinary checks passed on Ubuntu 24.04 x86-64 and ARM64 in GitHub Actions.
  A clean checkout also passed on Ubuntu 26.04 ARM64. See the
  [installation guide](INSTALLATION.md) for dependencies and preflight.
- The VM operator reported passing auditd, stop/recovery, shadow, SSH and
  nftables checks, including the nftables collision and rollback probe.
  The [release checklist](RELEASE_CHECKLIST.md) identifies which evidence
  was independently corroborated.

Synthetic studies show detector trade-offs and first-stop interruption of
fixture output. Family-clustered comparisons leave generalization uncertain,
and benign operations can resemble simulated attacks. The ledger verifies
internal consistency. External authenticity requires a separate trusted
anchor. [Research summary](RESEARCH_SUMMARY.md) · [Security audit](SECURITY_AUDIT.md)

# Sentinel-Sh research summary

Sentinel-Sh is an experimental Linux observer for ransomware-like filesystem
behavior in a disposable VM. It records evidence for replay and can use
verified v1 attribution to stop a registered synthetic worker. V2 and v2.1
remain observe-only. The [technical report](RESEARCH_FINAL.md) includes
methods, confusion matrices, uncertainty and failure analysis.

| Separate evaluation | Scorable trials | Observed result |
| --- | ---: | --- |
| Research v1 | 240 | Full v1 detected 94/120 simulated malicious trials and flagged 17/120 benign trials. Canary-only detected 20/120. |
| V2 comparison | 144 | V2 detected 56/72 and flagged 8/72, compared with v1's 48/72 and 16/72. |
| V2.1 comparison | 120 | V2.1 detected 48/60 and flagged 12/60, compared with v2's 42/60 and 18/60. |
| Independent Linux-tool workloads | 56 | V2.1 detected 20/24 simulations and flagged 4/32 benign tool trials. V1 detected 16/24 and flagged 16/32. V2 detected 16/24 and flagged 12/32. |

The four evaluation tables reproduced from retained trial records and
ledger replay. Paired whole-family intervals for the v2 and v2.1 differences
include or touch zero. Benign audio exports and homogeneous binary rewrites
remain important lookalikes. Each dataset uses synthetic inputs, a small set
of family designs, and one VM.

The historical containment run planned 30 paired trials. The 28 complete
pairs showed **67.19% fewer files** (paired 95% CI 66.63–67.75%) and
**67.84% fewer bytes** (66.26–69.51%) at the first confirmed stop compared
with observe-arm completion. Workers resumed after recovery. The two
excluded pairs had a second stop pending. A later operator-reported 2/2
regression is separate from the original effect estimate.

Four ordinary inotify shadow fixtures passed and their alerts replayed.
Observed plan coverage is a lower bound on sensor coverage. The later
operator-reported 4/4 authorized auditd shadow result and restored audit
rules could not be independently checked in Phase 4.3. Post-fix privileged
release checks remain pending.

[Reproduce the studies](REPRODUCIBILITY.md) · [Read the security audit](SECURITY_AUDIT.md) ·
[Operate in a disposable VM](OPERATIONS.md)

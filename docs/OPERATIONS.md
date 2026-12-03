# Operate Sentinel-Sh in a disposable VM

The [technical research report](RESEARCH_FINAL.md) describes the evidence
behind the lab findings. The [security audit](SECURITY_AUDIT.md) records the
remaining deployment constraints.

Use a regular lab account, a trusted checkout, and synthetic files. Keep the
watch root and state under stable, operator-controlled directories. Keep
privileged tools, sensor paths, and any VM-only jobs separate from ordinary
monitoring.

## Set up an observe session

From the checkout, create a fresh private lab and a config with absolute paths.
Watch the synthetic root and store evidence in a separate directory.

```sh
umask 077
lab_dir=$(mktemp -d)
mkdir -m 700 "$lab_dir/watched"
/usr/bin/python3 - "$lab_dir" <<'PY'
import json
from pathlib import Path
import sys

lab = Path(sys.argv[1])
root = lab / "watched"
(root / "document.txt").write_text("Synthetic Sentinel document\n")
with (lab / "config.json").open("x") as config:
    json.dump({"root": str(root), "state": str(lab / "state")}, config)
PY
./sentinel --config "$lab_dir/config.json" doctor --check
./sentinel --config "$lab_dir/config.json" init
./sentinel --config "$lab_dir/config.json" status
./sentinel --config "$lab_dir/config.json" watch
```

Run `watch` in the foreground and wait for the `watch_ready` event. Ctrl+C
stops observation. `init` is a one-time baseline operation and refuses to
replace an existing baseline. Keep the same config for the session, or start a
new state directory to compare another detector baseline.

## Configuration and modes

Pass `--config FILE` before the command. `SENTINEL_CONFIG` can set the same
path. Relative config paths resolve from the checkout. With neither override,
Sentinel looks for `sentinel.json` in the checkout.

| Setting | Operation |
| --- | --- |
| `root`, `state` | Required absolute paths to separate trees. The watched root must already exist for live use. Sentinel initializes private state owned by the invoking UID. |
| `detector_version` | `v1` by default. Use `v2` or `v2.1` only in observe mode, with separately initialized state. |
| `shadow_detectors` | Select at least two distinct versions for filesystem-only comparison. Use observe mode without a primary detector or an auth log. |
| `audit_log` | Defaults to `/var/log/audit/audit.log`. Only the trusted system audit log can authorize automatic attribution. |
| `policy.mode` | `observe` records evidence only. V1 `guard` allows explicit containment requests. V1 `enforce` also evaluates eligible automatic response. Recovery of a pending v1 action is still available in observe mode with the trusted original state. |
| `policy.auth_log` | Optional absolute path to a dedicated regular OpenSSH log owned by root or the operator and protected against group or world writes. |
| `policy.ssh_window`, `policy.ssh_threshold` | Default to 60 seconds and 5 failures. Allowed values are 1–3600 seconds and 2–100 failures. |
| `policy.namespace_filter`, `policy.ssh_port`, `policy.block_seconds` | Filtering defaults to false and requires a dedicated auth log. Default port and expiry are 2222 and 60 seconds. Bounds are 1024–65535 and 1–3600 seconds. Keep filtering off outside prescribed VM checks. |
| `policy.behavioral_min_mutations` | Defaults to null, which disables automatic behavioral containment. The v1 lab harness opts into 3–100 distinct verified mutations. |
| `policy.cgroup` | Defaults to null, selecting pidfd response. Leave it null. The optional freezer still has an unresolved membership and topology boundary. |

Use `policy` to inspect effective settings, `doctor` for dependency and
resource visibility, `lab status` for namespace handle visibility, and
`audit` for read-only kernel hardening checks. These diagnostics do not
establish network isolation or certify controls.

## Investigate, preserve and recover

Run these commands against the same session config, with an incident ID from
`incidents`.

```sh
./sentinel --config "$lab_dir/config.json" incidents
read -r -p 'Incident UUID: ' incident_id
./sentinel --config "$lab_dir/config.json" inspect "$incident_id"
./sentinel --config "$lab_dir/config.json" timeline "$incident_id"
./sentinel --config "$lab_dir/config.json" explain "$incident_id"
./sentinel --config "$lab_dir/config.json" verify --incident "$incident_id" --json
./sentinel --config "$lab_dir/config.json" replay "$incident_id" --json
```

Inspect the trigger, referenced evidence, coverage records, original and fresh
attribution, and any response records. Replay uses recorded inputs and reports
whether alerts match, diverge, or lack enough context. Keep the original code
revision for historical replays. The ledger's internal chain alone cannot prove
origin or detect a fully rewritten log or a valid-boundary truncation.

State holds `baseline.json`, `events.jsonl` and lock files. Store it in an
operator-owned private directory and restrict watcher stdout capture and
exports as well. Preserve an independent verified ledger head and record count
with the original data. For external evidentiary claims, an independently
authenticated anchor and provenance are required. Raw logs and reports may
contain filesystem paths, IP addresses, identifiers or host metadata. Keep
them out of Git, CI logs and artifacts. Review and redact copies before sharing.

On a VM with a previous v1 stop or block, stop the watcher before recovery
to prevent a new automatic action. Use `status` to review `pending_recovery`.
Use the original action UUID, rather than an incident UUID or PID, from the
trusted live state:

```sh
read -r -p 'Pending action UUID: ' action_id
./sentinel --config "$lab_dir/config.json" recover "$action_id"
./sentinel --config "$lab_dir/config.json" status
```

An already-recovered action returns its recorded result. If a recovery fails,
preserve the ledger and inspect the error, boot and worker identity or the
namespace identity before retrying the same action. Keep imported evidence in
a separate analysis directory and use it only with the forensic commands.

## Privileged lab requirements

- Auditd must be running with mutable rules, a trusted root-owned audit log and
  scope-specific rules for the disposable fixture. Review before and after rule
  listings. The supported attribution operations use native x86-64 or AArch64
  syscall mappings. Missing or delayed records, ambiguous actors and unsupported
  operations cannot authorize automatic process response.
- Use dedicated `sentinel-attacker` and `sentinel-victim` network namespaces
  with isolated lab addresses, no management connectivity and a dedicated SSH
  port. Namespace setup is performed outside Sentinel. Kernel element expiry
  ends a temporary drop. Recovery separately removes the verified action table.
- Follow the [VM-only test commands](SECURITY_AUDIT.md#vm-operator-commands).
  Review commands and environment in a trusted checkout. Retain the VM and
  evidence if a test or cleanup fails.

## Troubleshooting and emergency rollback

| Symptom | Check |
| --- | --- |
| Watcher fails preflight or startup | Check interpreter paths, `inotify-tools`, root permissions and the watch lock. Confirm the correct private state directory. |
| Sensor unavailable or event loss | Inspect coverage records and sensor access. Reconciliation sees persistent changes, with limited ability to reconstruct missed operations. Do not grant broader privileges to make attribution succeed. |
| Replay is inconclusive or ledger verification fails | Preserve the original ledger. Check the saved detector revision, complete export and reference evidence. Do not edit or truncate the original ledger to get a passing result. |
| Process action refused | Check v1 and effective policy, the action ID, worker registration, boot identity and original attribution. Keep the freezer off. |
| Firewall action remains pending | Check that the original victim namespace persists and that the table belongs to the action. A legacy ownerless table or conflicting object needs operator inspection. |

For emergency rollback, stop the specific watcher in its foreground terminal,
preserve state, and reconcile only verified pending actions as described above.
If automatic recovery refuses, isolate the disposable VM and inspect the exact
owned resources using the audit and nftables listings. Preserve pre-existing
rules and unrelated processes. Avoid global audit or firewall flushes, name-only
deletion, and PID-only manual signals. Retire or restore the VM from a known
snapshot if ownership cannot be established. Use a new observe-only state when
starting a separate experiment.

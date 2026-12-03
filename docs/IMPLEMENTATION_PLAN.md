# Sentinel-Sh implementation plan

| Phase | Scope |
| --- | --- |
| 1. Observe and detect | Ship the Bash CLI, live filesystem observation, audit attribution with uncertainty, canaries, entropy baselines, behavioral correlation, incident evidence, and isolated regression tests. Operate in observe mode. |
| 2. Detect intrusion and respond | Verify live attribution where permitted and add scoped, reversible response, SSH correlation, and read-only hardening checks. |
| 3. Forensics and benchmarking | Build incident replay, expand the labeled workload corpus, and establish repeatable performance and detection benchmarks. |
| 4. Harden and release | Package deployment, document operations, validate lifecycle and failure recovery, and establish release checks. |

Current scope ends at Phase 3.

## Phase 1 operation

The Bash entry point uses Python 3 for binary sampling, event framing, correlation, and JSON storage. Install or provide `inotify-tools` for live observation. Audit attribution can use an existing auditd raw log when its rules capture the monitored paths and the operator can read it. Sentinel does not create rules, change audit configuration, or enter either network namespace.

Create a JSON config with absolute paths. The watched directory must already exist and the evidence directory must be outside it. Choose a private state directory dedicated to this watched root.

```json
{
  "root": "/absolute/path/to/watched",
  "state": "/absolute/path/to/private-sentinel-state",
  "audit_log": "/var/log/audit/audit.log"
}
```

Save it as `sentinel.json` next to the `sentinel` launcher. Use
`--config FILE` before the subcommand or set `SENTINEL_CONFIG` to select
another file. Relative config paths are resolved from the launcher directory.

With no default config, `sentinel status` reports `not configured`.
With a config and no baseline, it reports `not initialized`. Run
`sentinel init` to create the state directory and baseline.
`sentinel incidents` and `sentinel verify` require initialized state.

```bash
./sentinel doctor
./sentinel lab status
./sentinel init
./sentinel watch
# In another terminal
./sentinel status
./sentinel incidents
./sentinel inspect INCIDENT_UUID
./sentinel verify
```

Initialization records a baseline for existing readable regular files and creates a canary if needed. The watch streams JSON to stdout and durably appends records to `events.jsonl`. The inspector resolves incident evidence by sequence number. Save the verified head and record count separately when later detection of tail truncation or complete log replacement matters. The hash chain and writer lock detect partial records and edits to a retained chain, while a writer with full access to the entire log can regenerate it.

The behavioral rule aggregates distinct paths over five seconds. It alerts on six written paths with at least four files rising by 1.5 bits per byte against their baseline, or six written paths with six paths involved in renames or deletes. Entropy uses the first 64 KiB and compares sampled files of at least 256 bytes. The second rule covers destructive activity without an entropy increase. Canary integrity uses a whole-file SHA-256 fingerprint and emits a separate incident. Audit correlation reports candidates, ambiguity, stale identity, missing records, log unavailability, and verified identity. See the Phase 2 response requirements below.

Recursive inotify observation can miss activity during watch setup or when new directories appear. The watcher records reported queue overflow and reconciles its snapshot. It also rescans every three seconds for persistent changes, including when inotifywait does not surface queue loss. Reconciliation cannot recover short-lived changes or infer their original operations and timing. It can raise a canary integrity incident. Behavioral correlation uses operations from the live feed.

## Phase 1 checks

```bash
shellcheck sentinel
bats tests/cli.bats
python3 -m unittest discover -s tests -v
python3 tests/integration.py
```

The integration suite creates its own private temporary directory. It exercises backup and compression, baseline-relative entropy changes on ordinary synthetic files, rename and delete observation, a canary change, evidence lookup, and ledger verification. It measures latency from immediately before each test workload starts to the recorded incident timestamp.

## Phase 2 policy and operation

Add an optional `policy` object to the existing configuration. The current
configuration is displayed by `sentinel policy`. Restart the watcher when
changing its policy.

| Key | Default | Function |
| --- | --- | --- |
| `mode` | `observe` | Record incidents only. `guard` permits explicit operator response. `enforce` also evaluates incidents for automatic response. |
| `behavioral_min_mutations` | `null` | Opt in to automatic behavioral containment in enforce mode. Set a minimum of 3–100 distinct verified audit events on distinct fixture paths. |
| `auth_log` | `null` | Absolute path to a trusted OpenSSH log. For filtering, dedicate the log to the chosen victim-namespace SSH service. |
| `ssh_window` | `60` | Correlation window in seconds. |
| `ssh_threshold` | `5` | Failed authentications from a single source required to alert. |
| `namespace_filter` | `false` | Opt in to filtering new SSH incidents inside the existing `sentinel-victim` namespace. |
| `ssh_port` | `2222` | Dedicated service port, at least 1024. |
| `block_seconds` | `60` | Kernel timeout for the nftables address-set element. |
| `cgroup` | `null` | Path to an operator-managed, exclusive cgroup-v2 leaf. Without it, process actions use pidfds. |

`sentinel audit` checks 17 Linux hardening controls without writing system
settings. Each returns `PASS`, `FAIL`, `NOT_APPLICABLE`, or `ERROR`.

The watcher tails new log records and records SSH authentication failures and
connection indications from OpenSSH. Each source has a separate sliding window.
The window resets on log rotation and watcher restart. Direct sshd file logs
without timestamps use the time Sentinel reads each line. SSH indicators and
incident evidence are available through the ledger and `sentinel inspect ID`.

### Process identity and response

Process actions are scoped to the dedicated worker registered with
`sentinel --config FILE lab worker`. Sentinel checks the worker command line,
effective UID, executable, boot ID, PID, and start ticks and pins the PID with a
pidfd before sending a signal. An optional cgroup must be an exclusive leaf with
only that worker. Operating it requires a delegated cgroup mount with write
access. The lab worker can create a fresh private synthetic fixture directory
with `--exercise`. Run that option only against a dedicated test root.

Incident-driven process actions require successful x86-64 or AArch64 mutation records from
the root-owned system audit log, tagged `sentinel_sh`, with matching paths,
operation types, timestamps, and one live process identity across all evidence.
The watcher performs a bounded audit recheck before acting. Existing audit
rules must cover the intended scope. The watcher creates no audit rules.
Open-for-write audit records identify candidates for close-write events.
The Ubuntu VM's audit record showed AArch64 `openat` (56) with
`a2=80241` for the live test fixture. The matcher now recognizes that
architecture and reads the raw fields preceding auditd's enriched suffix.
Only operation-matched rename or delete records qualify for incident-driven
process response. For automatic behavioral incidents, the response gate
requires one verified live identity and enough distinct rename or delete
events inside the private fixture registered by `lab worker --exercise`.
The threshold is independent of the detector's evidence count. Candidate,
missing, and stale records do not count. Ambiguous or conflicting verified
identities, including an identity that changes during recheck, prevent
containment. Explicit incident containment retains its existing evidence gate.
Filesystem reconciliation never authorizes process response. After a periodic
snapshot mismatch, the watcher also resets the live burst window.

In `guard`, use `sentinel contain INCIDENT_ID` to evaluate an incident from
the previous ten seconds, or `sentinel contain --worker PID` as an explicit
test of process response. The action UUID is returned on success. Use
`sentinel recover ACTION_UUID` to undo it, including after restarting the
watcher or switching back to observe. `sentinel status` lists pending actions
if the caller exited before returning an action UUID. Response records contain
durable intent and outcome, and recovery is idempotent. A stopped process stays
stopped until recovery or exit.

Namespace filtering uses one temporary source IP entry and a separate table
per response, limited to the configured dedicated SSH destination port. The
kernel expires the entry even if Sentinel stops. Recovery deletes the specific
table. An expired entry leaves an inert table until recovery. Namespace
filtering requires permission to enter the existing victim namespace and
administer nftables there.

## Phase 2 verification on this VM

| Check | Result |
| --- | --- |
| ShellCheck, Bats, and Python unit tests | Passed. 4 Bats and 11 unit tests. An intermediate audit unit test expected a synthetic nonexistent PID to be a candidate. The fixture now uses a real PID for that case and tests the nonexistent PID as stale. |
| Phase 1 live regression | Passed. Behavioral alert 2.700 ms, canary alert 1.004 ms, 32 verified records. |
| Phase 2 isolated response and restart | Passed. A real registered process entered the stopped state in 5.378 ms and recovered in 0.238 ms after the watcher exited. These timings cover action processing through confirmed kernel state. Repeated recovery returned the prior result. Observe mode, a PID outside scope, and uncertain incident attribution all refused response. |
| SSH correlation | Passed with synthetic OpenSSH records. Per-source thresholds, network indicators, and alert evidence verified. |
| Hardening controls | Ran 17 controls, with 14 PASS and 3 FAIL. No settings were changed. |
| Live audit match | A real isolated file write produced an inotify close-write event and audit attribution returned `missing`. A subsequent test with a temporary rule could not install it because `auditctl` required root. Verified live PID matching and automatic process response remain open. |
| Dedicated OpenSSH | Configuration validation passed. Namespace entry failed with `Operation not permitted` before launch. The session also denied loopback socket creation. |
| cgroup and nftables | Live tests blocked. The cgroup mount is read-only, and nftables netlink access failed with `Operation not permitted`. |
| Namespace and connectivity checks | Both preexisting namespace handles remained visible. Netlink permissions blocked route inspection and live connectivity verification. No network, namespace, SSH management, or route changes were made. |

Repeat the unprivileged checks with `python3 tests/phase2_integration.py`
and `python3 tests/lab_ssh.py --config-only`. In a VM session with the
required existing privileges, `python3 tests/live_audit.py` adds and removes
a rule scoped to a single disposable file, and `python3 tests/lab_ssh.py`
attempts one SSH host-key handshake inside the existing victim namespace.

### Ubuntu 26.04 deployment and verification update

The default installation is configured in observe mode. Its watched root is
`.sentinel-lab/dataset` with eight synthetic documents and one canary. Persistent
state is in `.sentinel-lab/state` with mode `0700`, outside the watched root.
`sentinel.json` has mode `0600`. The lab and config are ignored by Git.

| Check | Result |
| --- | --- |
| Real installation | `doctor`, `status`, `incidents`, and `verify` exited 0. The watcher was stopped, the canary was intact, and the ledger had zero records. |
| Regressions | ShellCheck, 9 Bats checks, and 11 Python unit tests passed. |
| Phase 1 live integration | Behavioral alert in 2.592 ms, canary alert in 0.232 ms, and 32 verified records. |
| Phase 2 isolated integration | Registered worker stop in 0.144 ms and recovery in 0.192 ms. Recovery after watcher exit, repeated recovery, scope refusal, and SSH correlation passed. |
| Synthetic workload with the system audit log | An isolated copy of the installation dataset produced inotify evidence and a behavioral incident. All incident evidence reported attribution as `missing`. Explicit incident containment stopped at the audit recheck with `process attribution remains unverified or changed`. The fixture process kept running, pending recovery was empty, and 12 ledger records verified. |
| Privileged checks | `auditctl` refused to install the disposable file rule without root. SSH configuration validated and namespace entry failed before launch. Netlink access blocked nftables inspection. The session's `no_new_privs` flag blocked sudo. |

Live PID matching, incident-triggered process containment and recovery, and
automatic containment remain open. The existing audit check validates a write
candidate. Incident authorization also requires verified operation-matched
evidence for every incident record and a process that passes the registered
worker gate. A successful write-candidate check alone leaves both gates to
verify. Packet blocking, cross-namespace connectivity, and the optional
cgroup freezer path also remain unverified. Phase 3 remains outside this work.

From the Ubuntu VM terminal, the existing single-file audit test installs and
removes its own rule. The SSH test launches a temporary loopback listener
inside the victim namespace and checks a host-key handshake there. The address
commands inspect the existing lab network for a separate cross-namespace check.

```bash
# Run from the repository root.
sudo /usr/bin/python3 tests/live_audit.py
sudo /usr/bin/python3 tests/lab_ssh.py --port 42222
sudo /usr/sbin/ip -n sentinel-attacker -brief address
sudo /usr/sbin/ip -n sentinel-victim -brief address
```

The following probe exercises the production nftables backend with a unique
table inside the victim namespace. It checks the source and destination-port
rule, kernel expiry, and cleanup. It uses the documentation address
`192.0.2.9` and writes no incident records. A packet-level check requires a
dedicated SSH listener reachable from the source namespace.

```bash
# Run from the repository root.
sudo /usr/bin/python3 - <<'PY'
from pathlib import Path
import subprocess
import sys
import time
import uuid

sys.path.insert(0, str(Path.cwd() / "lib"))
from phase2 import nft_action

ns = Path("/run/netns/sentinel-victim").stat()
action_id = uuid.uuid4()
action = {"id": str(action_id), "source_ip": "192.0.2.9",
          "namespace_identity": [ns.st_dev, ns.st_ino]}
policy = {"block_seconds": 10, "ssh_port": 42222}
table = "sentinel_" + action_id.hex
nft = ["/usr/sbin/ip", "netns", "exec", "sentinel-victim", "/usr/sbin/nft"]

def list_table():
    return subprocess.check_output([*nft, "list", "table", "inet", table], text=True)

print(f"Temporary table: {table}", flush=True)
nft_action(action, policy)
try:
    installed = list_table()
    assert "192.0.2.9" in installed and "tcp dport 42222 drop" in installed, installed
    deadline = time.monotonic() + 15
    while "192.0.2.9" in list_table():
        if time.monotonic() >= deadline:
            raise RuntimeError("the source element did not expire")
        time.sleep(0.25)
finally:
    nft_action(action, policy, recover=True)
tables = subprocess.check_output([*nft, "list", "tables"], text=True)
assert f"table inet {table}" not in tables.splitlines(), tables
print("Temporary source element expired and table recovery succeeded")
PY
```

### Phase 2 follow-up

| Check | Latest result |
| --- | --- |
| Live audit write attribution | Operator-run privileged test passed. The system log confirms a successful AArch64 `openat`, a matching fixture path, and a matching write operation. The test observed a live identity during the write window. A later replay of the same record had `operation_match: true` and `status: stale` because the test process had exited. |
| Behavioral scenario with automatic response enabled | A disposable copy under `.sentinel-lab` ran with `mode: enforce` and the system audit log. The detector emitted a behavioral incident with six inotify evidence records. Attribution was `missing`, and the watcher logged `response_skipped` with `process attribution remains unverified or changed`. The process remained running, pending recovery was empty, and 13 ledger records verified. The default observe-mode ledger still had zero records. |
| Explicit worker response | Confirmed the registered fixture's kernel stopped state, with 0.163 ms stop and 0.251 ms recovery. Recovery after watcher exit and repeated recovery passed. The test used pidfds. |
| Regressions | ShellCheck, 9 Bats checks, 12 unit tests, and both integration suites passed. The Phase 1 suite measured a 2.469 ms behavioral alert and 0.360 ms canary alert, with 32 ledger records verified. |
| Dedicated SSH and firewall | SSH configuration validation passed. The handshake stopped before sshd startup at victim namespace entry. Namespace inspection and nftables netlink access also failed with `Operation not permitted`. Sudo elevation was blocked by `no_new_privs`. |

A write candidate with a live identity establishes an audit-to-process match
for the fixture during the observation window. Incident authorization also
previously required each evidence record to recheck as `verified`, one live identity
across the incident, and a registered worker that passes the response gate.
The current behavioral rule requires close-write evidence, whose audit
attribution is candidate-only. Even perfect delivery of those audit records
left that behavioral incident ineligible for automatic containment. The
policy update below supersedes that automatic behavioral gate.

Run the dedicated SSH handshake and the temporary-table expiry probe above from
the Ubuntu terminal. The current SSH fixture binds loopback inside the victim
namespace. Packet-selective verification still requires a temporary listener on
a confirmed lab-facing address, an attacker-namespace handshake before and
after the timeout, and an unaffected control connection during the block.
The namespace address commands above are read-only and identify the addresses
needed for that test. The table probe alone verifies the entry and cleanup.
Normal VM networking and management SSH received no configuration changes.
Their live reachability and isolation during a successful packet-level block
remain unmeasured. Phase 3 has not started.

### Automatic behavioral authorization verification

Observe remains the default. The opt-in behavioral policy retains each
incident's original evidence and logs fresh attribution separately. An
authorized action records the policy threshold, reason, and qualifying
evidence sequence numbers and audit event IDs. A skipped response records its
reason. Pidfd actuation revalidates the exact registered worker immediately
before signaling it.

| Check | Result |
| --- | --- |
| Regressions | ShellCheck, 9 Bats checks, 14 unit tests, both ordinary integration suites, and SSH configuration validation passed. Coverage includes mixed and candidate-only evidence, duplicate event IDs, multiple actors, PID reuse, a different boot ID, stale identity, unrelated worker scope, and a failed recovery followed by retry. |
| Unprivileged Phase 1 suite | Behavioral detection in 3.028 ms and canary detection in 0.271 ms. All 32 ledger records verified. |
| Unprivileged Phase 2 suite | Confirmed explicit worker stop in 0.147 ms and recovery in 0.281 ms. |
| Watcher-to-pidfd run with a test audit adapter | A disposable copy of the lab dataset produced a behavioral incident after 2.568 ms from the first observed event. Five distinct events qualified under the adapter. The registered worker reached kernel state `T` 151.347 ms after the incident. Stop actuation took 0.170 ms and recovery took 0.243 ms. The ledger verified and repeat recovery returned the original result. These measurements exercise the actual watcher, worker, and pidfd with simulated audit attribution. |
| Live audit-backed automatic containment | Blocked before workload launch. Audit rule installation required root, and the approved retry outside the sandbox required interactive sudo authentication. No live audit-backed containment or recovery timing was recorded. |
| Privileged network checks | Namespace entry and nftables netlink access were denied. Packet selectivity, a live SSH handshake, and the cgroup freezer path remain unverified. |

Run the full end-to-end check in the VM terminal. It uses a copy of the
dedicated dataset, an isolated state directory, and one removable audit rule
scoped to that copy. It verifies the exact worker identity, the kernel stopped
state, ledger evidence, and repeat recovery. The temporary configuration
explicitly enables enforce mode and requires three distinct verified mutations.

```bash
# Run from the repository root.
sudo /usr/bin/python3 tests/phase2_integration.py --live-behavior
sudo /usr/bin/python3 tests/lab_ssh.py --port 42222
```

Use the temporary-table nftables probe above for kernel expiry and cleanup.
Packet-level isolation remains a separate check. The installed configuration
remains in observe mode. Phase 3 has not started.

### Phase 2 network-response acceptance

| Check | Latest result |
| --- | --- |
| Autonomous ransomware containment | Operator-reported VM pass. Detection 27.768 ms, incident to confirmed stop 175.070 ms, stop actuation 0.259 ms, and recovery actuation 0.197 ms. |
| Dedicated SSH lab | Operator-reported VM pass. Dedicated configuration validated and a single SSH handshake completed. |
| Regression rerun | ShellCheck, 9 Bats checks, 14 Python unit tests, both ordinary integration suites, and SSH configuration validation passed. The Phase 1 suite measured a 4.772 ms behavioral alert and a 1.909 ms canary alert, with 32 verified records. The ordinary Phase 2 suite measured a 5.384 ms explicit stop and a 0.221 ms recovery. |
| Packet-level nftables check | Pending review and a VM run. This session denied namespace entry, nftables netlink access, and even loopback socket creation. The probe's help and refusal path were checked without privileges. No firewall changes were applied. |

Review `tests/lab_nft.py` first. Use the private non-loopback IPv4
addresses already assigned to the two namespaces. Ports 42222 and 42223 must
be free inside the victim namespace. The probe starts two temporary TCP
listeners and calls the production backend for a uniquely named victim-only
table. It requires a timeout on the target connection while the same source
can still reach the control port and a different source can still reach the
target port. It checks that the element expires while the table still exists,
verifies restored connectivity, removes the table, and probes both controls
again. The probe makes no changes to routes, existing chains, or the management
SSH service. It measures lab traffic only.

```bash
# Run from the repository root.
less tests/lab_nft.py
sudo /usr/sbin/ip -n sentinel-attacker -4 -brief address
sudo /usr/sbin/ip -n sentinel-victim -4 -brief address
read -r -p 'Reviewed attacker lab IPv4: ' lab_source
read -r -p 'Reviewed victim lab IPv4: ' lab_victim
sudo /usr/bin/python3 tests/lab_nft.py --source "$lab_source" --victim "$lab_victim" --execute
```

The VM operator subsequently reported that scoped nftables blocking passed
controlled integration. This historical section retains the review procedure.
Phase 3 did not repeat the privileged packet check.

## Phase 3 implementation and verification

The sentinels' recorded file and authentication input now includes the clock,
session fingerprints, and reset information needed to replay the same rules
offline. Incident verification checks the hash chain and referenced evidence.
Replay certifies agreement with the recorded input when the installed detector
matches the recorded version. Original attribution and response actions remain
forensic evidence.

The benchmark suite uses eight labeled scenarios with disjoint calibration
and evaluation seeds. Each trial uses a separate synthetic dataset, watcher,
and ledger. The actual inotify feed drives all four ablations. The ordinary
runner leaves forwarding, routes, and firewall configuration untouched. The
optional privileged process fixture requires explicit authorization.

ShellCheck, 9 Bats checks, 18 Python unit tests, both ordinary integration
suites, and dedicated sshd configuration validation passed. Phase 3 is ready
for review. The optional privileged benchmark was skipped in this session.
[Architecture, methodology, and measured experiments](PHASE3.md)

### Behavioral validation milestone

The extended Phase 3 research suite evaluated 120 held-out malicious and 120
held-out benign trials, with uncertainty reported at both trial and family
levels. It measured observer overhead in matched arms and retained four
deliberate watcher-exit fault cases. The 30-pair privileged auditd study is
reviewable and opt-in. No paired containment measurements were collected in
this session. Phase 4 remains outside this milestone.
[Research protocol, observed results, and limitations](RESEARCH.md)

### Detector v2 validation milestone

V2 is opt-in for observe mode. It adds temporal replacement context,
distinct sampled-content changes, and sparse accumulation. V1 and its
existing response authorization remain the default. V2 incidents cannot
authorize response. The historical v1 detection results and containment
measurements remain unchanged.
[Audit, frozen protocol, results, and release limitations](DETECTOR_V2.md)

### Detector v2.1 validation milestone

V2.1 is an opt-in observe-only candidate. A separate 120-trial corpus
compared all three versioned detectors on the same traces. The study
found gains in ordered rename-before-write and typed two-target rewrites,
alongside regressions on opaque homogeneous rewrites and benign header
loss. The paired family intervals do not support promotion of the
detector default. [V2.1 design, independent evaluation, and recommendation](DETECTOR_V21.md)

### Independent workload and shadow validation

All three frozen versions ran together in a filesystem-only shadow observer
on 56 new trials. The independent protocol used real Linux tools and
synthetic fixture inputs. All three versions matched offline replay, and the
observer emitted no actionable incidents. V2 and v2.1 remain observe-only.
The new evidence is separate from prior calibration and synthetic studies.
[Workloads, results, and audit boundary](INDEPENDENT_WORKLOADS.md)

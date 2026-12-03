# Sentinel-Sh

Sentinel-Sh is an experimental Linux security monitoring and response project.
It detects ransomware-like file activity and suspicious SSH authentication
patterns, records the evidence behind each incident, and tests reversible
responses in an isolated single-VM lab. Phase 3 adds forensic incident replay
and reproducible benchmarks to the Phase 1 and Phase 2 runtime.

## Architecture

The Bash launcher runs a Python standard-library CLI. The watcher consumes
recursive inotify events, samples files for entropy and hash changes, and
correlates activity against a baseline and a canary. It correlates Linux
auditd records with filesystem operations, paths, timestamps, and live
process identities. Evidence is stored in a hash-chained JSON Lines ledger.

| Capability | Current implementation |
| --- | --- |
| Behavioral ransomware detection | Correlates bursts of writes with baseline-relative entropy increases or rename and delete activity. Canary changes generate separate incidents. |
| SSH intrusion detection | Reads a configured OpenSSH log, records connection indicators, and correlates authentication failures per source address. |
| Linux hardening audit | Evaluates 17 host controls through a read-only CLI command. |
| Reversible process containment | Rechecks qualifying audit evidence and pins the registered lab process with a pidfd before stopping it. Recovery works after the watcher exits. Automatic behavioral containment requires explicit opt-in and sufficient verified mutations from one worker. |
| Network response | Can apply a time-limited source block on a dedicated SSH port inside an existing victim namespace. Recovery removes the action's table. |

## Installation and quick start

Use a disposable Linux VM. See the [installation guide](docs/INSTALLATION.md)
for the pinned checkout, supported platforms, preflight and rollback. The
[operations guide](docs/OPERATIONS.md) covers configuration, investigation and
recovery. Install the runtime tools on Ubuntu.

~~~bash
sudo apt update
sudo apt install bash coreutils python3 inotify-tools
~~~

From the repository root, create a fresh private lab with eight synthetic
documents. The setup refuses to overwrite an existing dataset or config.

~~~bash
umask 077
python3 - <<'PY'
import json
from pathlib import Path

lab = Path(".sentinel-lab").resolve()
lab.mkdir(mode=0o700, exist_ok=True)
root = lab / "dataset"
root.mkdir(mode=0o700)
for index in range(8):
    (root / f"document-{index}.txt").write_text("Sentinel synthetic document\n" * 256)
with (lab / "quickstart.json").open("x") as stream:
    json.dump({"root": str(root), "state": str(lab / "quickstart-state")}, stream)
PY

./sentinel --config .sentinel-lab/quickstart.json doctor --check
./sentinel --config .sentinel-lab/quickstart.json init
./sentinel --config .sentinel-lab/quickstart.json status
./sentinel --config .sentinel-lab/quickstart.json incidents
./sentinel --config .sentinel-lab/quickstart.json verify
./sentinel --config .sentinel-lab/quickstart.json watch
~~~

The watcher runs in the foreground in observe mode. Press Ctrl+C to stop it.
Use `./sentinel audit` for host checks and `./sentinel lab status` for
namespace diagnostics. For incident details, run `sentinel inspect` with an ID
from `sentinel incidents`. Recovery uses the action ID returned by containment
or listed in `sentinel status`.

### Offline incident analysis

Use an incident UUID from `sentinel incidents` and the configuration for
its ledger.

~~~bash
read -r -p 'Incident UUID: ' incident_id
./sentinel timeline "$incident_id"
./sentinel explain "$incident_id"
./sentinel replay "$incident_id" --json
./sentinel verify --incident "$incident_id"
~~~

Add `--json` to any of these commands for machine-readable output. Replay
feeds recorded input through the installed rules without using live sensors
or actuating a response. Older ledgers can still be inspected and verified.
Exact replay requires the session metadata and clocks recorded by Phase 3.

Place `--config` before the subcommand. `SENTINEL_CONFIG` can also select the
configuration file. By default, Sentinel looks for `sentinel.json` next to the
launcher. Relative config file paths resolve from that directory. The
configured watched root and state paths must be absolute and separate.

## Single-VM test laboratory

The ordinary integration suites create disposable directories and synthetic
workloads. Run them from the repository root.

~~~bash
sudo apt install shellcheck bats
shellcheck sentinel
bats tests/cli.bats
python3 -m unittest discover -s tests -v
python3 tests/integration.py
python3 tests/phase2_integration.py
~~~

Live audit validation requires auditd and a trusted system audit log. The
privileged tests install and remove fixture-scoped audit rules. The
[security audit](docs/SECURITY_AUDIT.md#vm-operator-commands) has reviewed
operator commands for the isolated VM and a synthetic enforce-mode fixture.

The network lab requires existing `sentinel-attacker` and `sentinel-victim`
network namespaces with lab-only addresses. Namespace setup is external to
Sentinel. With `iproute2`, `nftables`, `openssh-client`, and `openssh-server`
available in the VM, `python3 tests/lab_ssh.py --config-only` checks the
dedicated sshd configuration. `sudo /usr/bin/python3 tests/lab_ssh.py --port 42222`
checks a host-key handshake inside the victim namespace. Review the packet
probe and its instructions before running it. [Network acceptance procedure](docs/IMPLEMENTATION_PLAN.md#phase-2-network-response-acceptance)

### Reproducible benchmarks

The [research summary](docs/RESEARCH_SUMMARY.md) gives the scoped results.
See the [technical report](docs/RESEARCH_FINAL.md) and
[reproduction guide](docs/REPRODUCIBILITY.md) for the evidence and methods.

The benchmark runs observe-only in fresh synthetic directories. The full
production detector and three ablations are evaluated on the same recorded
event stream. Reports keep calibration and evaluation results separate.

~~~bash
./sentinel benchmark list
./sentinel benchmark run all --split calibration
./sentinel benchmark run all
./sentinel benchmark compare
./sentinel benchmark report
~~~

Use a scenario ID from `list` instead of `all` to run only that scenario.
Raw ledgers, trial JSON, CSV tables, and the Markdown report are stored
under the ignored `.sentinel-lab/benchmarks/` directory by default.
[Replay architecture and benchmark methodology](docs/PHASE3.md)

The research milestone adds a held-out accuracy corpus, matched overhead
runs, and a separately authorized containment protocol.
[Protocol, measured results, and reproduction commands](docs/RESEARCH.md)

Detector v2 is available for observe-mode experiments through
`"detector_version": "v2"` in the config. Use a separate state directory
initialized with v2 to collect binary-replacement baseline summaries.
V1 remains the default and the version used for live containment.
[Detector design, held-out evaluation, and limitations](docs/DETECTOR_V2.md)

The observe-only `"detector_version": "v2.1"` candidate adds ordered move
lineage and file-header corroboration. Initialize a separate v2.1 baseline
to collect the additional context. [Independent v1, v2, and v2.1 comparison](docs/DETECTOR_V21.md)

Use `"shadow_detectors": ["v1", "v2", "v2.1"]` in a separate observe-only
config to compare all three versions on one event stream. The independent
workload protocol uses native Linux tools and disposable fixture data.
[Shadow setup, reproducibility, and independent results](docs/INDEPENDENT_WORKLOADS.md)

## Development status

| Area | Status |
| --- | --- |
| Phase 1 monitoring and evidence | Automated tests exercise filesystem detection, canary integrity, incident inspection, and ledger verification. |
| Phase 2 host response | The VM operator verified live audit attribution and automatic stop and recovery of a synthetic worker. The ordinary integration suite also exercises explicit pidfd stop and idempotent recovery. |
| Phase 2 SSH and network response | SSH correlation is covered by automated tests. The VM operator reports a dedicated SSH handshake and scoped nftables blocking passed. Phase 3 did not repeat privileged network validation. |
| Phase 3 replay and benchmarks | Live behavioral, canary, and SSH incidents replayed in integration tests. The benchmark records trials, controls, ablations, and confidence intervals on versioned synthetic scenarios. |
| Release readiness | Local, GitHub-hosted, and privileged verification results are tracked in the [Phase 4.2 checklist](docs/RELEASE_CHECKLIST.md). |
| Planned work | Stepping-stone network intrusion detection (NIDS) remains a future research direction. |

## Limitations

- Recursive inotify can miss short-lived activity during setup, directory
  changes, or queue loss. Periodic reconciliation can detect persistent changes
  and canary tampering. It cannot reconstruct their original operations or
  authorize containment.
- Audit operation matching supports x86-64 and AArch64. An open-for-write match
  is a candidate. Automatic behavioral response requires sufficient verified
  rename or delete evidence from the registered lab worker.
- The ledger detects edits to retained records. Save the verified head and
  record count separately if you need to detect later truncation or complete log
  replacement.
- Use synthetic data in a disposable lab. The recorded measurements describe
  individual runs.

The [implementation plan](docs/IMPLEMENTATION_PLAN.md) records policy options,
test procedures, observed outcomes, and unresolved checks.

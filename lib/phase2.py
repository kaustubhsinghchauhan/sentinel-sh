"""Scoped response, authentication correlation, and read-only host controls."""
from collections import defaultdict, deque
from datetime import datetime
import ipaddress
import json
import os
from pathlib import Path
import re
import random
import signal
import stat
import subprocess
import time
import uuid

AUDIT_LOG = Path("/var/log/audit/audit.log")
MODES = ("observe", "guard", "enforce")
NS = "sentinel-victim"


def settings(data):
    defaults = {"mode": "observe", "ssh_window": 60, "ssh_threshold": 5,
                "ssh_port": 2222, "block_seconds": 60, "auth_log": None,
                "cgroup": None, "namespace_filter": False, "behavioral_min_mutations": None}
    if not isinstance(data, dict) or data.keys() - defaults.keys():
        raise ValueError("invalid policy keys")
    result = defaults | data
    if result["mode"] not in MODES or type(result["namespace_filter"]) is not bool:
        raise ValueError("invalid policy mode or namespace_filter")
    for key, low, high in (("ssh_window", 1, 3600), ("ssh_threshold", 2, 100),
                           ("ssh_port", 1024, 65535), ("block_seconds", 1, 3600)):
        if type(result[key]) is not int or not low <= result[key] <= high:
            raise ValueError(f"{key} must be an integer between {low} and {high}")
    for key in ("auth_log", "cgroup"):
        value = result[key]
        if value is not None and (not isinstance(value, str) or "\0" in value
                                  or not Path(value).is_absolute()):
            raise ValueError(f"{key} must be an absolute path")
    if result["namespace_filter"] and not result["auth_log"]:
        raise ValueError("namespace filtering requires a dedicated auth_log")
    minimum = result["behavioral_min_mutations"]
    if minimum is not None and (type(minimum) is not int or not 3 <= minimum <= 100):
        raise ValueError("behavioral_min_mutations must be null or an integer between 3 and 100")
    return result


def process_identity(pid):
    path = Path("/proc") / str(pid)
    if type(pid) is not int or pid <= 1:
        return None
    try:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        first = (path / "stat").read_text().rsplit(")", 1)[1].split()
        exe = os.readlink(path / "exe")
        uid_line = next(line for line in (path / "status").read_text().splitlines()
                        if line.startswith("Uid:"))
        uid = int(uid_line.split()[2])
        second = (path / "stat").read_text().rsplit(")", 1)[1].split()
        if first[19] != second[19]:
            return None
        return {"pid": pid, "start_ticks": int(second[19]), "boot_id": boot,
                "uid": uid, "exe": exe, "state": second[0], "parent": int(second[1])}
    except (OSError, IndexError, StopIteration, ValueError):
        return None


def identity_key(identity):
    if not identity:
        return None
    return {key: identity[key] for key in ("pid", "start_ticks", "boot_id", "uid", "exe")}


def start_wall(identity):
    boot_time = next(int(line.split()[1]) for line in Path("/proc/stat").read_text().splitlines()
                     if line.startswith("btime "))
    return boot_time + identity["start_ticks"] / os.sysconf("SC_CLK_TCK")


def private_state(state):
    info = state.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("response requires a state directory owned by the operator with mode 0700")


def register_worker(state, transaction, script, config_path, root=None, study_seed=None):
    private_state(state)
    if study_seed is not None:
        if (root is None or root.name != "watched" or not root.parent.name.startswith("sentinel-containment-")
                or state != root.parent / "state" or not 0 <= study_seed <= 2**32 - 1):
            raise ValueError("study workers require a private containment fixture")
        private_state(root.parent)
    fixture = None
    if root is not None:
        fixture = root / (".sentinel-fixture-" + uuid.uuid4().hex)
        fixture.mkdir(mode=0o700)
    identity = process_identity(os.getpid())
    with transaction() as (_, ledger):
        ledger.append("worker", identity=identity_key(identity), script=str(script),
                      config=str(config_path.resolve()), fixture=str(fixture) if fixture else None)
    print(json.dumps(identity_key(identity)), flush=True)
    if fixture is not None:
        exercise_fixture(fixture, study_seed)
    while True:
        signal.pause()


def exercise_fixture(fixture, study_seed):
    fd = os.open(fixture, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("worker fixture must be private and operator-owned")
        original_cwd = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
        try:
            # Pin the working directory so audit can resolve relative rename endpoints.
            os.fchdir(fd)
            # Let audit distinguish the worker's start time and inotify attach to the fixture.
            time.sleep(2)
            rng = random.Random(study_seed) if study_seed is not None else None
            for i in range(32 if rng is not None else 8):
                initial = f"fixture-{i}"
                leaf = os.open(initial, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
                with os.fdopen(leaf, "wb") as stream:
                    line = b"synthetic Sentinel fixture\n"
                    stream.write(line * (rng.randint(40, 450) if rng is not None else 32))
                os.rename(initial, f"renamed-{i}")
                if rng is not None:
                    time.sleep(rng.uniform(0.025, 0.045))
            if rng is not None:
                print(json.dumps({"study_complete": True, "seed": study_seed}), flush=True)
        finally:
            try:
                os.fchdir(original_cwd)
            finally:
                os.close(original_cwd)
    finally:
        os.close(fd)


def exact_worker(identity, records, script):
    expected = identity_key(identity)
    if not expected or identity["uid"] != os.geteuid():
        return False
    if not any(r["kind"] == "worker" and r["identity"] == expected
               and r["script"] == str(script) for r in records):
        return False
    try:
        args = (Path("/proc") / str(identity["pid"]) / "cmdline").read_bytes().split(b"\0")[:-1]
    except OSError:
        return False
    script_index = 2 if args[1:2] == [b"-Es"] else 1
    if args[script_index:script_index + 1] != [os.fsencode(script)]:
        return False
    command = args[script_index + 1:]
    if command[:1] == [b"--config"]:
        command = command[2:]
    elif command and command[0].startswith(b"--config="):
        command = command[1:]
    return (command in ([b"lab", b"worker"], [b"lab", b"worker", b"--exercise"])
            or (len(command) == 5 and command[:4] == [b"lab", b"worker", b"--exercise", b"--study-seed"]
                and command[4].isdigit() and len(command[4]) <= 10 and int(command[4]) <= 2**32 - 1))


def exclusive_cgroup(configured, pid=None):
    root = Path("/sys/fs/cgroup")
    path = Path(configured)
    if path != path.resolve() or not path.is_relative_to(root) or path == root:
        raise ValueError("cgroup must be a dedicated cgroup-v2 leaf")
    if any(entry.is_dir() for entry in path.iterdir()):
        raise ValueError("refusing to freeze a cgroup with descendants")
    members = (path / "cgroup.procs").read_text().split()
    if members != ([str(pid)] if pid is not None else []):
        raise ValueError("dedicated cgroup must contain exactly the registered worker")
    relative = "/" + str(path.relative_to(root))
    if pid is not None and (Path("/proc") / str(pid) / "cgroup").read_text().splitlines() != [f"0::{relative}"]:
        raise ValueError("worker is outside the configured cgroup")
    return path / "cgroup.freeze"


def cgroup_actuate(config, pid, stop, prepare):
    freezer = exclusive_cgroup(config["path"], pid)
    info = freezer.parent.stat()
    if config["scope_identity"] != [info.st_dev, info.st_ino]:
        raise ValueError("dedicated cgroup identity changed")
    if stop and freezer.read_text().strip() != "0":
        raise ValueError("cgroup was already frozen")
    prepare()
    freezer.write_text("1" if stop else "0")
    status = freezer.parent / "cgroup.events"
    wait_for_state(lambda: f"frozen {int(stop)}" in status.read_text().splitlines())


def wait_for_state(reached):
    deadline = time.monotonic() + 1
    while not reached():
        if time.monotonic() >= deadline:
            raise TimeoutError("could not confirm worker state transition")
        time.sleep(0.005)


def process_actuate(identity, records, script, stop, cgroup=None, prepare=lambda: None):
    pid = identity["pid"]
    with_pid = os.pidfd_open(pid)
    try:
        current = process_identity(pid)
        if identity_key(current) != identity or not exact_worker(current, records, script):
            raise ValueError("stale or unregistered worker identity")
        if stop and current["state"] in {"T", "t", "Z", "X"}:
            raise ValueError("worker is already stopped, traced, or exiting")
        if cgroup:
            cgroup_actuate(cgroup, pid, stop, prepare)
            return
        if not stop and current["state"] != "T":
            if current["state"] in {"t", "Z", "X"}:
                raise ValueError("worker is traced or exiting")
            return
        prepare()
        signal.pidfd_send_signal(with_pid, signal.SIGSTOP if stop else signal.SIGCONT)

        def reached():
            live = process_identity(pid)
            if identity_key(live) != identity:
                raise ValueError("worker exited during response")
            return (live["state"] == "T") == stop
        wait_for_state(reached)
    finally:
        os.close(with_pid)


SSH_FAILURE = re.compile(
    r"^Failed (?:password|publickey|keyboard-interactive(?:/pam)?) "
    r"for (?:invalid user )?\S+ from (\S+) port (\d+) ssh2(?:[: ].*)?$")
SSH_CONNECTION = re.compile(r"^Connection from (\S+) port (\d+) on (\S+) port (\d+)(?: .*)?$")
SSH_PREFIX = re.compile(r"^(?:(?:\S+\s+)?(?:sshd(?:-session|-auth)?\[\d+\]:\s+))")
SYSLOG_PREFIX = re.compile(r"^(?:\w{3}\s+\d+\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+)\s+")


class AuthMonitor:
    def __init__(self, policy):
        self.path = Path(policy["auth_log"]) if policy["auth_log"] else None
        self.window = policy["ssh_window"]
        self.threshold = policy["ssh_threshold"]
        self.offset = None
        self.identity = None
        self.generation = 0
        self.hits = defaultdict(deque)
        self.next_alert = {}

    def poll(self, now):
        if self.path is None:
            return []
        fd = os.open(self.path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022:
                raise ValueError("auth_log must be a trusted regular file")
            identity = (info.st_dev, info.st_ino)
            if self.offset is None:
                self.offset = info.st_size
            elif self.identity != identity or self.offset > info.st_size:
                self.offset = 0
                self.generation += 1
                self.hits.clear()
                self.next_alert.clear()
            self.identity = identity
            stream.seek(self.offset)
            lines = stream.read(262144).split(b"\n")
            self.offset += sum(len(line) + 1 for line in lines[:-1])
            if len(lines) == 1 and len(lines[0]) == 262144:
                raise ValueError("authentication log line exceeds read bound")
        return [event for line in lines[:-1] if (event := self.parse(line, now))]

    def parse(self, line, now):
        text = line.decode("utf-8", errors="replace").strip()
        prefix = SYSLOG_PREFIX.match(text)
        timestamp = None
        if prefix:
            raw = prefix.group().strip()
            if raw[:4].isdigit():
                try:
                    date = datetime.fromisoformat(raw)
                    timestamp = date.timestamp() if date.tzinfo else None
                except ValueError:
                    return None
            text = text[prefix.end():]
            ssh = SSH_PREFIX.match(text)
            if not ssh:
                return None
            text = text[ssh.end():]
        else:
            text = SSH_PREFIX.sub("", text)
        match = SSH_FAILURE.fullmatch(text) or SSH_CONNECTION.fullmatch(text)
        if not match:
            return None
        try:
            source = ipaddress.ip_address(match[1])
            if getattr(source, "ipv4_mapped", None):
                source = source.ipv4_mapped
            port = int(match[2])
            if not 1 <= port <= 65535 or "%" in str(source):
                return None
        except ValueError:
            return None
        result = {"source_ip": str(source), "source_port": port, "observed": now,
                  "logged_time": timestamp, "indicator": "ssh_failed_authentication"}
        if len(match.groups()) == 4:
            try:
                destination = ipaddress.ip_address(match[3])
                destination_port = int(match[4])
                if not 1 <= destination_port <= 65535:
                    return None
            except ValueError:
                return None
            result |= {"indicator": "ssh_connection", "destination_ip": str(destination),
                       "destination_port": destination_port}
        return result

    def add(self, event, evidence):
        source, now = event["source_ip"], event["observed"]
        for ip, hits in list(self.hits.items()):
            while hits and now - hits[0][0] > self.window:
                hits.popleft()
            if not hits:
                del self.hits[ip]
        self.next_alert = {ip: expiry for ip, expiry in self.next_alert.items() if expiry > now}
        logged = event["logged_time"]
        if logged is not None and not now - self.window <= logged <= now + 2:
            return None
        hits = self.hits[source]
        hits.append((now, evidence))
        if len(hits) >= self.threshold and source not in self.next_alert:
            self.next_alert[source] = now + self.window
            return [reference for _, reference in hits]
        return None


def nft_action(action, policy, recover=False):
    policy = settings(policy)
    table = "sentinel_" + uuid.UUID(action["id"]).hex
    namespace = Path("/run/netns") / NS
    fd = os.open(namespace, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        identity = [info.st_dev, info.st_ino]
        host = [Path(path).stat() for path in ("/proc/1/ns/net", "/proc/self/ns/net")]
        if any(identity == [net.st_dev, net.st_ino] for net in host) or action["namespace_identity"] != identity:
            raise ValueError("victim namespace is the host namespace or its identity changed")
        command = ["/usr/bin/nsenter", f"--net=/proc/self/fd/{fd}", "/usr/sbin/nft"]
        nft_transaction(command, fd, table, action, policy, recover)
    finally:
        os.close(fd)


def nft_transaction(command, fd, table, action, policy, recover):
    marker = "owner_" + uuid.UUID(action["id"]).hex
    if recover:
        probe = subprocess.run([*command, "-j", "-a", "list", "tables"], capture_output=True,
                               text=True, check=True, timeout=5, pass_fds=(fd,))
        tables = json.loads(probe.stdout)["nftables"]
        if not any(item.get("table", {}).get("name") == table
                   and item["table"]["family"] == "inet" for item in tables):
            return
        probe = subprocess.run([*command, "-j", "-a", "list", "table", "inet", table],
                               capture_output=True, text=True, check=True, timeout=5, pass_fds=(fd,))
        objects = json.loads(probe.stdout)["nftables"]
        entries = [entry for item in objects if (entry := item.get("table"))
                   and entry.get("name") == table and entry.get("family") == "inet"]
        if len(entries) != 1 or not any(
                chain.get("name") == marker and chain.get("table") == table and chain.get("family") == "inet"
                for item in objects if (chain := item.get("chain"))):
            raise ValueError("cannot establish ownership of the nftables table")
        handle = entries[0].get("handle")
        if type(handle) is not int or handle <= 0:
            raise ValueError("owned nftables table lacks a valid handle")
        script = f"delete table inet handle {handle}\n"
    else:
        address = ipaddress.ip_address(action["source_ip"])
        if not address.is_global and not address.is_private:
            raise ValueError("refusing special-use source IP")
        if (getattr(address, "scope_id", None) or address.is_loopback
                or address.is_unspecified or address.is_multicast or address.is_link_local):
            raise ValueError("refusing protected source IP")
        family, match = ("ipv4_addr", "ip") if address.version == 4 else ("ipv6_addr", "ip6")
        duration, port = policy["block_seconds"], policy["ssh_port"]
        script = (f"create table inet {table}\n"
                  f"add chain inet {table} {marker}\n"
                  f"add set inet {table} blocked {{ type {family}; flags timeout; }}\n"
                  f"add element inet {table} blocked {{ {address} timeout {duration}s }}\n"
                  f"add chain inet {table} input {{ type filter hook input priority 0; policy accept; }}\n"
                  f"add rule inet {table} input {match} saddr @blocked tcp dport {port} drop\n")
    subprocess.run([*command, "-f", "-"], input=script, text=True, capture_output=True,
                   check=True, timeout=5, pass_fds=(fd,))


class AttributionError(ValueError):
    """Response was refused because process evidence did not qualify."""


class Response:
    def __init__(self, cfg, transaction, script, attribute):
        self.cfg = cfg
        self.policy = cfg["policy"]
        self.transaction = transaction
        self.script = script
        self.attribute = attribute

    def behavioral_evidence(self, incident_id, evidence, records, ledger):
        minimum = self.policy["behavioral_min_mutations"]
        if minimum is None:
            raise ValueError("automatic behavioral containment is disabled by policy")
        time.sleep(0.15)
        groups = defaultdict(list)
        for record in evidence:
            path = self.cfg["root"] / record["path"]
            original = record["attribution"]
            fresh = self.attribute(path, record["observed_ns"] / 1e9, record["operations"])
            ledger.append("attribution_recheck", incident_id=incident_id,
                          evidence_seq=record["seq"], attribution=fresh)
            if "ambiguous" in {original["status"], fresh["status"]}:
                raise AttributionError("ambiguous process attribution in behavioral incident")
            if original["status"] == "verified" and (
                    fresh["status"] != "verified" or fresh["identity"] != original["identity"]):
                raise AttributionError("previously verified process attribution is stale or changed")
            if (fresh["status"] != "verified" or original["status"] == "stale"
                    or not {"rename", "delete"}.intersection(record["operations"])):
                continue
            identity = identity_key(fresh["identity"])
            groups[tuple(sorted(identity.items()))].append((path, record, fresh["candidates"]))
        if len(groups) > 1:
            raise AttributionError("multiple verified process identities in behavioral incident")
        if not groups:
            raise AttributionError("insufficient verified behavioral attribution: no verified mutations")
        key, matches = next(iter(groups.items()))
        identity = dict(key)
        live = process_identity(identity["pid"])
        if identity_key(live) != identity or not exact_worker(live, records, self.script):
            raise AttributionError("verified process is stale or outside the registered worker scope")
        fixtures = {Path(r["fixture"]) for r in records if r["kind"] == "worker"
                    and r["identity"] == identity and r["script"] == str(self.script)
                    and r.get("fixture")}
        paths, events, qualifying = set(), set(), []
        for path, record, candidates in matches:
            if path.parent not in fixtures or path.parent.parent != self.cfg["root"]:
                raise AttributionError("verified mutation is outside the registered lab fixture")
            if path in paths:
                continue
            for candidate in candidates:
                event = (candidate["audit_time"], candidate["serial"])
                if event not in events and candidate["operation_match"] and candidate["identity"] == identity:
                    paths.add(path)
                    events.add(event)
                    qualifying.append({"evidence_seq": record["seq"], "audit_time": event[0],
                                       "serial": event[1]})
                    break
        if len(qualifying) < minimum:
            raise AttributionError(f"insufficient verified behavioral attribution: {len(qualifying)} of {minimum} mutations")
        return identity, {"reason": "distinct verified mutations in registered lab fixture",
                          "minimum": minimum, "qualifying_evidence": qualifying}

    def contain(self, incident_id=None, pid=None, automatic=False):
        if self.cfg.get("shadow_detectors"):
            raise ValueError("shadow comparison cannot authorize response")
        if self.cfg.get("detector_version", "v1") != "v1":
            raise ValueError("response requires detector v1")
        private_state(self.cfg["state"])
        mode = self.policy["mode"]
        if mode == "observe" or (automatic and mode != "enforce"):
            raise ValueError("policy does not permit this response")
        with self.transaction() as (records, ledger):
            action = {"id": str(uuid.uuid4()), "incident_id": incident_id,
                      "automatic": automatic}
            if pid is not None:
                if automatic or incident_id is not None:
                    raise ValueError("worker containment requires a manual request")
                identity = process_identity(pid)
                if not exact_worker(identity, records, self.script):
                    raise ValueError("PID is outside the registered worker scope")
                action |= {"target": "process", "identity": identity_key(identity)}
            else:
                incident = next((r for r in records if r["kind"] == "incident"
                                 and r["id"] == incident_id), None)
                if not incident or not 0 <= time.time_ns() - incident["time_ns"] <= 10_000_000_000:
                    raise ValueError("incident is absent or stale")
                if incident.get("detector_version", "v1") != "v1":
                    raise ValueError("incidents from non-v1 detectors are observe-only")
                refs = incident["evidence"]
                if (not isinstance(refs, list) or not refs
                        or any(type(seq) is not int or not 0 < seq < incident["seq"] for seq in refs)
                        or len(set(refs)) != len(refs)):
                    raise ValueError("incident evidence references must be unique earlier sequence IDs")
                references = set(refs)
                evidence = [r for r in records if r["seq"] in references]
                if not evidence or len(evidence) != len(references):
                    raise ValueError("incident evidence is incomplete")
                if incident["rule"] == "ssh_brute_force":
                    if not self.policy["namespace_filter"]:
                        raise ValueError("namespace filtering is disabled")
                    if any(r["kind"] != "ssh_failure" or r["source_ip"] != incident["source_ip"]
                           or r.get("auth_log") != self.policy["auth_log"] for r in evidence):
                        raise ValueError("SSH evidence does not match the configured source")
                    info = (Path("/run/netns") / NS).stat()
                    action |= {"target": "nft", "source_ip": incident["source_ip"],
                               "namespace_identity": [info.st_dev, info.st_ino],
                               "expires_ns": time.time_ns() + self.policy["block_seconds"] * 10**9}
                else:
                    if self.cfg["audit_log"] != AUDIT_LOG:
                        raise AttributionError("process response requires the system audit log")
                    if any(r["kind"] != "file" or r["source"] != "inotify" for r in evidence):
                        raise AttributionError("process response requires live filesystem evidence")
                    if automatic and incident["rule"] == "behavioral_correlation":
                        identity, decision = self.behavioral_evidence(incident_id, evidence, records, ledger)
                        if time.time_ns() - incident["time_ns"] > 10_000_000_000:
                            raise ValueError("behavioral incident expired during attribution recheck")
                        action |= {"target": "process", "identity": identity, "authorization": decision}
                    else:
                        action |= {"target": "process", "identity": self.recheck_identity(
                            incident_id, evidence, ledger)}
            if action["target"] == "process":
                configured = self.policy["cgroup"]
                action["cgroup"] = None
                if configured:
                    freezer = exclusive_cgroup(configured, action["identity"]["pid"])
                    info = freezer.parent.stat()
                    action["cgroup"] = {"path": configured, "scope_identity": [info.st_dev, info.st_ino]}
            if self.active(records, action):
                raise ValueError("target already has an outstanding containment action")

            def intent():
                ledger.append("containment_intent", action=action)
            started = time.monotonic_ns()
            began = False

            def prepare():
                nonlocal began
                intent()
                began = True

            try:
                if action["target"] == "process":
                    process_actuate(action["identity"], records, self.script, True,
                                    action["cgroup"], prepare)
                else:
                    prepare()
                    nft_action(action, self.policy)
            except (OSError, ValueError, TimeoutError, subprocess.SubprocessError) as exc:
                ledger.append("containment_error", action_id=action["id"],
                              pending_recovery=began, error=str(exc))
                raise
            return ledger.append("contained", action=action, latency_ns=time.monotonic_ns() - started)

    def recheck_identity(self, incident_id, evidence, ledger):
        attributions = [r.get("attribution", {}) for r in evidence]
        if any(a.get("status") in {"ambiguous", "stale", "unavailable"} for a in attributions):
            raise AttributionError("process attribution is ambiguous, stale or unavailable")
        # Audit records can reach disk after inotify reports the operation.
        time.sleep(0.15)
        identities = []
        for record, original in zip(evidence, attributions, strict=True):
            fresh = self.attribute(self.cfg["root"] / record["path"],
                                   record["observed_ns"] / 1e9, record["operations"])
            ledger.append("attribution_recheck", incident_id=incident_id,
                          evidence_seq=record["seq"], attribution=fresh)
            if (fresh["status"] != "verified" or (original["status"] == "verified"
                    and original["identity"] != fresh["identity"])):
                raise AttributionError("process attribution remains unverified or changed")
            identities.append(fresh["identity"])
        if any(identity != identities[0] for identity in identities):
            raise AttributionError("multiple process identities in incident evidence")
        return identities[0]

    @staticmethod
    def active(records, action):
        recovered = {r["action_id"] for r in records if r["kind"] == "recovered"}
        compare = "identity" if action["target"] == "process" else "source_ip"
        return any(r["kind"] == "containment_intent" and r["action"]["id"] not in recovered
                   and r["action"].get(compare) == action.get(compare)
                   and (compare != "source_ip" or r["action"]["expires_ns"] > time.time_ns())
                   for r in records)

    def recover(self, action_id):
        if self.cfg.get("shadow_detectors"):
            raise ValueError("shadow comparison cannot authorize response")
        if self.cfg.get("detector_version", "v1") != "v1":
            raise ValueError("response requires detector v1")
        private_state(self.cfg["state"])
        with self.transaction() as (records, ledger):
            for record in records:
                if record["kind"] == "recovered" and record["action_id"] == action_id:
                    return record
            action = next((r["action"] for r in records if r["kind"] == "containment_intent"
                           and r["action"]["id"] == action_id), None)
            if not action:
                raise ValueError("containment action ID not found")
            started = time.monotonic_ns()
            outcome = "released"
            try:
                if action["target"] == "process":
                    identity = action["identity"]
                    live = process_identity(identity["pid"])
                    if identity_key(live) != identity:
                        if action["cgroup"]:
                            boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
                            if boot == identity["boot_id"]:
                                cgroup_actuate(action["cgroup"], None, False, lambda: None)
                        outcome = "original_identity_gone"
                    else:
                        process_actuate(identity, records, self.script, False, action["cgroup"])
                elif action["target"] == "nft":
                    nft_action(action, self.policy, recover=True)
                else:
                    raise ValueError("unknown containment target")
            except (OSError, ValueError, TimeoutError, subprocess.SubprocessError) as exc:
                ledger.append("recovery_error", action_id=action_id, error=str(exc))
                raise
            return ledger.append("recovered", action_id=action_id, outcome=outcome,
                                 latency_ns=time.monotonic_ns() - started)


CONTROLS = [
    ("aslr", "/proc/sys/kernel/randomize_va_space", "2"),
    ("dmesg_restricted", "/proc/sys/kernel/dmesg_restrict", "1"),
    ("kernel_pointers_restricted", "/proc/sys/kernel/kptr_restrict", ("1", "2")),
    ("ptrace_restricted", "/proc/sys/kernel/yama/ptrace_scope", ("1", "2", "3")),
    ("unprivileged_bpf_restricted", "/proc/sys/kernel/unprivileged_bpf_disabled", ("1", "2")),
    ("protected_hardlinks", "/proc/sys/fs/protected_hardlinks", "1"),
    ("protected_symlinks", "/proc/sys/fs/protected_symlinks", "1"),
    ("protected_fifos", "/proc/sys/fs/protected_fifos", ("1", "2")),
    ("protected_regular", "/proc/sys/fs/protected_regular", ("1", "2")),
    ("suid_core_dumps_disabled", "/proc/sys/fs/suid_dumpable", "0"),
    ("ipv4_forwarding_disabled", "/proc/sys/net/ipv4/ip_forward", "0"),
    ("ipv4_redirects_disabled", "/proc/sys/net/ipv4/conf/all/accept_redirects", "0"),
    ("ipv4_source_route_disabled", "/proc/sys/net/ipv4/conf/all/accept_source_route", "0"),
    ("ipv6_redirects_disabled", "/proc/sys/net/ipv6/conf/all/accept_redirects", "0"),
    ("ipv6_source_route_disabled", "/proc/sys/net/ipv6/conf/all/accept_source_route", ("0", "-1")),
    ("tcp_syncookies", "/proc/sys/net/ipv4/tcp_syncookies", ("1", "2")),
    ("icmp_broadcast_ignored", "/proc/sys/net/ipv4/icmp_echo_ignore_broadcasts", "1"),
]


def hardening_audit():
    result = []
    for name, path, values in CONTROLS:
        expected = [values] if isinstance(values, str) else list(values)
        control = {"id": name, "source": path, "expected": expected}
        try:
            observed = Path(path).read_text().strip()
            control |= {"observed": observed, "outcome": "PASS" if observed in expected else "FAIL"}
        except FileNotFoundError as exc:
            outcome = "NOT_APPLICABLE" if path.startswith(("/proc/sys/net/ipv6/", "/proc/sys/kernel/yama/")) else "ERROR"
            control |= {"outcome": outcome, "detail": str(exc)}
        except (OSError, ValueError) as exc:
            control |= {"outcome": "ERROR", "detail": str(exc)}
        result.append(control)
    return result

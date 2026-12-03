"""Phase 1 observation and evidence storage."""
import argparse
from collections import Counter
from contextlib import contextmanager
import fcntl
import hashlib
import json
import math
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import uuid

if sys.version_info < (3, 10):
    sys.exit("sentinel: system Python 3.10 or newer is required")

from detection import CANARY, DETECTOR_VERSIONS, Detector, canary_transition, make_detector
from forensic import terminal_text
from phase2 import (AUDIT_LOG, AttributionError, AuthMonitor, Response, hardening_audit, identity_key,
                    private_state, process_identity, register_worker, settings, start_wall)

SAMPLE = 65536
MAX_LEDGER_LINE = 8 * 1024 * 1024
SCRIPT = Path(__file__).resolve()
CONFIG_DIR = SCRIPT.parents[1]
DEFAULT_CONFIG = CONFIG_DIR / "sentinel.json"


def encode(record):
    return json.dumps(record, sort_keys=True, ensure_ascii=True, allow_nan=False,
                      separators=(",", ":")).encode()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def config(path, offline=False):
    with regular_file(path, os.O_RDONLY) as stream:
        raw = stream.read(SAMPLE + 1)
    if len(raw) > SAMPLE:
        raise ValueError("configuration exceeds 64 KiB")
    data = json.loads(raw, object_pairs_hook=unique_object)
    if not isinstance(data, dict) or set(data) - {
            "root", "state", "audit_log", "policy", "detector_version", "shadow_detectors"}:
        raise ValueError("invalid configuration keys")
    data["policy"] = settings(data.get("policy", {}))
    version = data.get("detector_version", "v1")
    if version not in DETECTOR_VERSIONS:
        raise ValueError("detector_version must be v1, v2 or v2.1")
    if version != "v1" and data["policy"]["mode"] != "observe":
        raise ValueError(f"Detector {version} requires observe mode")
    if "shadow_detectors" in data:
        versions = data["shadow_detectors"]
        if (not isinstance(versions, list) or any(item not in DETECTOR_VERSIONS for item in versions)
                or len(versions) < 2 or len(set(versions)) != len(versions)):
            raise ValueError("shadow_detectors requires at least two distinct known detector versions")
        if ("detector_version" in data or data["policy"]["mode"] != "observe"
                or data["policy"]["auth_log"] is not None):
            raise ValueError("shadow_detectors requires filesystem-only observe mode and no primary detector")
    for key in ("root", "state", "audit_log"):
        value = data.get(key, "/var/log/audit/audit.log" if key == "audit_log" else None)
        if not isinstance(value, str) or not Path(value).is_absolute() or "\0" in value:
            raise ValueError(f"{key} must be an absolute path")
        data[key] = Path(value).resolve()
    root, state = data["root"], data["state"]
    if (root == Path("/") or (not offline and not root.is_dir())
            or root == state or state in root.parents or root in state.parents):
        raise ValueError("root must exist and be separate from the state directory")
    return data


def fingerprint(root, relative, full=False, blocks=False, context=False):
    """Open each component without following symlinks or blocking on special files."""
    fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        parts = Path(relative).parts
        if not parts or any(part in ("/", "..") for part in parts):
            raise ValueError("unsafe relative path")
        for part in parts[:-1]:
            child = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        leaf = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(leaf, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                return None
            sample = stream.read(SAMPLE)
            digest = hashlib.sha256(sample)
            if full:
                for chunk in iter(lambda: stream.read(SAMPLE), b""):
                    digest.update(chunk)
            after = os.fstat(stream.fileno())
            if after.st_nlink != 1 or (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                    after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                return None
            mark = {"sha256": digest.hexdigest(), "bytes": after.st_size,
                    "mode": stat.S_IMODE(after.st_mode), "mtime_ns": after.st_mtime_ns,
                    "entropy": round(entropy(sample), 4)}
            if blocks and not full and len(sample) >= 256:
                mark["sample_blocks"] = [
                    hashlib.sha256(sample[len(sample) * index // 4:len(sample) * (index + 1) // 4]).hexdigest()
                    for index in range(4)
                ]
            if context and not full:
                from detection_v21 import format_hint
                mark.update(file_identity=[after.st_dev, after.st_ino], format_hint=format_hint(sample))
            return mark
    except OSError:
        return None
    finally:
        os.close(fd)


def entropy(sample):
    if not sample:
        return 0.0
    return -sum((n / len(sample)) * math.log2(n / len(sample))
                for n in Counter(sample).values())


def snapshot(root, blocks=False, context=False):
    result = {}
    for directory, _, files in os.walk(root, followlinks=False):
        for name in files:
            relative = str((Path(directory) / name).relative_to(root))
            mark = fingerprint(root, relative, relative == CANARY, blocks, context)
            if mark is not None:
                result[relative] = mark
    return result


def sample_options(cfg):
    versions = cfg.get("shadow_detectors", (cfg.get("detector_version", "v1"),))
    return {"blocks": any(version != "v1" for version in versions), "context": "v2.1" in versions}


def load_baseline(cfg):
    with regular_file(cfg["state"] / "baseline.json", os.O_RDONLY) as stream:
        data = json.load(stream, object_pairs_hook=unique_object)
    if data["root"] != str(cfg["root"]) or CANARY not in data["files"]:
        raise ValueError("baseline does not match the configured root")
    return data["files"]


@contextmanager
def regular_file(path, flags):
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError(f"expected a regular file with one link: {path}")
        with os.fdopen(fd, "ab" if flags & os.O_WRONLY else "rb", closefd=False) as stream:
            yield stream
    finally:
        os.close(fd)


@contextmanager
def lock(path, nonblocking=False):
    with regular_file(path, os.O_CREAT | os.O_RDWR) as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0))
        yield


class Ledger:
    def __init__(self, state):
        self.state = state
        self.path = state / "events.jsonl"
        self.head = "0" * 64
        self.seq = 0
        self.offset = 0
        self.identity = None

    def records(self):
        self.head, self.seq, self.offset = "0" * 64, 0, 0
        self.identity = None
        yield from self.tail()

    def tail(self):
        head, seq, offset = self.head, self.seq, self.offset
        try:
            with regular_file(self.path, os.O_RDONLY) as stream:
                info = os.fstat(stream.fileno())
                identity = (info.st_dev, info.st_ino)
                if self.identity is not None and self.identity != identity:
                    raise ValueError("ledger was replaced")
                if stream.seek(0, os.SEEK_END) < offset:
                    raise ValueError("ledger size decreased")
                stream.seek(offset)
                while line := stream.readline(MAX_LEDGER_LINE + 1):
                    seq += 1
                    if len(line) > MAX_LEDGER_LINE or not line.endswith(b"\n"):
                        raise ValueError(f"invalid or oversized ledger line at sequence {seq}")
                    record = json.loads(line, object_pairs_hook=unique_object)
                    if not isinstance(record, dict):
                        raise ValueError(f"invalid ledger record at sequence {seq}")
                    digest = record.pop("hash", None)
                    if (type(record.get("seq")) is not int or record["seq"] != seq
                            or type(record.get("time_ns")) is not int or record["time_ns"] < 0
                            or not isinstance(record.get("kind"), str)
                            or record.get("previous_hash") != head
                            or hashlib.sha256(encode(record)).hexdigest() != digest):
                        raise ValueError(f"ledger verification failed at record {seq}")
                    head = digest
                    offset += len(line)
                    yield dict(record, hash=digest)
                self.identity = identity
        except FileNotFoundError:
            if offset or self.identity is not None:
                raise ValueError("ledger disappeared") from None
        self.head, self.seq, self.offset = head, seq, offset

    def append(self, kind, **fields):
        record = dict(fields, kind=kind, seq=self.seq + 1, time_ns=time.time_ns(),
                      previous_hash=self.head)
        digest = hashlib.sha256(encode(record)).hexdigest()
        record["hash"] = digest
        line = encode(record) + b"\n"
        if len(line) > MAX_LEDGER_LINE:
            raise ValueError("ledger record exceeds size limit")
        with regular_file(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND) as stream:
            info = os.fstat(stream.fileno())
            identity = (info.st_dev, info.st_ino)
            if info.st_size != self.offset or (self.identity is not None and self.identity != identity):
                raise ValueError("ledger changed before append")
            stream.write(line)
            stream.flush()
            os.fsync(stream.fileno())
        self.head, self.seq, self.identity = digest, record["seq"], identity
        self.offset += len(line)
        return record


@contextmanager
def transaction(state):
    with lock(state / "ledger.lock"):
        ledger = Ledger(state)
        yield list(ledger.records()), ledger


AUDIT_ID = re.compile(rb"msg=audit\((\d+(?:\.\d+)?):(\d+)\)")
AUDIT_FIELD = re.compile(rb'(?:^| )([a-zA-Z0-9_]+)=("[^"]*"|[^ ]+)')
MUTATION_SYSCALLS = {
    b"c000003e": {
        b"2": "open", b"76": "truncate", b"82": "rename", b"85": "creat",
        b"87": "unlink", b"257": "openat", b"263": "unlinkat",
        b"264": "renameat", b"316": "renameat",
    },
    b"c00000b7": {
        b"35": "unlinkat", b"38": "renameat", b"45": "truncate",
        b"56": "openat", b"276": "renameat",
    },
}


def audit_string(raw):
    if raw.startswith(b'"'):
        return os.fsdecode(raw[1:-1])
    if re.fullmatch(rb"(?:[0-9A-Fa-f]{2})+", raw):
        return os.fsdecode(bytes.fromhex(raw.decode()))
    return None


class Audit:
    def __init__(self, path):
        self.path = path

    def attribute(self, path, when, operations=()):
        """Return candidates from nearby successful audit syscalls with matching PATH records."""
        try:
            with regular_file(self.path, os.O_RDONLY) as stream:
                audit_stat = os.fstat(stream.fileno())
                trusted = (self.path == AUDIT_LOG and audit_stat.st_uid == 0
                           and not audit_stat.st_mode & 0o022)
                end = stream.seek(0, os.SEEK_END)
                stream.seek(max(0, end - 262144))
                if end > 262144:
                    stream.readline(262144)
                *lines, partial = stream.read(max(0, end - stream.tell())).split(b"\n")
                if partial:
                    trusted = False
        except (OSError, ValueError) as exc:
            return {"status": "unavailable", "reason": str(exc)}
        groups = {}
        for line in lines:
            line = line.partition(b"\x1d")[0]
            match = AUDIT_ID.search(line)
            if match and abs(float(match[1]) - when) <= 2:
                fields = dict(AUDIT_FIELD.findall(line))
                kind = b"type=" + fields.get(b"type", b"")
                groups.setdefault(match.groups(), []).append((kind, fields))
        candidates = []
        eligible = []
        for (timestamp, serial), records in groups.items():
            cwd = next((audit_string(f.get(b"cwd", b"")) for k, f in records
                        if k == b"type=CWD"), None)
            matched = []
            for kind, fields in records:
                if kind != b"type=PATH" or fields.get(b"nametype") == b"PARENT":
                    continue
                name = audit_string(fields.get(b"name", b""))
                if name and (os.path.isabs(name) or cwd):
                    absolute = os.path.normpath(os.path.join(cwd or "/", name))
                    if absolute == str(path):
                        matched.append((name, fields.get(b"nametype")))
            if matched:
                for kind, fields in records:
                    pid = fields.get(b"pid", b"")
                    if kind == b"type=SYSCALL" and fields.get(b"success") == b"yes" and pid.isdigit():
                        live = process_identity(int(pid))
                        exe = audit_string(fields.get(b"exe", b""))
                        audit_time = float(timestamp)
                        candidate = {"pid": int(pid), "serial": int(serial), "exe": exe,
                                     "audit_time": audit_time, "identity": identity_key(live),
                                     "operation_match": mutation_matches(fields, operations)}
                        candidates.append(candidate)
                        if (trusted and fields.get(b"key") == b'"sentinel_sh"'
                                and candidate["operation_match"] and set(operations) & {"rename", "delete"}
                                and verified_mutation_target(fields, operations, matched)
                                and live and exe == live["exe"]
                                and fields.get(b"euid") == str(live["uid"]).encode()
                                and start_wall(live) <= audit_time - 1
                                and -0.1 <= when - audit_time <= 1):
                            eligible.append(candidate["identity"])
        actors = {(item["pid"], item["exe"]) for item in candidates}
        if len(actors) > 1:
            status = "ambiguous"
        elif not actors:
            status = "missing"
        elif all(c["identity"] is None or (c["exe"] and c["exe"] != c["identity"]["exe"])
                 or start_wall(c["identity"]) > c["audit_time"] + 1 for c in candidates):
            status = "stale"
        else:
            status = "candidate"
        result = {"status": status, "candidates": candidates, "window_seconds": 2}
        if (status == "candidate" and len(eligible) == len(candidates) and eligible
                and all(identity == eligible[0] for identity in eligible)):
            result.update(status="verified", identity=eligible[0])
        return result


def verified_mutation_target(fields, operations, paths):
    syscall = MUTATION_SYSCALLS[fields[b"arch"]][fields[b"syscall"]]
    for name, role in paths:
        if role == b"DELETE" and (("delete" in operations and syscall in {"unlink", "unlinkat"})
                                  or ("rename" in operations and syscall in {"rename", "renameat"})):
            dirfd = b"a0"
        elif role == b"CREATE" and "rename" in operations and syscall in {"rename", "renameat"}:
            dirfd = b"a2"
        else:
            continue
        # CWD cannot resolve a relative path based on an arbitrary directory fd.
        if (os.path.isabs(name) or syscall in {"rename", "unlink"}
                or fields.get(dirfd) in {b"ffffff9c", b"ffffffffffffff9c"}):
            return True
    return False


def mutation_matches(fields, operations):
    syscall = MUTATION_SYSCALLS.get(fields.get(b"arch"), {}).get(fields.get(b"syscall"))
    if "rename" in operations and syscall in {"rename", "renameat"}:
        return True
    if "delete" in operations and syscall in {"unlink", "unlinkat"}:
        return True
    if "write" in operations:
        if syscall in {"truncate", "creat"}:
            return True
        flag_arg = {"open": b"a1", "openat": b"a2"}.get(syscall)
        if flag_arg and re.fullmatch(rb"[0-9a-f]+", fields.get(flag_arg, b"")):
            return bool(int(fields[flag_arg], 16) & (os.O_ACCMODE | os.O_TRUNC | os.O_CREAT))
    return False


def emit(value):
    print(encode(value).decode(), flush=True)


def initialize(cfg):
    root, state = cfg["root"], cfg["state"]
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    private_state(state)
    with lock(state / "watch.lock", nonblocking=True):
        baseline_path = state / "baseline.json"
        if baseline_path.exists():
            raise ValueError("baseline already exists")
        canary = root / CANARY
        if not canary.exists():
            with canary.open("xb") as stream:
                stream.write(os.urandom(64))
        elif fingerprint(root, CANARY, True) is None:
            raise ValueError("existing canary must be a readable regular file")
        files = snapshot(root, **sample_options(cfg))
        if CANARY not in files:
            raise ValueError("could not baseline canary")
        fd, name = tempfile.mkstemp(prefix=".baseline-", dir=state)
        temporary = Path(name)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(encode({"root": str(root), "files": files}) + b"\n")
            temporary.replace(baseline_path)
        finally:
            temporary.unlink(missing_ok=True)
    emit({"status": "initialized", "baseline_files": len(files), "canary": str(canary)})


def watch(cfg):
    root, state = cfg["root"], cfg["state"]
    private_state(state)
    with lock(state / "watch.lock", nonblocking=True):
        Watcher(cfg, root, state).run()


class Watcher:
    def __init__(self, cfg, root, state):
        self.root = root
        self.state = state
        root_stat = root.stat()
        self.root_identity = (root_stat.st_dev, root_stat.st_ino)
        self.baseline = load_baseline(cfg)
        self.known = dict(self.baseline)
        self.ledger = Ledger(state)
        self.audit = Audit(cfg["audit_log"])
        self.policy = cfg["policy"]
        self.cfg = cfg
        self.auth = AuthMonitor(self.policy)
        self.auth_error = None
        self.detector_version = cfg.get("detector_version", "v1")
        self.detector = make_detector(self.detector_version)
        self.shadow = None
        if versions := cfg.get("shadow_detectors"):
            from shadow import ShadowComparison
            self.shadow = ShadowComparison(versions)
        self.response = None if self.shadow is not None else Response(
            cfg, lambda: transaction(state), SCRIPT, self.audit.attribute)
        self.sample = sample_options(cfg)
        self.canary_bad = False
        with lock(state / "ledger.lock"):
            for _ in self.ledger.records():
                pass

    def record(self, kind, **fields):
        with lock(self.state / "ledger.lock"):
            for _ in self.ledger.tail():
                pass
            record = self.ledger.append(kind, **fields)
        emit(record)
        return record["seq"]

    def incident(self, rule, evidence, **fields):
        if self.shadow is not None:
            raise ValueError("shadow comparison cannot create an actionable incident")
        incident_id = str(uuid.uuid4())
        self.record("incident", id=incident_id, rule=rule, evidence=evidence,
                    detector_version=self.detector_version, **fields)
        if self.policy["mode"] == "enforce":
            try:
                emit(self.response.contain(incident_id=incident_id, automatic=True))
            except (OSError, ValueError, TimeoutError, subprocess.SubprocessError) as error:
                self.record("response_skipped", incident_id=incident_id, reason=str(error),
                            stage="attribution" if isinstance(error, AttributionError) else "response")

    def poll_auth(self):
        try:
            events = self.auth.poll(time.time())
        except (OSError, ValueError) as error:
            if str(error) != self.auth_error:
                self.record("coverage", reason="auth_log_unavailable", detail=str(error))
                self.auth_error = str(error)
            return
        self.auth_error = None
        for event in events:
            if event["indicator"] == "ssh_connection":
                self.record("network_indicator", auth_log=self.policy["auth_log"], **event)
                continue
            proof = self.record("ssh_failure", auth_log=self.policy["auth_log"],
                                auth_generation=self.auth.generation, **event)
            evidence = self.auth.add(event, proof)
            if evidence:
                self.incident("ssh_brute_force", evidence, source_ip=event["source_ip"],
                              window_seconds=self.policy["ssh_window"],
                              threshold=self.policy["ssh_threshold"])

    def handle(self, relative, operations, source, current, flags=()):
        observed = time.time_ns()
        baseline = self.baseline.get(relative)
        delta = None
        if current and baseline and min(current["bytes"], baseline["bytes"]) >= 256:
            delta = round(current["entropy"] - baseline["entropy"], 4)
        if source == "inotify":
            attribution = self.audit.attribute(self.root / relative, observed / 1e9, operations)
        else:
            attribution = {"status": "missing", "reason": "operation time unknown"}
        detector_ns = time.monotonic_ns()
        row = dict(path=relative, operations=sorted(operations), detector_ns=detector_ns,
                   source=source, observed_ns=observed, entropy_delta=delta,
                   baseline=baseline, current=current, attribution=attribution, event_flags=sorted(flags))
        evidence = self.record("file", **row)
        if self.shadow is not None:
            if comparison := self.shadow.observe(dict(row, seq=evidence)):
                self.record("shadow_alerts", **comparison)
        elif relative == CANARY:
            self.canary_bad, alerted = canary_transition(self.canary_bad, baseline, current)
            if alerted:
                self.incident("canary_integrity", [evidence], path=relative)
        elif source == "inotify":
            result = self.detector.observe(row, evidence)
            if result:
                signals, records = result
                self.incident("behavioral_correlation", records, signals=signals)

    def reconcile(self, reason):
        try:
            root_stat = self.root.lstat()
            intact = (root_stat.st_dev, root_stat.st_ino) == self.root_identity
        except FileNotFoundError:
            intact = False
        if not intact:
            self.record("coverage", reason="watched_root_replaced_or_removed")
            raise ValueError("watched root was replaced or removed")
        actual = snapshot(self.root, **self.sample)
        differences = {path for path in actual.keys() | self.known.keys()
                       if actual.get(path) != self.known.get(path)}
        if differences and reason == "periodic":
            self.reset_detectors()
        if reason != "periodic" or differences:
            self.record("coverage", reason=reason, differing_paths=len(differences))
        for path in sorted(differences):
            self.handle(path, {"reconcile"}, "reconciliation", actual.get(path))
        self.known = actual

    def event(self, raw, raw_path):
        flags = set(raw.decode("ascii").split(","))
        if flags & {"Q_OVERFLOW", "IN_Q_OVERFLOW"}:
            self.reset_detectors()
            self.reconcile("inotify_queue_overflow")
            return
        path = Path(os.fsdecode(raw_path))
        if (path == self.root and flags & {"MOVE_SELF", "DELETE_SELF", "UNMOUNT", "IGNORED"}):
            raise ValueError("watched root became unavailable")
        if "ISDIR" in flags:
            if flags & {"MOVED_TO", "MOVED_FROM", "CREATE", "DELETE", "UNMOUNT"}:
                self.reconcile("directory_topology_changed")
            return
        if not path.is_relative_to(self.root) or path == self.root:
            return
        relative = str(path.relative_to(self.root))
        if ".." in Path(relative).parts:
            return
        operations = set()
        if "CLOSE_WRITE" in flags:
            operations.add("write")
        if flags & {"MOVED_FROM", "MOVED_TO"}:
            operations.add("rename")
        if "DELETE" in flags:
            operations.add("delete")
        if "ATTRIB" in flags:
            operations.add("attribute")
        if not operations:
            return
        current = fingerprint(self.root, relative, relative == CANARY, **self.sample)
        if current is None:
            self.known.pop(relative, None)
        else:
            self.known[relative] = current
        self.handle(relative, operations, "inotify", current, flags)

    def reset_detectors(self):
        self.detector = make_detector(self.detector_version)
        if self.shadow is not None:
            self.shadow.reset()

    def run(self):
        if not shutil.which("inotifywait"):
            raise ValueError("inotifywait is required")
        command = ["inotifywait", "-m", "-r", "-P", "--format", "%e%0%w%f%0",
                   "--no-newline", "--", str(self.root)]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=dict(os.environ, LC_ALL="C")) as child, selectors.DefaultSelector() as poll:
            assert child.stdout is not None and child.stderr is not None
            poll.register(child.stdout, selectors.EVENT_READ, "event")
            poll.register(child.stderr, selectors.EVENT_READ, "diagnostic")
            event_buffer = b""
            diagnostics = b""
            ready = False
            startup_deadline = time.monotonic() + 30
            next_scan = math.inf
            try:
                while True:
                    for key, _ in poll.select(timeout=0.25):
                        chunk = os.read(key.fd, 65536)
                        if not chunk:
                            self.record("coverage", reason="inotify_stream_closed")
                            raise ValueError("inotifywait stopped")
                        if key.data == "diagnostic":
                            diagnostics += chunk
                            while b"\n" in diagnostics:
                                line, diagnostics = diagnostics.split(b"\n", 1)
                                if line == b"Watches established.":
                                    from forensic import provenance
                                    self.record("watch_session", **provenance(self.cfg))
                                    self.reconcile("startup")
                                    self.poll_auth()
                                    self.record("watch_ready", root=str(self.root), mode=self.policy["mode"])
                                    ready = True
                                    next_scan = time.monotonic() + 3
                                elif line != b"Setting up watches.  Beware: since -r was given, this may take a while!":
                                    self.record("coverage", reason="inotify_diagnostic", detail=os.fsdecode(line))
                            if len(diagnostics) > SAMPLE:
                                raise ValueError("invalid inotifywait diagnostic framing")
                        else:
                            event_buffer += chunk
                            fields = event_buffer.split(b"\0")
                            complete = (len(fields) - 1) // 2 * 2
                            for index in range(0, complete, 2):
                                self.event(fields[index], fields[index + 1])
                            event_buffer = b"\0".join(fields[complete:])
                            if len(event_buffer) > 65536:
                                raise ValueError("invalid inotifywait event framing")
                    now = time.monotonic()
                    if ready:
                        self.poll_auth()
                    if not ready and now >= startup_deadline:
                        raise ValueError("timed out establishing inotify watches")
                    if now >= next_scan:
                        self.reconcile("periodic")
                        next_scan = time.monotonic() + 3
            finally:
                child.terminate()
                child.wait(timeout=5)
                if self.shadow is not None:
                    self.record("shadow_profile", **self.shadow.profile())


def diagnostics(cfg):
    namespaces = ["sentinel-attacker", "sentinel-victim"]
    return {"mode": cfg.get("policy", {}).get("mode", "observe"), "kernel": os.uname().release,
            "architecture": os.uname().machine, "python": sys.version.split()[0],
            "python_executable": sys.executable,
            "cgroup_v2": Path("/sys/fs/cgroup/cgroup.controllers").exists(),
            "inotifywait": shutil.which("inotifywait"), "auditctl": shutil.which("auditctl"),
            "nft": shutil.which("/usr/sbin/nft"), "nsenter": shutil.which("/usr/bin/nsenter"),
            "audit_log_readable": os.access(cfg["audit_log"], os.R_OK),
            "namespaces": {name: (Path("/run/netns") / name).exists() for name in namespaces}}


def dependency_preflight(report):
    missing = []
    if not report["inotifywait"]:
        missing.append("install inotify-tools")
    else:
        try:
            probe = subprocess.run([report["inotifywait"], "--help"], stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, timeout=5, env=dict(os.environ, LC_ALL="C"))
            if probe.returncode not in (0, 1):
                missing.append("inotifywait --help failed")
            elif b"--no-newline" not in probe.stdout or b"--no-dereference" not in probe.stdout:
                missing.append("inotifywait must support --no-newline and --no-dereference")
        except (OSError, subprocess.SubprocessError):
            missing.append("inotifywait --help failed")
    report["watch_preflight"] = {"ok": not missing, "errors": missing}
    report["pidfd_available"] = False
    if hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
        try:
            os.close(os.pidfd_open(os.getpid()))
        except OSError:
            pass
        else:
            report["pidfd_available"] = True
    return not missing


def forensic_command(args, state):
    from forensic import describe, human_report

    ledger = Ledger(state)
    incident_id = str(args.incident if args.command == "verify" else args.id)
    try:
        if ledger.path.is_symlink() or not ledger.path.is_file():
            raise ValueError("incident ledger must be an existing regular file")
        try:
            with regular_file(state / "ledger.lock", os.O_RDONLY) as stream:
                fcntl.flock(stream, fcntl.LOCK_SH)
                records = list(ledger.records())
        except FileNotFoundError:
            # Exported ledgers may have no lock file.
            records = list(ledger.records())
        result = describe(args.command, records, incident_id)
        if args.command == "verify":
            result.update(records=ledger.seq, head=ledger.head)
        output = encode(result).decode() if args.json else human_report(args.command, result)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError) as error:
        if args.json:
            emit({"incident_id": incident_id, "verified": False, "error": str(error)})
            raise SystemExit(1) from error
        raise
    print(output)
    if result.get("status") in {"diverged", "inconclusive"}:
        raise SystemExit(1)


def main():
    os.umask(0o077)
    if os.geteuid() == 0:
        os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
    parser = argparse.ArgumentParser(prog="sentinel")
    parser.add_argument("--config", type=Path, default=os.environ.get("SENTINEL_CONFIG"))
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("status", "watch", "incidents", "init", "audit", "policy"):
        commands.add_parser(command)
    commands.add_parser("doctor").add_argument(
        "--check", action="store_true", help="verify required watcher tooling and report optional pidfd support")
    verify = commands.add_parser("verify")
    verify.add_argument("--incident", type=uuid.UUID)
    verify.add_argument("--json", action="store_true")
    for command in ("timeline", "explain", "replay"):
        action = commands.add_parser(command)
        action.add_argument("id", type=uuid.UUID)
        action.add_argument("--json", action="store_true")
    commands.add_parser("inspect").add_argument("id", type=uuid.UUID)
    containment = commands.add_parser("contain").add_mutually_exclusive_group(required=True)
    containment.add_argument("id", nargs="?", type=uuid.UUID)
    containment.add_argument("--worker", type=int)
    commands.add_parser("recover").add_argument("id", type=uuid.UUID)
    lab = commands.add_parser("lab")
    lab.add_argument("action", choices=["status", "worker"])
    lab.add_argument("--exercise", action="store_true")
    lab.add_argument("--study-seed", type=int)
    from benchmark import add_arguments
    add_arguments(commands.add_parser("benchmark"))
    args = parser.parse_args()
    if args.command == "benchmark":
        from benchmark import execute
        execute(args)
        return
    if args.command == "lab" and args.exercise and args.action != "worker":
        parser.error("--exercise requires lab worker")
    if args.command == "lab" and args.study_seed is not None and not args.exercise:
        parser.error("--study-seed requires lab worker --exercise")
    diagnostic = args.command == "doctor" or (args.command == "lab" and args.action == "status")
    offline = args.command in {"timeline", "explain", "replay"} or (
        args.command == "verify" and args.incident is not None)
    default_config = args.config is None
    config_path = DEFAULT_CONFIG if default_config else CONFIG_DIR / args.config
    try:
        cfg = config(config_path, offline=offline)
    except FileNotFoundError as error:
        if default_config and (diagnostic or args.command in {"audit", "policy"}):
            cfg = {"audit_log": AUDIT_LOG, "policy": settings({})}
        elif default_config and args.command == "status":
            emit({"status": "not configured", "config": str(config_path)})
            return
        else:
            raise ValueError(f"configuration file does not exist: {config_path}") from error
    if offline:
        forensic_command(args, cfg["state"])
    elif diagnostic:
        report = diagnostics(cfg)
        if args.command == "doctor" and args.check:
            ready = dependency_preflight(report)
            emit(report)
            if not ready:
                raise SystemExit(1)
        else:
            emit(report)
    elif args.command == "audit":
        emit({"controls": hardening_audit()})
    elif args.command == "policy":
        emit(cfg["policy"])
    elif args.command in {"contain", "recover", "lab"}:
        load_baseline(cfg)
        state = cfg["state"]
        db = lambda: transaction(state)
        response = Response(cfg, db, SCRIPT, Audit(cfg["audit_log"]).attribute)
        if args.command == "contain":
            emit(response.contain(str(args.id) if args.id else None, args.worker))
        elif args.command == "recover":
            emit(response.recover(str(args.id)))
        else:
            register_worker(state, db, SCRIPT, config_path, cfg["root"] if args.exercise else None, args.study_seed)
    elif args.command == "init":
        initialize(cfg)
    elif args.command == "watch":
        signal.signal(signal.SIGTERM, lambda *_: signal.raise_signal(signal.SIGINT))
        watch(cfg)
    elif args.command == "status":
        try:
            baseline = load_baseline(cfg)
        except FileNotFoundError:
            emit({"status": "not initialized", "root": str(cfg["root"])})
            return
        private_state(cfg["state"])
        try:
            with lock(cfg["state"] / "watch.lock", nonblocking=True):
                watching = False
        except BlockingIOError:
            watching = True
        current = fingerprint(cfg["root"], CANARY, True)
        with transaction(cfg["state"]) as (records, _):
            recovered = {r["action_id"] for r in records if r["kind"] == "recovered"}
            pending = [r["action"] for r in records if r["kind"] == "containment_intent"
                       and r["action"]["id"] not in recovered]
        emit({"mode": cfg["policy"]["mode"], "watching": watching, "root": str(cfg["root"]),
              "baseline_files": len(baseline), "canary_intact": current == baseline[CANARY],
              "pending_recovery": pending})
    else:
        try:
            load_baseline(cfg)
        except FileNotFoundError as error:
            raise ValueError("state is not initialized; run sentinel init with this configuration") from error
        private_state(cfg["state"])
        ledger = Ledger(cfg["state"])
        with lock(cfg["state"] / "ledger.lock"):
            records = list(ledger.records())
        incidents = [record for record in records if record["kind"] == "incident"]
        if args.command == "incidents":
            emit(incidents)
        elif args.command == "inspect":
            incident = next((record for record in incidents if record["id"] == str(args.id)), None)
            if incident is None:
                raise ValueError("incident ID not found")
            wanted = set(incident["evidence"])
            actions = [r for r in records if r.get("incident_id") == incident["id"]
                       or r.get("action", {}).get("incident_id") == incident["id"]]
            action_ids = {r["action"]["id"] for r in actions if "action" in r}
            actions += [r for r in records if r.get("action_id") in action_ids]
            emit({"incident": incident, "evidence": [r for r in records if r["seq"] in wanted],
                  "response": sorted(actions, key=lambda r: r["seq"])})
        else:
            emit({"verified": True, "records": ledger.seq, "head": ledger.head})


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, ValueError, KeyError, TypeError, RecursionError, TimeoutError,
            subprocess.SubprocessError) as error:
        print("sentinel: " + terminal_text(str(error)), file=sys.stderr)
        sys.exit(1)

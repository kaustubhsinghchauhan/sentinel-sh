import os
from contextlib import nullcontext
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from phase2 import AuthMonitor, Response, identity_key, process_actuate, process_identity, settings
from sentinel import Audit, mutation_matches


class Phase2(unittest.TestCase):
    def test_behavioral_authorization_requires_one_live_worker_and_distinct_verified_mutations(self):
        root = Path("/lab")
        fixture = root / ".sentinel-fixture-test"
        identity = identity_key(process_identity(os.getpid()))
        other = identity | {"pid": identity["pid"] + 1}
        script = Path("/sentinel.py")
        worker = {"kind": "worker", "identity": identity, "script": str(script), "fixture": str(fixture)}

        def verified(serial, actor=identity):
            return {"status": "verified", "identity": actor,
                    "candidates": [{"serial": serial, "audit_time": 1, "identity": actor,
                                    "operation_match": True}]}

        records = [{"seq": i, "path": f"{fixture.name}/file-{i}", "observed_ns": 1,
                    "operations": ["rename"], "attribution": {"status": "missing"}}
                   for i in range(5)]
        records[-1]["operations"] = ["write"]
        candidate = {"status": "candidate", "candidates": verified(5)["candidates"]}
        mixed = [verified(1), verified(2), verified(3), {"status": "missing"}, candidate]
        response = Response({"root": root, "policy": settings({"behavioral_min_mutations": 3})},
                            None, script, Mock())
        ledger = Mock()
        with (patch("phase2.time.sleep"), patch("phase2.process_identity", return_value=identity),
              patch("phase2.exact_worker", return_value=True)):
            response.attribute.side_effect = mixed
            selected, decision = response.behavioral_evidence("incident", records, [worker], ledger)
            self.assertEqual(selected, identity)
            self.assertEqual([r["evidence_seq"] for r in decision["qualifying_evidence"]], [0, 1, 2])
            self.assertEqual(records[0]["attribution"], {"status": "missing"})
            self.assertEqual(ledger.append.call_count, 5)
            cases = (
                ([candidate] * 5, "no verified mutations"),
                ([verified(1)] * 3 + mixed[3:], "1 of 3"),
                ([verified(1, other)] + mixed[1:], "multiple verified process identities"),
                ([{"status": "ambiguous"}] + mixed[1:], "ambiguous process attribution"),
            )
            for attributions, reason in cases:
                with self.subTest(reason=reason):
                    response.attribute.side_effect = attributions
                    with self.assertRaisesRegex(ValueError, reason):
                        response.behavioral_evidence("incident", records, [worker], ledger)
            response.attribute.side_effect = mixed
            with patch("phase2.exact_worker", return_value=False), self.assertRaisesRegex(ValueError, "scope"):
                response.behavioral_evidence("incident", records, [worker], ledger)
            for recycled in (None, identity | {"start_ticks": identity["start_ticks"] + 1},
                             identity | {"boot_id": "different boot"}):
                response.attribute.side_effect = mixed
                with patch("phase2.process_identity", return_value=recycled), self.assertRaisesRegex(ValueError, "stale"):
                    response.behavioral_evidence("incident", records, [worker], ledger)

    def test_failed_recovery_logs_error_and_preserves_intent_for_retry(self):
        identity = identity_key(process_identity(os.getpid()))
        records = [{"kind": "containment_intent", "action": {
            "id": "action", "target": "process", "identity": identity, "cgroup": None}}]
        ledger = Mock()
        with tempfile.TemporaryDirectory() as folder:
            response = Response({"state": Path(folder), "policy": settings({})},
                                lambda: nullcontext((records, ledger)), Path("/sentinel.py"), None)
            with patch("phase2.process_actuate", side_effect=TimeoutError("release timeout")):
                with self.assertRaisesRegex(TimeoutError, "release timeout"):
                    response.recover("action")
            ledger.append.assert_called_once_with("recovery_error", action_id="action", error="release timeout")
            with patch("phase2.process_actuate") as actuate:
                response.recover("action")
            actuate.assert_called_once()
            self.assertEqual(ledger.append.call_args.args[0], "recovered")

    def test_pidfd_rejects_mismatched_start_time_before_signaling(self):
        identity = identity_key(process_identity(os.getpid()))
        identity["start_ticks"] -= 1
        with patch("phase2.signal.pidfd_send_signal") as send:
            with self.assertRaisesRegex(ValueError, "stale"):
                process_actuate(identity, [], Path("sentinel.py"), True)
            send.assert_not_called()

    def test_ssh_window_expiration_and_ipv6_source(self):
        monitor = AuthMonitor(settings({"ssh_window": 4, "ssh_threshold": 2}))
        line = b"sshd[123]: Failed publickey for fixture from 2001:db8::4 port 55 ssh2"
        for when, reference in ((1, 1), (6, 2)):
            self.assertIsNone(monitor.add(monitor.parse(line, when), reference))
        self.assertEqual(monitor.add(monitor.parse(line, 7), 3), [2, 3])
        self.assertIsNone(monitor.add(monitor.parse(line, 8), 4))
        self.assertIsNone(monitor.parse(line.replace(b"2001:db8::4", b"bad-ip"), 8))

    def test_mutation_matching_rejects_read_only_and_unknown_arch(self):
        fields = {b"arch": b"c000003e", b"syscall": b"257", b"a2": b"0"}
        self.assertFalse(mutation_matches(fields, {"write"}))
        fields[b"a2"] = b"241"
        self.assertTrue(mutation_matches(fields, {"write"}))
        fields[b"arch"] = b"ffffffff"
        self.assertFalse(mutation_matches(fields, {"write"}))

    def test_audit_aarch64_mutation_records(self):
        identity = identity_key(process_identity(os.getpid()))
        now = time.time()
        event = f"msg=audit({now:.3f}:712):"
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "audit.log"
            audit = Audit(log)
            cases = (
                (56, "openat", "80241", "NORMAL", "write", "candidate"),
                (56, "openat", "80000", "NORMAL", "write", "candidate"),
                (276, "renameat2", "ffffffffffffff9c", "CREATE", "rename", "verified"),
                (38, "renameat", "ffffffffffffff9c", "CREATE", "rename", "verified"),
                (38, "renameat", "3", "CREATE", "rename", "candidate"),
                (35, "unlinkat", "0", "DELETE", "delete", "verified"),
                (35, "unlinkat", "0", "PARENT", "delete", "missing"),
            )
            for syscall, name, a2, role, operation, expected in cases:
                with self.subTest(syscall=name, a2=a2, role=role):
                    log.write_text(
                        f'type=SYSCALL {event} arch=c00000b7 syscall={syscall} success=yes '
                        f'exit=0 a0=ffffffffffffff9c a1=ee86b2b25d60 a2={a2} '
                        f'pid={identity["pid"]} euid={identity["uid"]} exe="{identity["exe"]}" '
                        f'key="sentinel_sh"\x1dARCH=aarch64 SYSCALL={name} EUID="root"\n'
                        f'type=CWD {event} cwd="/watched"\n'
                        f'type=PATH {event} item=0 name="fixture" nametype={role}\x1dOUID="root"\n'
                    )
                    with (patch("sentinel.AUDIT_LOG", log),
                          patch("sentinel.os.fstat", return_value=SimpleNamespace(
                              st_uid=0, st_mode=0o100640, st_nlink=1)),
                          patch("sentinel.start_wall", return_value=now - 2)):
                        result = audit.attribute(Path("/watched/fixture"), now, {operation})
                        self.assertEqual(audit.attribute(Path("/watched/other"), now, {operation})["status"],
                                         "missing")
                        if name == "renameat" and a2 == "3":
                            log.write_text(log.read_text().replace('cwd="/watched"', 'cwd="/checkout"')
                                           .replace('a0=ffffffffffffff9c', 'a0=3'))
                            self.assertEqual(audit.attribute(Path("/watched/fixture"), now, {operation})["status"],
                                             "missing")
                        if expected == "verified":
                            with log.open("ab") as stream:
                                stream.write(b"type=SYSCALL")
                            incomplete = audit.attribute(Path("/watched/fixture"), now, {operation})
                            self.assertEqual(incomplete["status"], "candidate")
                    self.assertEqual(result["status"], expected)
                    if expected != "missing":
                        self.assertEqual(result["candidates"][0]["operation_match"], a2 != "80000")
                        self.assertEqual(result["candidates"][0]["identity"], identity)
                    if expected == "verified":
                        self.assertEqual(result["identity"], identity)

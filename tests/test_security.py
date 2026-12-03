import hashlib
from contextlib import nullcontext
import json
import os
from pathlib import Path
import sys
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from forensic import human_report
from phase2 import Response, exercise_fixture, nft_transaction
from sentinel import Audit, Ledger, config, encode, fingerprint


class Security(unittest.TestCase):
    def test_response_rejects_non_v1_even_with_enforce_policy(self):
        for version in ("v2", "v2.1", "unexpected"):
            db = Mock()
            response = Response({"detector_version": version, "policy": {"mode": "enforce"}},
                                db, Path("/sentinel.py"), Mock())
            with self.assertRaisesRegex(ValueError, "requires detector v1"):
                response.contain(pid=123)
            with self.assertRaisesRegex(ValueError, "requires detector v1"):
                response.recover("action")
            db.assert_not_called()

    def test_response_refuses_forward_duplicate_and_non_integer_references(self):
        with tempfile.TemporaryDirectory() as directory:
            for refs in ([3], [1, 1], [True], [1.0]):
                with self.subTest(refs=refs):
                    incident = {"id": "test", "seq": 2, "kind": "incident",
                                "time_ns": time.time_ns(), "evidence": refs}
                    ledger = Mock()
                    response = Response({"state": Path(directory), "policy": {"mode": "guard"}},
                                        lambda: nullcontext(([incident], ledger)), Path("/sentinel.py"), Mock())
                    with self.assertRaisesRegex(ValueError, "unique earlier sequence IDs"):
                        response.contain(incident_id="test")
                    ledger.append.assert_not_called()

    def test_ledger_refuses_links_fifo_and_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ledger = Ledger(root)
            original = root / "original"
            original.write_bytes(b"original")
            for make in (lambda: ledger.path.symlink_to(original),
                         lambda: os.link(original, ledger.path),
                         lambda: os.mkfifo(ledger.path)):
                make()
                with self.assertRaises((OSError, ValueError)):
                    list(ledger.records())
                with self.assertRaises((OSError, ValueError)):
                    ledger.append("event")
                ledger.path.unlink()
            self.assertEqual(original.read_bytes(), b"original")
            ledger.append("event")
            replacement = root / "replacement"
            replacement.write_bytes(ledger.path.read_bytes())
            replacement.replace(ledger.path)
            with self.assertRaisesRegex(ValueError, "replaced"):
                list(ledger.tail())
            with self.assertRaisesRegex(ValueError, "changed before append"):
                ledger.append("event")

    def test_ledger_rejects_rehashed_invalid_envelope_and_oversized_line(self):
        with tempfile.TemporaryDirectory() as directory:
            ledger = Ledger(Path(directory))
            row = {"seq": True, "time_ns": 1, "kind": "event", "previous_hash": "0" * 64}
            ledger.path.write_bytes(encode(dict(row, hash=hashlib.sha256(encode(row)).hexdigest())) + b"\n")
            with self.assertRaisesRegex(ValueError, "verification failed"):
                list(ledger.records())
            with patch("sentinel.MAX_LEDGER_LINE", 64):
                with self.assertRaisesRegex(ValueError, "oversized"):
                    list(ledger.records())
                with self.assertRaisesRegex(ValueError, "size limit"):
                    ledger.append("event")

    def test_config_and_audit_refuse_fifo_and_config_size_is_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input"
            os.mkfifo(path)
            with self.assertRaisesRegex(ValueError, "regular file"):
                config(path)
            self.assertEqual(Audit(path).attribute(path, 0)["status"], "unavailable")
            path.unlink()
            path.write_bytes(b" " * 65537)
            with self.assertRaisesRegex(ValueError, "64 KiB"):
                config(path)

    def test_fingerprint_and_worker_refuse_external_links(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = root / "original"
            original.write_bytes(b"original")
            os.link(original, root / "hardlink")
            (root / "fixture").symlink_to(root, target_is_directory=True)
            self.assertIsNone(fingerprint(root, "hardlink"))
            with self.assertRaises(OSError):
                exercise_fixture(root / "fixture", None)
            self.assertEqual(original.read_bytes(), b"original")

    def test_worker_writes_stay_on_the_opened_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fixture = root / "fixture"
            fixture.mkdir(mode=0o700)
            moved = root / "moved"

            def replace_path(_):
                fixture.rename(moved)
                fixture.mkdir(mode=0o700)

            cwd = Path.cwd()
            rename = os.rename
            calls = []

            def observe_rename(source, destination, **kwargs):
                if source == "fixture-0":
                    calls.append((Path.cwd(), kwargs))
                return rename(source, destination, **kwargs)

            with (patch("phase2.time.sleep", side_effect=replace_path),
                  patch("phase2.os.rename", side_effect=observe_rename)):
                exercise_fixture(fixture, None)
            self.assertEqual(calls, [(moved, {})])
            self.assertEqual(Path.cwd(), cwd)
            self.assertEqual(list(fixture.iterdir()), [])
            self.assertEqual(len(list(moved.iterdir())), 8)

    def test_nft_requires_owned_table_and_deletes_by_handle(self):
        action_id = uuid.uuid4()
        table = f"sentinel_{action_id.hex}"
        action = {"id": str(action_id), "source_ip": "192.168.10.2"}
        policy = {"block_seconds": 5, "ssh_port": 2222}
        entry = {"name": table, "family": "inet", "handle": 123}
        with patch("phase2.subprocess.run") as run:
            nft_transaction(["nft"], 4, table, action, policy, recover=False)
            self.assertTrue(run.call_args.kwargs["input"].startswith(f"create table inet {table}"))
            run.reset_mock()
            run.return_value.stdout = json.dumps({"nftables": [{"table": entry}]})
            with self.assertRaisesRegex(ValueError, "ownership"):
                nft_transaction(["nft"], 4, table, action, policy, recover=True)
            self.assertEqual(run.call_count, 2)
            run.return_value.stdout = json.dumps({"nftables": [{"table": entry}, {"chain": {
                "name": f"owner_{action_id.hex}", "table": table, "family": "inet"}}]})
            nft_transaction(["nft"], 4, table, action, policy, recover=True)
            self.assertEqual(run.call_args.kwargs["input"], "delete table inet handle 123\n")

    def test_nft_refuses_lookalike_and_misplaced_ownership_markers(self):
        action_id = uuid.uuid4()
        table = f"sentinel_{action_id.hex}"
        marker = f"owner_{action_id.hex}"
        entry = {"table": {"name": table, "family": "inet", "handle": 123}}
        chain = {"name": marker, "table": table, "family": "inet"}
        for changes in ({"name": marker + "_forged"}, {"table": "other"}, {"family": "ip"}):
            with self.subTest(changes=changes), patch("phase2.subprocess.run") as run:
                run.return_value.stdout = json.dumps({"nftables": [entry, {"chain": chain | changes}]})
                with self.assertRaisesRegex(ValueError, "ownership"):
                    nft_transaction(["nft"], 4, table, {"id": str(action_id)}, {}, recover=True)
                self.assertEqual(run.call_count, 2)
                self.assertTrue(all("input" not in call.kwargs for call in run.call_args_list))

    def test_nft_install_failure_propagates_and_missing_table_recovery_is_read_only(self):
        action_id = uuid.uuid4()
        table = f"sentinel_{action_id.hex}"
        action = {"id": str(action_id), "source_ip": "192.168.10.2"}
        policy = {"block_seconds": 5, "ssh_port": 2222}
        error = subprocess.CalledProcessError(1, ["nft"], stderr="File exists")
        with patch("phase2.subprocess.run", side_effect=error) as run:
            with self.assertRaisesRegex(ValueError, "protected source"):
                nft_transaction(["nft"], 4, table, action | {"source_ip": "127.0.0.1"}, policy, False)
            run.assert_not_called()
            with self.assertRaises(subprocess.CalledProcessError) as failure:
                nft_transaction(["nft"], 4, table, action, policy, False)
            self.assertIs(failure.exception, error)
            run.assert_called_once()
            batch = run.call_args.kwargs["input"].splitlines()
            self.assertEqual(batch[0], f"create table inet {table}")
            self.assertTrue(batch[-1].endswith("dport 2222 drop"))
        with patch("phase2.subprocess.run") as run:
            run.return_value.stdout = '{"nftables":[]}'
            nft_transaction(["nft"], 4, table, action, policy, True)
            run.assert_called_once()
            self.assertNotIn("input", run.call_args.kwargs)

    def test_terminal_report_escapes_control_characters(self):
        output = human_report("timeline", {"incident_id": "test", "events": [
            {"seq": 1, "time_ns": 0, "kind": "file", "path": "name\n\x1b[2J"}]})
        self.assertEqual(len(output.splitlines()), 2)
        self.assertIn(r"name\n\x1b[2J", output)

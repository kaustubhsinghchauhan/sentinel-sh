import hashlib
import os
import time
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lib"))
from sentinel import Audit, Detector, Ledger, Watcher, config, entropy, fingerprint


class Unit(unittest.TestCase):
    def test_reported_overflow_resets_correlation_and_requests_reconciliation(self):
        watcher = Watcher.__new__(Watcher)
        watcher.detector = Detector()
        watcher.detector_version = "v1"
        watcher.shadow = None
        watcher.detector.add(0, "previous", {"write"}, 6, 1)
        watcher.reconcile = Mock()
        watcher.event(b"Q_OVERFLOW", b"")
        self.assertFalse(watcher.detector.window)
        watcher.reconcile.assert_called_once_with("inotify_queue_overflow")

    def test_entropy(self):
        self.assertEqual(entropy(b""), 0)
        self.assertEqual(entropy(b"a" * 256), 0)
        self.assertEqual(entropy(bytes(range(256))), 8)

    def test_correlation_and_expiry(self):
        detector = Detector()
        for i in range(6):
            self.assertIsNone(detector.add(i * 6, str(i), {"write"}, 7, i))
        detector = Detector()
        for i in range(5):
            self.assertIsNone(detector.add(0, str(i), {"write"}, 7, i))
        signals, evidence = detector.add(1, "5", {"write"}, 7, 5)
        self.assertEqual(signals["entropy_rise_paths"], 6)
        self.assertEqual(evidence, list(range(6)))

    def test_write_rename_delete_correlation(self):
        detector = Detector()
        for i in range(6):
            self.assertIsNone(detector.add(0, str(i), {"write"}, None, i))
        for i in range(5):
            self.assertIsNone(detector.add(1, str(i), {"rename"}, None, i + 6))
        signals, evidence = detector.add(1, "5", {"delete"}, None, 11)
        self.assertEqual(signals["rename_paths"], 5)
        self.assertEqual(signals["delete_paths"], 1)
        self.assertEqual(len(evidence), 12)

    def test_audit_candidate_missing_and_ambiguous(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.log"
            audit = Audit(path)
            self.assertEqual(audit.attribute(Path("/watched/a"), 10)["status"], "unavailable")
            now = time.time()
            pid = os.getpid()
            exe = os.readlink("/proc/self/exe")
            first = (
                f'type=SYSCALL msg=audit({now}:1): success=yes pid={pid} exe="{exe}"\n'
                f'type=CWD msg=audit({now}:1): cwd="/watched"\n'
                f'type=PATH msg=audit({now}:1): name="a" nametype=NORMAL\n'
            )
            path.write_text(first)
            result = audit.attribute(Path("/watched/a"), now)
            self.assertEqual(result["status"], "candidate")
            self.assertEqual(result["candidates"][0]["identity"]["pid"], pid)
            self.assertGreater(result["candidates"][0]["identity"]["start_ticks"], 0)
            self.assertEqual(audit.attribute(Path("/watched/a"), now + 20)["status"], "missing")
            stale = first.replace(f"pid={pid}", "pid=2147483647")
            path.write_text(stale)
            self.assertEqual(audit.attribute(Path("/watched/a"), now)["status"], "stale")
            path.write_text(first + stale.replace(":1)", ":2)"))
            self.assertEqual(audit.attribute(Path("/watched/a"), now)["status"], "ambiguous")

    def test_ledger_edit_and_partial_record_fail_verification(self):
        with tempfile.TemporaryDirectory() as folder:
            ledger = Ledger(Path(folder))
            ledger.append("file", path="example")
            original = ledger.path.read_bytes()
            self.assertEqual(list(ledger.records())[0]["path"], "example")
            for invalid in (original.replace(b"example", b"changed"), original[:-1]):
                ledger.path.write_bytes(invalid)
                with self.assertRaises(ValueError):
                    list(ledger.records())

    def test_fingerprint_rejects_symlinks_and_hashes_full_canary(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            payload = b"a" * 70000
            (root / "file").write_bytes(payload)
            (root / "link").symlink_to(root / "file")
            self.assertIsNone(fingerprint(root, "link", True))
            self.assertEqual(fingerprint(root, "file", True)["sha256"], hashlib.sha256(payload).hexdigest())

    def test_config_rejects_overlapping_paths_and_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            cfg = root / "config"
            cfg.write_text(f'{{"root":"{root}","state":"{root}/state"}}')
            with self.assertRaises(ValueError):
                config(cfg)
            cfg.write_text('{"root":"/tmp","root":"/var","state":"/opt"}')
            with self.assertRaises(ValueError):
                config(cfg)

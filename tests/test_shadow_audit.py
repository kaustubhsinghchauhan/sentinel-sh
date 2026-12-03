import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from lab_shadow_audit import audit_evidence, scoped_audit_rule
from phase2 import Response


class ShadowAudit(unittest.TestCase):
    def test_response_api_rejects_containment_and_recovery_before_touching_state(self):
        db = Mock()
        attribution = Mock()
        response = Response({"shadow_detectors": ["v1", "v2.1"], "policy": {"mode": "enforce"}},
                            db, Path("/unavailable"), attribution)
        with self.assertRaisesRegex(ValueError, "shadow comparison cannot authorize response"):
            response.contain(incident_id="anything", automatic=True)
        with self.assertRaisesRegex(ValueError, "shadow comparison cannot authorize response"):
            response.recover("anything")
        db.assert_not_called()
        attribution.assert_not_called()

    def test_scoped_rule_removed_after_fixture_failure_and_install_timeout(self):
        for timeout in (False, True):
            with self.subTest(timeout=timeout), tempfile.TemporaryDirectory(prefix="sentinel-benchmark-") as directory:
                root = Path(directory) / "watched"
                root.mkdir()
                artifact = Path(directory) / "rule.json"
                scoped = f"-w {root} -p wa -k sentinel_sh\n"
                original = "-w /unrelated/path -p wa -k other\n"
                mutations = []
                listing = original

                def command(*args):
                    nonlocal listing
                    if args == ("-l",):
                        return listing
                    if args == ("-s",):
                        return "enabled 1\npid 11\nlost 0\n"
                    mutations.append(args)
                    self.assertEqual(args[1:], (str(root), "-p", "wa", "-k", "sentinel_sh"))
                    if args[0] == "-w":
                        listing += scoped
                        if timeout:
                            raise subprocess.TimeoutExpired(args, 5)
                    elif args[0] == "-W":
                        listing = listing.replace(scoped, "")

                audit_log = Mock()
                audit_log.stat.return_value = Mock(st_mode=0o100600, st_uid=0)
                with (patch("lab_shadow_audit.auditctl", side_effect=command),
                      patch("lab_shadow_audit.AUDIT_LOG", audit_log),
                      self.assertRaises(subprocess.TimeoutExpired if timeout else RuntimeError)):
                    with scoped_audit_rule(root, artifact):
                        raise RuntimeError("fixture failed")
                self.assertEqual(listing, original)
                self.assertEqual([args[0] for args in mutations], ["-w", "-W"])
                self.assertTrue(json.loads(artifact.read_text())["cleanup_verified"])

    def test_delayed_audit_is_separate_from_original_missing_attribution(self):
        identity = {"pid": 123, "boot_id": "test", "start_ticks": 123, "exe": "/python", "uid": 1000}
        row = {"seq": 8, "kind": "file", "source": "inotify", "path": "fixture",
               "operations": ["rename"], "observed_ns": 100, "attribution": {"status": "missing"}}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with (patch("lab_shadow_audit.Audit") as audit, patch("lab_shadow_audit.time.sleep")):
                audit.return_value.attribute.return_value = {"status": "verified", "identity": identity}
                results = audit_evidence([row], {("fixture", "rename"): 1}, root, root / "audit",
                                         identity, True, root / "attribution.json")
            self.assertEqual(row["attribution"], {"status": "missing"})
            self.assertEqual(results["live"]["verified_writer_matches"], 0)
            self.assertEqual(results["recheck"]["verified_writer_matches"], 1)

    def test_failed_install_never_removes_a_different_rule_on_the_same_path(self):
        with tempfile.TemporaryDirectory(prefix="sentinel-benchmark-") as directory:
            root = Path(directory) / "watched"
            root.mkdir()
            listing = ""

            def command(*args):
                nonlocal listing
                if args == ("-l",):
                    return listing
                if args == ("-s",):
                    return "enabled 1\npid 11\nlost 0\n"
                self.assertEqual(args[0], "-w")
                listing = f"-w {root} -p r -k unrelated\n"
                raise subprocess.TimeoutExpired(args, 5)

            audit_log = Mock()
            audit_log.stat.return_value = Mock(st_mode=0o100600, st_uid=0)
            with (patch("lab_shadow_audit.auditctl", side_effect=command) as run,
                  patch("lab_shadow_audit.AUDIT_LOG", audit_log),
                  self.assertRaisesRegex(ValueError, "listing differs")):
                with scoped_audit_rule(root, root.parent / "rule.json"):
                    self.fail("install should fail")
            self.assertFalse(any(call.args[0] == "-W" for call in run.call_args_list))
            self.assertIn("unrelated", listing)

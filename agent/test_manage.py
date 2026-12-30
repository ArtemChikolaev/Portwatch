import json
import install
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import manage
import test_discover


class Management(unittest.TestCase):
    def setUp(self):
        fixture = test_discover.DiscoveryTests()
        fixture.setUp()
        self.x, self.h = fixture.x, fixture.h
        self.add = dict(operation="create", login="device-" + "a" * 16,
                        uuid="00000000-0000-4000-8000-000000000002", password="a" * 64)
        self.remove = dict(operation="revoke", targets=dict(
            vless=manage.fingerprint("vless", self.add["uuid"]),
            hysteria2=manage.fingerprint("hysteria2", self.add["login"] + ":" + self.add["password"])))

    def test_config_parser_matches_extension(self):
        x, h = manage.prepare(self.add, self.x, self.h)
        for implementation in (manage, install):
            for filename in ("config.json", "config.yaml", "config.yml"):
                path = Path(filename)
                wire = implementation.encode_hysteria(path, h)
                if path.suffix == ".json":
                    self.assertEqual(json.loads(wire), h)
                    with self.assertRaises(ValueError):
                        implementation.load_hysteria(path, b"auth: {}")
                else:
                    self.assertFalse(wire.startswith(b"{"))
                loaded = implementation.load_hysteria(path, wire)
                self.assertEqual(loaded, h)
                self.assertEqual(manage.prepare(self.remove, x, loaded), (self.x, self.h))
            with self.assertRaises(ValueError):
                implementation.encode_hysteria(Path("config.toml"), h)

    def test_create_idempotent_and_revoke_both(self):
        x, h = manage.prepare(self.add, self.x, self.h)
        self.assertIsNone(manage.prepare(self.add, x, h))
        self.assertEqual(len(h["auth"]["userpass"]), 2)
        self.assertEqual(manage.prepare(self.remove, x, h), (self.x, self.h))

    def test_stale_password_prevents_partial_revoke(self):
        x, h = manage.prepare(self.add, self.x, self.h)
        h["auth"]["userpass"][self.add["login"]] = "changed"
        with self.assertRaises(manage.Conflict):
            manage.prepare(self.remove, x, h)
        self.assertEqual(len(x["inbounds"][0]["settings"]["clients"]), 2)

    def test_retry_after_conflict(self):
        x, h = manage.prepare(self.add, self.x, self.h)
        with self.assertRaises(manage.Conflict):
            manage.prepare(dict(self.add, password="b"*64), x, h)
        self.assertEqual(len(h["auth"]["userpass"]), 2)

    def test_backup_and_restore_on_startup_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            changes = []
            for name in ("xray.service", "hysteria.service"):
                path = root / name
                path.write_bytes(b"before")
                path.chmod(0o600)
                changes.append((name,path,b"before",b"after",path.stat()))
            manage.backup(root, changes)
            self.assertEqual((root / "1").read_bytes(), b"before")
            with patch.object(manage, "system", return_value=b"test"), \
                 patch.object(manage, "run"), \
                 patch.object(manage, "restart_and_verify", side_effect=[RuntimeError(), None]):
                self.assertEqual(manage.apply_changes(changes, (), "xray"), "restored")
            for _, path, *_ in changes:
                self.assertEqual(path.read_bytes(), b"before")
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)

    def test_refuse_concurrent_edit(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"config"
            path.write_bytes(b"different")
            changes = [("hysteria.service",path,b"before",b"after",path.stat())]
            with self.assertRaises(ValueError):
                manage.apply_changes(changes, (), "")
            self.assertEqual(path.read_bytes(), b"different")

    def test_xray_validation_failure_does_not_restart_services(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            xp = root / "xray.json"
            hp = root / "hy.yaml"
            xp.write_bytes(b"old-x")
            hp.write_bytes(b"old-h")
            changes = [
                ("xray.service", xp, b"old-x", b"bad-x", xp.stat()),
                ("hysteria.service", hp, b"old-h", b"new-h", hp.stat()),
            ]
            restarts = []
            with patch.object(manage, "system", return_value=b"root"), \
                 patch.object(manage, "run", side_effect=RuntimeError("bad xray")), \
                 patch.object(manage, "restart_and_verify", side_effect=lambda *a, **kw: restarts.append(a)):
                self.assertEqual(
                    manage.apply_changes(changes, ("xray.service", "hysteria.service"), "xray"),
                    "restored",
                )
            self.assertEqual(restarts, [])
            self.assertEqual(xp.read_bytes(), b"old-x")
            self.assertEqual(hp.read_bytes(), b"old-h")

    def test_rollback_survives_sync_service_failure(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            xp = root / "xray.json"
            hp = root / "hy.yaml"
            xp.write_bytes(b"old-x")
            hp.write_bytes(b"old-h")
            changes = [
                ("xray.service", xp, b"old-x", b"new-x", xp.stat()),
                ("hysteria.service", hp, b"old-h", b"new-h", hp.stat()),
            ]

            def fake_sys(*args):
                if args == ("start", "portwatch-sync.service"):
                    raise RuntimeError("sync service failed")
                return b"root"

            with patch.object(manage, "system", side_effect=fake_sys), \
                 patch.object(manage, "run", return_value=b"ok"), \
                 patch.object(manage.time, "sleep"):
                self.assertEqual(
                    manage.apply_changes(changes, ("xray.service", "hysteria.service"), "xray"),
                    "restored",
                )
            self.assertEqual(xp.read_bytes(), b"old-x")
            self.assertEqual(hp.read_bytes(), b"old-h")

    def test_create_enables_level_zero_stats_policy(self):
        self.x["stats"] = {}
        self.x["policy"] = {"levels": {"1": {"statsUserUplink": True, "statsUserDownlink": True}}}
        x, _ = manage.prepare(self.add, self.x, self.h)
        level0 = x["policy"]["levels"]["0"]
        self.assertTrue(level0["statsUserUplink"])
        self.assertTrue(level0["statsUserDownlink"])

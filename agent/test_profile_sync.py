import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import profile_sync as sync


class SnapshotTests(unittest.TestCase):
    def test_change_only_and_counters(self):
        recipient = x25519.X25519PrivateKey.generate().public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw)
        payload = {"schema": 1, "vless": [{"label": "phone", "uuid": "fixture"}],
                   "hy2": [{"login": "Phone", "password": "test-not-in-counter-table"}]}
        with tempfile.TemporaryDirectory() as path, patch.object(sync, 'OUTPUT', Path(path)), \
                patch.object(sync.grp, 'getgrnam') as group, patch.object(sync.os, 'fchown'):
            group.return_value.gr_gid = os.getgid()
            sync.update(payload, recipient)
            first = (Path(path) / 'profiles').read_bytes()
            sync.update(payload, recipient)
            self.assertEqual((Path(path) / 'profiles').read_bytes(), first)
            self.assertNotIn(b'test-not-in-counter-table', (Path(path) / 'mapping').read_bytes())
            self.assertNotIn(b'test-not-in-counter-table', first)
            payload["hy2"].append({"login": "other", "password": "example"})
            sync.update(payload, recipient)
            self.assertNotEqual(first, (Path(path) / 'profiles').read_bytes())
            self.assertEqual(len(sync.mappings(payload)['Hysteria']), 2)

    def test_duplicate_label_fails_closed(self):
        with self.assertRaises(ValueError):
            sync.mappings({"vless": [{"label": "phone", "uuid": "id"}] * 2, "hy2": []})

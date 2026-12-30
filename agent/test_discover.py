import json
import unittest
from unittest.mock import patch

import discover


class DiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.x = {"inbounds": [{
            "protocol": "vless", "port": 443,
            "streamSettings": {"security": "tls", "network": "xhttp",
                               "tlsSettings": {"certificates": [{"keyFile": "private-key"}]},
                               "xhttpSettings": {"path": "/test"}},
            "settings": {"clients": [{"email": "phone", "id": "00000000-0000-4000-8000-000000000001"}]}
        }]}
        self.h = {"listen": ":443", "auth": {"type": "userpass", "userpass": {"phone": "fixture"}},
                  "trafficStats": {"secret": "private-api-key"},
                  "obfs": {"type": "salamander", "salamander": {"password": "fixture-only"}}}

    def test_scoped_payload(self):
        with patch.object(discover, "service_config",
                          side_effect=[json.dumps(self.x).encode(), json.dumps(self.h).encode()]), \
             patch.object(discover.subprocess, "run", side_effect=AssertionError):
            data = discover.discover()
        self.assertEqual(len(data["hy2"]), 1)
        self.assertEqual(data["vless"][0]["label"], "phone")
        self.assertEqual(data["salamander"], "fixture-only")
        self.assertNotIn("private", json.dumps(data))

    def test_unsupported_layout(self):
        self.x["inbounds"][0]["streamSettings"]["security"] = "none"
        with self.assertRaises(ValueError):
            discover.profiles(self.x, self.h)

    def test_ambiguous(self):
        self.x["inbounds"] *= 2
        with self.assertRaises(ValueError):
            discover.profiles(self.x, self.h)
        with self.assertRaises(ValueError):
            discover.yaml.load("auth: a\nauth: b", Loader=discover.Loader)

    def test_no_guessing_credentials(self):
        self.h["auth"]["userpass"] = {"user": True}
        with self.assertRaises(ValueError):
            discover.profiles(self.x, self.h)

    def test_rejects_duplicate_identities_and_labels(self):
        self.h["auth"]["userpass"] = {"Phone": "fixture", "phone": "other"}
        with self.assertRaises(ValueError):
            discover.profiles(self.x, self.h)
        self.h["auth"]["userpass"] = {"phone": "fixture"}
        self.x["inbounds"][0]["settings"]["clients"].append(
            {"email": "phone", "id": "00000000-0000-4000-8000-000000000002"}
        )
        with self.assertRaises(ValueError):
            discover.profiles(self.x, self.h)
        self.x["inbounds"][0]["settings"]["clients"][1] = {
            "email": "other", "id": "00000000-0000-4000-8000-000000000001"
        }
        with self.assertRaises(ValueError):
            discover.profiles(self.x, self.h)


if __name__ == "__main__":
    unittest.main()

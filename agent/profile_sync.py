"""Publish an encrypted client snapshot for this Portwatch Mac. No network I/O."""
import grp
import hashlib
import json
import os
import runpy
import tempfile
import time
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

DOMAIN = b"Portwatch profiles v1"
OUTPUT = Path("/run/portwatch-sync")


def seal(payload, recipient):
    peer = x25519.X25519PublicKey.from_public_bytes(recipient)
    sender = x25519.X25519PrivateKey.generate()
    ephemeral = sender.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=recipient,
               info=DOMAIN).derive(sender.exchange(peer))
    nonce = os.urandom(12)
    return ephemeral + nonce + AESGCM(key).encrypt(nonce, payload, DOMAIN)


def mappings(payload):
    xray = {}
    hysteria = {}
    for item in payload["vless"]:
        label = item["label"]
        if not label:
            continue
        if label in xray:
            raise ValueError("ambiguous VLESS labels")
        xray[label] = hashlib.sha256(("vless:" + item["uuid"]).encode()).hexdigest()[:32]
    for item in payload["hy2"]:
        login = item["login"].lower()
        if login in hysteria:
            raise ValueError("ambiguous HY2 logins")
        hysteria[login] = hashlib.sha256(("hy2:" + login).encode()).hexdigest()[:32]
    return {"Xray": xray, "Hysteria": hysteria}


def publish(name, data, group=None):
    with tempfile.NamedTemporaryFile(dir=OUTPUT, delete=False) as file:
        try:
            file.write(data)
            file.flush()
            if group:
                os.fchown(file.fileno(), -1, grp.getgrnam(group).gr_gid)
                os.fchmod(file.fileno(), 0o640)
            os.replace(file.name, OUTPUT / name)
        finally:
            Path(file.name).unlink(missing_ok=True)


def update(payload, recipient):
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    if len(raw) > 3_900_000:
        raise ValueError("too large")
    mapping = mappings(payload)
    changed = hashlib.sha256(recipient + raw).digest()
    marker = OUTPUT / "marker"
    if (not marker.exists() or changed != marker.read_bytes()
            or not (OUTPUT / "profiles").exists() or not (OUTPUT / "mapping").exists()):
        publish("mapping", json.dumps(mapping).encode(), "portwatch")
        publish("profiles", seal(raw, recipient), "portwatch-read")
        publish("marker", changed)
    publish("checked", str(int(time.time())).encode(), "portwatch-read")


if __name__ == "__main__":
    try:
        discover = runpy.run_path("/usr/local/lib/portwatch/discover.py")["discover"]
        update(discover(), Path("/etc/portwatch/sync.pub").read_bytes())
    except Exception:
        raise SystemExit("Portwatch profile refresh failed")

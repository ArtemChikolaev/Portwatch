"""One confirmed operation over the pinned admin channel, never a daemon."""
import base64
import copy
import fcntl
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import yaml

if "profile_request" not in globals():
    from discover import Loader, check, profiles, service_source, unique


def load_hysteria(path, raw):
    suffix = path.suffix.lower()
    if suffix == ".json":
        return json.loads(raw, object_pairs_hook=unique)
    if suffix in (".yaml", ".yml"):
        return yaml.load(raw, Loader=Loader)
    raise ValueError("unsupported Hysteria config extension")


def encode_hysteria(path, value):
    # Hysteria picks its parser by extension. YAML accepts JSON, the reverse is false.
    if path.suffix.lower() == ".json":
        data = (json.dumps(value, ensure_ascii=False, allow_nan=False, indent=2) + "\n").encode()
    else:
        data = yaml.safe_dump(value, sort_keys=False, allow_unicode=True).encode()
    if load_hysteria(path, data) != value:
        raise ValueError("Hysteria config failed round trip")
    return data


class Conflict(Exception):
    pass


def fingerprint(protocol, identity):
    return hashlib.sha256((protocol + ":" + identity).encode()).hexdigest()


def prepare(request, xray, hy):
    # Work on copies only. Never match a revocation by label or by array index.
    xray, hy = copy.deepcopy(xray), copy.deepcopy(hy)
    current = profiles(xray, hy)
    clients = next(i["settings"]["clients"] for i in xray["inbounds"]
                   if i["protocol"] == "vless" and i["port"] == 443)
    users = hy["auth"]["userpass"]
    if request["operation"] == "create":
        label = request["login"]
        secret = request["password"]
        identity = str(uuid.UUID(request["uuid"]))
        check(re.fullmatch(r"device-[0-9a-f]{16}", label))
        check(re.fullmatch(r"[a-f0-9]{64}", secret))
        matches = [c for c in current["vless"] if c["uuid"] == identity or
                   c["label"].lower() == label]
        logins = [user for user in users if user.lower() == label]
        if matches or logins:
            if (matches == [{"uuid": identity, "label": label}] and
                    logins == [label] and users[label] == secret):
                return None
            raise Conflict
        clients.append({"id": identity, "email": label, "level": 0})
        if "stats" in xray or "policy" in xray:
            levels = xray.setdefault("policy", {}).setdefault("levels", {})
            levels.setdefault("0", {}).update(statsUserUplink=True, statsUserDownlink=True)
        users[label] = secret
    elif request["operation"] == "revoke":
        targets = request["targets"]
        check(1 <= len(targets) <= 2 and set(targets) <= {"vless", "hysteria2"})
        for value in targets.values():
            check(re.fullmatch(r"[a-f0-9]{64}", value))
        if "vless" in targets:
            matched = [c for c in clients if fingerprint("vless", str(uuid.UUID(c["id"])))
                       == targets["vless"]]
            if len(matched) != 1:
                raise Conflict
            clients.remove(matched[0])
        if "hysteria2" in targets:
            matched = [name for name, password in users.items()
                       if fingerprint("hysteria2", name.lower() + ":" + password)
                       == targets["hysteria2"]]
            if len(matched) != 1:
                raise Conflict
            del users[matched[0]]
    else:
        raise Conflict
    profiles(xray, hy)
    return xray, hy


def run(*args):
    return subprocess.run(args, check=True, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                          timeout=25).stdout.strip()


def system(*args):
    return run("/usr/bin/systemctl", *args)


def atomic(path, content, info):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        try:
            file.write(content)
            file.flush()
            os.fchown(file.fileno(), info.st_uid, info.st_gid)
            os.fchmod(file.fileno(), stat.S_IMODE(info.st_mode))
            os.fsync(file.fileno())
            os.replace(file.name, path)
        finally:
            Path(file.name).unlink(missing_ok=True)


def backup(folder, changes):
    manifest = []
    for index, (_, path, original, _, info) in enumerate(changes):
        target = folder / str(index)
        with target.open("xb") as file:
            file.write(original)
            file.flush()
            os.fsync(file.fileno())
        check(target.read_bytes() == original)
        manifest.append(dict(path=str(path), uid=info.st_uid, gid=info.st_gid,
                             mode=stat.S_IMODE(info.st_mode), sha256=hashlib.sha256(original).hexdigest()))
    with (folder / "manifest.json").open("xb") as file:
        file.write(json.dumps(manifest).encode())
        file.flush()
        os.fsync(file.fileno())


def test_xray_config(path, content, info, binary):
    user = system("show", "xray.service", "-p", "User", "--value").decode() or "root"
    check(re.fullmatch("[a-zA-Z0-9_-]+", user))
    candidate_path = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, suffix=".json", delete=False) as candidate:
            candidate_path = Path(candidate.name)
            candidate.write(content)
            candidate.flush()
            os.fchown(candidate.fileno(), info.st_uid, info.st_gid)
            os.fchmod(candidate.fileno(), stat.S_IMODE(info.st_mode))
        run("/usr/sbin/runuser", "-u", user, "--", str(binary),
            "run", "-test", "-config", str(candidate_path))
    finally:
        if candidate_path is not None:
            candidate_path.unlink(missing_ok=True)


def restart_and_verify(changes, services, refresh_sync=True):
    for unit, *_ in changes:
        system("restart", unit)
    for attempt in range(16):
        time.sleep(0.5)
        try:
            for unit in services:
                system("is-active", "--quiet", unit)
            for proto in ("t", "u"):
                check(run("/usr/bin/ss", "-Hln" + proto, "sport = :443"))
            break
        except Exception:
            if attempt == 15:
                raise
    if refresh_sync:
        system("start", "portwatch-sync.service")


def apply_changes(changes, services, binary):
    for unit, path, original, _, info in changes:
        check(path.read_bytes() == original and path.stat().st_ino == info.st_ino)
    written = []
    restarted = False
    try:
        for unit, path, _, updated, info in changes:
            if unit == "xray.service":
                test_xray_config(path, updated, info, binary)
        for unit, path, original, updated, info in changes:
            atomic(path, updated, info)
            written.append((unit, path, original, updated, info))
        restarted = True
        restart_and_verify(changes, services)
        return "applied"
    except Exception:
        try:
            for _, path, original, updated, info in written:
                check(path.read_bytes() == updated)
                atomic(path, original, info)
            if written and restarted:
                restart_and_verify(written, services, refresh_sync=False)
                try:
                    system("start", "portwatch-sync.service")
                except Exception:
                    pass
            return "restored"
        except Exception:
            return "recovery"


def manage(request):
    check(os.geteuid() == 0)
    os.umask(0o077)
    lock = os.open("/run/portwatch.lock", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    system("is-active", "--quiet", "portwatch-sync.timer")
    xunit, binary, xpath, xraw = service_source(["xray.service"], "xray")
    hunit, _, hpath, hraw = service_source(["hysteria-server.service", "hysteria.service"], "hysteria")
    x = json.loads(xraw, object_pairs_hook=unique)
    h = load_hysteria(hpath, hraw)
    pair = prepare(request, x, h)
    if pair is None:
        system("start", "portwatch-sync.service")
        return {"result": "unchanged"}
    next_x, next_h = pair
    changes = []
    if x != next_x:
        encoded_x = (json.dumps(next_x, ensure_ascii=False, allow_nan=False, indent=2) + "\n").encode()
        changes.append((xunit, xpath, xraw, encoded_x, xpath.stat()))
    if h != next_h:
        encoded = encode_hysteria(hpath, next_h)
        changes.append((hunit, hpath, hraw, encoded, hpath.stat()))
    for _, path, _, _, info in changes:
        check(path.resolve() == path and info.st_uid == 0 and not info.st_mode & 0o022)
        for directory in path.parents:
            check(directory.stat().st_uid == 0 and not directory.stat().st_mode & 0o022)
    root = Path("/var/backups/portwatch")
    root.mkdir(exist_ok=True, mode=0o700)
    check(root.resolve() == root and root.stat().st_uid == 0 and not root.stat().st_mode & 0o022)
    folder = Path(tempfile.mkdtemp(prefix="profile-", dir=root))
    backup(folder, changes)
    # Keep the publisher from observing a half-written pair.
    try:
        system("stop", "portwatch-sync.timer")
        system("start", "portwatch-sync.service")
        result = apply_changes(changes, (xunit, hunit), binary)
    finally:
        system("start", "portwatch-sync.timer")
    return {"result": result, "backup": folder.name}


if __name__ == "__main__":
    try:
        reply = manage(json.loads(base64.b64decode(profile_request, validate=True)))
    except Conflict:
        reply = {"result": "conflict"}
    except Exception:
        reply = {"result": "check"}
    sys.stdout.write(json.dumps(reply))

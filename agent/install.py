#!/usr/bin/env python3
"""Ubuntu 24.04 bootstrap. Never return credentials, command lines or raw config diffs."""

import base64
import difflib
import fcntl
import hashlib
import hmac
import json
import os
import platform
import pwd
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import yaml

ROOT = Path("/var/backups/portwatch")
UNIT = Path("/etc/systemd/system")
BINARY = Path("/usr/local/bin/portwatch-agent")
CONFIG = Path("/etc/portwatch/collector.json")
READER = Path("/var/lib/portwatch-read/.ssh/authorized_keys")
SOCKET = "/run/portwatch-xray/stats.sock"
ADDRESS = "127.0.0.1:19091"
RULES = CONFIG.parent / "stats.nft"
TABLE = "portwatch_local"
steps = []


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def run(*args, check=True):
    result = subprocess.run(
        args,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL,
        timeout=35,
    )
    require(not check or result.returncode == 0, "failed: " + args[0])
    return result.stdout.decode(errors="replace").strip()


def field(unit, name):
    return run("systemctl", "show", unit, "-p", name, "--value")


def inspect(unit, executable):
    require(field(unit, "ActiveState") == "active", "service inactive: " + unit)
    process = Path("/proc") / field(unit, "MainPID")
    binary = (process / "exe").resolve()
    require(
        binary.name == executable and binary.stat().st_uid == 0,
        "unexpected service binary",
    )
    args = (process / "cmdline").read_bytes().decode().strip("\0").split("\0")
    paths = [
        args[i + 1]
        for i, arg in enumerate(args[:-1])
        if arg in ("-c", "-config", "--config")
    ]
    require(
        len(paths) == 1 and paths[0].startswith("/"),
        "need one explicit absolute config path",
    )
    path = Path(paths[0])
    require(
        path.is_file() and not path.is_symlink() and path.stat().st_uid == 0,
        "unsafe config",
    )
    version = re.search(r"\d+\.\d+\.\d+", run(str(binary), "version"))
    require(version, "unknown version")
    return path, str(binary), version.group(), field(unit, "FragmentPath")


def has_port(protocol):
    return bool(run("ss", "-Hln" + protocol, "sport = :443"))


def encode(value):
    return (json.dumps(value, indent=2, ensure_ascii=False) + "\n").encode()


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


class UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        return unique(self.construct_pairs(node, deep))


def load_hysteria(path, raw):
    suffix = path.suffix.lower()
    if suffix == ".json":
        return json.loads(raw, object_pairs_hook=unique)
    if suffix in (".yaml", ".yml"):
        return yaml.load(raw, Loader=UniqueLoader)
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


def describe(xray, hy, users):
    levels = xray.get("policy", {}).get("levels", {})
    return [
        f"stats: {'stats' in xray}\n",
        f"StatsService on private socket: {xray.get('api', {}).get('listen') == SOCKET}\n",
        f"levels with up/down: {sum(bool(v.get('statsUserUplink') and v.get('statsUserDownlink')) for v in levels.values())}\n",
        f"technical labels: {sum(bool(user.get('email')) for user in users)} / {len(users)}\n",
        f"trafficStats on loopback with secret: {hy.get('trafficStats', {}).get('listen') == ADDRESS and bool(hy.get('trafficStats', {}).get('secret'))}\n",
    ]


def inventory():
    hy_unit = next(
        (
            name
            for name in ("hysteria-server.service", "hysteria.service")
            if field(name, "ActiveState") == "active"
        ),
        None,
    )
    require(hy_unit, "no active Hysteria unit")
    xpath, xbin, xversion, xunit = inspect("xray.service", "xray")
    hpath, _, hversion, hunit = inspect(hy_unit, "hysteria")
    xray = json.loads(xpath.read_bytes(), object_pairs_hook=unique)
    hy = load_hysteria(hpath, hpath.read_bytes())
    entries = [
        entry
        for entry in xray["inbounds"]
        if entry["protocol"] == "vless" and entry["port"] == 443
    ]
    require(
        len(entries) == 1 and hy["auth"]["type"] == "userpass",
        "unsupported service layout",
    )
    clients = entries[0]["settings"]["clients"]
    before = describe(xray, hy, clients)
    challenge = secrets.token_hex(24)
    report = {
        "arch": platform.machine(),
        "xray": xversion,
        "hysteria": hversion,
        "xunit": xunit,
        "hunit": hunit,
        "tcp": has_port("t"),
        "udp": has_port("u"),
        "challenge": challenge,
        "matches": [],
        "stats": "".join(before),
    }

    def match(kind, identity, identifier):
        token = hmac.new(
            challenge.encode(), (kind + ":" + identity).encode(), "sha256"
        ).hexdigest()
        report["matches"].append({"token": token, "id": identifier})

    xmap, hmap = {}, {}
    for client in clients:
        identity = str(uuid.UUID(client["id"]))
        identifier = hashlib.sha256(("vless:" + identity).encode()).hexdigest()[:32]
        email = client.get("email") or "pw-" + identifier
        require(
            email not in xmap and identifier not in xmap.values(),
            "duplicate Xray credential",
        )
        match("vless", identity, identifier)
        xmap[email] = identifier
        client["email"] = email
        level = str(client.get("level", 0))
        policy = (
            xray.setdefault("policy", {}).setdefault("levels", {}).setdefault(level, {})
        )
        policy.update(statsUserUplink=True, statsUserDownlink=True)
    for login, password in hy["auth"]["userpass"].items():
        name = login.lower()
        require(
            name not in hmap and isinstance(password, str), "ambiguous Hysteria user"
        )
        identifier = hashlib.sha256(("hy2:" + name).encode()).hexdigest()[:32]
        match("hysteria2", name + ":" + password, identifier)
        hmap[name] = identifier
    api = {"tag": "portwatch", "listen": SOCKET, "services": ["StatsService"]}
    supported = xray.get("api", api) == api and (
        "trafficStats" not in hy
        or (hy["trafficStats"].get("listen") == ADDRESS and CONFIG.exists())
    )
    xray.setdefault("stats", {})
    xray["api"] = api
    stats = hy.setdefault(
        "trafficStats", {"listen": ADDRESS, "secret": secrets.token_urlsafe(36)}
    )
    cfg = {
        "Xray": xmap,
        "Hysteria": hmap,
        "Unit": hy_unit,
        "Secret": stats.get("secret"),
    }
    report["revision"] = hashlib.sha256(
        xpath.read_bytes() + b"\0" + hpath.read_bytes()
    ).hexdigest()
    report["diff"] = "".join(
        difflib.unified_diff(
            before, describe(xray, hy, clients), "current", "candidate"
        )
    )
    if CONFIG.exists() and hy.get("trafficStats", {}).get("secret") != json.loads(
        CONFIG.read_bytes()
    ).get("Secret"):
        supported = False
    require(
        sys.argv[1] == "--inventory" or (supported and cfg["Secret"]),
        "existing API settings conflict",
    )
    return report, xpath, hpath, xbin, hy_unit, xray, hy, cfg


def atomic(path, data, mode, owner, group):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as output:
        try:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
            shutil.chown(output.name, owner, group)
            os.chmod(output.name, mode)
            os.replace(output.name, path)
        finally:
            Path(output.name).unlink(missing_ok=True)


def backup(files, hy_unit):
    ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(dir=ROOT))
    saved = {}
    for index, path in enumerate(files):
        require(not path.is_symlink(), "unsafe managed path")
        saved[str(path)] = None
        if path.exists():
            info = path.stat()
            (folder / str(index)).write_bytes(path.read_bytes())
            saved[str(path)] = [
                str(index),
                info.st_mode & 0o777,
                info.st_uid,
                info.st_gid,
            ]
    state = {
        "files": saved,
        "unit": hy_unit,
        "managed_filter": True,
        "active": field("portwatch.service", "ActiveState") == "active",
        "enabled": field("portwatch.service", "UnitFileState") == "enabled",
    }
    (folder / "state.json").write_bytes(encode(state))
    (ROOT / "latest").write_text(folder.name)
    steps.append("backup " + folder.name)
    return folder


def restore(folder):
    state = json.loads((folder / "state.json").read_bytes())
    run("systemctl", "disable", "--now", "portwatch.service", check=False)
    for name, metadata in state["files"].items():
        path = Path(name)
        if metadata is None:
            path.unlink(missing_ok=True)
        else:
            atomic(path, (folder / metadata[0]).read_bytes(), *metadata[1:])
    if not RULES.exists() and state.get("managed_filter"):
        run("nft", "delete", "table", "inet", TABLE, check=False)
    run("systemctl", "daemon-reload")
    run("systemctl", "restart", "xray.service", state["unit"])
    if state["enabled"]:
        run("systemctl", "enable", "portwatch.service")
    if state["active"]:
        run("systemctl", "start", "portwatch.service")
    time.sleep(2)
    require(
        all(
            field(unit, "ActiveState") == "active"
            for unit in ["xray.service", state["unit"]]
        )
        and has_port("t")
        and has_port("u"),
        "rollback verification failed",
    )
    steps.append("rollback complete")


def accounts():
    for name in ["portwatch", "portwatch-read"]:
        try:
            pwd.getpwnam(name)
            require(
                (ROOT / (name + ".managed")).is_file(), "existing unmanaged account"
            )
        except KeyError:
            run(
                "useradd",
                "--system",
                "--user-group",
                "--no-create-home",
                "--home-dir",
                "/var/lib/" + name,
                "--shell",
                "/bin/sh" if name.endswith("read") else "/usr/sbin/nologin",
                name,
            )
            (ROOT / (name + ".managed")).touch()
    run(
        "install",
        "-d",
        "-o",
        "portwatch",
        "-g",
        "portwatch-read",
        "-m",
        "2750",
        "/var/lib/portwatch",
    )
    run(
        "install",
        "-d",
        "-m",
        "755",
        "/var/lib/portwatch-read",
        "/var/lib/portwatch-read/.ssh",
        "/etc/portwatch",
    )


def main():
    require(os.geteuid() == 0, "root required")
    mode = sys.argv[1]
    require(
        mode in ("--inventory", "--dry-run", "--install", "--rollback"), "unknown mode"
    )
    lock = os.open("/run/portwatch.lock", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if mode == "--rollback":
        restore(ROOT / (ROOT / "latest").read_text())
        return {"steps": steps}
    report, xpath, hpath, xbin, hy_unit, xray, hy, cfg = inventory()
    if mode == "--inventory":
        return report
    if "embedded_key" in globals():
        public = base64.b64decode(globals()["embedded_key"]).decode()
        binary = base64.b64decode(globals()["embedded_binary"])
        require(
            globals()["embedded_revision"] == report["revision"],
            "configuration changed; repeat inventory",
        )
    else:
        binary = Path(sys.argv[2]).read_bytes()
        public = Path(sys.argv[3]).read_text()
    key = " ".join(public.split()[:2])
    require(
        re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+", key)
        and len(base64.b64decode(key.split()[1])) == 51,
        "expected Ed25519 public key",
    )
    require(
        binary[:4] == b"\x7fELF"
        and int.from_bytes(binary[18:20], "little")
        == {"aarch64": 183, "x86_64": 62}[report["arch"]],
        "wrong agent architecture",
    )
    xuser = field("xray.service", "User") or "root"
    require(re.fullmatch("[a-zA-Z0-9_-]+", xuser), "unsupported unit user")
    dropin = f"""[Service]
ExecStartPre=+/usr/bin/install -d -o {xuser} -g portwatch -m 2710 /run/portwatch-xray
ExecStartPre=+/usr/bin/rm -f {SOCKET}
ExecStartPost=+/bin/sh -c 'for i in $(seq 1 50); do if test -S {SOCKET}; then chgrp portwatch {SOCKET} && chmod 660 {SOCKET}; exit $?; fi; sleep .1; done; exit 1'
"""
    service = (
        """[Unit]
After=xray.service """
        + hy_unit
        + """
[Service]
User=portwatch
Group=portwatch
ExecStart=/usr/local/bin/portwatch-agent collect
Restart=on-failure
UMask=0027
ProtectSystem=strict
ReadWritePaths=/var/lib/portwatch
ProtectHome=true
PrivateTmp=true
NoNewPrivileges=true
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
IPAddressDeny=any
IPAddressAllow=localhost
[Install]
WantedBy=multi-user.target
"""
    )
    require(shutil.which("nft") == "/usr/sbin/nft", "nftables required")
    if not RULES.exists():
        require(
            "table inet " + TABLE not in run("nft", "list", "tables"),
            "unmanaged filter table",
        )
        require(
            not run("ss", "-Hlnt", "sport = :19091") or CONFIG.exists(),
            "stats port in use",
        )
    rules = f"""add table inet {TABLE}
flush table inet {TABLE}
add chain inet {TABLE} output {{ type filter hook output priority -5; policy accept; }}
add rule inet {TABLE} output ip daddr 127.0.0.1 tcp dport 19091 meta skuid != "portwatch" reject
"""
    filter_unit = UNIT / (hy_unit + ".d") / "portwatch.conf"
    files = {
        RULES: (rules.encode(), 0o600, 0, 0),
        filter_unit: (
            f"[Service]\nExecStartPre=+/usr/sbin/nft -f {RULES}\n".encode(),
            0o644,
            0,
            0,
        ),
    }
    for path, data in [
        (xpath, encode(xray)),
        (hpath, encode_hysteria(hpath, hy)),
    ]:
        user = field("xray.service" if path == xpath else hy_unit, "User") or "root"
        group = (
            field("xray.service" if path == xpath else hy_unit, "Group")
            or pwd.getpwnam(user).pw_gid
        )
        files[path] = (data, 0o640 if user != "root" else 0o600, 0, group)
    files[BINARY] = (binary, 0o755, 0, 0)
    files[CONFIG] = (encode(cfg), 0o640, 0, "portwatch")
    files[CONFIG.parent / "unit"] = (hy_unit.encode(), 0o644, 0, 0)
    files[UNIT / "xray.service.d/portwatch.conf"] = (dropin.encode(), 0o644, 0, 0)
    files[UNIT / "portwatch.service"] = (service.encode(), 0o644, 0, 0)
    files[READER] = (
        f'restrict,command="{BINARY} forced" {key}\n'.encode(),
        0o644,
        0,
        0,
    )
    for path in files:
        if path not in (xpath, hpath) and path.exists():
            require((ROOT / "portwatch.managed").is_file(), "unmanaged installation")
        require(
            not path.is_symlink() and path.parent.resolve() == path.parent,
            "unsafe managed path",
        )
    changes = [
        path
        for path, spec in files.items()
        if not path.exists()
        or path.read_bytes() != spec[0]
        or path.stat().st_mode & 0o777 != spec[1]
    ]
    if RULES in changes:
        report["diff"] += "+ restrict 127.0.0.1:19091/tcp to collector UID (nftables)\n"
    report["diff"] += "".join("+ update " + str(path) + "\n" for path in changes)
    if mode == "--dry-run" or not changes:
        return report
    folder = backup(files, hy_unit)
    try:
        accounts()
        for path in changes:
            atomic(path, *files[path])
        steps.append("files installed")
        run("runuser", "-u", xuser, "--", xbin, "run", "-test", "-config", str(xpath))
        steps.append("xray config valid")
        run("systemctl", "daemon-reload")
        if xpath in changes or UNIT / "xray.service.d/portwatch.conf" in changes:
            run("systemctl", "restart", "xray.service")
        if hpath in changes or RULES in changes or filter_unit in changes:
            run("systemctl", "restart", hy_unit)
        time.sleep(2)
        require(
            field(hy_unit, "ActiveState") == "active"
            and has_port("u")
            and has_port("t"),
            "VPN startup failed",
        )
        steps.append("services started")
        run("systemctl", "enable", "portwatch.service")
        probe_start = int(time.time())
        run("systemctl", "restart", "portwatch.service")
        for _ in range(12):
            time.sleep(1)
            raw = run(
                "runuser",
                "-u",
                "portwatch-read",
                "--",
                str(BINARY),
                "status",
                check=False,
            )
            if raw and json.loads(raw).get("collected", 0) >= probe_start:
                break
        else:
            raise RuntimeError("stats probe failed")
        steps.append("collector ready")
        (folder / "steps.json").write_bytes(encode(steps))
    except Exception:
        restore(folder)
        (folder / "steps.json").write_bytes(encode(steps))
        raise
    report["steps"] = steps
    return report


if __name__ == "__main__":
    try:
        print(json.dumps(main()))
    except Exception as error:  # noqa: BLE001 - prevent parser tracebacks leaking secrets
        print(
            json.dumps(
                {
                    "error": str(error)
                    if type(error) is RuntimeError
                    else type(error).__name__,
                    "steps": steps,
                }
            )
        )
        sys.exit(1)

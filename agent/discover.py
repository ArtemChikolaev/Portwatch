"""One-shot, read-only Portwatch import. Run over a verified admin SSH channel."""
import json
import os
import stat
import subprocess
import sys
import uuid
from pathlib import Path

import yaml


def check(ok):
    if not ok:
        raise ValueError("unsupported server layout")


def unique(pairs):
    result = {}
    for key, value in pairs:
        check(key not in result)
        result[key] = value
    return result


class Loader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        return unique(self.construct_pairs(node, deep))


def service_source(units, executable):
    for unit in units:
        pid = subprocess.run(
            ["/usr/bin/systemctl", "show", unit, "-p", "MainPID", "--value"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=8
        ).stdout.strip()
        if not pid.isdigit() or int(pid) <= 1:
            continue
        process = Path("/proc") / str(int(pid))
        binary = (process / "exe").resolve(strict=True)
        check(binary.name == executable and binary.stat().st_uid == 0)
        args = (process / "cmdline").read_bytes().decode().strip("\0").split("\0")
        paths = [args[i + 1] for i, flag in enumerate(args[:-1])
                 if flag in ("-c", "-config", "--config")]
        check(len(paths) == 1 and paths[0].startswith("/"))
        fd = os.open(paths[0], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(fd)
            check(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_size <= 4194304)
            return unit, binary, Path(paths[0]), stream.read(4194304)
    raise ValueError("service unavailable")


def service_config(units, executable):
    return service_source(units, executable)[3]


def profiles(xray, hy):
    # Only export client connection fields. Never include API secrets, certificate
    # files, private TLS keys, server routing rules or the raw configuration.
    entries = [item for item in xray["inbounds"]
               if item.get("protocol") == "vless" and item.get("port") == 443]
    check(len(entries) == 1)
    stream = entries[0]["streamSettings"]
    check(stream["network"] in ("xhttp", "splithttp") and stream["security"] == "tls")
    opts = stream.get("xhttpSettings") or stream.get("splithttpSettings") or {}
    check(not opts.get("downloadSettings") and not opts.get("extra"))
    mode = opts.get("mode", "auto")
    check(mode in ("auto", "packet-up", "stream-up", "stream-one"))
    tls = stream.get("tlsSettings", {})
    check(not tls.get("alpn") or "h2" in tls["alpn"])
    check(entries[0]["settings"].get("decryption", "none") == "none")
    check(hy["auth"]["type"] == "userpass" and
          str(hy.get("listen", ":443")).rsplit(":", 1)[-1] == "443")
    obfs = hy.get("obfs") or {}
    check(obfs.get("type") in (None, "salamander"))
    result = {"schema": 1, "path": opts.get("path") or "/", "host": opts.get("host") or "",
              "sni": tls.get("serverName") or "", "mode": mode, "vless": [], "hy2": []}
    if obfs.get("type") == "salamander":
        value = obfs["salamander"]["password"]
        check(isinstance(value, str) and value)
        result["salamander"] = value
    seen_uuids = set()
    seen_labels = set()
    for client in entries[0]["settings"]["clients"]:
        check(not client.get("flow"))
        label = client.get("email") or ""
        uid = str(uuid.UUID(client["id"]))
        check(uid not in seen_uuids)
        seen_uuids.add(uid)
        if label:
            check(label not in seen_labels)
            seen_labels.add(label)
        result["vless"].append({"uuid": uid, "label": label})
    seen_logins = set()
    for login, password in hy["auth"]["userpass"].items():
        check(isinstance(login, str) and login and ":" not in login)
        check(isinstance(password, str) and password)
        lower = login.lower()
        check(lower not in seen_logins)
        seen_logins.add(lower)
        result["hy2"].append({"login": login, "password": password})
    return result


def discover():
    xray = service_config(["xray.service"], "xray")
    hy = service_config(["hysteria-server.service", "hysteria.service"], "hysteria")
    return profiles(json.loads(xray, object_pairs_hook=unique), yaml.load(hy, Loader=Loader))


if __name__ == "__main__" and "profile_request" not in globals():
    try:
        sys.stdout.write(json.dumps(discover(), allow_nan=False))
    except Exception:
        sys.stdout.write('{"schema":1,"error":"unsupported"}')

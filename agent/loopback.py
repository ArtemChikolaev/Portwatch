"""Optional macOS integration test. From repo root run with asyncssh and PyYAML."""
import asyncio
import base64
import json
import os
import re
import sys
import tempfile
import time
import uuid
from pathlib import Path

import asyncssh

import discover
import manage


class Fixture:
    def __init__(self):
        clients = [{"email": f"phone{i}", "id": str(uuid.uuid4())} for i in range(5)]
        self.xray = {"inbounds": [{
            "port": 443, "protocol": "vless", "settings": {"clients": clients},
            "streamSettings": {"security": "tls", "network": "xhttp",
                               "xhttpSettings": {"path": "/fixture"}}}]}
        self.hy = {"auth": {"type": "userpass", "userpass": {
            f"phone{i}": "fixture" for i in reversed(range(5))}},
            "obfs": {"type": "salamander", "salamander": {"password": "fixture"}}}

    async def handle(self, process):
        # Check the SSH command and wire format. Never execute submitted code.
        data = await process.stdin.read()
        if process.command == "watch --since 0":
            at = int(time.time())
            for index in (1, 2):
                packet = {"schema": 1, "history": "lab", "next": index, "more": False,
                          "sampled": at - (2 - index) * 5, "items": [
                              {"id": "test", "start": at // 60 * 60, "span": 60,
                               "up": index, "down": 3 * index, "gap": False, "active": at}]}
                line = json.dumps(packet) + "\n"
                process.stdout.write(line[:20])
                await asyncio.sleep(0.05)
                process.stdout.write(line[20:])
            # Keep the channel open so a buffered or uncancellable reader fails the test.
            await process.wait_closed()
            return
        if process.command == "/bin/cat":
            return process.exit(0)
        read = Path("agent/discover.py").read_text()
        if process.command == "sudo -n /usr/bin/python3 -I -B -" and data == read:
            reply = discover.profiles(self.xray, self.hy)
        elif process.command == ("sudo -n /usr/bin/systemd-run --quiet --pipe --wait "
                                 "--collect /usr/bin/python3 -I -B -"):
            header, script = data.split("\n", 1)
            match = re.fullmatch("profile_request='([a-zA-Z0-9+/=]+)'", header)
            if not match or script != read + "\n" + Path("agent/manage.py").read_text() + "\n":
                return process.exit(2)
            request = json.loads(base64.b64decode(match[1], validate=True))
            self.xray, self.hy = manage.prepare(request, self.xray, self.hy)
            reply = {"result": "applied"}
        else:
            return process.exit(2)
        process.stdout.write(json.dumps(reply))
        process.exit(0)


async def run():
    with tempfile.TemporaryDirectory() as root:
        base = Path(root)
        host = asyncssh.generate_private_key("ssh-ed25519")
        user = asyncssh.generate_private_key("ssh-ed25519")
        user.write_private_key(base / "test-key")
        (base / "test-key").chmod(0o600)
        (base / "pin").write_text(" ".join(host.export_public_key().decode().split()[:2]))

        helpers = base / "Helpers"
        helpers.mkdir()
        (base / "Resources").symlink_to(Path("agent").resolve(), target_is_directory=True)
        helper = helpers / "PasswordPrompt"
        compiler = await asyncio.create_subprocess_exec(
            "xcrun", "swiftc", "-swift-version", "6", "scripts/PasswordPrompt.swift",
            "-o", str(helper))
        if await compiler.wait():
            return 1

        class Lab(asyncssh.SSHServer):
            def password_auth_supported(self):
                return True

            def validate_password(self, username, password):
                return username == "fixture" and password == "fixture-only"

            def public_key_auth_supported(self):
                return True

            def validate_public_key(self, username, key):
                return username == "fixture" and key == user.convert_to_public()

        async with await asyncssh.create_server(
            Lab, "127.0.0.1", 0, server_host_keys=[host], process_factory=Fixture().handle
        ) as lab:
            (base / "port").write_text(str(lab.get_port()))
            proc = await asyncio.create_subprocess_exec(
                "swift", "test", "--filter", "discoverViaLoopbackSSH",
                env=dict(os.environ, PW_DISCOVERY_LAB=root))
            return await proc.wait()


if __name__ == "__main__":
    sys.exit(asyncio.run(run()))

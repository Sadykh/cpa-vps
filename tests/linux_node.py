"""Offline diagnostic for A2. Uses Xray from the pinned node image, without a panel."""
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import reverse_proxy
import settings


def docker(*args, **kwargs):
    return subprocess.check_output(["docker", *args], text=True, **kwargs).strip()


def smoke(d):
    pins = json.loads((ROOT / "releases.json").read_text())["images"]
    source = docker("create", "--network", "none", pins["remnanode"])
    try:
        docker("cp", source + ":/usr/local/bin/xray", d/"xray")
    finally:
        docker("rm", source)
    cfg = settings.parse_env("""DEPLOY_MODE=host
PANEL=management
TIMEZONE=UTC
PANEL_ALLOW=
PANEL_DOMAIN=
API_DOMAIN=api.example.org
CPA_PROXY=
PANEL_PROXY=
REMNA_NODE_ENABLED=true
REMNA_NODE_DOMAIN=node.example.org
REMNA_PANEL_IP=192.0.2.1
""", [])
    (d / "nginx.conf").write_text(reverse_proxy.nginx(cfg))
    for name in settings.domains(cfg):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=" + name, "-keyout", d/(name + ".key"), "-out", d/(name + ".crt")],
                       check=True, stderr=subprocess.PIPE)
    container = docker("run", "-d", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
                       "--user", f"{os.geteuid()}:{os.getegid()}", "--tmpfs", "/tmp:mode=1777",
                       "--tmpfs", f"/run/proxy:uid={os.geteuid()},mode=0700",
                       "--tmpfs", f"/run/xray:uid={os.geteuid()},mode=0700",
                       "--tmpfs", f"/run/stub:uid={os.geteuid()},mode=0700",
                       "-v", f"{d}:/etc/cvps:ro", "--entrypoint", "nginx", pins["nginx"],
                       "-c", "/etc/cvps/nginx.conf", "-g", "daemon off;")
    try:
        def run(*args):
            return docker("exec", container, *args)

        binary = "/etc/cvps/xray"
        print(run(binary, "version").splitlines()[0])
        keys = dict(line.split(": ", 1) for line in run(binary, "x25519").splitlines())
        ident, short = str(uuid.uuid4()), secrets.token_hex(8)
        server = json.loads((ROOT / "examples/remnawave/profile.json").read_text())
        inbound = server["inbounds"][0]
        # This one-container diagnostic uses the Nginx side of the bind mount.
        assert inbound["listen"] == "/run/proxy/xray.sock,0660"
        inbound["listen"] = "/run/xray/xray.sock,0660"
        inbound["settings"]["clients"] = [{"id": ident, "flow": "xtls-rprx-vision"}]
        inbound["streamSettings"]["realitySettings"].update(privateKey=keys["PrivateKey"], shortIds=[short])
        server["routing"]["rules"][0]["ip"] = ["127.0.0.1/32"]
        # Only the disposable namespace uses loopback instead of the VPS public address.
        server["outbounds"][1]["settings"]["finalRules"][0]["ip"] = ["127.0.0.1/32"]
        client = settings.xray([{"name": "local", "port": 10801, "outbound": {
            "protocol": "vless", "settings": {"address": "127.0.0.1", "port": 443, "id": ident,
                                               "encryption": "none", "flow": "xtls-rprx-vision"},
            "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {
                "serverName": "node.example.org", "fingerprint": "chrome",
                "password": keys["Password (PublicKey)"], "shortId": short}}}}])
        for name, config in (("server", server), ("client", client)):
            file = "/tmp/" + name + ".json"
            docker("exec", "-i", container, "sh", "-ec", f"umask 077; cat > {file}", input=json.dumps(config))
            run(binary, "run", "-test", "-config", file)
            docker("exec", "-d", container, "sh", "-ec",
                   f"echo $$ >/tmp/{name}.pid; exec {binary} run -config {file} >/tmp/{name}.log 2>&1")
        time.sleep(1)
        assert run("stat", "-c", "%a", "/run/xray/xray.sock") == "660"

        def fetch(name, path, *args):
            return run("curl", "-qksS", "--max-time", "8", "--resolve", name + ":443:127.0.0.1",
                       "-o", "/dev/null", "-w", "%{http_code}", *args, "https://" + name + path)

        assert fetch("node.example.org", "/") == "200"
        print("HTTPS through Xray to stub.sock OK")
        assert fetch("api.example.org", "/", "--socks5", "127.0.0.1:10801") == "404"
        print("VLESS through 443 and back to the API route OK")
        run("sh", "-ec", 'kill "$(cat /tmp/server.pid)"')
        time.sleep(0.5)
        assert fetch("api.example.org", "/") == "404"
        try:
            fetch("api.example.org", "/", "--socks5", "127.0.0.1:10801", "--max-time", "2", "--silent", "--no-show-error")
        except subprocess.CalledProcessError:
            pass
        else:
            raise AssertionError("The test client bypassed the failed tunnel")
        print("Direct API route remains available after stopping Xray")
    finally:
        docker("stop", "-t", "2", container)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        smoke(Path(work))

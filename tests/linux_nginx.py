"""TLS/PROXY protocol test with an isolated Docker network and local HTTP backends."""
import http.client
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


class Backend(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.server.server_port == 9100:
            assert not self.headers.get("Authorization")
        else:
            assert self.headers["X-Real-IP"] == "127.0.0.1"
            assert self.headers["X-Forwarded-For"] == "127.0.0.1"
            assert not self.headers.get("Forwarded")
        self.send_response(200)
        self.end_headers()
        self.wfile.write(str(self.server.server_port).encode())

    do_POST = do_GET

    def log_message(self, *args):
        pass


def probe(shared, allowed):
    for p in (8317, 18317, 9100):
        server = ThreadingHTTPServer(("127.0.0.1", p), Backend)
        threading.Thread(target=server.serve_forever, daemon=True).start()
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    def check(name, path, status, server=None, method="GET", host=None):
        with socket.create_connection(("127.0.0.1", 443), timeout=4) as client:
            with context.wrap_socket(client, server_hostname=name) as sock:
                req = (f"{method} {path} HTTP/1.1\r\nHost: {host or name}\r\nAuthorization: Bearer test\r\n"
                       "X-Forwarded-For: 192.0.2.1\r\nForwarded: for=192.0.2.1\r\nConnection: close\r\n\r\n")
                sock.sendall(req.encode())
                response = http.client.HTTPResponse(sock)
                response.begin()
                assert response.status == status, (name, path, status, response.status)
                if server:
                    assert response.read() == str(server).encode()

    panel = "api.test" if shared else "ui.test"
    check("api.test", "/v1/models?limit=1", 200, 8317)
    for path in ("messages", "messages/count_tokens", "chat/completions", "responses"):
        check("api.test", "/v1/" + path, 200, 8317, "POST")
    for path in ("/v8/management/config", "/v1//models", "/v1/%6dodels", "/management.html", "/v1/messages"):
        check("api.test", path, (200 if allowed else 403) if shared else 404,
              18317 if shared and allowed else None)
    check(panel, "/", 200 if allowed else 403, 18317 if allowed else None)
    check("m.test", "/metrics", 200 if allowed else 403, 9100 if allowed else None)
    check("m.test", "/metrics?x", 404)
    check("m.test", "/metrics", 404, method="HEAD")
    check("m.test", "/other", 404)
    check("api.test", "/v1/models", 421, host="m.test")
    if not shared:
        check("api.test", "/", 421, host="ui.test")
    for bad in (None, "other.test"):
        try:
            check(bad, "/", 200)
        except (ssl.SSLError, ConnectionResetError):
            pass
        else:
            raise AssertionError("Unexpected SNI accepted")


def smoke():
    import settings
    import reverse_proxy
    image = json.loads((ROOT / "releases.json").read_text())["images"]["nginx"]
    image = os.environ.get("TEST_IMAGE", image)
    with tempfile.TemporaryDirectory() as work:
        d = Path(work)
        d.chmod(0o755)
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=api.test", "-keyout", d/"key", "-out", d/"cert"],
                       check=True, stderr=subprocess.PIPE)
        uid = os.geteuid() or 10001
        for name in ("api.test", "ui.test", "m.test"):
            for src, dst in (("cert", "crt"), ("key", "key")):
                target = d/(name + "." + dst)
                target.write_bytes((d/src).read_bytes())
                target.chmod(0o600)
                if os.geteuid() == 0:
                    os.chown(target, uid, uid)
        for shared, allowed in ((False, False), (False, True), (True, False), (True, True)):
            acl = "127.0.0.1" if allowed else "192.0.2.1"
            cfg = settings.parse_env(f"""PANEL=omc
DEPLOY_MODE=host
TIMEZONE=UTC
PANEL_DOMAIN={'api' if shared else 'ui'}.test
API_DOMAIN=api.test
PANEL_ALLOW={acl}
CPA_SHARED_DOMAIN={str(shared).lower()}
METRICS_ENABLED=true
METRICS_DOMAIN=m.test
METRICS_ALLOW={acl}
CPA_PROXY=
PANEL_PROXY=""", [])
            args = ["docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
                    "--sysctl", "net.ipv4.ip_unprivileged_port_start=1024", "--security-opt", "no-new-privileges",
                    "--cap-add", "NET_BIND_SERVICE", "--cap-add", "SETUID", "--cap-add", "SETGID", "--tmpfs", "/tmp:mode=1777",
                    "--tmpfs", f"/run/proxy:uid={uid},mode=0700", "-v", f"{work}:/etc/cvps:ro", "--entrypoint", "/usr/bin/setpriv"]
            start = [image, f"--reuid={uid}", f"--regid={uid}", "--clear-groups",
                     "--inh-caps=+net_bind_service", "--ambient-caps=+net_bind_service", "/usr/sbin/nginx", "-e", "stderr"]
            if os.environ.get("TEST_PLATFORM"):
                args += ["--platform", os.environ["TEST_PLATFORM"]]
            for bootstrap in (True, False):
                name = f"nginx-{shared}-{allowed}-{bootstrap}.conf"
                (d/name).write_text(reverse_proxy.nginx(cfg, bootstrap))
                subprocess.run([*args, *start, "-t", "-c", "/etc/cvps/" + name], check=True)
            container = subprocess.check_output([*args, "-d", *start, "-c", "/etc/cvps/" + name, "-g", "daemon off;"],
                                                text=True).strip()
            try:
                subprocess.run(["docker", "run", "--rm", "--network", "container:" + container, "--cap-drop", "ALL",
                                "-v", f"{Path(__file__).resolve()}:/probe.py:ro", "python:3.14.7-slim",
                                "python", "/probe.py", str(shared), str(allowed)], check=True)
            finally:
                subprocess.run(["docker", "stop", "-t", "2", container], check=True, stdout=subprocess.DEVNULL)
            print("TLS OK", shared, allowed, flush=True)


if __name__ == "__main__":
    if len(sys.argv) > 1:
        probe(*(x == "True" for x in sys.argv[1:]))
    else:
        smoke()

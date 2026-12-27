"""With Xray and Caddy on PATH, exercise the real binaries on loopback only."""
import concurrent.futures
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import settings

XRAY = shutil.which("xray")
CADDY = shutil.which("caddy")


def exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("Unexpected EOF")
        data += chunk
    return data


def mock_socks(listener, token):
    # Prove which outbound is reached without connecting to any remote host.
    with listener.accept()[0] as conn:
        conn.settimeout(4)
        version, count = exact(conn, 2)
        assert version == 5 and 0 in exact(conn, count)
        conn.sendall(b"\x05\x00")
        assert exact(conn, 4) == b"\x05\x01\x00\x01"
        assert exact(conn, 6) == socket.inet_aton("192.0.2.1") + b"\x01\xbb"
        conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x01\xbb")
        assert exact(conn, 4) == b"ping"
        conn.sendall(token)


class BinaryTests(unittest.TestCase):
    @unittest.skipUnless(XRAY, "Xray is not installed")
    def test_isolated_routes(self):
        with ExitStack() as stack:
            directory = stack.enter_context(tempfile.TemporaryDirectory())
            sockets = [stack.enter_context(socket.socket()) for _ in range(4)]
            for sock in sockets:
                sock.bind(("127.0.0.1", 0))
                sock.settimeout(6)
            rows = []
            for name, listener, local in zip(("first", "second"), sockets[:2], sockets[2:]):
                listener.listen(1)
                rows.append({"name": name, "port": local.getsockname()[1],
                             "outbound": {"protocol": "socks", "settings": {
                                 "address": "127.0.0.1", "port": listener.getsockname()[1]}}})
            path = Path(directory) / "config.json"
            path.write_text(json.dumps(settings.xray(rows)))
            for local in sockets[2:]:
                local.close()
            process = stack.enter_context(subprocess.Popen(
                [XRAY, "run", "-config", path], stdout=subprocess.DEVNULL))
            stack.callback(process.terminate)
            pool = stack.enter_context(concurrent.futures.ThreadPoolExecutor(2))
            jobs = [pool.submit(mock_socks, sock, r["name"].encode())
                    for sock, r in zip(sockets, rows)]
            for r in reversed(rows):
                for _ in range(50):
                    try:
                        client = socket.create_connection(("127.0.0.1", r["port"]), timeout=4)
                        break
                    except ConnectionRefusedError:
                        time.sleep(0.06)
                else:
                    self.fail("Xray did not bind the test port")
                with client:
                    client.sendall(b"\x05\x01\x00")
                    self.assertEqual(exact(client, 2), b"\x05\x00")
                    client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("192.0.2.1") + b"\x01\xbb")
                    self.assertEqual(exact(client, 10)[:2], b"\x05\x00")
                    client.sendall(b"ping")
                    self.assertEqual(exact(client, len(r["name"])), r["name"].encode())
            for job in jobs:
                job.result()

    @unittest.skipUnless(CADDY, "Caddy is not installed")
    def test_caddy_config(self):
        cfg = {"API_DOMAIN": "api.test", "PANEL_DOMAIN": "panel.test",
               "PANEL_ALLOW": "192.0.2.1/32,2001:db8::1/128"}
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "Caddyfile"
            path.write_text(settings.caddy(cfg))
            subprocess.run([CADDY, "validate", "--config", path, "--adapter", "caddyfile"],
                           cwd=work, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            subprocess.run([CADDY, "validate", "--config", settings.ROOT / "management.Caddyfile",
                            "--adapter", "caddyfile"], cwd=work, check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)


@unittest.skipUnless(XRAY and sys.platform == "linux", "Requires Linux and Xray")
class FixedSourceTests(unittest.TestCase):
    def test_fixed_source_and_failure(self):
        # Linux routes the entire loopback /8 locally. No public traffic or host changes.
        with ExitStack() as stack:
            work = stack.enter_context(tempfile.TemporaryDirectory())
            target = stack.enter_context(socket.socket())
            target.bind(("127.0.0.1", 0))
            target.listen(2)
            target.settimeout(1.5)
            v6 = stack.enter_context(socket.socket(socket.AF_INET6))
            v6.bind(("::1", 0))
            v6.listen(1)
            v6.settimeout(1)
            rows = []
            for index, ip in enumerate(("127.0.0.2", "127.0.0.3", "192.0.2.222")):
                sock = stack.enter_context(socket.socket())
                sock.bind(("127.0.0.1", 0))
                rows.append(dict(name=f"ip{index}", port=sock.getsockname()[1], local_ip=ip))
                sock.close()
            path = Path(work) / "xray.json"
            path.write_text(json.dumps(settings.xray(rows)))
            proc = stack.enter_context(subprocess.Popen(
                [XRAY, "run", "-config", path], stdout=subprocess.DEVNULL))
            stack.callback(proc.terminate)

            def connect(row, listener):
                for _ in range(60):
                    try:
                        client = socket.create_connection(("127.0.0.1", row["port"]), timeout=2)
                        break
                    except ConnectionRefusedError:
                        time.sleep(0.05)
                else:
                    self.fail("Xray did not start")
                stack.enter_context(client)
                client.sendall(b"\x05\x01\x00")
                self.assertEqual(exact(client, 2), b"\x05\x00")
                address, port = listener.getsockname()[:2]
                kind = 1 if listener.family == socket.AF_INET else 4
                client.sendall(bytes([5, 1, 0, kind]) + socket.inet_pton(listener.family, address)
                               + port.to_bytes(2, "big") + b"test")
                return client

            for row in rows[:2]:
                connect(row, target)
                peer, address = target.accept()
                with peer:
                    self.assertEqual(address[0], row["local_ip"])
                    self.assertEqual(exact(peer, 4), b"test")
            for row, listener in [(rows[2], target), (rows[0], v6)]:
                connect(row, listener)
                with self.assertRaises(socket.timeout):
                    listener.accept()

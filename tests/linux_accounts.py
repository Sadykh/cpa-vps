"""Two disposable OpenAI-compatible credentials and a receiver in the offline test namespace."""
import http.client
import json
import os
import secrets
import sys
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, "/src")
import checks
import settings
from linux_panels import run


class Provider(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.seen.append((self.headers.get("Authorization"), self.client_address[0]))
        self.send_response(200)
        if data.get("stream"):
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            chunk = {"id": "chatcmpl-test", "object": "chat.completion.chunk", "created": 1,
                     "model": data["model"], "choices": [{"index": 0, "delta": {"content": "first"}}]}
            for content in ("first", "second", "third"):
                chunk["choices"][0]["delta"]["content"] = content
                self.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
            self.wfile.flush()
            if self.server.release.wait(6):
                chunk["choices"] = [{"index": 0, "delta": {}, "finish_reason": "stop"}]
                self.wfile.write(b"data: " + json.dumps(chunk).encode() + b"\n\n")
                self.wfile.write(b"data: [DONE]\n\n")
            return
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"id": "chatcmpl-test", "object": "chat.completion", "created": 1,
                                     "model": data["model"], "choices": [{"index": 0, "finish_reason": "stop",
                                     "message": {"role": "assistant", "content": "ok"}}]}).encode())


def provider(name, port, keys):
    rows = [{"api-key": token, "proxy-url": proxy} for token, proxy in keys]
    return {"name": name, "base-url": f"http://127.0.0.1:{port}/v1", "request-retry": 0,
            "keys": rows, "models": [{"name": name, "alias": name}]}


def chat(token, model):
    conn = http.client.HTTPConnection("127.0.0.1", 8317, timeout=12)
    try:
        body = {"model": model, "messages": [{"role": "user", "content": "test"}]}
        conn.request("POST", "/v1/chat/completions", json.dumps(body),
                     {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        response = conn.getresponse()
        response.read()
        return response.status
    finally:
        conn.close()


def stream(conn, token, release):
    try:
        body = {"model": "first", "stream": True, "messages": [{"role": "user", "content": "test"}]}
        conn.request("POST", "/v1/chat/completions", json.dumps(body),
                     {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        response = conn.getresponse()
        assert response.status == 200 and b"first" in response.readline()
        release.set()
        assert b"[DONE]" in response.read()
    finally:
        conn.close()


def smoke():
    os.chdir("/tmp")
    os.environ.update(CVPS_BIND="127.0.0.1", HOME="/tmp")
    admin, token, one, two = (secrets.token_hex(32) for _ in range(4))
    rows = [dict(name="first", port=10801, local_ip="127.0.0.2"),
            dict(name="second", port=10802, local_ip="127.0.0.3")]
    Path("xray.json").write_text(json.dumps(settings.xray(rows)))
    a, b = settings.urls(rows).values()
    with ThreadingHTTPServer(("127.0.0.1", 0), Provider) as server:
        server.seen = []
        server.release = threading.Event()
        port = server.server_port
        threading.Thread(target=server.serve_forever, daemon=True).start()
        providers = [provider("first", port, [(one, a)]), provider("second", port, [(two, b)]),
                     provider("global", port, [(one, "")]), provider("local", port, [(two, "direct")]),
                     provider("pool", port, [(one, a), (two, b)])]
        seed = settings.initial_cpa(uuid.uuid4(), admin, token, a, "127.0.0.1")
        Path("config.yaml").write_text(seed.replace(str(settings.DATA), "/tmp")
                                      + "api-keys:\n  openai-compatibility: " + json.dumps(providers) + "\n")
        with run("/opt/app", "--config", "/tmp/config.yaml"):
            checks.wait("CPA", lambda: checks.request(8317, "/healthz")[0] == 200)
            with run("/src/build/xray/app", "run", "-config", "/tmp/xray.json"):
                checks.wait("Xray", lambda: checks.socks_ready({r["name"]: r["port"] for r in rows}))
                for model, key, addr in [("first", one, "127.0.0.2"), ("second", two, "127.0.0.3"),
                                         ("global", one, "127.0.0.2"), ("local", two, "127.0.0.1")]:
                    server.seen.clear()
                    status = chat(token, model)
                    assert status == 200, (model, status)
                    assert server.seen == [("Bearer " + key, addr)], model
                print("Per-account, global and direct routes OK")
                stream(http.client.HTTPConnection("127.0.0.1", 8317, timeout=8), token, server.release)
                server.seen.clear()
                for _ in range(4):
                    assert chat(token, "pool") == 200
                assert set(server.seen) == {("Bearer " + one, "127.0.0.2"), ("Bearer " + two, "127.0.0.3")}
                print("CPA rotated credentials, each kept its own source address")
            server.seen.clear()
            assert chat(token, "first") >= 400 and not server.seen
            assert chat(token, "local") == 200 and server.seen == [("Bearer " + two, "127.0.0.1")]
            print("No direct fallback after Xray shutdown")
        server.shutdown()


if __name__ == "__main__":
    smoke()

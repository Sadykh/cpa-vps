"""Offline smoke test inside the host CPA image, in a disposable network namespace."""
import http.client
import os
import secrets
import subprocess
import sys
import uuid
from contextlib import contextmanager
from pathlib import Path

sys.path.insert(0, "/src")
import checks
import settings


@contextmanager
def run(*args, **env):
    with subprocess.Popen(args, env=os.environ | env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as p:
        try:
            yield
        finally:
            p.terminate()
            try:
                p.wait(4)
            except subprocess.TimeoutExpired:
                p.kill()


def smoke():
    os.chdir("/tmp")
    os.environ.update(CVPS_BIND="127.0.0.1", HOME="/tmp")
    admin, token = secrets.token_hex(32), secrets.token_hex(32)
    seed = settings.initial_cpa(uuid.uuid4(), admin, token, "", "127.0.0.1")
    Path("config.yaml").write_text(seed.replace(str(settings.DATA), "/tmp"))
    with run("/opt/app", "--config", "/tmp/config.yaml"):
        checks.wait("CPA", lambda: checks.request(8317, "/healthz")[0] == 200)
        assert checks.client_key(admin) == token
        with run("/src/build/caddy/app", "run", "--adapter", "caddyfile",
                 "--config", "/src/management.Caddyfile", UI_BIND="127.0.0.1"):
            checks.wait("Management Center", lambda: checks.panel_ready("management", admin), 10)
            assert checks.private_ports({8317, 18317})
            connection = http.client.HTTPConnection("127.0.0.1", 18317, timeout=4)
            try:
                connection.request("GET", checks.MANAGEMENT, headers={
                    "Authorization": "Bearer " + admin, "Forwarded": "for=192.0.2.3",
                    "X-Real-IP": "192.0.2.3", "X-Forwarded-For": "192.0.2.3"})
                assert connection.getresponse().status == 200
            finally:
                connection.close()
            # CPA applies access changes asynchronously. Wait for the new key to work.
            fresh = secrets.token_hex(32)
            _, _, etag = checks.request(18317, checks.MANAGEMENT, admin)
            status, _, _ = checks.request(18317, checks.MANAGEMENT, admin,
                                          {"access": {"api-keys": [fresh]}}, etag)
            assert status == 200
            checks.wait("key rotation", lambda: checks.request(8317, "/v1/models", fresh)[0] == 200)
            assert checks.client_key(admin) == fresh
            assert checks.request(8317, "/v1/models", token)[0] == 401
            for provider, port in (("claude", 54545), ("codex", 1455)):
                route = f"/v8/management/oauth/auth-url?provider={provider}&is_webui=true"
                status, _, _ = checks.request(18317, route, admin)
                assert status == 200, (provider, status)
                checks.wait(provider, lambda: checks.private_ports({port}), 5)
            print("Management Center, CPA, OAuth loopback OK")
        env = settings.omc_config({"DEPLOY_MODE": "host", "PANEL_DOMAIN": ""})
        Path("omc.env").write_text(env.replace(str(settings.DATA), "/tmp")
                                   + f"OMCPA_CPA_MANAGEMENT_KEY={admin}\nOMCPA_MASTER_KEY={secrets.token_hex(32)}\n")
        with run("/src/build/omc/app", OMCPA_ENV_FILE="/tmp/omc.env"):
            checks.wait("Oh My CPA", lambda: checks.panel_ready("omc", admin))
            assert checks.private_ports({8317, 18317})
            print("Oh My CPA loopback OK")


if __name__ == "__main__":
    smoke()

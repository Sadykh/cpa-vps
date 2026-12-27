"""Integration with real Compose services, in a disposable, offline network namespace.

Runs after the binaries in build/ have been prepared. This never publishes a port,
uses the host PID namespace or mounts the Docker host's root filesystem.
"""
import json
import os
import secrets
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import deploy
import host
import reverse_proxy
import settings


def smoke(root):
    project = "cvps-test-" + secrets.token_hex(5)
    etc = root / "state/etc"
    data = root / "state/data"
    for folder in (etc / "nginx", data / "omc", data / "cpa/auth", root / "state/acme-www"):
        folder.mkdir(parents=True)
    for folder in (etc / "nginx", data / "omc", data / "cpa", data / "cpa/auth"):
        host.directory(folder, service=True)
    admin, token = secrets.token_hex(32), secrets.token_hex(32)
    rows = [{"name": "local", "port": 10801, "outbound": {"protocol": "socks",
             "settings": {"address": "192.0.2.1", "port": 1080}}}]
    cfg = settings.parse_env("""DEPLOY_MODE=host
PANEL=omc
TIMEZONE=UTC
PANEL_ALLOW=127.0.0.1
PANEL_DOMAIN=ui.test
API_DOMAIN=api.test
CPA_PROXY=
PANEL_PROXY=
METRICS_ENABLED=true
METRICS_DOMAIN=m.test
METRICS_ALLOW=127.0.0.1""", rows)
    host.atomic(data / "cpa/config.yaml", settings.initial_cpa(uuid.uuid4(), admin, token, "", "127.0.0.1"),
                service=True)
    host.atomic(etc / "omc.env", settings.omc_config(cfg) + f"OMCPA_CPA_MANAGEMENT_KEY={admin}\n"
                + f"OMCPA_MASTER_KEY={secrets.token_hex(32)}\n", service=True)
    host.atomic(etc / "xray.json", json.dumps(settings.xray(rows)), service=True)
    host.atomic(etc / "nginx/nginx.conf", reverse_proxy.nginx(cfg), service=True)
    for name in settings.domains(cfg):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=" + name, "-keyout", root/"key", "-out", root/"cert"],
                       check=True, stderr=subprocess.PIPE)
        host.atomic(etc / "nginx" / (name + ".crt"), (root/"cert").read_bytes(), service=True)
        host.atomic(etc / "nginx" / (name + ".key"), (root/"key").read_bytes(), service=True)
    platform = os.environ.get("DOCKER_DEFAULT_PLATFORM", "linux/" + host.architecture())
    assert platform in ("linux/amd64", "linux/arm64")
    arch = platform.split("/")[1]
    env = deploy.environment(cfg, rows, {}, arch) | {"COMPOSE_PROJECT_NAME": project}
    env["CVPS_MANAGEMENT"] = host.image_tag("management", arch)
    for key in ("nginx", "node-exporter"):
        subprocess.run(["docker", "pull", env["CVPS_" + key.upper().replace("-", "_")]],
                       check=True, stdout=subprocess.DEVNULL)
    template = (ROOT / "compose.host.yaml").read_text().replace("  network_mode: host\n", "  network_mode: service:lab\n")
    template = template.replace("x-common: &common\n", f"x-common: &common\n  platform: {platform}\n")
    template = template.replace("    pid: host\n", "").replace("    volumes:\n      - /:/host:ro,rslave\n", "")
    template = template.replace("--path.rootfs=/host", "--path.rootfs=/")
    template = template.replace("services:\n", """services:
  lab:
    image: """ + json.loads((ROOT / "releases.json").read_text())["images"]["runtime"] + """
    network_mode: none
    command: ["sleep", "600"]
    cap_drop: [ALL]
    read_only: true
""")
    template = template.replace("      context: .", f"      context: {json.dumps(str(ROOT))}")
    assert "network_mode: host" not in template and "pid: host" not in template
    assert "ports:" not in template and "/:/host" not in template
    (root / "compose.yaml").write_text(template)
    clean = {k: v for k, v in os.environ.items() if not k.startswith(("COMPOSE_", "CVPS_"))}

    def compose(*args, capture=False, **kwargs):
        return subprocess.run(["docker", "compose", "-p", project, "-f", root / "compose.yaml", *args],
                              env=clean | env, cwd=root, stdout=subprocess.PIPE if capture else None,
                              text=True, check=True, **kwargs).stdout

    def request(domain, path, status):
        result = compose("exec", "-T", "nginx", "curl", "-qksS", "--max-time", "5", "--resolve",
                         domain + ":443:127.0.0.1", "-o", "/dev/null", "-w", "%{http_code}",
                         "https://" + domain + path, capture=True)
        assert result == str(status), (domain, status, result)

    try:
        compose("--profile", "*", "build", "--quiet", "cpa", "omc", "xray", "management", capture=True)
        for panel in ("omc", "management"):
            if panel == "management":
                compose("--profile", "*", "rm", "-sf", "omc")
                env["COMPOSE_PROFILES"] = "management,xray,nginx,node-exporter"
            compose("up", "--wait", "--wait-timeout", "65", "--no-build")
            before = compose("ps", "-q", capture=True).split()
            compose("up", "--wait", "--wait-timeout", "65", "--no-build")
            assert set(before) == set(compose("ps", "-q", capture=True).split())
            request("api.test", "/v1/models", 401)
            request("ui.test", "/" if panel == "omc" else "/management.html", 200)
            request("m.test", "/metrics", 200)
            compose("exec", "-T", "nginx", "nginx", "-v")
            for cmd in (["-t"], ["-s", "reload"]):
                compose("exec", "-T", "--user", host.USER, "nginx", "nginx", "-c", "/etc/cvps/nginx.conf", *cmd)
            compose("exec", "-T", "cpa", "python3", "/opt/checks.py", "verify",
                    input=json.dumps({"role": panel, "management": admin, "ports": {"local": 10801}, "target": None}))
            for target in ("socks5://127.0.0.1:10801", ""):
                compose("exec", "-T", "cpa", "python3", "/opt/checks.py", "apply",
                        input=json.dumps({"role": panel, "management": admin,
                                          "ports": {"local": 10801}, "target": target}))
            key = compose("exec", "-T", "cpa", "python3", "/opt/checks.py", "client-key",
                          input=json.dumps({"management": admin}), capture=True)
            assert json.loads(key) == token
            print("Repeated startup, panel, TLS, proxy PATCH and client key OK", panel, flush=True)
        compose("stop", "xray")
        request("api.test", "/v1/models", 401)
        compose("stop", "cpa")
        request("m.test", "/metrics", 200)
        print("Independent services OK")
        compose("rm", "-sf", "node-exporter")
        cfg["METRICS_ENABLED"] = "false"
        new = reverse_proxy.nginx(cfg)
        assert "m.test" not in new and "9100" not in new
        host.atomic(etc / "nginx/nginx.conf", new, service=True)
        compose("exec", "-T", "--user", host.USER, "nginx", "nginx", "-c", "/etc/cvps/nginx.conf", "-s", "reload")
        compose("exec", "-T", "nginx", "sh", "-ec",
                'sleep 1; test ! -S /run/proxy/metrics.sock; ! curl -qsf --max-time 2 http://127.0.0.1:9100/metrics')
        print("Metrics route retired OK")
    finally:
        compose("--profile", "*", "down")
        for role in ("cpa", "omc", "xray", "management"):
            image = project + "-" + role + ":" + env.get("CVPS_" + role.upper(), "local")
            subprocess.run(["docker", "image", "rm", image], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        smoke(Path(work))

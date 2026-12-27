"""Managed Node-only deployment, based on eGamesAPI's MIT-licensed topology.

See examples/remnawave/LICENSE.eGames and releases.json for provenance.
The external panel owns the Xray profile, users and REALITY keys.
"""
import base64
import hashlib
import ipaddress
import json
import os
import shutil
import stat
import subprocess
import tempfile
import time
from pathlib import Path

import host
import node_guard
import preflight
import tls
from settings import ROOT, private, require

HOME = Path("/opt/remnanode")
PROJECT = host.PROJECT + "-node"
UNIT = Path("/etc/systemd/system") / (PROJECT + ".service")
LABEL = "io.cpa-vps.owner"
MARKER = ".cvps-owner"
KEY = host.ETC / "remnanode.key"
TABLE = "cvps_" + host.PROJECT.split("-")[1]


def enabled(cfg):
    return cfg["REMNA_NODE_ENABLED"] == "true"


def secret():
    require(KEY.is_file() and stat.S_IMODE(KEY.lstat().st_mode) == 0o600,
            "Нужен state/etc/remnanode.key с правами 0600")
    value = private(KEY).strip()
    try:
        data = json.loads(base64.b64decode(value, validate=True))
        for field in ("caCertPem", "jwtPublicKey", "nodeCertPem", "nodeKeyPem"):
            if not isinstance(data[field], str) or not data[field].startswith("-----BEGIN "):
                raise ValueError()
    except (ValueError, KeyError, TypeError):
        raise ValueError("Проверьте SECRET_KEY из панели Remnawave") from None
    return value + "\n"


def compose_config(image, port):
    # Compose interpolates dollars before passing the command to the shell.
    # A file keeps SECRET_KEY out of Docker metadata, CLI arguments and .env.
    service = {
        "image": image, "network_mode": "host", "restart": "no", "pull_policy": "never",
        "labels": {LABEL: host.PROJECT},
        "environment": {"NODE_PORT": str(port)},
        "entrypoint": ["/bin/sh", "-ec"],
        "command": ['export SECRET_KEY="$$(cat /run/node.key)"\n'
                    'exec /init /command/with-contenv node dist/main.js'],
        "volumes": [
            {"type": "bind", "source": str(src), "target": dest, "read_only": ro,
             "bind": {"create_host_path": False}}
            for src, dest, ro in [(HOME / "node.key", "/run/node.key", True),
                                  (tls.RUN / "xray", "/run/proxy", False),
                                  (tls.RUN / "stub", "/run/stub", True)]],
        "logging": {"driver": "local", "options": {"max-size": "10m", "max-file": "3"}},
        "ulimits": {"nofile": {"soft": 1048576, "hard": 1048576}},
    }
    return json.dumps({"services": {"remnanode": service}}, indent=2) + "\n"


def unit():
    command = f"/usr/bin/docker compose --env-file /dev/null -p {PROJECT} -f compose.json"
    return f"""[Unit]
Description=Remnawave Node managed by {host.PROJECT}
After=docker.service nftables.service network-online.target
Requires=docker.service
PartOf=docker.service

[Service]
WorkingDirectory={HOME}
ExecStartPre=/usr/bin/python3 -I -B guard.py
ExecStart={command} up --no-build --pull never --abort-on-container-exit
ExecStop={command} down --timeout 20
Restart=always
RestartSec=10
TimeoutStopSec=45
StandardOutput=null
StandardError=null

[Install]
WantedBy=multi-user.target
"""


def manifest(files):
    return json.dumps({"owner": host.PROJECT, "files": {
        name: hashlib.sha256(value.encode()).hexdigest() for name, value in files.items()
    }}, sort_keys=True)


def owned():
    require(not HOME.is_symlink() and not UNIT.is_symlink(), "Ссылка вместо каталога или unit ноды")
    if not HOME.exists():
        require(not UNIT.exists(), "Найден посторонний unit ноды")
        return {}
    info = HOME.stat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700
            and (HOME / MARKER).is_file(), "Чужой каталог /opt/remnanode. Изменения отменены")
    names = {"compose.json", "node.key", "guard.py", "policy.json"}
    require({p.name for p in HOME.iterdir()} == names | {MARKER}, "Проверьте содержимое /opt/remnanode")
    files = {name: private(HOME / name) for name in names}
    require(private(HOME / MARKER) == manifest(files), "Владелец или файлы ноды изменены")
    require(UNIT.is_file() and UNIT.read_text() == unit(), "Unit ноды изменён вручную или отсутствует")
    return files


def containers():
    ids = host.run("docker", "ps", "-aq", "--filter", "label=com.docker.compose.project=" + PROJECT,
                   capture=True).split()
    if not ids:
        return {}
    require(len(ids) == 1, "Лишние контейнеры в проекте ноды")
    item = json.loads(host.run("docker", "inspect", ids[0], capture=True))[0]
    labels = item["Config"]["Labels"]
    require(labels.get(LABEL) == host.PROJECT and labels.get("com.docker.compose.service") == "remnanode",
            "Чужой контейнер в проекте ноды")
    return {"remnanode": item}


def policy(cfg):
    return dict(table=TABLE, port=int(cfg["REMNA_NODE_PORT"]), panel=cfg["REMNA_PANEL_IP"])


def image():
    return json.loads((ROOT / "releases.json").read_text())["images"]["remnanode"]


def candidate(cfg):
    return {"policy.json": json.dumps(policy(cfg)), "guard.py": (ROOT / "node_guard.py").read_text(),
            "node.key": secret(), "compose.json": compose_config(image(), int(cfg["REMNA_NODE_PORT"]))}


def check_unit(existing):
    for key in ("FragmentPath", "DropInPaths"):
        actual = host.run("systemctl", "show", UNIT.name, "-p", key, "--value", capture=True).strip()
        require(not actual or (existing and key == "FragmentPath" and actual == str(UNIT)),
                "Найден посторонний unit или дополнение systemd")


def installed():
    return (HOME / MARKER).exists() or UNIT.exists()


def active():
    return subprocess.run(["systemctl", "is-active", "--quiet", UNIT.name]).returncode == 0


def write(files):
    if not files:
        for name in ("policy.json", "guard.py", "node.key", "compose.json", MARKER):
            (HOME / name).unlink(missing_ok=True)
        UNIT.unlink(missing_ok=True)
        HOME.rmdir()
    else:
        host.directory(HOME)
        for name, data in files.items():
            host.atomic(HOME / name, data)
        host.atomic(HOME / MARKER, manifest(files))
        host.atomic(UNIT, unit(), mode=0o644)
    host.run("systemctl", "daemon-reload")


def stop():
    host.run("systemctl", "disable", "--now", UNIT.name, capture=True)
    if containers():
        host.run("docker", "compose", "--env-file", "/dev/null", "-p", PROJECT, "-f", HOME / "compose.json",
                 "down", capture=True)
    require(not containers(), "Нода не остановлена. Ограничения firewall сохранены")


def ready(cfg):
    state = containers().get("remnanode")
    if not state or not state["State"]["Running"] or not active():
        return False
    mode = state["HostConfig"]
    require(mode["NetworkMode"] == "host" and not mode["Privileged"] and not mode.get("PortBindings")
            and mode["RestartPolicy"]["Name"] == "no" and state["Config"]["Image"] == image(),
            "Проверьте образ, права и режим запуска ноды")
    mounts = {m["Destination"]: (m["Source"], m["RW"]) for m in state["Mounts"] if m["Type"] == "bind"}
    require(mounts == {"/run/node.key": (str(HOME / "node.key"), False),
                       "/run/proxy": (str(tls.RUN / "xray"), True),
                       "/run/stub": (str(tls.RUN / "stub"), False)}, "Проверьте монтирования ноды")
    owners = preflight.role_pids({"remnanode": state})
    matches = []
    for proto, addr, port, pids in preflight.listeners():
        if port == int(cfg["REMNA_NODE_PORT"]):
            matches.append((proto, addr, pids))
        elif proto == "tcp" and pids.intersection(owners):
            raise ValueError(f"Лишний порт ноды {addr}:{port}. Проверьте listen в профиле панели")
    return bool(matches) and all(proto == "tcp" and addr in ("*", "::", "0.0.0.0")
                                 and pids and pids <= owners.keys() for proto, addr, pids in matches)


class Change:
    """Stage an independent change. Leave the existing firewall until the node stops."""

    def __init__(self, cfg, restart=False):
        self.cfg = cfg
        self.restart = restart
        self.changed = False
        self.switched = False
        require(os.geteuid() == 0 and all(shutil.which(x) for x in ("systemctl", "nft", "ss"))
                and Path("/usr/bin/docker").is_file(), "Нода требует root, systemd, nftables, ss и /usr/bin/docker")
        self.before = owned()
        check_unit(bool(self.before))
        require(not containers() or self.before, "У проекта ноды отсутствует метка владельца")
        self.was_running = bool(self.before) and active()
        self.old = json.loads(self.before["policy.json"]) if self.before else None
        self.new = policy(cfg) if enabled(cfg) else None
        self.after = candidate(cfg) if self.new else self.before
        self.was_guarded = bool(self.old) and node_guard.present(self.old)
        if self.new or self.old:
            node_guard.transaction(self.new, self.old)
        if not self.new:
            return
        with tempfile.TemporaryDirectory(dir=host.ETC) as tmp:
            path = Path(tmp) / "compose.json"
            host.atomic(path, self.after["compose.json"])
            host.run("docker", "compose", "--env-file", "/dev/null", "-p", PROJECT,
                     "-f", path, "config", "--quiet")
        if subprocess.run(["docker", "image", "inspect", image()], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL).returncode:
            host.run("docker", "pull", image())

    def apply(self):
        if not self.new and not self.before:
            return
        if self.new and not self.restart and self.was_guarded and self.before == self.after and ready(self.cfg):
            return
        if not self.new and not self.was_running and not self.was_guarded and not containers():
            return
        require(owned() == self.before, "Файлы ноды изменились во время установки")
        self.changed = True
        if self.before:
            stop()
        if self.new:
            node_guard.check_port(self.new)
            write(self.after)
        node_guard.transaction(self.new, self.old, apply=True)
        self.switched = True
        if self.new:
            host.run("systemctl", "enable", "--now", UNIT.name)
            for _ in range(40):
                if ready(self.cfg):
                    require(node_guard.present(self.new), "Нет фильтра управления нодой")
                    return
                time.sleep(0.5)
            raise ValueError("Нода не открыла порт управления. Проверьте node-logs")

    def rollback(self):
        if not self.changed:
            return
        if UNIT.is_file() and UNIT.read_text() == unit():
            stop()
        if self.switched:
            # A disabled installation retains policy.json but has no live table.
            previous = self.old if self.was_guarded else None
            if previous or self.new:
                node_guard.transaction(previous, self.new, apply=True)
        if self.new and HOME.exists():
            write(self.before)
        if self.was_running:
            host.run("systemctl", "enable", "--now", UNIT.name)


def connected(spec):
    sockets = host.run("ss", "-Hnt", "state", "established", "sport", "=", str(spec["port"]), capture=True)
    for line in sockets.splitlines():
        addr = ipaddress.ip_address(line.split()[-1].rsplit(":", 1)[0].strip("[]"))
        if (getattr(addr, "ipv4_mapped", None) or addr) == ipaddress.ip_address(spec["panel"]):
            return True
    return False


def probe(cfg, port):
    name = cfg["API_DOMAIN"]
    require(name and 1 <= port <= 65535, "Для проверки SOCKS5 нужны API_DOMAIN и порт клиента")
    result = host.run("curl", "-qsS", "--noproxy", "", "--socks5", f"127.0.0.1:{port}",
                      "--max-time", "12", "-o", "/dev/null", "-w", "%{http_code}",
                      "https://" + name + "/v1/models", capture=True)
    require(result == "401", "Неожиданный ответ API через клиент SOCKS5")
    print("API через SOCKS5 вернул 401. Маршрут VLESS подтвердите по статистике клиента.")


def verify(cfg):
    require(owned() == candidate(cfg), "Изменилась конфигурация ноды. Выполните node-update")
    check_unit(True)
    require(node_guard.present(policy(cfg)), "Нет firewall для порта управления")
    if active():
        for _ in range(10):
            if ready(cfg):
                break
            time.sleep(0.5)
        else:
            raise ValueError("Нода не открыла порт управления")
    else:
        raise ValueError("Служба Remnawave Node не запущена")
    # Reconnection after down or a reboot is asynchronous.
    for _ in range(30):
        if connected(policy(cfg)) and (tls.RUN / "xray/xray.sock").is_socket():
            break
        time.sleep(1)
    else:
        require(connected(policy(cfg)), "Нет TCP-соединения с IP панели Remnawave")
    tls.sockets()
    require((tls.RUN / "xray/xray.sock").is_socket(), "Нет xray.sock. Проверьте профиль и связь с панелью")
    require((tls.RUN / "stub/stub.sock").is_socket(), "Нет сокета заглушки Nginx")
    tls.check_certificate(cfg["REMNA_NODE_DOMAIN"])


def status():
    if not installed():
        print("Remnawave Node не установлена")
        return
    files = owned()
    spec = json.loads(files["policy.json"])
    item = containers().get("remnanode")
    running = bool(item and item["State"]["Running"])
    print("Контейнер ноды:", "запущен" if running else "остановлен")
    print("Firewall управления:", "проверен" if node_guard.present(spec) else "нет таблицы")
    print("TCP-соединение с IP панели:", "есть" if running and connected(spec) else "нет")
    print("Сокет Xray:", "есть" if (tls.RUN / "xray/xray.sock").is_socket() else "нет")
    print("Статус в панели смотрите в Nodes. Для запроса через клиент задайте --socks-port.")

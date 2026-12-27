"""Prepare an installation and reconcile one local Docker Compose project."""
import argparse
from collections import Counter
import hashlib
import http.client
import json
import re
import secrets
import subprocess
import sys
import uuid
from pathlib import Path

import cpa_config
import tls

import host
import wizard
import preflight
import remnanode
import renewal
from host import DATA, ENV, ETC, compose
from settings import (ROOT, STATE, OPTIONS, domains, caddy, claude_settings, initial_cpa, load, omc_config,
                      parse_env, parse_outbounds, private, prometheus, require, urls, xray)

APPLIED = STATE / "applied.json"
CLAUDE_SETTINGS = STATE / "claude/settings.json"


def init(interactive=False):
    config = ROOT / "config.env"
    outbounds = ROOT / "outbounds.json"
    key_path = ETC / "remnanode.key"
    existing = private(config) if config.exists() else None
    raw = existing if existing is not None else (ROOT / "config.env.example").read_text()
    original = private(outbounds) if outbounds.exists() else None
    rows = parse_outbounds(original if original is not None else "[]")
    before = len(rows)
    secret = None
    if interactive:
        try:
            raw, secret = wizard.configure(raw, rows, key_path.exists())
        except (EOFError, KeyboardInterrupt):
            sys.exit("\nНастройка отменена. Входные файлы не изменены.")
    parse_env(raw, rows)
    changes = {}
    try:
        if secret:
            host.directory(ETC)
            require(not key_path.exists(), "Ключ ноды уже существует")
            changes[key_path] = None
            host.atomic(key_path, secret + "\n")
        if original is None or before != len(rows):
            changes[outbounds] = original
            host.atomic(outbounds, json.dumps(rows, indent=2, ensure_ascii=False) + "\n")
        if raw != existing:
            changes[config] = existing
            host.atomic(config, raw)
    except (Exception, KeyboardInterrupt):
        restore(changes)
        raise
    for path in changes:
        print("Обновлён", path.name)


def preview(cfg, rows, migration=False):
    previous = host.current_env()
    before = previous.get("CVPS_MODE", "legacy")
    if migration or previous and before != cfg["DEPLOY_MODE"]:
        print("Смена режима", before, "→", cfg["DEPLOY_MODE"], "требует явной миграции и копии.")
        print("Меняются сетевой режим, привязки CPA и панели. Публичный Caddy заменяется Nginx.")
    names = renewal.acme_domains(cfg)
    if names:
        print(f"Автопродление через Certbot и {renewal.TIMER} для", ", ".join(names))
        print("Если Certbot отсутствует, deploy установит его через APT.")
    try:
        items = containers() if previous and sys.platform == "linux" else {}
        if remnanode.enabled(cfg) and sys.platform == "linux":
            items.update(remnanode.containers())
            remnanode.owned()
        errors = preflight.inspect(cfg, rows, items)
        for error in errors:
            print("Внимание:", error)
        if names and not errors:
            try:
                renewal.inspect(renewal.units(), missing_ok=True)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                print("Внимание:", exc)
    except (OSError, subprocess.SubprocessError):
        print("Проверьте доступ к локальному Docker Engine и iproute2.")
    if cfg["REMNA_NODE_ENABLED"] == "true":
        print("Отдельный проект", remnanode.PROJECT, "в /opt/remnanode. Управление защищает nftables.")


def warn_ports(rows):
    path = ETC / "xray.json"
    if not path.is_file() or path.is_symlink():
        return
    entries = json.loads(path.read_text()).get("inbounds", [])
    current = {row["name"]: row["port"] for row in rows}
    for entry in entries:
        name = entry["tag"].removeprefix("local-")
        port = entry["port"]
        if current.get(name) != port and type(port) is int:
            print(f"Внимание! Порт {port} удалён или переназначен. Проверьте прокси аккаунтов и панели.")


def plan(cfg, rows):
    warn_ports(rows)
    print("Режим:", cfg["DEPLOY_MODE"])
    print("TCP:", ", ".join(f"{p} → {owner}" for p, owner in sorted(preflight.expected(cfg, rows).items())))
    if cfg["PANEL_DOMAIN"]:
        print("PANEL_ALLOW:", cfg["PANEL_ALLOW"])
    if cfg["REMNA_NODE_ENABLED"] == "true":
        print("Нода:", cfg["REMNA_NODE_DOMAIN"], "управление только с", cfg["REMNA_PANEL_IP"])
    if cfg["METRICS_ENABLED"] == "true":
        print("Метрики: https://" + cfg["METRICS_DOMAIN"] + "/metrics, только с", cfg["METRICS_ALLOW"])
    omc = cfg["PANEL"] == "omc"
    print("Панель:", "Oh My CPA" if omc else "CLI Proxy API Management Center")
    print("Часовой пояс CLIProxyAPI и Claude Code:", cfg["TIMEZONE"])
    page = "/" if omc else "/management.html"
    print("API: http://127.0.0.1:8317     UI: http://127.0.0.1:18317" + page)
    if cfg["API_DOMAIN"]:
        print("API_DOMAIN: https://" + cfg["API_DOMAIN"])
    if cfg["PANEL_DOMAIN"]:
        print("PANEL_DOMAIN: https://" + cfg["PANEL_DOMAIN"] + page)
    if not rows:
        print("Xray выключен.")
    elif cfg["DEPLOY_MODE"] == "host":
        print("SOCKS5 на 127.0.0.1 VPS")
    else:
        print("SOCKS5 внутри контейнеров CPA, панели и Xray")
    for row, (name, url) in zip(rows, urls(rows).items()):
        print(f"{name:20} {url}", row.get("local_ip", "внешний прокси"))
    print("CPA_PROXY:", cfg["CPA_PROXY"] or "из настроек CPA")
    if omc:
        print("PANEL_PROXY:", cfg["PANEL_PROXY"] or "не задан")
    elif cfg["PANEL_PROXY"]:
        print("PANEL_PROXY применяется только к Oh My CPA. В Management Center выберите прокси для входа в OAuth.")


def services(cfg, rows):
    roles = ["cpa", cfg["PANEL"]]
    if rows:
        roles.append("xray")
    if cfg["DEPLOY_MODE"] == "legacy" and caddy(cfg):
        roles.append("caddy")
    if cfg["DEPLOY_MODE"] == "host" and domains(cfg):
        roles.append("nginx")
    if cfg["METRICS_ENABLED"] == "true":
        roles.append("node-exporter")
    return roles


def prepare(cfg, rows):
    host.directory(ETC)
    host.directory(DATA)
    for role in services(cfg, rows):
        if role in ("cpa", "omc", "caddy"):
            host.directory(DATA / role, service=True)
        if role == "nginx":
            tls.sockets(prepare=True)
    host.directory(DATA / "cpa/auth", service=True)
    management = host.key("management.key")
    path = DATA / "cpa/config.yaml"
    require(not path.is_symlink(), "Проверьте config.yaml")
    if not path.exists():
        require(not APPLIED.exists(), "Восстановите отсутствующий config.yaml из копии")
        seed = initial_cpa(uuid.uuid4(), management, secrets.token_hex(32),
                           urls(rows).get(cfg["CPA_PROXY"], ""),
                           "127.0.0.1" if cfg["DEPLOY_MODE"] == "host" else "0.0.0.0")
        host.atomic(path, seed, service=True)
    if cfg["PANEL"] == "omc":
        host.key("omc.key")


def rendered(cfg, rows):
    files = {}
    if cfg["PANEL"] == "omc":
        panel = omc_config(cfg)
        panel += f"OMCPA_CPA_MANAGEMENT_KEY={(ETC / 'management.key').read_text().strip()}\n"
        panel += f"OMCPA_MASTER_KEY={(ETC / 'omc.key').read_text().strip()}\n"
        files[ETC / "omc.env"] = panel
    if rows:
        files[ETC / "xray.json"] = json.dumps(xray(rows), indent=2, allow_nan=False) + "\n"
    if cfg["DEPLOY_MODE"] == "legacy" and caddy(cfg):
        files[ETC / "Caddyfile"] = caddy(cfg)
    return files


def environment(cfg, rows, files, arch):
    roles = services(cfg, rows)
    profiles = ["https" if role == "caddy" else role for role in roles if role != "cpa"]
    values = {"COMPOSE_PROJECT_NAME": host.PROJECT, "COMPOSE_PROFILES": ",".join(profiles),
              "CVPS_USER": host.USER, "CVPS_TIMEZONE": cfg["TIMEZONE"]}
    if cfg["PANEL"] == "omc":
        values["CVPS_PANEL_PROXY"] = urls(rows).get(cfg["PANEL_PROXY"], "")
    if cfg["DEPLOY_MODE"] == "host":
        values["CVPS_MODE"] = "host"
        values["COMPOSE_FILE"] = "compose.host.yaml"
        values.update(CVPS_UID=str(host.UID), CVPS_GID=str(host.GID))
    for role in roles:
        values["CVPS_" + role.upper().replace("-", "_")] = host.image_tag(role, arch, cfg["DEPLOY_MODE"])
    # Compose doesn't track edits of a bind-mounted file. Change only the affected container.
    for path, content in files.items():
        name = {"xray.json": "XRAY", "Caddyfile": "CADDY"}.get(path.name, "PANEL")
        values[f"CVPS_{name}_CONFIG"] = hashlib.sha256(content.encode()).hexdigest()
    return values


def containers():
    ids = compose("--profile", "*", "ps", "-aq", capture=True).split()
    if not ids:
        return {}
    result = json.loads(host.run("docker", "inspect", *ids, capture=True))
    return {item["Config"]["Labels"]["com.docker.compose.service"]: item for item in result}


def check_network(items, roles, cfg=None, rows=(), proxy_only=False):
    missing, extra = set(roles) - set(items), set(items) - set(roles)
    require(not missing and not extra, "Проверьте контейнеры. Отсутствуют: "
            + ", ".join(sorted(missing)) + ". Лишние: " + ", ".join(sorted(extra)))
    for role, item in items.items():
        if proxy_only and role not in ("cpa", "xray", cfg["PANEL"]):
            continue
        require(item["State"]["Running"] and not item["State"]["Restarting"]
                and item["State"].get("Health", {}).get("Status") == "healthy",
                f"Контейнер {role} не готов. Проверьте ./deploy.sh status и ./deploy.sh logs")
        config = item["HostConfig"]
        mode = config["NetworkMode"]
        if cfg and cfg["DEPLOY_MODE"] == "host":
            require(mode == "host" and not config.get("PortBindings") and not config.get("Privileged"),
                    f"Проверьте сеть и права {role}")
            continue
        expected = {}
        if role == "cpa":
            expected = {f"{port}/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(port)}]
                        for port in (8317, 18317)}
        elif role == "caddy":
            expected = {"8080/tcp": [{"HostIp": "", "HostPort": "80"}],
                        "8443/tcp": [{"HostIp": "", "HostPort": "443"}]}
        else:
            require(mode == "container:" + items["cpa"]["Id"],
                    f"{role} должен использовать сеть CPA")
        require(mode != "host" and (config.get("PortBindings") or {}) == expected,
                f"Неожиданная публикация портов у {role}")

    if cfg and cfg["DEPLOY_MODE"] == "host":
        # The independent node may still be starting during installation.
        errors = preflight.port_errors(cfg, rows, items, verify=True, proxy_only=proxy_only, main_only=True)
        require(not errors, "\n".join(errors))


def verify(cfg, rows, command="verify", *, proxy_only=False):
    items = containers()
    check_network(items, services(cfg, rows), cfg, rows, proxy_only)
    require("TZ=" + cfg["TIMEZONE"] in items["cpa"]["Config"]["Env"],
            "Часовой пояс CLIProxyAPI не совпадает с планом. Выполните deploy")
    if cfg["PANEL"] == "omc":
        panel_proxy = urls(rows).get(cfg["PANEL_PROXY"], "")
        panel_env = items["omc"]["Config"]["Env"]
        require(all(key + "=" + panel_proxy in panel_env for key in ("HTTP_PROXY", "HTTPS_PROXY")),
                "Проверьте PANEL_PROXY и выполните deploy")
    for path, value in rendered(cfg, rows).items():
        require(path.is_file() and path.read_text() == value, f"Изменён {path.name}. Выполните deploy")
    if not proxy_only and "nginx" in items:
        tls.verify(cfg)
        if command == "verify" and renewal.acme_domains(cfg):
            renewal.verify()
    if command == "verify" and not proxy_only and remnanode.enabled(cfg):
        remnanode.verify(cfg)
    if not proxy_only and "node-exporter" in items:
        exporter = items["node-exporter"]
        require(exporter["HostConfig"]["PidMode"] == "host"
                and any(m["Source"] == "/" and m["Destination"] == "/host"
                        and not m["RW"] and m["Propagation"] == "rslave" for m in exporter["Mounts"]),
                "Node Exporter требует PID хоста и /host:ro,rslave")
        connection = http.client.HTTPConnection("127.0.0.1", 9100, timeout=8)
        try:
            connection.request("GET", "/metrics")
            response = connection.getresponse()
            body = response.read(16 * 1024 * 1024)
            require(response.status == 200 and all(name in body for name in (
                b"node_cpu_seconds_total", b"node_memory_MemTotal_bytes", b"node_network_receive_bytes_total",
                b"node_disk_read_bytes_total")), "Node Exporter не отдал метрики CPU, памяти, сети или диска")
        finally:
            connection.close()
    params = {"ports": {r["name"]: r["port"] for r in rows},
              "expected": {r["name"]: r["local_ip"] for r in rows if "local_ip" in r}}
    if command != "exits":
        params.update(role=cfg["PANEL"], management=host.key("management.key"),
                      target=urls(rows).get(cfg["CPA_PROXY"], "") if cfg["CPA_PROXY"] else None)
    compose("exec", "-T", "cpa", "python3", "/opt/checks.py", command, input=json.dumps(params))
    if command == "exits":
        print("Проверены выходы SOCKS5. Маршрут отдельного аккаунта проверяйте у получателя.")
    else:
        panel_health = "/management.html" if cfg["PANEL"] == "management" else "/api/healthz"
        for port, route, expected in [(8317, "/v1/models", 401), (18317, panel_health, 200)]:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            try:
                conn.request("HEAD" if route == "/management.html" else "GET", route)
                require(conn.getresponse().status == expected, f"Нет доступа к 127.0.0.1:{port}")
            finally:
                conn.close()
        print("OK. Проверены порты Docker, доступ к CPA и панели. Портов SOCKS5:", len(rows))


def remove_legacy_panel(items):
    # CPAMP is no longer defined in compose.yaml. Only retire this project's old container.
    legacy = items.get("cpamp")
    if not legacy:
        return
    labels = legacy["Config"]["Labels"]
    require(labels.get("com.docker.compose.project") == host.PROJECT
            and labels.get("com.docker.compose.service") == "cpamp", "Проверьте прежний контейнер панели")
    print("Останавливаю прежнюю панель CPAMP. Её данные останутся в state/data/cpamp/.", flush=True)
    host.run("docker", "stop", legacy["Id"], capture=True)
    host.run("docker", "rm", legacy["Id"], capture=True)


def start(roles, proxy_only=False):
    # A deselected Compose profile does not automatically remove its old containers.
    obsolete = set(containers()) - set(roles)
    if proxy_only:
        obsolete &= {"xray"}
    if obsolete:
        compose("--profile", "*", "rm", "-sf", *sorted(obsolete))
    args = ["up", "-d", "--wait", "--wait-timeout", "90", "--no-build", "--pull", "never"]
    if not proxy_only:
        compose(*args)
    elif "xray" in roles:
        compose(*args, "--no-deps", "xray")


def restore(changes):
    for path, content in changes.items():
        if content is None:
            path.unlink(missing_ok=True)
        else:
            host.atomic(path, content, service=path.parent in (ETC, DATA / "cpa", tls.ETC))


def write_claude_settings(cfg, changes=None):
    # Read the live v8 client key, including any rotation made through the panel.
    # Keep both the management request and its response off the console and argv.
    management = host.key("management.key")
    response = compose("exec", "-T", "cpa", "python3", "/opt/checks.py", "client-key",
                       input=json.dumps({"management": management}), capture=True)
    key = json.loads(response)
    require(isinstance(key, str) and key and key != management, "Нет клиентского ключа для Claude Code")
    path = CLAUDE_SETTINGS
    host.directory(path.parent)
    require(not path.is_symlink(), "Недопустимая ссылка на settings.json")
    if changes is not None:
        changes[path] = private(path) if path.exists() else None
    host.atomic(path, claude_settings(cfg, key))


def show_claude_path(cfg):
    print("Настройки Claude Code с клиентским ключом:", CLAUDE_SETTINGS)
    if not cfg["API_DOMAIN"]:
        print("Для подключения с компьютера откройте SSH-туннель на порт 8317.")


def deploy(cfg, rows, proxy_only=False, *, migrate=False):
    previous = host.current_env()
    require(previous.get("COMPOSE_PROJECT_NAME", host.PROJECT) == host.PROJECT,
            "Имя действующего проекта отличается. Проверьте путь установки и .env")
    mode = cfg["DEPLOY_MODE"]
    applied = json.loads(APPLIED.read_text()) if APPLIED.exists() else {}
    was = (previous.get("CVPS_MODE", "legacy") if previous else
           applied.get("DEPLOY_MODE", "legacy") if applied else mode)
    require((was == "legacy" and mode == "host") if migrate else mode == was,
            "Смена режима требует явной миграции legacy → host. См. README.md")
    old = containers() if previous else {}
    if migrate:
        require(previous and "cpa" in old and "cpamp" not in old, "Нужна работающая установка legacy. Сначала обновите её")
    inventory = dict(old)
    manage_node = not proxy_only and (remnanode.enabled(cfg) or applied.get("REMNA_NODE_ENABLED") == "true")
    if manage_node:
        inventory.update(remnanode.containers())
    timer = None
    if mode == "host":
        errors = preflight.inspect(cfg, rows, inventory, proxy_only)
        require(not errors, "\n".join(errors))
        if not proxy_only:
            timer = renewal.Change(bool(renewal.acme_domains(cfg)))
    if not proxy_only:
        prepare(cfg, rows)
    node = remnanode.Change(cfg) if manage_node else None
    path_cpa = DATA / "cpa/config.yaml"
    if mode == "host":
        original = path_cpa.read_bytes().decode()
        local = cpa_config.loopback(original)
        require(local == original or migrate or not old, "Для изменения адреса CPA нужна миграция")
    files = rendered(cfg, rows)
    roles = services(cfg, rows)
    arch = host.architecture()
    env = environment(cfg, rows, files, arch)
    if proxy_only:
        ignored = {"COMPOSE_PROFILES", "CVPS_XRAY", "CVPS_XRAY_CONFIG"}
        require({k: v for k, v in previous.items() if k not in ignored}
                == {k: v for k, v in env.items() if k not in ignored},
                "Изменились параметры других контейнеров. Выполните deploy")
        require({"cpa", cfg["PANEL"]} <= old.keys(), "Сначала запустите deploy")

    # Prepare the candidate without changing the project's active Compose selection.
    candidate_env = STATE / "candidate.env"
    changes = {}
    started = False
    stopped = False
    try:
        host.atomic(candidate_env, host.render_env(env))
        compose("config", "--quiet", env_file=candidate_env)
        host.build([role for role in roles if not proxy_only or role == "xray"], env, arch, candidate_env)
        for path, value in files.items():
            require(not path.is_symlink(), f"Проверьте {path.name}")
            if proxy_only and path.name != "xray.json":
                require(path.is_file() and path.read_text() == value, f"Изменён {path.name}. Выполните deploy")
            if path.name in ("xray.json", "Caddyfile"):
                candidate = ETC / (path.name + ".new")
                try:
                    host.atomic(candidate, value, service=True)
                    host.validate("xray" if path.name == "xray.json" else "caddy", env, candidate)
                finally:
                    candidate.unlink(missing_ok=True)
        if mode == "host":
            errors = preflight.inspect(cfg, rows, inventory, proxy_only)
            require(not errors, "\n".join(errors))
        if timer and timer.enabled:
            renewal.ensure_certbot()
        certs = None
        if migrate and "nginx" in roles and not renewal.acme_domains(cfg):
            # Validate supplied keys before interrupting an existing Caddy.
            certs = tls.stage(cfg, env["CVPS_NGINX"], False)
        if migrate:
            stopped = True
            compose("--profile", "*", "down")
            require(path_cpa.read_bytes().decode() == original, "Конфиг CPA изменился во время миграции")
        if "nginx" in roles and not proxy_only:
            live = old.get("nginx", {}).get("State", {}).get("Running", False)
            if certs is None:
                certs = tls.stage(cfg, env["CVPS_NGINX"], live)
            tls.publish(certs, changes)
        if mode == "host" and local != original:
            changes[path_cpa] = original
            host.atomic(path_cpa, local, service=True)
        changes[ENV] = ENV.read_text() if ENV.exists() else None
        host.atomic(ENV, host.render_env(env))
        for path, value in files.items():
            previous_file = path.read_text() if path.exists() else None
            if previous_file != value:
                changes[path] = previous_file
                host.atomic(path, value, service=True)
        started = True
        if not proxy_only and not migrate:
            if "caddy" in old and previous.get("CVPS_CADDY_CONFIG") != env.get("CVPS_CADDY_CONFIG"):
                compose("--profile", "*", "rm", "-sf", "caddy")
            remove_legacy_panel(old)
        start(roles, proxy_only)
        if "nginx" in old and "nginx" in roles and any(p.parent == tls.ETC for p in changes):
            tls.reload_nginx()
        # A failed node change must not leave a new requests.proxy-url in CPA.
        if node:
            node.apply()
        verify(cfg, rows, "apply", proxy_only=proxy_only)
        if not proxy_only:
            write_claude_settings(cfg, changes)
            target = STATE / "prometheus.yml"
            if target.exists() or prometheus(cfg):
                changes[target] = private(target) if target.exists() else None
                if prometheus(cfg):
                    host.atomic(target, prometheus(cfg))
                else:
                    target.unlink()
        if migrate:
            path = ROOT / "config.env"
            changes[path] = private(path)
            host.atomic(path, migration_settings(changes[path]))
        if timer:
            timer.apply()
        host.atomic(APPLIED, json.dumps(cfg))
    except (Exception, KeyboardInterrupt):
        if timer:
            try:
                timer.rollback()
            except (OSError, ValueError, subprocess.SubprocessError):
                print("Не удалось вернуть состояние таймера. Проверьте", renewal.TIMER, file=sys.stderr)
        if node and node.changed:
            try:
                node.rollback()
            except (OSError, ValueError, subprocess.SubprocessError):
                print("Не удалось вернуть состояние ноды. Проверьте node-status и firewall.", file=sys.stderr)
        if started and (migrate or not old):
            # Never put a wildcard bind back while the host-network CPA is running.
            compose("--profile", "*", "down")
        restore(changes)
        if (started or stopped) and "cpamp" in old:
            print("Автовозврат к CPAMP недоступен. Данные сохранены.", file=sys.stderr)
        elif (started or stopped) and previous and old:
            print("Восстанавливаю предыдущий набор контейнеров", file=sys.stderr)
            start(list(old), proxy_only)
            if "nginx" in old and any(p.parent == tls.ETC for p in changes):
                tls.reload_nginx()
        raise
    finally:
        candidate_env.unlink(missing_ok=True)
    if not rows:
        (ETC / "xray.json").unlink(missing_ok=True)
    if "caddy" not in roles and not proxy_only:
        (ETC / "Caddyfile").unlink(missing_ok=True)
    print("Ключ входа в панель:", ETC / "management.key")
    if not proxy_only:
        show_claude_path(cfg)


def migration_settings(raw):
    lines = [line for line in raw.splitlines(keepends=True) if not line.startswith("DEPLOY_MODE=")]
    return "DEPLOY_MODE=host\n" + "".join(lines)


def check_backup(path):
    require(path and path.is_file() and path.stat().st_size > 0, "Укажите проверенный архив age через --backup")
    with path.open("rb") as f:
        require(f.readline(64).strip() == b"age-encryption.org/v1", "Ожидается архив age из BACKUP.md")
    checksum = path.parent / "SHA256SUMS"
    require(checksum.exists() and f"{host.digest(path)}  {path.name}" in checksum.read_text().splitlines(),
            "Не совпала контрольная сумма копии. См. BACKUP.md")


def diagnostics(items=None):
    # Upstream logs can contain credentials, full OAuth URLs and provider responses.
    # Limit output to known severity names, status codes and diagnostic categories.
    for role, item in sorted((containers() if items is None else items).items()):
        result = subprocess.run(["docker", "logs", "--tail", "60", item["Id"]],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=True)
        summary = Counter()
        for line in result.stdout.decode(errors="replace").splitlines():
            match = re.search(r"\b(panic|fatal|error|warn(?:ing)?|info|debug)\b", line, re.I)
            level = match.group().lower() if match else "other"
            status = re.search(r"(?:HTTP/\d(?:\.\d)?[\"]? +|\| *)([1-5]\d{2})\b", line)
            if status:
                level += " HTTP " + status.group(1)
            for reason in ("connection refused", "permission denied", "timeout", "address already in use",
                           "certificate has expired", "no such host", "no space left on device"):
                if reason in line.lower():
                    level += " " + reason
                    break
            summary[level] += 1
        print(role, ", ".join(f"{key} × {count}" for key, count in summary.items()) or "нет записей")


def main():
    parser = argparse.ArgumentParser(prog="./deploy.sh", description="CLIProxyAPI в Docker Compose")
    parser.add_argument("command", choices=["init", "plan", "deploy", "settings", "proxy", "verify", "exits",
                                            "status", "logs", "down", "migrate", "renew", "node-install",
                                            "node-status", "node-logs", "node-restart", "node-update"])
    parser.add_argument("--socks-port", type=int, help="локальный SOCKS5 клиента для node-status")
    parser.add_argument("--migrate", action="store_true", help="предпросмотр перехода на host в plan")
    parser.add_argument("--backup", type=Path, help="архив age для migrate")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--interactive", action="store_true", help="повторно выбрать панель и домены")
    mode.add_argument("--non-interactive", action="store_true", help="пропустить вопросы при установке")
    args = parser.parse_args()
    cmd = args.command
    if args.socks_port is not None and cmd != "node-status":
        parser.error("--socks-port доступен только для node-status")
    if args.migrate and cmd != "plan":
        parser.error("--migrate доступен только для plan")
    if args.backup and cmd != "migrate":
        parser.error("--backup доступен только для migrate")
    if cmd not in ("init", "deploy", "node-install") and (args.interactive or args.non_interactive):
        parser.error("Режим ввода доступен для init, deploy и node-install")
    try:
        if cmd == "plan":
            cfg, rows = load()
            if args.migrate:
                require(cfg["DEPLOY_MODE"] == "legacy", "Режим host уже выбран")
                cfg = parse_env(migration_settings(private(ROOT / "config.env")), rows)
            plan(cfg, rows)
            preview(cfg, rows, args.migrate)
            return
        with host.lock():
            if cmd == "node-status":
                remnanode.status()
                if args.socks_port is not None:
                    remnanode.probe(load()[0], args.socks_port)
                return
            if cmd == "node-logs":
                require(remnanode.owned(), "Нода не установлена")
                diagnostics(remnanode.containers())
                return
            if cmd in ("status", "logs", "down"):
                require(host.current_env(), "Сначала выполните deploy")
                if cmd == "down":
                    if APPLIED.exists() and json.loads(APPLIED.read_text()).get("REMNA_NODE_ENABLED") == "true":
                        remnanode.Change({"REMNA_NODE_ENABLED": "false"}).apply()
                    remove_legacy_panel(containers())
                if cmd == "logs":
                    diagnostics()
                    return
                commands = {"status": ["ps", "-a"], "down": ["down"]}
                compose("--profile", "*", *commands[cmd])
                if cmd == "down" and host.current_env().get("CVPS_MODE") == "host":
                    renewal.Change(False).apply()
                if cmd == "status" and remnanode.installed():
                    remnanode.status()
                return
            if cmd in ("init", "deploy", "node-install"):
                interactive = args.interactive or (not args.non_interactive and sys.stdin.isatty()
                                                    and not (ROOT / "config.env").exists())
                if cmd == "init" or interactive:
                    init(interactive)
                if cmd == "init":
                    return
                require((ROOT / "config.env").exists(), "Создайте config.env командой ./deploy.sh init")
            cfg, rows = load()
            if cmd == "migrate":
                check_backup(args.backup)
                cfg = parse_env(migration_settings(private(ROOT / "config.env")), rows)
                plan(cfg, rows)
                deploy(cfg, rows, migrate=True)
                return
            plan(cfg, rows)
            sys.stdout.flush()
            if cmd.startswith("node-"):
                require(remnanode.enabled(cfg), "Включите REMNA_NODE_ENABLED в config.env или в мастере")
            if cmd in ("deploy", "node-install"):
                deploy(cfg, rows)
                if remnanode.enabled(cfg):
                    remnanode.status()
                return
            require(APPLIED.exists() and (OPTIONS | json.loads(APPLIED.read_text())) == cfg and host.current_env(),
                    "Сначала выполните deploy с этим config.env")
            if cmd in ("node-update", "node-restart"):
                tls.sockets()
                node = remnanode.Change(cfg, restart=cmd == "node-restart")
                try:
                    node.apply()
                except (Exception, KeyboardInterrupt):
                    node.rollback()
                    raise
                remnanode.status()
            elif cmd == "renew":
                tls.renew(cfg)
            elif cmd == "proxy":
                deploy(cfg, rows, proxy_only=True)
            elif cmd == "settings":
                if cfg["DEPLOY_MODE"] == "host":
                    check_network(containers(), services(cfg, rows), cfg, rows, proxy_only=True)
                write_claude_settings(cfg)
                show_claude_path(cfg)
            else:
                verify(cfg, rows, cmd)
    except UnicodeError:
        sys.exit("Ошибка кодировки. Сохраните файлы в UTF-8")
    except (ValueError, OSError, subprocess.SubprocessError, http.client.HTTPException) as exc:
        sys.exit(f"Ошибка: {exc}")

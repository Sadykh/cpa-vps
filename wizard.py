"""Interactive selection of the panel and HTTPS endpoints."""
import getpass
import json
import warnings
from pathlib import Path

import preflight
from settings import RESERVED, panel_allow, parse_env, parse_outbounds, private, require, validate_domain


def choose_panel(current):
    print("  1. Oh My CPA (omc)")
    print("  2. CLI Proxy API Management Center (management)")
    default = "1" if current == "omc" else "2"
    while True:
        choice = input(f"Какую панель установить? [{default}] ").strip().lower() or default
        if choice in ("1", "omc"):
            return "omc"
        if choice in ("2", "management"):
            return "management"
        print("Выберите 1 или 2.")


def ask_domain(label, current, other=""):
    while True:
        value = input(f"Домен {label} [{current or 'только SSH'}] ").strip().lower() or current
        if value == "-":
            return ""
        try:
            validate_domain(value)
            require(not value or value != other, "Используйте разные домены для API и панели.")
            return value
        except ValueError as exc:
            print(exc)


def ask_access(current):
    print("Укажите внешний IP своего компьютера или список IP и сетей CIDR через запятую.")
    print("Чтобы оставить панель доступной только по SSH, введите «-».")
    while True:
        value = input(f"Разрешённые адреса [{current or 'поле обязательно'}] ")
        value = value.strip() or current
        if value == "-":
            return ""
        try:
            return panel_allow(",".join(item.strip() for item in value.split(",")))
        except ValueError as exc:
            print(exc)


def yes(label, current):
    while True:
        reply = input(f"{label} [да/нет, {'да' if current else 'нет'}] ").strip().lower()
        if not reply:
            return current
        if reply in ("y", "да", "1"):
            return True
        if reply in ("n", "нет", "0"):
            return False
        print("Введите да или нет.")


def choose_proxy(current, rows, node_port):
    print("Выходы CPA — ui, direct, ip (IPv4 VPS), file (внешний выход) или имя из списка.")
    print("Имена:", ", ".join(r["name"] for r in rows) or "нет")
    while True:
        value = input(f"Выход CPA [{current or 'ui'}] ").strip()
        if not value:
            return current
        if value in {r["name"] for r in rows} | {"direct"}:
            return value
        if value == "ui":
            return ""
        if value == "ip":
            ips = preflight.available_ips()
            if not ips:
                print("Нет подходящего IPv4. Проверьте iproute2 и адреса VPS.")
                continue
            print("Назначенные IPv4:", ", ".join(ips))
            ip = input(f"IPv4 [{ips[0]}] ").strip() or ips[0]
            if ip not in ips:
                print("Выберите назначенный адрес.")
                continue
            for row in rows:
                if row.get("local_ip") == ip:
                    return row["name"]
            names = {r["name"] for r in rows}
            ports = {r["port"] for r in rows} | RESERVED | {9100, int(node_port)}
            name = next(f"ip{i}" for i in range(1, len(rows) + 2) if f"ip{i}" not in names)
            port = next((p for p in range(10801, 65536) if p not in ports), None)
            require(port, "Нет свободного порта SOCKS5")
            rows.append({"name": name, "port": port, "local_ip": ip})
            return name
        if value == "file":
            path = Path(input("Файл 0600 с одним внешним выходом в формате outbounds.json: ").strip())
            extra = parse_outbounds(private(path))
            require(len(extra) == 1 and "outbound" in extra[0], "Нужен один внешний выход")
            parse_outbounds(json.dumps(rows + extra))
            rows.extend(extra)
            return extra[0]["name"]
        print("Проверьте имя выхода.")


def configure(raw, rows, key_exists):
    cfg = parse_env(raw, rows)
    host_mode = cfg["DEPLOY_MODE"] == "host"
    print("Настройка CLIProxyAPI. Enter оставляет значение в скобках. Ctrl+C отменяет ввод.")
    panel = choose_panel(cfg["PANEL"])
    print("Для HTTPS введите домен без https:// и пути. Чтобы отключить HTTPS, введите «-».")
    api = ask_domain("API", cfg["API_DOMAIN"])
    ui = ask_domain("панели", cfg["PANEL_DOMAIN"], "" if host_mode else api)
    if host_mode and api and api == ui and not yes("Общий домен API и панели?", cfg["CPA_SHARED_DOMAIN"] == "true"):
        ui = ask_domain("панели", "", api)
    allow = ask_access(cfg["PANEL_ALLOW"]) if ui else ""
    if not allow:
        ui = ""
    values = {"PANEL": panel, "API_DOMAIN": api, "PANEL_DOMAIN": ui, "PANEL_ALLOW": allow}
    secret = None
    if host_mode:
        values["CPA_SHARED_DOMAIN"] = str(bool(ui and api == ui)).lower()
        node = yes("Включить Remnawave Node?", cfg["REMNA_NODE_ENABLED"] == "true")
        values["REMNA_NODE_ENABLED"] = str(node).lower()
        if node:
            values["REMNA_NODE_DOMAIN"] = ask_domain("ноды", cfg["REMNA_NODE_DOMAIN"])
            for key, label in [("REMNA_PANEL_IP", "IP панели Remnawave"), ("REMNA_NODE_PORT", "Порт управления")]:
                values[key] = input(f"{label} [{cfg[key]}] ").strip() or cfg[key]
            if not key_exists:
                with warnings.catch_warnings():
                    warnings.simplefilter("error", getpass.GetPassWarning)
                    try:
                        secret = getpass.getpass("Ключ ноды (без эха): ").strip()
                    except getpass.GetPassWarning:
                        raise ValueError("Для ввода ключа нужен терминал без эха") from None
                require(secret and secret.isprintable() and not any(c.isspace() for c in secret), "Проверьте ключ ноды")
        values["CPA_PROXY"] = choose_proxy(cfg["CPA_PROXY"], rows, values.get("REMNA_NODE_PORT", cfg["REMNA_NODE_PORT"]))
        if panel == "omc" and rows:
            name = input(f"Имя прокси панели, «-» для сброса [{cfg['PANEL_PROXY'] or 'нет'}] ").strip()
            values["PANEL_PROXY"] = "" if name == "-" else name or cfg["PANEL_PROXY"]
        metrics = yes("Включить Node Exporter для внешнего Prometheus?", cfg["METRICS_ENABLED"] == "true")
        values["METRICS_ENABLED"] = str(metrics).lower()
        if metrics:
            values["METRICS_DOMAIN"] = ask_domain("метрик", cfg["METRICS_DOMAIN"])
            print("Укажите IP, с которого внешний Prometheus подключается к VPS.")
            values["METRICS_ALLOW"] = ask_access(cfg["METRICS_ALLOW"])
            if not values["METRICS_ALLOW"]:
                values["METRICS_ENABLED"] = "false"
    lines = []
    for line in raw.splitlines(keepends=True):
        key = line.partition("=")[0]
        if key in values:
            value = values.pop(key)
            if value != cfg[key] or key == "PANEL":
                line = f"{key}={value}" + ("\n" if line.endswith("\n") else "")
        lines.append(line)
    result = "".join(lines)
    for key, value in values.items():
        if value != cfg[key]:
            result = result.rstrip("\n") + f"\n{key}={value}\n"
    parse_env(result, rows)
    return result, secret

"""Pure configuration parsing and rendering for a single Linux VPS."""
import ipaddress
import json
import os
import re
import stat
from pathlib import Path
from zoneinfo import available_timezones

ROOT = Path(__file__).resolve().parent
DATA = Path("/var/lib/claude-vps")
STATE = ROOT / "state"
DOMAIN = r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}"
# CPA, panel, Caddy admin and local OAuth callback ports.
OAUTH = {54545, 1455, 8085, 8787, 51121, 11451, 56268}
RESERVED = OAUTH | {8317, 18317, 2019}
OPTIONS = {
    "DEPLOY_MODE": "legacy", "CPA_SHARED_DOMAIN": "false",
    "REMNA_NODE_ENABLED": "false", "REMNA_NODE_DOMAIN": "", "REMNA_PANEL_IP": "",
    "REMNA_NODE_PORT": "2222", "METRICS_ENABLED": "false", "METRICS_DOMAIN": "", "METRICS_ALLOW": "",
}
FIELDS = {"PANEL", "PANEL_ALLOW", "PANEL_DOMAIN", "API_DOMAIN", "CPA_PROXY", "PANEL_PROXY", "TIMEZONE"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def private(path):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and not st.st_mode & 0o077,
            f"{path.name} должен принадлежать текущему пользователю и иметь права 600")
    return path.read_text(encoding="utf-8")


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), "В outbounds.json есть повторяющиеся поля")
    return result


def ipv4_source(value):
    try:
        addr = ipaddress.IPv4Address(value) if isinstance(value, str) else None
    except ValueError:
        addr = None
    # Documentation networks are valid in examples, never accepted as VPS addresses.
    examples = ("192.0.2.", "198.51.100.", "203.0.113.")
    require(addr and (addr.is_global or value.startswith(examples))
            and not addr.is_multicast and not addr.is_reserved, "Нужен публичный IPv4 для local_ip")
    return str(addr)


def endpoint(out):
    data = out["settings"]
    return data.get("vnext", data.get("servers", [data]))[0]


def parse_outbounds(raw):
    require(len(raw) <= 1024 * 1024, "outbounds.json больше 1 МиБ")
    rows = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(rows, list), "В outbounds.json нужен массив")
    names, ports = set(), set()
    for i, row in enumerate(rows, 1):
        err = f"Выход №{i}. "
        require(isinstance(row, dict) and set(row) in ({"name", "port", "outbound"},
                                                       {"name", "port", "local_ip"}),
                err + "Нужны name, port и ровно одно из local_ip или outbound")
        name, port = row["name"], row["port"]
        require(isinstance(name, str) and re.fullmatch(r"[a-z][a-z0-9_-]{0,39}", name)
                and name not in names | {"direct", "block"}, err + "Нужно уникальное имя")
        require(type(port) is int and 1024 <= port <= 65535 and port not in ports | RESERVED,
                err + "Локальный порт занят в конфигурации, зарезервирован или неверен")
        names.add(name)
        ports.add(port)
        if "local_ip" in row:
            ipv4_source(row["local_ip"])
            continue
        out = row["outbound"]
        require(isinstance(out, dict) and out.keys() <= {"tag", "protocol", "settings", "streamSettings", "mux"}
                and out.get("protocol") in ("socks", "vless", "vmess", "trojan", "shadowsocks", "http"),
                err + "Нужен клиентский outbound Xray. См. README.md")
        encoded = json.dumps(out, allow_nan=False)
        require("REPLACE_" not in encoded and '"dialerproxy"' not in encoded.lower(),
                err + "Удалите шаблонные значения и dialerProxy")
        settings = out.get("settings")
        require(isinstance(settings, dict), err + "Нет settings")
        servers = settings.get("vnext", settings.get("servers", [settings]))
        require(isinstance(servers, list) and len(servers) == 1 and isinstance(servers[0], dict),
                err + "Нужен ровно один узел")
        host, remote = servers[0].get("address"), servers[0].get("port")
        require(isinstance(host, str) and host and not re.search(r"\s", host)
                and type(remote) is int and 1 <= remote <= 65535, err + "Проверьте адрес и порт узла")
        if out["protocol"] == "socks" and servers[0] is settings:
            require(bool(settings.get("user")) == bool(settings.get("pass")),
                    err + "Задайте и user, и pass либо удалите оба поля")
    return rows


def validate_domain(domain):
    require(not domain or re.fullmatch(DOMAIN, domain),
            "Укажите домен без https://, порта и пути, например api.example.org")


def panel_allow(allow):
    nets = []
    for value in allow.split(","):
        require("%" not in value, "Недопустимый IP в списке доступа")
        try:
            net = ipaddress.ip_network(value)
        except ValueError:
            raise ValueError("Укажите IP или сеть в формате CIDR, например 198.51.100.15/32") from None
        require(net.prefixlen >= (16 if net.version == 4 else 48) and not net.is_multicast,
                "Нужен адрес или сеть от /16 для IPv4 и от /48 для IPv6, без multicast")
        nets.append(str(net))
    return ",".join(nets)


def system_timezone(etc=Path("/etc"), zone_root=Path("/usr/share/zoneinfo")):
    # The system link takes precedence over a possibly stale Debian /etc/timezone.
    localtime = etc / "localtime"
    if localtime.is_symlink():
        try:
            return localtime.resolve(strict=True).relative_to(zone_root.resolve()).as_posix()
        except (OSError, RuntimeError, ValueError):
            pass
    legacy = etc / "timezone"
    if legacy.is_file():
        name = legacy.read_text(encoding="utf-8").strip()
        if name:
            return name
    if not localtime.exists():
        return "UTC"
    raise ValueError("Не удалось определить часовой пояс VPS. Укажите TIMEZONE в config.env")


def parse_env(raw, rows):
    cfg = {}
    for i, line in enumerate(raw.splitlines(), 1):
        if line.startswith("#") or not line:
            continue
        key, sep, value = line.partition("=")
        require(sep and key in FIELDS | OPTIONS.keys() and key not in cfg and not re.search(r"\s", value),
                f"Проверьте config.env, строка {i}")
        cfg[key] = value
    # Resolve once for both outputs and the applied state, including pre-TIMEZONE configs.
    if cfg.get("TIMEZONE", "") in ("", "auto"):
        cfg["TIMEZONE"] = system_timezone()
    require(FIELDS <= cfg.keys(), "Пропущены поля: " + ", ".join(sorted(FIELDS - cfg.keys())))
    cfg = OPTIONS | cfg
    require(cfg["DEPLOY_MODE"] in ("legacy", "host"), "DEPLOY_MODE=legacy или host")
    for field in ("CPA_SHARED_DOMAIN", "REMNA_NODE_ENABLED", "METRICS_ENABLED"):
        require(cfg[field] in ("true", "false"), f"{field}=true или false")
    if cfg["DEPLOY_MODE"] == "legacy":
        require(all(cfg[k] == v for k, v in OPTIONS.items()) and not any("local_ip" in row for row in rows),
                "Сначала выполните миграцию legacy → host. См. README.md")
    validate_options(cfg, rows)
    zone = cfg["TIMEZONE"]
    # Some Linux tzdb installations list "localtime", which changes meaning on the Mac.
    require(re.fullmatch(r"[A-Za-z0-9_+/-]+", zone) and zone not in {"localtime", "posixrules"}
            and zone in available_timezones(),
            "Проверьте TIMEZONE в config.env. Нужен auto или часовой пояс IANA, например Europe/Berlin")
    # Keep unattended upgrades working with the previous second-panel selection.
    if cfg["PANEL"] == "cpamp":
        cfg["PANEL"] = "management"
    require(cfg["PANEL"] in ("omc", "management"), "PANEL=omc или management")
    api, panel, allow = cfg["API_DOMAIN"], cfg["PANEL_DOMAIN"], cfg["PANEL_ALLOW"]
    for domain in (api, panel):
        validate_domain(domain)
    require(bool(api and api == panel) == (cfg["CPA_SHARED_DOMAIN"] == "true"),
            "Общий домен API и панели требует одинаковых имён и CPA_SHARED_DOMAIN=true")
    require(bool(panel) == bool(allow), "Заполните PANEL_DOMAIN и PANEL_ALLOW вместе")
    if allow:
        cfg["PANEL_ALLOW"] = panel_allow(allow)
    names = {row["name"] for row in rows}
    require(cfg["CPA_PROXY"] in names | {"", "direct"}, "Проверьте CPA_PROXY")
    require(cfg["PANEL_PROXY"] in names | {""}, "Проверьте PANEL_PROXY")
    return cfg


def domains(cfg):
    names = {cfg[k] for k in ("API_DOMAIN", "PANEL_DOMAIN") if cfg[k]}
    if cfg["REMNA_NODE_ENABLED"] == "true":
        names.add(cfg["REMNA_NODE_DOMAIN"])
    if cfg["METRICS_ENABLED"] == "true":
        names.add(cfg["METRICS_DOMAIN"])
    return sorted(names)


def validate_options(cfg, rows):
    node, metrics = cfg["REMNA_NODE_DOMAIN"], cfg["METRICS_DOMAIN"]
    used = {cfg["API_DOMAIN"], cfg["PANEL_DOMAIN"]}
    for name in (node, metrics):
        validate_domain(name)
        require(not name or name not in used, "Для ноды и метрик нужны отдельные домены")
        used.add(name)
    if cfg["METRICS_ENABLED"] == "true":
        require(metrics and cfg["METRICS_ALLOW"], "Заполните METRICS_DOMAIN и METRICS_ALLOW")
    if cfg["METRICS_ALLOW"]:
        cfg["METRICS_ALLOW"] = panel_allow(cfg["METRICS_ALLOW"])
    address = cfg["REMNA_PANEL_IP"]
    if address:
        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            raise ValueError("REMNA_PANEL_IP требует один IP") from None
        require("%" not in address and not (ip.is_multicast or ip.is_unspecified or ip.is_loopback),
                "Проверьте REMNA_PANEL_IP")
    port = cfg["REMNA_NODE_PORT"]
    require(re.fullmatch("[1-9][0-9]{3,4}", port) and 1024 <= int(port) <= 65535
            and int(port) not in RESERVED | {9100}, "Проверьте REMNA_NODE_PORT")
    ports = {row["port"] for row in rows}
    if cfg["DEPLOY_MODE"] == "host":
        require(9100 not in ports, "Порт 9100 зарезервирован для Node Exporter")
    if cfg["REMNA_NODE_ENABLED"] == "true":
        require(node and address and int(port) not in ports,
                "Проверьте REMNA_NODE_DOMAIN, REMNA_PANEL_IP и конфликт REMNA_NODE_PORT")
        for row in rows:
            if "outbound" in row:
                remote = endpoint(row["outbound"])
                require(remote["address"].lower().rstrip(".") != node or remote["port"] != 443,
                        "Нельзя направить выход в собственную ноду")


def load():
    rows = parse_outbounds(private(ROOT / "outbounds.json"))
    return parse_env(private(ROOT / "config.env"), rows), rows


def urls(rows):
    return {r["name"]: f"socks5://127.0.0.1:{r['port']}" for r in rows}


def claude_settings(cfg, client_key):
    template = ROOT / "examples/claude-settings.json"
    settings = json.loads(template.read_text(encoding="utf-8"))
    domain = cfg["API_DOMAIN"]
    settings["env"]["ANTHROPIC_BASE_URL"] = f"https://{domain}" if domain else "http://127.0.0.1:8317"
    settings["env"]["ANTHROPIC_AUTH_TOKEN"] = client_key
    settings["env"]["TZ"] = cfg["TIMEZONE"]
    return json.dumps(settings, indent=2, ensure_ascii=False) + "\n"


def xray(rows):
    config = {"log": {"loglevel": "warning", "access": "none"},
              "inbounds": [], "outbounds": [{"tag": "block", "protocol": "blackhole"}],
              "routing": {"rules": []}}
    for row in rows:
        tag = row["name"]
        inbound = "local-" + tag
        config["inbounds"].append({"tag": inbound, "listen": "127.0.0.1", "port": row["port"],
                                   "protocol": "socks", "settings": {"auth": "noauth", "udp": False}})
        if "local_ip" in row:
            # DNS must fail closed on AAAA-only names. Reject literal IPv6 before dialing.
            config["routing"]["rules"].append({
                "inboundTag": [inbound], "ip": ["::/0"], "outboundTag": "block"})
            outbound = {"protocol": "freedom", "sendThrough": row["local_ip"],
                        "streamSettings": {"sockopt": {"domainStrategy": "ForceIPv4"}}}
        else:
            outbound = row["outbound"]
        config["outbounds"].append(dict(outbound, tag=tag))
        config["routing"]["rules"].append({"inboundTag": [inbound], "outboundTag": tag})
    return config


def initial_cpa(server_id, management, client, proxy, bind="0.0.0.0"):
    return f"""config-version: 8
server:
  server-id: "{server_id}"
  host: "{bind}"
  port: 8317
management:
  allow-remote: false
  secret-key: "{management}"
  disable-control-panel: true
access:
  api-keys:
    - "{client}"
oauth:
  auth-dir: "{DATA}/cpa/auth"
requests:
  proxy-url: "{proxy}"
observability:
  usage:
    usage-statistics-enabled: true
  logs:
    debug: false
    logging-to-file: false
    request-log: false
    error-logs-max-files: 2
    logs-max-total-size-mb: 20
"""


def omc_config(cfg):
    origin = "https://" + cfg["PANEL_DOMAIN"] if cfg["PANEL_DOMAIN"] else ""
    bind = "127.0.0.1" if cfg["DEPLOY_MODE"] == "host" else "0.0.0.0"
    return (f"OMCPA_LISTEN_ADDR={bind}:18317\nOMCPA_CPA_BASE_URL=http://127.0.0.1:8317\n"
            f"OMCPA_DATA_DIR={DATA}/omc\n"
            + (f"OMCPA_PUBLIC_URL={origin}\n" if origin else ""))


def caddy(cfg):
    api, panel = cfg["API_DOMAIN"], cfg["PANEL_DOMAIN"]
    if not api and not panel:
        return ""
    # No administrative HTTP socket. Only the two explicitly selected sites.
    result = """{
    admin off
    http_port 8080
    https_port 8443
    servers {
        protocols h1 h2
    }
}
"""
    if api:
        result += f"""
{api} {{
    @models {{
        method GET
        path /v1/models
    }}
    @messages {{
        method POST
        path /v1/messages /v1/messages/count_tokens /v1/chat/completions /v1/responses
    }}
    handle @models {{
        reverse_proxy cpa:8317
    }}
    handle @messages {{
        reverse_proxy cpa:8317
    }}
    handle {{
        respond 404
    }}
}}
"""
    if panel:
        result += f"""
{panel} {{
    @allowed remote_ip {cfg['PANEL_ALLOW'].replace(',', ' ')}
    handle @allowed {{
        reverse_proxy cpa:18317
    }}
    handle {{
        respond 403
    }}
}}
"""
    return result


def prometheus(cfg):
    if cfg["METRICS_ENABLED"] != "true":
        return ""
    return f"""scrape_configs:
  - job_name: cpa-vps-node
    scheme: https
    metrics_path: /metrics
    scrape_interval: 15s
    scrape_timeout: 10s
    static_configs:
      - targets: ["{cfg['METRICS_DOMAIN']}:443"]
"""

"""Pure configuration parsing and rendering for a single Linux VPS."""
import ipaddress
import json
import os
import re
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ETC = Path("/etc/claude-vps")
DATA = Path("/var/lib/claude-vps")
STATE = ROOT / "state"
DOMAIN = r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}"
# CPA, panel, Caddy admin and local OAuth callback ports.
RESERVED = {8317, 18317, 2019, 54545, 1455, 8085, 8787, 51121, 11451, 56268}
FIELDS = {"PANEL", "PANEL_ALLOW", "PANEL_DOMAIN", "API_DOMAIN", "CPA_PROXY", "PANEL_PROXY"}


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


def parse_outbounds(raw):
    require(len(raw) <= 1024 * 1024, "outbounds.json больше 1 МиБ")
    rows = json.loads(raw, object_pairs_hook=unique)
    require(isinstance(rows, list), "В outbounds.json нужен массив")
    names, ports = set(), set()
    for i, row in enumerate(rows, 1):
        err = f"Выход №{i}. "
        require(isinstance(row, dict) and set(row) == {"name", "port", "outbound"},
                err + "Нужны только поля name, port, outbound")
        name, port, out = row["name"], row["port"], row["outbound"]
        require(isinstance(name, str) and re.fullmatch(r"[a-z][a-z0-9_-]{0,39}", name)
                and name not in names | {"direct", "block"}, err + "Нужно уникальное имя")
        require(type(port) is int and 1024 <= port <= 65535 and port not in ports | RESERVED,
                err + "Локальный порт занят в конфигурации, зарезервирован или неверен")
        names.add(name)
        ports.add(port)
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
        require("%" not in value, "Недопустимый IP в PANEL_ALLOW")
        try:
            net = ipaddress.ip_network(value)
        except ValueError:
            raise ValueError("Укажите IP или сеть в формате CIDR, например 198.51.100.15/32") from None
        require(net.prefixlen >= (16 if net.version == 4 else 48) and not net.is_multicast,
                "Нужен адрес или сеть от /16 для IPv4 и от /48 для IPv6, без multicast")
        nets.append(str(net))
    return ",".join(nets)


def parse_env(raw, rows):
    cfg = {}
    for i, line in enumerate(raw.splitlines(), 1):
        if line.startswith("#") or not line:
            continue
        key, sep, value = line.partition("=")
        require(sep and key in FIELDS and key not in cfg and not re.search(r"\s", value),
                f"Проверьте config.env, строка {i}")
        cfg[key] = value
    require(set(cfg) == FIELDS, "Пропущены поля: " + ", ".join(sorted(FIELDS - cfg.keys())))
    require(cfg["PANEL"] in ("omc", "cpamp"), "PANEL=omc или cpamp")
    api, panel, allow = cfg["API_DOMAIN"], cfg["PANEL_DOMAIN"], cfg["PANEL_ALLOW"]
    for domain in (api, panel):
        validate_domain(domain)
    require(not api or api != panel, "Используйте разные домены для API и панели")
    require(bool(panel) == bool(allow), "Заполните PANEL_DOMAIN и PANEL_ALLOW вместе")
    if allow:
        cfg["PANEL_ALLOW"] = panel_allow(allow)
    names = {row["name"] for row in rows}
    require(cfg["CPA_PROXY"] in names | {"", "direct"}, "Проверьте CPA_PROXY")
    require(cfg["PANEL_PROXY"] in names | {""}, "Проверьте PANEL_PROXY")
    return cfg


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
        config["outbounds"].append(dict(row["outbound"], tag=tag))
        config["routing"]["rules"].append({"inboundTag": [inbound], "outboundTag": tag})
    return config


def initial_cpa(server_id, management, client, proxy):
    return f"""config-version: 8
server:
  server-id: "{server_id}"
  host: "0.0.0.0"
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


def panel_config(cfg):
    origin = "https://" + cfg["PANEL_DOMAIN"] if cfg["PANEL_DOMAIN"] else ""
    if cfg["PANEL"] == "cpamp":
        return json.dumps({
            "httpAddr": "0.0.0.0:18317", "dataDir": str(DATA / "cpamp"),
            "cpaUpstreamUrl": "http://127.0.0.1:8317",
            "managementKeyFile": str(ETC / "management.key"),
            "adminKeyFile": str(ETC / "admin.key"),
            "corsOrigins": [origin] if origin else ["http://127.0.0.1:18317", "http://localhost:18317"]
        }, indent=2) + "\n"
    return (f"OMCPA_LISTEN_ADDR=0.0.0.0:18317\nOMCPA_CPA_BASE_URL=http://127.0.0.1:8317\n"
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

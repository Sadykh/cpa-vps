"""Read-only inventory of local Linux network resources."""
import importlib.util
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import host
import renewal
from settings import OAUTH, domains, endpoint


def addresses():
    links = json.loads(host.run("ip", "-j", "address", "show", "up", capture=True))
    return {entry["local"] for link in links for entry in link.get("addr_info", [])
            if entry.get("scope") == "global" and not any(entry.get(k) for k in ("tentative", "dadfailed", "deprecated"))}


def available_ips():
    if not shutil.which("ip"):
        return []
    return sorted(ip for ip in addresses() if public_v4(ip))


def public_v4(ip):
    value = ipaddress.ip_address(ip)
    return value.version == 4 and value.is_global and not value.is_multicast and not value.is_reserved


def listeners():
    # Keep only numeric bind addresses and PIDs. Never print process arguments.
    for line in host.run("ss", "-H", "-lntup", capture=True).splitlines():
        fields = line.split()
        proto, bind = fields[0], fields[4]
        addr, port = bind.rsplit(":", 1)
        if port.isdecimal():
            yield proto, addr.strip("[]"), int(port), {int(x) for x in re.findall(r"pid=(\d+)", line)}


def role_pids(items):
    owners = {}
    for role, item in items.items():
        if not item["State"]["Running"] or item["HostConfig"]["NetworkMode"] != "host":
            continue
        pids = host.run("docker", "top", item["Id"], "-eo", "pid", capture=True)
        for pid in pids.splitlines()[1:]:
            owners[int(pid)] = role
    return owners


def published(items, port, addr, pids):
    # A legacy docker-proxy is owned by dockerd, outside the project's PID trees.
    if not items or not pids or not all(Path(f"/proc/{pid}/comm").read_text().strip() == "docker-proxy" for pid in pids):
        return False
    return any(binding["HostPort"] == str(port) and (binding["HostIp"] or addr) == addr
               for item in items.values() if item["State"]["Running"]
               for bindings in (item["HostConfig"].get("PortBindings") or {}).values()
               for binding in bindings or [])


def expected(cfg, rows):
    want = {8317: "cpa", 18317: cfg["PANEL"]}
    if domains(cfg):
        web = "nginx" if cfg["DEPLOY_MODE"] == "host" else "caddy"
        want.update({80: web, 443: web})
    if cfg["DEPLOY_MODE"] == "host":
        want.update({row["port"]: "xray" for row in rows})
        if cfg["METRICS_ENABLED"] == "true":
            want[9100] = "node-exporter"
        if cfg["REMNA_NODE_ENABLED"] == "true":
            want[int(cfg["REMNA_NODE_PORT"])] = "remnanode"
    return want


def port_errors(cfg, rows, items, *, verify=False, proxy_only=False, main_only=False):
    want = expected(cfg, rows)
    if main_only:
        want = {p: role for p, role in want.items() if role != "remnanode"}
    if proxy_only:
        want = {p: role for p, role in want.items() if role in ("xray", "cpa", cfg["PANEL"])}
    public = {p: set() for p, role in want.items() if role == "nginx"}
    owners = role_pids(items)
    missing = set(want)
    errors = []
    ssh = os.environ.get("SSH_CONNECTION", "").split()
    if len(ssh) == 4 and ssh[-1].isdigit() and int(ssh[-1]) in want:
        errors.append("Конфликт с SSH на порту " + ssh[-1])
    for proto, addr, port, pids in listeners():
        oauth = port in OAUTH and cfg["DEPLOY_MODE"] == "host"
        if port not in want and not oauth:
            continue
        role = want.get(port, "cpa")
        found = {owners.get(pid) for pid in pids}
        missing.discard(port)
        if not verify and published(items, port, addr, pids):
            continue
        switch = not verify and port == 18317 and found <= {"omc", "management"}
        if not pids or (not switch and found != {role}):
            errors.append(f"{proto} {addr}:{port} — посторонний или неизвестный владелец, нужен {role}")
            continue
        if port in public:
            public[port].add(addr)
        if verify and (proto != "tcp" or (role not in ("nginx", "remnanode") and addr != "127.0.0.1")):
            errors.append(f"{role} — недопустимый слушатель {proto} {addr}:{port}")
    if verify:
        for port, bindings in public.items():
            if bindings != {"0.0.0.0", "::"}:
                errors.append(f"nginx — нужны IPv4 и IPv6 на TCP {port}")
        errors.extend(f"{want[p]} не слушает TCP {p}" for p in sorted(missing))
    return errors


def resolve(name):
    try:
        return {r[4][0] for r in socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)}
    except socket.gaierror:
        return set()


def address_errors(cfg, rows, assigned, proxy_only=False):
    errors = []
    for row in rows:
        source = row.get("local_ip")
        if source and (source not in assigned or not public_v4(source)):
            errors.append(f"{row['name']} — IPv4 {source} не назначен VPS или не подходит")
        if cfg["REMNA_NODE_ENABLED"] == "true" and "outbound" in row:
            remote = endpoint(row["outbound"])
            if remote["port"] == 443 and resolve(remote["address"]) & (assigned | {"127.0.0.1", "::1"}):
                errors.append(f"{row['name']} — внешний выход указывает на этот VPS")
    if not proxy_only:
        for name in domains(cfg):
            ips = resolve(name)
            if not ips or ips - assigned:
                errors.append(f"{name} — проверьте A/AAAA. Вне VPS: " + (", ".join(sorted(ips - assigned)) or "нет записей"))
    return errors


def inspect(cfg, rows, items, proxy_only=False):
    needed = ["docker", "ip", "ss", "curl"]
    acme = not proxy_only and renewal.acme_domains(cfg)
    node = not proxy_only and cfg["REMNA_NODE_ENABLED"] == "true"
    if acme and not shutil.which("certbot"):
        needed.append("apt-get")
    if node:
        needed.append("nft")
    if acme or node:
        needed.append("systemctl")
    missing = [exe for exe in needed if not shutil.which(exe)]
    if cfg["DEPLOY_MODE"] == "host" and not importlib.util.find_spec("yaml"):
        missing.append("python3-yaml")
    errors = ["Нет зависимостей: " + ", ".join(missing)] if missing else []
    if sys.platform != "linux":
        return errors + ["Проверка адресов и владельцев портов требует Linux"]
    if acme and os.geteuid() != 0:
        errors.append("Для установки Certbot и включения автопродления нужен root")
    if acme and not Path("/run/systemd/system").is_dir():
        errors.append("Для автопродления нужен работающий systemd")
    if not {"ss", "ip", "docker"}.intersection(missing):
        errors += address_errors(cfg, rows, addresses(), proxy_only)
        errors += port_errors(cfg, rows, items, proxy_only=proxy_only)
    return errors

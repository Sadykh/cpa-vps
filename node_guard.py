"""Standalone systemd pre-start guard. No dependency on the repository or Docker."""
import ipaddress
import json
import re
import subprocess
from pathlib import Path


def table(policy):
    name = policy["table"]
    port = policy["port"]
    address = ipaddress.ip_address(policy["panel"])
    if not (re.fullmatch(r"cvps_[a-f0-9]{12}", name) and type(port) is int and 1024 <= port <= 65535
            and "%" not in str(address) and not (address.is_loopback or address.is_multicast or address.is_unspecified)):
        raise ValueError("Неверные параметры firewall ноды")
    family = "ip" if address.version == 4 else "ip6"
    return f"""table inet {name} {{
    chain input {{
        type filter hook input priority -10; policy accept;
        tcp dport {port} {family} saddr {address} accept
        tcp dport {port} drop
    }}
}}
"""


def nft(*args, script=None):
    return subprocess.run(["nft", "-nn", *args], input=script, text=True, check=True,
                          stdout=subprocess.PIPE).stdout


def present(policy):
    expected = table(policy)
    name = policy["table"]
    if f"table inet {name}" not in nft("list", "tables").splitlines():
        return False
    if nft("list", "table", "inet", name).split() != expected.split():
        raise ValueError("Таблица nftables изменена. Чужие правила не перезаписываются")
    return True


def transaction(policy, old=None, *, apply=False):
    current = old or policy
    exists = present(current)
    if exists and not old:
        raise ValueError("Таблица nftables уже занята")
    if exists and old == policy:
        return
    script = f"delete table inet {current['table']}\n" if exists else ""
    if policy:
        script += f"create table inet {policy['table']}\n" + table(policy)
    if script:
        nft("-c", "-f", "-", script=script)
        if apply:
            nft("-f", "-", script=script)


def check_port(policy):
    # Recheck at every systemd start, including after a reboot or port change.
    occupied = subprocess.check_output(["ss", "-H", "-lnt", "sport", "=", str(policy["port"])])
    if occupied.strip():
        raise ValueError("Порт управления занят. Правила firewall не изменены")


def start(policy):
    check_port(policy)
    transaction(policy, policy, apply=True)
    if not present(policy):
        raise ValueError("Нет ограничения порта ноды")


if __name__ == "__main__":
    start(json.loads(Path("policy.json").read_text()))

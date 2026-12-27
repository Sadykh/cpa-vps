"""Checks run inside the CPA network namespace. Credentials arrive on stdin."""
import http.client
import ipaddress
import json
import os
import socket
import ssl
import sys
import time
from pathlib import Path

CPA_PORT = 8317
PANEL_PORT = 18317
MANAGEMENT = "/v8/management/config"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def wait(description, test, seconds=30):
    end = time.monotonic() + seconds
    while True:
        try:
            if test():
                return
        except (OSError, http.client.HTTPException, json.JSONDecodeError):
            pass
        if time.monotonic() >= end:
            raise ValueError(f"Проверка не прошла: {description}")
        time.sleep(0.5)


def listeners():
    # /proc/net is scoped to the current Linux network namespace.
    for proto in ("tcp", "tcp6", "udp", "udp6"):
        path = Path("/proc/net") / proto
        if not path.exists():
            continue
        for line in path.read_text().splitlines()[1:]:
            parts = line.split()
            if parts[3] != ("0A" if proto.startswith("tcp") else "07"):
                continue
            address, port = parts[1].split(":")
            yield proto, address, int(port, 16)


def private_ports(ports):
    found = set()
    for proto, address, port in listeners():
        if port in ports:
            require((proto, address) == ("tcp", "0100007F"),
                    f"SOCKS5 на порту {port} доступен за пределами 127.0.0.1 или использует UDP")
            found.add(port)
    return found == ports


def socks_ready(ports):
    if not private_ports(set(ports.values())):
        return False
    for port in ports.values():
        with socket.create_connection(("127.0.0.1", port), timeout=2) as sock:
            sock.sendall(b"\x05\x01\x00")
            if sock.recv(2, socket.MSG_WAITALL) != b"\x05\x00":
                return False
    return True


def request(port, path, key=None, patch=None, etag=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    headers = {"Authorization": "Bearer " + key} if key else {}
    try:
        if patch is not None:
            headers.update({"Content-Type": "application/json", "If-Match": etag})
            conn.request("PATCH", path, json.dumps(patch), headers)
        else:
            conn.request("GET", path, headers=headers)
        response = conn.getresponse()
        return response.status, response.read(), response.getheader("ETag")
    finally:
        conn.close()


def cpa_config(management):
    require(request(CPA_PORT, "/v1/models")[0] == 401, "CPA не требует ключ клиента")
    status, data, _ = request(CPA_PORT, MANAGEMENT, management)
    require(status == 200, "Проверьте служебный ключ CPA")
    parsed = json.loads(data)
    require(parsed.get("server", {}).get("host") == os.environ.get("CVPS_BIND", "0.0.0.0")
            and parsed["server"].get("port") == CPA_PORT
            and not parsed.get("management", {}).get("allow-remote"),
            "Проверьте адрес CPA внутри контейнера, порт 8317 и allow-remote: false")
    return parsed


def client_key(management):
    config = cpa_config(management)
    keys = config.get("access", {}).get("api-keys")
    require(isinstance(keys, list) and keys and isinstance(keys[0], str),
            "В CLIProxyAPI отсутствует клиентский ключ access.api-keys")
    key = keys[0]
    require(key and key != management and key.isascii() and key.isprintable() and key == key.strip(),
            "Проверьте первый клиентский ключ access.api-keys")
    require(request(CPA_PORT, "/v1/models", key)[0] == 200,
            "CLIProxyAPI отклонил первый клиентский ключ access.api-keys")
    return key


def panel_ready(role, management):
    if role == "management":
        status, page, _ = request(PANEL_PORT, "/management.html")
        if status != 200 or b"CLI Proxy API Management Center" not in page:
            return False
        status, data, _ = request(PANEL_PORT, MANAGEMENT, management)
        return status == 200 and json.loads(data).get("server", {}).get("port") == CPA_PORT
    status, data, _ = request(PANEL_PORT, "/api/healthz")
    return status == 200 and json.loads(data).get("cpa_connected") is True


def configure_proxy(target, management, apply):
    if target is None:
        return
    status, data, etag = request(CPA_PORT, MANAGEMENT, management)
    require(status == 200 and etag, "Не удалось получить версию конфига CPA")
    if json.loads(data).get("requests", {}).get("proxy-url", "") == target:
        return
    require(apply, "Глобальный прокси CPA отличается от config.env")
    patch = {"requests": {"proxy-url": target}}
    status, _, _ = request(CPA_PORT, MANAGEMENT, management, patch, etag)
    require(status == 200, f"CPA отклонил изменение прокси (HTTP {status}). Повторите deploy")
    configure_proxy(target, management, False)


def exit_ip(port):
    """SOCKS5 CONNECT with remote DNS, then HTTPS with certificate validation."""
    host = "api.ipify.org"
    with socket.create_connection(("127.0.0.1", port), timeout=15) as sock:
        sock.sendall(b"\x05\x01\x00")
        require(sock.recv(2, socket.MSG_WAITALL) == b"\x05\x00", "SOCKS5 handshake")
        sock.sendall(bytes([5, 1, 0, 3, len(host)]) + host.encode() + b"\x01\xbb")
        reply = sock.recv(4, socket.MSG_WAITALL)
        require(len(reply) == 4 and reply[:3] == b"\x05\x00\x00", "SOCKS5 CONNECT")
        size = {1: 4, 4: 16}.get(reply[3])
        if reply[3] == 3:
            size = int.from_bytes(sock.recv(1), "big")
        require(size and len(sock.recv(size + 2, socket.MSG_WAITALL)) == size + 2, "SOCKS5 addr")
        with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as tls:
            tls.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                require(response.status == 200, "ipify")
                return ipaddress.ip_address(response.read(128).decode().strip())


def main(command):
    if command == "cpa":
        require(request(CPA_PORT, "/healthz")[0] == 200, "CPA")
        return
    if command == "management":
        conn = http.client.HTTPConnection("127.0.0.1", PANEL_PORT, timeout=4)
        try:
            conn.request("HEAD", "/management.html")
            require(conn.getresponse().status == 200, "Management Center")
        finally:
            conn.close()
        return
    if command == "omc":
        require(request(PANEL_PORT, "/api/healthz")[0] == 200, "Oh My CPA")
        return
    if command == "xray":
        config = json.loads(Path("/etc/claude-vps/xray.json").read_text())
        ports = {entry["tag"]: entry["port"] for entry in config["inbounds"]}
        require(ports and socks_ready(ports), "Xray")
        return
    if command == "caddy":
        for port in (8080, 8443):
            with socket.create_connection(("127.0.0.1", port), timeout=2):
                pass
        return
    params = json.load(sys.stdin)
    if command == "client-key":
        # deploy.py captures this response through a private pipe.
        json.dump(client_key(params["management"]), sys.stdout)
        return
    ports = params["ports"]
    wait("локальные SOCKS5", lambda: socks_ready(ports), 12)
    if command == "exits":
        require(ports, "Нет активных выходов")
        failed = []
        for name, port in ports.items():
            try:
                actual = str(exit_ip(port))
                expected = params.get("expected", {}).get(name)
                print(name, "получен", actual, "ожидался " + expected if expected else "", flush=True)
                if expected and expected != actual:
                    failed.append(name)
            except (OSError, ValueError, http.client.HTTPException):
                failed.append(name)
        require(not failed, "Ошибка проверки: " + ", ".join(failed))
        return
    wait("CLIProxyAPI", lambda: cpa_config(params["management"]), 10)
    wait("подключение панели к CPA", lambda: panel_ready(params["role"], params["management"]), 45)
    configure_proxy(params["target"], params["management"], command == "apply")


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except (OSError, ValueError, http.client.HTTPException) as exc:
        sys.exit(f"Проверка не прошла. {exc}")

"""Issue per-name certificates and stage a complete private Nginx configuration."""
import os
import socket
import ssl
import stat
import tempfile
import time
from pathlib import Path

import host
from reverse_proxy import nginx
from settings import STATE, domains, private, require

ETC = host.ETC / "nginx"
WEB = STATE / "acme-www"
ACME = STATE / "acme"
RUN = STATE / "run"


def sockets(*, prepare=False):
    """Only Xray can create its socket. Only the Nginx UID can create the stub."""
    if prepare:
        host.directory(RUN)
    require(not RUN.is_symlink() and RUN.is_dir() and RUN.stat().st_mode & 0o077 == 0,
            "Проверьте state/run")
    for role, uid, mode in (("xray", os.geteuid(), 0o2710), ("stub", host.UID, 0o700)):
        path = RUN / role
        if prepare and not path.exists():
            host.directory(path)
            if os.geteuid() == 0:
                os.chown(path, uid, host.GID)
            path.chmod(mode)
        info = path.lstat()
        require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == mode
                and info.st_uid == uid and info.st_gid == host.GID, f"Неверные права каталога {path}")
        sock = path / (role + ".sock")
        if sock.exists() or sock.is_symlink():
            st = sock.lstat()
            require(stat.S_ISSOCK(st.st_mode) and st.st_uid == uid and st.st_gid == host.GID
                    and (role != "xray" or stat.S_IMODE(st.st_mode) == 0o660),
                    f"Проверьте тип и права {sock}")


def issue(name):
    # Existing certificates managed outside this project are never overwritten.
    supplied = STATE / "certificates" / name
    if supplied.exists():
        return (supplied / "fullchain.pem").read_text(), private(supplied / "privkey.pem")
    host.directory(ACME)
    # Certbot creates public HTTP-01 challenges as root. The private ACME parent stays 0700.
    host.run("certbot", "certonly", "--webroot", "-w", WEB, "--config-dir", ACME / "config",
             "--work-dir", ACME / "work", "--logs-dir", ACME / "logs", "--cert-name", name, "-d", name,
             "--non-interactive", "--agree-tos", "--register-unsafely-without-email", "--keep-until-expiring", umask=0o022)
    live = ACME / "config/live" / name
    return (live / "fullchain.pem").read_text(), (live / "privkey.pem").read_text()


def command(image, path, *, bootstrap=False):
    args = ["docker", "run", "--rm", "--network", "host" if bootstrap else "none",
            "--read-only", "--cap-drop", "ALL", "--cap-add", "NET_BIND_SERVICE", "--cap-add", "SETUID", "--cap-add", "SETGID",
            "--security-opt", "no-new-privileges", "--tmpfs", "/tmp:mode=1777",
            "--tmpfs", f"/run/proxy:uid={host.UID},gid={host.GID},mode=0700",
            "--tmpfs", f"/run/stub:uid={host.UID},gid={host.GID},mode=0700",
            "-v", f"{path}:/etc/cvps:ro", "-v", f"{WEB}:/var/www/acme:ro", "--entrypoint", "/usr/bin/setpriv"]
    if bootstrap:
        args.append("-d")
    args.extend([image, f"--reuid={host.UID}", f"--regid={host.GID}", "--clear-groups",
                 "--inh-caps=+net_bind_service", "--ambient-caps=+net_bind_service",
                 "/usr/sbin/nginx", "-e", "stderr", "-c", "/etc/cvps/nginx.conf"])
    return args + (["-g", "daemon off;"] if bootstrap else ["-t"])


def stage(cfg, image, live):
    host.directory(ETC, service=True)
    host.directory(WEB, service=True)
    with tempfile.TemporaryDirectory(dir=STATE) as work:
        tmp = Path(work)
        host.directory(tmp, service=True)
        helper = None
        files = {"nginx.conf": nginx(cfg)}
        try:
            if not live and any(not (STATE / "certificates" / n).exists() for n in domains(cfg)):
                host.atomic(tmp / "nginx.conf", nginx(cfg, True), service=True)
                host.run(*command(image, tmp))
                helper = host.run(*command(image, tmp, bootstrap=True), capture=True).strip()
            for name in domains(cfg):
                files[name + ".crt"], files[name + ".key"] = issue(name)
        finally:
            if helper:
                host.run("docker", "stop", helper, capture=True)
        for name, value in files.items():
            host.atomic(tmp / name, value, service=True)
        host.run(*command(image, tmp))
    return {ETC / name: value for name, value in files.items()}


def test_active():
    # docker exec --user drops NET_BIND_SERVICE. Use the same setpriv entrypoint
    # as the master, in a disposable namespace without the live sockets.
    host.run(*command(host.current_env()["CVPS_NGINX"], ETC))


def reload_nginx():
    test_active()
    host.compose("exec", "-T", "--user", host.USER, "nginx", "nginx", "-c", "/etc/cvps/nginx.conf", "-s", "reload")


def verify(cfg):
    sockets()
    require((ETC / "nginx.conf").read_text() == nginx(cfg), "Изменён nginx.conf. Выполните deploy")
    test_active()
    for role in ("cpa", "metrics"):
        if (role == "cpa" and (cfg["PANEL_DOMAIN"] or cfg["API_DOMAIN"])) or (
                role == "metrics" and cfg["METRICS_ENABLED"] == "true"):
            host.compose("exec", "-T", "--user", host.USER, "nginx", "sh", "-ec",
                         f'test -S /run/proxy/{role}.sock && test "$(stat -c %a /run/proxy)" = 700')
    for name in domains(cfg):
        # Test the stub directly during renewal, even with the node offline.
        check_certificate(name, stub=name == cfg["REMNA_NODE_DOMAIN"])


def check_certificate(name, *, stub=False):
    context = ssl.create_default_context()
    leaf = (ETC / (name + ".crt")).read_text().split("-----END CERTIFICATE-----")[0]
    expected = ssl.PEM_cert_to_DER_cert(leaf + "-----END CERTIFICATE-----")
    for _ in range(20):
        with socket.socket(socket.AF_UNIX if stub else socket.AF_INET) as client:
            client.settimeout(4)
            try:
                if stub:
                    client.connect(str(RUN / "stub/stub.sock"))
                    client.sendall(b"PROXY TCP4 127.0.0.1 127.0.0.1 12345 443\r\n")
                else:
                    client.connect(("127.0.0.1", 443))
                with context.wrap_socket(client, server_hostname=name) as sock:
                    if sock.getpeercert(binary_form=True) == expected:
                        break
            except (FileNotFoundError, ConnectionError):
                # The new workers may not have opened the stub socket yet.
                pass
        time.sleep(0.25)
    else:
        raise ValueError(f"Nginx не применил сертификат {name}")


def publish(files, changes):
    for path, value in files.items():
        require(not path.is_symlink(), "Недопустимая ссылка в конфигурации Nginx")
        previous = path.read_text() if path.exists() else None
        if previous != value:
            changes[path] = previous
            host.atomic(path, value, service=True)


def renew(cfg):
    if cfg["DEPLOY_MODE"] != "host" or not domains(cfg):
        return
    files = stage(cfg, host.current_env()["CVPS_NGINX"], True)
    changes = {}
    try:
        publish(files, changes)
        if changes:
            reload_nginx()
        verify(cfg)
    except (Exception, KeyboardInterrupt):
        for path, old in changes.items():
            if old is None:
                path.unlink(missing_ok=True)
            else:
                host.atomic(path, old, service=True)
        if changes:
            reload_nginx()
        raise

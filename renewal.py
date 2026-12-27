"""Install Certbot when needed and manage this checkout's renewal timer."""
import os
import re
import shutil
from pathlib import Path

import host
from settings import ROOT, STATE, domains, require

SYSTEM = Path("/etc/systemd/system")
TEMPLATES = ROOT / "examples/systemd"
SERVICE = "cvps-renew.service"
TIMER = "cvps-renew.timer"


def acme_domains(cfg):
    if cfg["DEPLOY_MODE"] != "host":
        return []
    return [name for name in domains(cfg) if not (STATE / "certificates" / name).exists()]


def ensure_certbot():
    if shutil.which("certbot"):
        return
    print("Устанавливаю Certbot через APT", flush=True)
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    host.run("apt-get", "update", env=env, umask=0o022)
    host.run("apt-get", "install", "-y", "--no-remove", "certbot", env=env, umask=0o022)
    require(shutil.which("certbot"), "После установки не найден certbot")


def units():
    service = (TEMPLATES / SERVICE).read_text()
    path = str(ROOT)
    require(path.isprintable() and path == path.rstrip() and not path.endswith("\\"),
            "Недопустимый путь установки для systemd")
    # Keep compatibility with the original hand-installed units. For unusual
    # paths avoid parsing the directory as an ExecStart command line.
    if not re.fullmatch(r"[a-zA-Z0-9_./-]+", path):
        service = service.replace("ExecStart=/root/automation-vps/deploy.sh", "ExecStart=/bin/sh ./deploy.sh")
    return {SYSTEM / SERVICE: service.replace("/root/automation-vps", path.replace("%", "%%")),
            SYSTEM / TIMER: (TEMPLATES / TIMER).read_text()}


def properties(name):
    output = host.run("systemctl", "show", name, "-p", "FragmentPath", "-p", "DropInPaths",
                      "-p", "LoadState", "-p", "UnitFileState", "-p", "ActiveState",
                      "-p", "NeedDaemonReload", capture=True)
    return dict(line.split("=", 1) for line in output.splitlines() if "=" in line)


def inspect(files, *, missing_ok=False):
    states = {}
    for path, content in files.items():
        missing = missing_ok and not path.exists()
        require(not path.is_symlink() and (missing or path.is_file() and path.read_bytes() == content.encode()),
                f"Проверьте {path}. Файл отсутствует или отличается от шаблона этой установки")
        info = properties(path.name)
        loaded = info.get("FragmentPath") == str(path) and info.get("LoadState") == "loaded"
        absent = info.get("LoadState") == "not-found" and not info.get("FragmentPath")
        require(not info.get("DropInPaths") and (loaded or missing_ok and absent),
                f"Конфликт systemd для {path.name}. Проверьте путь службы и дополнительные настройки")
        states[path.name] = info
    return states


def timer_state(states):
    timer = states[TIMER]
    return timer.get("UnitFileState") == "enabled", timer.get("ActiveState") == "active"


def verify():
    require(shutil.which("certbot"), "Не найден certbot. Выполните deploy")
    states = inspect(units())
    require(all(s.get("NeedDaemonReload") != "yes" for s in states.values()),
            "Конфигурация systemd изменилась. Выполните deploy")
    require(all(timer_state(states)), f"Таймер {TIMER} выключен или не запущен. Выполните deploy")


class Change:
    """Check ownership before cutover. Activate only after HTTPS is healthy."""

    def __init__(self, enabled):
        self.enabled = enabled
        self.created = []
        self.changed = False
        self.before = (False, False)
        if not enabled and not (SYSTEM / SERVICE).is_file():
            return
        self.files = units()
        try:
            states = inspect(self.files, missing_ok=enabled)
        except ValueError:
            # A different installation's timer is never ours to stop.
            if enabled:
                raise
            return
        self.before = timer_state(states)
        self.reload = any(s["LoadState"] == "not-found" or s.get("NeedDaemonReload") == "yes"
                          for s in states.values())

    def apply(self):
        if not self.enabled and not any(self.before):
            return
        if self.enabled:
            for path, content in self.files.items():
                if not path.exists():
                    host.atomic(path, content, mode=0o644)
                    self.created.append(path)
            if self.created or self.reload:
                host.run("systemctl", "daemon-reload")
        if self.before != (self.enabled, self.enabled):
            # A build or ACME challenge can take time. Recheck before enabling or stopping a unit.
            inspect(self.files)
            self.changed = True
            host.run("systemctl", "enable" if self.enabled else "disable", "--now", TIMER)
        if self.enabled:
            verify()
            print("Автопродление включено:", TIMER)

    def rollback(self):
        if self.changed:
            enabled, active = self.before
            host.run("systemctl", "enable" if enabled else "disable", TIMER)
            host.run("systemctl", "start" if active else "stop", TIMER)
        if self.created:
            for path in self.created:
                path.unlink(missing_ok=True)
            host.run("systemctl", "daemon-reload")

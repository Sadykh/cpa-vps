"""Exercise ACME deployment without modifying the host or requesting certificates."""
import subprocess
import sys
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import preflight
import renewal
from settings import OPTIONS


HOST = OPTIONS | dict(DEPLOY_MODE="host", API_DOMAIN="api.test", PANEL_DOMAIN="")
CERTBOT = "/usr/bin/certbot"


class Packages(unittest.TestCase):
    def test_select_names(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(renewal, "STATE", Path(tmp)):
            self.assertEqual(renewal.acme_domains(HOST | dict(DEPLOY_MODE="legacy")), [])
            self.assertEqual(renewal.acme_domains(HOST | dict(API_DOMAIN="")), [])
            self.assertEqual(renewal.acme_domains(HOST | dict(PANEL_DOMAIN="api.test")), ["api.test"])
            (Path(tmp) / "certificates/api.test").mkdir(parents=True)
            self.assertEqual(renewal.acme_domains(HOST), [])
            mixed = HOST | dict(PANEL_DOMAIN="panel.test", REMNA_NODE_ENABLED="true",
                                REMNA_NODE_DOMAIN="node.test", METRICS_ENABLED="true", METRICS_DOMAIN="m.test")
            self.assertEqual(renewal.acme_domains(mixed), ["m.test", "node.test", "panel.test"])

    def test_preflight_never_installs(self):
        with ExitStack() as stack:
            stack.enter_context(patch.object(renewal, "STATE", Path(stack.enter_context(tempfile.TemporaryDirectory()))))
            stack.enter_context(patch("sys.platform", "linux"))
            stack.enter_context(patch("os.geteuid", return_value=0))
            stack.enter_context(patch("importlib.util.find_spec", return_value=True))
            stack.enter_context(patch.object(Path, "is_dir", return_value=True))
            for name in ("addresses", "address_errors", "port_errors"):
                stack.enter_context(patch.object(preflight, name, return_value=[]))
            run = stack.enter_context(patch("host.run"))
            missing = {"certbot"}
            stack.enter_context(patch("shutil.which", side_effect=lambda exe: exe not in missing))
            self.assertEqual(preflight.inspect(HOST, [], {}), [])
            missing.update(("apt-get", "systemctl"))
            self.assertIn("apt-get, systemctl", preflight.inspect(HOST, [], {})[0])
            self.assertEqual(preflight.inspect(HOST, [], {}, proxy_only=True), [])
            self.assertEqual(preflight.inspect(HOST | dict(API_DOMAIN=""), [], {}), [])
            missing.difference_update(("certbot", "systemctl"))
            self.assertEqual(preflight.inspect(HOST, [], {}), [])
            run.assert_not_called()

    def test_install_once(self):
        with patch("shutil.which", side_effect=[None, CERTBOT, CERTBOT]), patch("host.run") as run:
            renewal.ensure_certbot()
            renewal.ensure_certbot()
            self.assertEqual([c.args for c in run.call_args_list], [
                ("apt-get", "update"), ("apt-get", "install", "-y", "--no-remove", "certbot")])
            for call in run.call_args_list:
                self.assertEqual(call.kwargs["umask"], 0o022)
                self.assertEqual(call.kwargs["env"]["DEBIAN_FRONTEND"], "noninteractive")

    def test_install_failure(self):
        with patch("shutil.which", return_value=None), patch("host.run") as run:
            with self.assertRaisesRegex(ValueError, "certbot"):
                renewal.ensure_certbot()
            run.side_effect = subprocess.CalledProcessError(100, "apt-get")
            with self.assertRaises(subprocess.CalledProcessError):
                renewal.ensure_certbot()


class Timer(unittest.TestCase):
    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        self.system = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.service = self.system / renewal.SERVICE
        self.timer = self.system / renewal.TIMER
        stack.enter_context(patch.object(renewal, "SYSTEM", self.system))
        stack.enter_context(patch.object(renewal, "ROOT", Path("/srv/cpa")))
        stack.enter_context(patch("shutil.which", return_value=CERTBOT))
        self.run = stack.enter_context(patch("host.run", side_effect=self.systemctl))
        self.changes = []
        self.enabled = self.active = False

    def systemctl(self, cmd, action, *args, **kwargs):
        self.assertEqual(cmd, "systemctl")
        if action == "show":
            path = self.system / args[0]
            if not path.exists():
                return "LoadState=not-found\nFragmentPath=\n"
            return (f"LoadState=loaded\nFragmentPath={path}\nDropInPaths=\n"
                    f"UnitFileState={'enabled' if self.enabled else 'disabled'}\n"
                    f"ActiveState={'active' if self.active else 'inactive'}\n")
        self.changes.append(action)
        if action == "daemon-reload":
            return
        self.assertEqual(args[-1], renewal.TIMER)
        if action in ("enable", "disable"):
            self.enabled = action == "enable"
        if "--now" in args or action in ("start", "stop"):
            self.active = action in ("enable", "start")

    def test_install_redeploy_and_stop(self):
        renewal.Change(False).apply()
        self.run.assert_not_called()
        renewal.Change(True).apply()
        self.assertIn("WorkingDirectory=/srv/cpa\nExecStart=/srv/cpa/deploy.sh renew", self.service.read_text())
        self.assertIn("Persistent=true", self.timer.read_text())
        self.assertEqual(self.service.stat().st_mode & 0o777, 0o644)
        renewal.Change(True).apply()
        self.assertEqual(self.changes, ["daemon-reload", "enable"])
        self.active = False
        with self.assertRaisesRegex(ValueError, "cvps-renew.timer"):
            renewal.verify()
        renewal.Change(True).apply()
        self.assertTrue(self.active)
        stop = renewal.Change(False)
        stop.apply()
        self.assertFalse(self.active or self.enabled)
        stop.rollback()
        self.assertTrue(self.active and self.enabled)

    def test_template_and_path(self):
        with patch.object(renewal, "ROOT", Path("/root/automation-vps")):
            for path, content in renewal.units().items():
                self.assertEqual(content, (renewal.TEMPLATES / path.name).read_text())
                path.write_text(content)
            renewal.Change(True).apply()
            self.assertEqual(self.changes, ["enable"])
        with patch.object(renewal, "ROOT", Path("/srv/one two%u")):
            unit = renewal.units()[self.service]
            self.assertIn("WorkingDirectory=/srv/one two%%u\nExecStart=/bin/sh ./deploy.sh renew", unit)
        with patch.object(renewal, "ROOT", Path("/srv/one\nExecStart=/bin/false")):
            with self.assertRaises(ValueError):
                renewal.units()

    def test_foreign_units_are_untouched(self):
        self.service.write_text("custom")
        self.enabled = self.active = True
        with self.assertRaisesRegex(ValueError, "cvps-renew.service"):
            renewal.Change(True)
        renewal.Change(False).apply()
        self.assertEqual(self.service.read_text(), "custom")
        self.timer.symlink_to(self.service)
        self.service.write_text(renewal.units()[self.service])
        with self.assertRaisesRegex(ValueError, "cvps-renew.timer"):
            renewal.Change(True)
        self.assertTrue(self.timer.is_symlink())
        for extra in (dict(DropInPaths="/override.conf"), dict(FragmentPath="/usr/lib/systemd/system/other")):
            info = dict(LoadState="loaded", FragmentPath=str(self.service)) | extra
            with patch.object(renewal, "properties", return_value=info):
                with self.assertRaisesRegex(ValueError, "Конфликт"):
                    renewal.Change(True)
                renewal.Change(False).apply()
        self.assertFalse(self.changes)

    def test_rollback_partial_enable(self):
        self.service.write_text(renewal.units()[self.service])
        change = renewal.Change(True)
        with patch.object(renewal, "verify", side_effect=ValueError("test")):
            with self.assertRaisesRegex(ValueError, "test"):
                change.apply()
        self.assertTrue(self.enabled and self.active)
        change.rollback()
        self.assertFalse(self.enabled or self.active)
        self.assertTrue(self.service.exists())
        self.assertFalse(self.timer.exists())
        self.assertEqual(self.changes[-1], "daemon-reload")

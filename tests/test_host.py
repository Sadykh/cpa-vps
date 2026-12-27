import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import deploy
import host
import preflight
import settings as s
import wizard

DEFAULT = (s.ROOT / "config.env.example").read_text()
ROWS = s.parse_outbounds((s.ROOT / "examples/host-outbounds.json").read_text())
NODE = dict(REMNA_NODE_ENABLED="true", REMNA_NODE_DOMAIN="node.test", REMNA_PANEL_IP="192.0.2.1")
METRICS = dict(METRICS_ENABLED="true", METRICS_DOMAIN="m.test", METRICS_ALLOW="2001:db8::1")


def config(rows=(), **kw):
    d = {k: v for k, v in (line.split("=", 1) for line in DEFAULT.splitlines() if line and line[0] != "#")}
    return s.parse_env("\n".join(f"{k}={v}" for k, v in (d | kw).items()), rows)


class Options(unittest.TestCase):
    def test_defaults_and_legacy(self):
        self.assertEqual(config()["DEPLOY_MODE"], "host")
        self.assertFalse(s.domains(config()))
        self.assertEqual(s.parse_env(DEFAULT.replace("DEPLOY_MODE=host", ""), [])["DEPLOY_MODE"], "legacy")
        for extra in [NODE, METRICS, dict(CPA_SHARED_DOMAIN="true")]:
            with self.assertRaisesRegex(ValueError, "миграцию"):
                config(DEPLOY_MODE="legacy", **extra)
        with self.assertRaisesRegex(ValueError, "миграцию"):
            config(ROWS, DEPLOY_MODE="legacy")

    def test_domains_and_ports(self):
        api = dict(API_DOMAIN="a.test", PANEL_DOMAIN="a.test", PANEL_ALLOW="192.0.2.1")
        self.assertEqual(s.domains(config(**api, CPA_SHARED_DOMAIN="true", **NODE, **METRICS)),
                         ["a.test", "m.test", "node.test"])
        for kw in [api, dict(CPA_SHARED_DOMAIN="true"), dict(REMNA_NODE_ENABLED="true"),
                   NODE | {"REMNA_NODE_PORT": "10801"}, NODE | {"REMNA_PANEL_IP": "10.0.0.2/32"},
                   NODE | {"REMNA_NODE_PORT": "9100"}, NODE | {"API_DOMAIN": "node.test"},
                   METRICS | {"METRICS_ALLOW": ""}, METRICS | {"METRICS_ALLOW": "::/0"},
                   METRICS | {"API_DOMAIN": "m.test"}, {"DEPLOY_MODE": "auto"}, {"METRICS_ENABLED": "yes"}]:
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                config(ROWS, **kw)

    def test_bad_rows(self):
        for row in [dict(ROWS[0], outbound={}), {"name": "a", "port": 10801},
                    *(dict(ROWS[0], local_ip=ip) for ip in ("0.0.0.0", "127.0.0.1", "169.254.1.1",
                                                            "10.0.0.1", "224.1.2.3", "::1", 1, None))]:
            with self.assertRaises(ValueError):
                s.parse_outbounds(json.dumps([row]))

    def test_wizard(self):
        rows = []
        answers = ["2", "a.test", "a.test", "да", "192.0.2.1", "да", "node.test", "192.0.2.2", "",
                   "ip", "", "да", "m.test", "2001:db8::1"]
        with patch("builtins.input", side_effect=answers), patch("getpass.getpass", return_value="hidden"), \
                patch("preflight.available_ips", return_value=["8.8.8.8"]), patch("builtins.print"):
            raw, secret = wizard.configure(DEFAULT, rows, False)
            self.assertEqual(secret, "hidden")
            self.assertNotIn(secret, raw)
            self.assertEqual(s.parse_env(raw, rows)["CPA_PROXY"], "ip1")
            self.assertEqual(rows[0]["port"], 10801)
        with patch("builtins.input", return_value=""), patch("builtins.print"):
            self.assertEqual(wizard.configure(raw, rows, True), (raw, None))
        with patch("builtins.input", side_effect=["", "-", "-", "нет", "direct", "нет"]), patch("builtins.print"):
            disabled, _ = wizard.configure(raw, rows, True)
            self.assertFalse(s.domains(s.parse_env(disabled, rows)))

    def test_cancel_after_key(self):
        with tempfile.TemporaryDirectory() as work, patch("deploy.ROOT", Path(work)), \
                patch("deploy.ETC", Path(work) / "etc"), patch("builtins.print"), \
                patch("getpass.getpass", return_value="secret"), \
                patch("builtins.input", side_effect=["", "", "", "да", "node.test", "192.0.2.1", "", KeyboardInterrupt()]):
            (Path(work) / "config.env.example").write_text(DEFAULT)
            with self.assertRaises(SystemExit):
                deploy.init(True)
            self.assertEqual(os.listdir(work), ["config.env.example"])

    def test_network_inventory(self):
        with patch("preflight.resolve", return_value={"192.0.2.1", "2001:db8::2"}):
            self.assertIn("AAAA", preflight.address_errors(config(**METRICS), [], {"192.0.2.1"})[0])
        with patch("preflight.role_pids", return_value={1: "cpa"}), \
                patch("preflight.listeners", return_value=[("tcp", "::", 8317, {1}), ("tcp", "*", 18317, {2})]):
            self.assertEqual(len(preflight.port_errors(config(), [], {}, verify=True)), 2)

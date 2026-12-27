import importlib.util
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


class HostNetwork(unittest.TestCase):
    def test_compose_host(self):
        for role in ("omc", "management"):
            for extra in ("", ",xray"):
                data = subprocess.check_output(["docker", "compose", "-p", "cvps-preview", "-f", "compose.host.yaml",
                                                "--env-file", os.devnull, "config", "--format", "json"],
                                               cwd=s.ROOT, env=dict(os.environ, COMPOSE_PROFILES=role+extra))
                services = json.loads(data)["services"]
                self.assertEqual(set(services), {"cpa", role} | ({"xray"} if extra else set()))
                for service in services.values():
                    self.assertEqual(service["network_mode"], "host")
                    self.assertEqual(service["cap_drop"], ["ALL"])
                    self.assertNotIn("ports", service)
                    self.assertNotIn("privileged", service)
                if role == "management":
                    self.assertEqual(services[role]["environment"]["UI_BIND"], "127.0.0.1")
        self.assertIn("127.0.0.1:18317", s.omc_config(config()))
        self.assertNotEqual(host.image_tag("cpa", "arm64", "host"), host.image_tag("cpa", "arm64"))

    def test_migration_guard(self):
        with patch("host.current_env", return_value={"COMPOSE_PROFILES": "omc"}), patch("deploy.prepare") as prepare:
            with self.assertRaisesRegex(ValueError, "миграции"):
                deploy.deploy(config(), [])
            prepare.assert_not_called()
        raw = DEFAULT.replace("DEPLOY_MODE=host", "DEPLOY_MODE=legacy") + "# preserved\n"
        self.assertEqual(deploy.migration_settings(raw).count("DEPLOY_MODE="), 1)
        self.assertTrue(deploy.migration_settings(raw).endswith("# preserved\n"))

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "Install python3-yaml for host migration tests")
    def test_yaml_migration(self):
        import cpa_config
        raw = s.initial_cpa("server", "mgmt", "key", "proxy") + "# custom\n"
        local = cpa_config.loopback(raw)
        self.assertEqual(local, raw.replace("0.0.0.0", "127.0.0.1"))
        self.assertEqual(local, cpa_config.loopback(local))
        for bad in [raw + "server: {}\n", raw.replace("  port:", "  host: foo\n  port:"),
                    raw.replace("false", "true"), raw.replace("  host:", "  bind:"),
                    raw + "broken: [\n", raw.replace('host: "', 'host: &addr "'), raw+"---\n{}"]:
            with self.assertRaisesRegex(ValueError, "config.yaml"):
                cpa_config.loopback(bad)

    def test_host_owner(self):
        item = {"State": {"Running": True, "Restarting": False, "Health": {"Status": "healthy"}},
                "HostConfig": {"NetworkMode": "host"}}
        items = {"cpa": item, "omc": item}
        ports = [("tcp", "127.0.0.1", 8317, {111}), ("tcp", "127.0.0.1", 18317, {112})]
        with patch("preflight.role_pids", return_value={111: "cpa", 112: "omc"}), \
                patch("preflight.listeners", return_value=ports):
            deploy.check_network(items, items, config())
            for wrong in [("tcp", "::", 54545, {111}), ("tcp", "0.0.0.0", 8317, {111}),
                          ("tcp", "127.0.0.1", 18317, {111}), ("tcp", "127.0.0.1", 8317, set())]:
                with patch("preflight.listeners", return_value=ports + [wrong]), self.assertRaises(ValueError):
                    deploy.check_network(items, items, config())


class Ingress(unittest.TestCase):
    def test_select_services(self):
        import reverse_proxy
        self.assertEqual(reverse_proxy.nginx(config()), "")
        self.assertEqual(deploy.services(config(), []), ["cpa", "omc"])
        cfg = config(API_DOMAIN="api.test", PANEL_DOMAIN="ui.test", PANEL_ALLOW="192.0.2.1")
        self.assertEqual(deploy.services(cfg, []), ["cpa", "omc", "nginx"])
        self.assertNotIn("ssl_certificate", reverse_proxy.nginx(cfg, True))
        self.assertNotIn("metrics.sock", reverse_proxy.nginx(cfg))
        self.assertNotIn("cpa:8317", reverse_proxy.nginx(cfg))
        self.assertIn("proxy_buffering off", reverse_proxy.nginx(cfg))
        self.assertIn("proxy_read_timeout 1h", reverse_proxy.nginx(cfg))
        self.assertNotIn("18317", reverse_proxy.nginx(config(API_DOMAIN="api.test")))
        self.assertNotIn(":8317", reverse_proxy.nginx(config(PANEL_DOMAIN="ui.test", PANEL_ALLOW="192.0.2.1")))

    def test_renew_rollback(self):
        import tls
        with tempfile.TemporaryDirectory() as work:
            crt = Path(work) / "name.crt"
            crt.write_text("before")
            with patch("tls.stage", return_value={crt: "new"}), \
                    patch("host.current_env", return_value={"CVPS_NGINX": "image"}), \
                    patch("tls.reload_nginx") as reload_nginx, \
                    patch("tls.verify", side_effect=ValueError("test failure")), self.assertRaises(ValueError):
                tls.renew(config(API_DOMAIN="api.test"))
            self.assertEqual(crt.read_text(), "before")
            self.assertEqual(reload_nginx.call_count, 2)


class FixedSource(unittest.TestCase):
    def test_render_and_inventory(self):
        data = s.xray(ROWS)
        self.assertEqual(data["outbounds"][0]["protocol"], "blackhole")
        for idx, row in enumerate(ROWS[:2], 1):
            self.assertEqual(data["outbounds"][idx]["sendThrough"], row["local_ip"])
            self.assertEqual(data["outbounds"][idx]["protocol"], "freedom")
        self.assertEqual(data["outbounds"][3]["protocol"], "socks")
        self.assertEqual(len(preflight.address_errors(config(), ROWS, set())), 2)
        self.assertEqual(s.urls(ROWS), s.urls(list(reversed(ROWS))))
        self.assertFalse(any(i["settings"]["udp"] for i in data["inbounds"]))

    def test_mismatch_and_warning(self):
        import checks
        params = dict(ports={"ip1": 10801}, expected={"ip1": "203.0.113.1"})
        with patch("checks.json.load", return_value=params), patch("checks.socks_ready", return_value=True), \
                patch("checks.exit_ip", return_value="203.0.113.2"), patch("builtins.print"):
            with self.assertRaisesRegex(ValueError, "ip1"):
                checks.main("exits")
        with tempfile.TemporaryDirectory() as work, patch("deploy.ETC", Path(work)), patch("builtins.print") as log:
            (Path(work) / "xray.json").write_text(json.dumps(s.xray(ROWS)))
            deploy.warn_ports(ROWS)
            log.assert_not_called()
            deploy.warn_ports(ROWS[1:])
            self.assertIn("10801", log.call_args.args[0])


class Monitoring(unittest.TestCase):
    def test_components_and_snippet(self):
        cfg = config(**METRICS)
        self.assertIn('"m.test:443"', s.prometheus(cfg))
        self.assertIn("scheme: https", s.prometheus(cfg))
        self.assertEqual(s.prometheus(config()), "")
        self.assertNotIn("node-exporter", deploy.services(config(), []))
        self.assertEqual(deploy.services(cfg, []), ["cpa", "omc", "nginx", "node-exporter"])
        env = deploy.environment(cfg, [], {}, "amd64")
        result = subprocess.check_output(["docker", "compose", "-f", "compose.host.yaml", "--env-file", os.devnull,
                                          "config", "--format", "json"], cwd=s.ROOT, env=os.environ | env)
        services = json.loads(result)["services"]
        exporter = services["node-exporter"]
        self.assertEqual(exporter["image"], env["CVPS_NODE_EXPORTER"])
        self.assertEqual(exporter["pid"], "host")
        self.assertEqual(exporter["network_mode"], "host")
        self.assertEqual(len(exporter["volumes"]), 1)
        root = exporter["volumes"][0]
        self.assertEqual((root["source"], root["target"]), ("/", "/host"))
        self.assertTrue(root["read_only"])
        self.assertEqual(root["bind"]["propagation"], "rslave")
        self.assertIn("--web.listen-address=127.0.0.1:9100", exporter["command"])
        self.assertNotIn("depends_on", services["nginx"])
        self.assertNotIn("depends_on", exporter)

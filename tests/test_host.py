import importlib.util
import json
import os
import shutil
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
    @unittest.skipUnless(shutil.which("docker"), "Requires Docker CLI")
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
    @unittest.skipUnless(shutil.which("docker"), "Requires Docker CLI")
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


class Operations(unittest.TestCase):
    def test_log_summary_omits_raw_data(self):
        result = subprocess.CompletedProcess([], 0, stdout=b"ERROR 401 token=private-key\nhttps://user:pass@proxy.test\n")
        with patch("deploy.containers", return_value={"cpa": {"Id": "id"}}), \
                patch("subprocess.run", return_value=result), patch("builtins.print") as log:
            deploy.diagnostics()
            self.assertIn("error", str(log.call_args))
            self.assertNotIn("private-key", str(log.call_args))
            self.assertNotIn("proxy.test", str(log.call_args))

    def test_proxy_only_never_removes_other_components(self):
        with patch("deploy.containers", return_value=dict.fromkeys(["nginx", "node-exporter", "xray", "cpa"])), \
                patch("deploy.compose") as compose:
            deploy.start(["cpa"], True)
            compose.assert_called_once_with("--profile", "*", "rm", "-sf", "xray")
            compose.reset_mock()
            deploy.start(["xray", "cpa"], True)
            self.assertEqual(compose.call_count, 1)
            self.assertEqual(compose.call_args.args[-2:], ("--no-deps", "xray"))

    def test_backup_integrity(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "vps.tar.gz.age"
            path.write_text("age-encryption.org/v1\n")
            checksums = path.parent / "SHA256SUMS"
            checksums.write_text(f"{host.digest(path)}  {path.name}\n")
            deploy.check_backup(path)
            path.write_text("age-encryption.org/v1\nchanged")
            with self.assertRaisesRegex(ValueError, "сумма"):
                deploy.check_backup(path)

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("ss"), "Requires Linux iproute2")
    def test_linux_ss_detects_conflict(self):
        import socket
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            sock.listen()
            port = sock.getsockname()[1]
            self.assertIn(("tcp", "127.0.0.1", port, {os.getpid()}), list(preflight.listeners()))
            errors = preflight.port_errors(config(), [dict(ROWS[0], port=port)], {})
            self.assertTrue(any(str(port) in msg and "xray" in msg for msg in errors))

    @unittest.skipUnless(importlib.util.find_spec("yaml"), "Requires PyYAML")
    def test_cutover_and_rollback(self):
        from contextlib import ExitStack
        for fail in (True, False):
            with self.subTest(fail=fail), ExitStack() as stack:
                root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
                state = root / "state"
                data = state / "data"
                cpa = data / "cpa/config.yaml"
                cpa.parent.mkdir(parents=True)
                etc = state / "etc"
                etc.mkdir()
                old_yaml = s.initial_cpa("id", "management", "client", "") + "# user\n"
                cpa.write_text(old_yaml)
                raw = DEFAULT.replace("DEPLOY_MODE=host\n", "")
                host.atomic(root / "config.env", raw)
                old_env = host.render_env({"COMPOSE_PROFILES": "management"})
                host.atomic(root / ".env", old_env)
                for module, name, value in [(deploy, "STATE", state), (deploy, "ROOT", root),
                                            (deploy, "ETC", etc), (deploy, "DATA", data),
                                            (deploy, "APPLIED", state / "applied.json"),
                                            (deploy, "ENV", root / ".env"), (host, "ENV", root / ".env")]:
                    stack.enter_context(patch.object(module, name, value))
                for func in ["deploy.prepare", "deploy.write_claude_settings", "host.build", "builtins.print"]:
                    stack.enter_context(patch(func))
                stack.enter_context(patch("host.architecture", return_value="arm64"))
                stack.enter_context(patch("preflight.inspect", return_value=[]))
                stack.enter_context(patch("renewal.SYSTEM", root / "systemd"))
                stack.enter_context(patch("deploy.containers", return_value={"cpa": {}, "management": {}}))
                compose = stack.enter_context(patch("deploy.compose"))
                start = stack.enter_context(patch("deploy.start"))
                stack.enter_context(patch("deploy.verify", side_effect=ValueError("test") if fail else None))
                cfg = config(PANEL="management")
                if fail:
                    with self.assertRaisesRegex(ValueError, "test"):
                        deploy.deploy(cfg, [], migrate=True)
                    self.assertEqual(cpa.read_text(), old_yaml)
                    self.assertEqual((root / ".env").read_text(), old_env)
                    self.assertEqual((root / "config.env").read_text(), raw)
                    self.assertFalse(deploy.APPLIED.exists())
                    self.assertEqual(start.call_count, 2)
                else:
                    deploy.deploy(cfg, [], migrate=True)
                    self.assertEqual(cpa.read_text(), old_yaml.replace("0.0.0.0", "127.0.0.1"))
                    self.assertEqual(host.current_env()["CVPS_MODE"], "host")
                    self.assertEqual(json.loads(deploy.APPLIED.read_text()), cfg)
                    self.assertEqual(start.call_count, 1)
                self.assertEqual(compose.call_args_list[0].args, ("config", "--quiet"))
                self.assertEqual(compose.call_args_list[1].args, ("--profile", "*", "down"))
                self.assertFalse((state / "candidate.env").exists())

    def test_nginx_validation_does_not_bind_live_ports(self):
        import tls
        with patch("host.current_env", return_value={"CVPS_NGINX": "pinned"}), patch("host.run") as run:
            tls.test_active()
            args = run.call_args.args
            self.assertEqual(args[args.index("--network") + 1], "none")
            self.assertIn("--ambient-caps=+net_bind_service", args)
            self.assertIn("pinned", args)
            self.assertEqual(args[-1], "-t")

    def test_dns_and_public_dual_stack(self):
        cfg = config(API_DOMAIN="api.test")
        ports = [("tcp", "127.0.0.1", 8317, {1}), ("tcp", "127.0.0.1", 18317, {2})]
        ports += [("tcp", addr, p, {3}) for p in (80, 443) for addr in ("0.0.0.0", "::")]
        with patch("preflight.role_pids", return_value={1: "cpa", 2: "omc", 3: "nginx"}), \
                patch("preflight.listeners", return_value=ports):
            self.assertFalse(preflight.port_errors(cfg, [], {}, verify=True))
            ports.pop()
            self.assertIn("IPv6", preflight.port_errors(cfg, [], {}, verify=True)[0])

    def test_legacy_and_host_compose_file(self):
        with patch("host.run") as run:
            for mode in ("host", "legacy"):
                with patch("host.current_env", return_value={"CVPS_MODE": mode}):
                    host.compose("ps")
                    self.assertEqual(run.call_args.args[3], "compose.host.yaml" if mode == "host" else "compose.yaml")

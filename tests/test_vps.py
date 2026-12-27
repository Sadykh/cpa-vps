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
import checks
import deploy
import host
import settings as s


def row(name="one", port=10801, target=35201):
    return {"name": name, "port": port, "outbound": {
        "protocol": "socks", "tag": "ignored",
        "settings": {"address": "127.0.0.1", "port": target}}}


ROWS = [row(), row("two", 10802, 35202)]
DEFAULT = """PANEL=omc
TIMEZONE=auto
API_DOMAIN=
PANEL_DOMAIN=
PANEL_ALLOW=
CPA_PROXY=
PANEL_PROXY=
"""


def cfg(**fields):
    env = "\n".join(f"{key}={value}" for key, value in
                    {**s.parse_env(DEFAULT, ROWS), **fields}.items())
    return s.parse_env(env, ROWS)


class WizardTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        root = Path(work.name)
        (root / "config.env.example").write_text(DEFAULT)
        self.config = root / "config.env"
        self.outbounds = root / "outbounds.json"
        for module, name, value in [(s, "ROOT", root), (deploy, "ROOT", root),
                                    (host, "STATE", root / "state")]:
            override = patch.object(module, name, value)
            override.start()
            self.addCleanup(override.stop)

    def cli(self, *args, answers=(), tty=True):
        with patch.object(sys, "argv", ["./deploy.sh", *args]), patch("builtins.print"), \
                patch.object(sys.stdin, "isatty", return_value=tty), \
                patch("builtins.input", side_effect=answers) as prompt, patch("deploy.deploy") as run:
            deploy.main()
            self.assertEqual(prompt.call_count, len(answers))
            return run

    def test_first_deploy_and_repeat(self):
        run = self.cli("deploy", answers=["2", "API.EXAMPLE.ORG", ""])
        run.assert_called_once_with(cfg(PANEL="management", API_DOMAIN="api.example.org"), [])
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.outbounds.stat().st_mode & 0o777, 0o600)
        repeat = self.cli("deploy")
        self.assertEqual(repeat.call_args, run.call_args)
        changed = self.cli("deploy", "--interactive", answers=["omc", "-", ""])
        changed.assert_called_once_with(cfg(), [])

    def test_domains_and_ip_reprompt(self):
        self.cli("init", answers=["3", "management", "https://a.test", "a.test", "a.test", "b.test",
                                  "", "bad", "0.0.0.0/0", "192.0.2.1, 2001:db8::1"])
        self.assertEqual(s.load(), (cfg(PANEL="management", API_DOMAIN="a.test", PANEL_DOMAIN="b.test",
                                        PANEL_ALLOW="192.0.2.1,2001:db8::1"), []))

    def test_reconfigure_preserves_proxies_and_comments(self):
        self.cli("init", answers=["", "", "ui.test", "192.0.2.1"])
        self.outbounds.write_text(json.dumps(ROWS))
        before = self.config.read_text().replace("CPA_PROXY=", "CPA_PROXY=one").replace(
            "PANEL_PROXY=", "PANEL_PROXY=two") + "# Custom\n"
        self.config.write_text(before)
        self.cli("init", "--interactive", answers=["", "", "", ""])
        self.assertEqual(self.config.read_text(), before)
        self.cli("init", "--interactive", answers=["2", "", "-"])
        self.assertEqual(s.load(), (cfg(PANEL="management", CPA_PROXY="one", PANEL_PROXY="two"), ROWS))
        self.assertTrue(self.config.read_text().endswith("# Custom\n"))

    def test_cancel_does_not_save_partial_settings(self):
        with self.assertRaises(SystemExit):
            self.cli("init", answers=["1", EOFError()])
        self.assertFalse(self.config.exists())
        self.assertFalse(self.outbounds.exists())
        self.cli("init", answers=["", "", ""])
        with self.assertRaises(SystemExit):
            self.cli("deploy", "--interactive", answers=["2", "", "ui.test", KeyboardInterrupt()])
        self.assertEqual(self.config.read_text(), DEFAULT)

    def test_non_interactive(self):
        self.cli("init", "--non-interactive")
        self.assertEqual(self.config.read_text(), DEFAULT)
        self.cli("deploy", "--non-interactive").assert_called_once_with(cfg(), [])
        self.cli("init", "--interactive", tty=False, answers=["2", "", "ui.test", "-"])
        self.assertEqual(s.load(), (cfg(PANEL="management"), []))

    def test_existing_second_panel(self):
        self.cli("init", "--non-interactive")
        self.config.write_text(DEFAULT.replace("PANEL=omc", "PANEL=cpamp"))
        self.cli("deploy", "--non-interactive").assert_called_once_with(cfg(PANEL="management"), [])
        self.cli("init", "--interactive", answers=["", "", ""])
        self.assertIn("PANEL=management\n", self.config.read_text())

    def test_timezone_survives_interactive_setup(self):
        self.cli("init", "--non-interactive")
        self.config.write_text(DEFAULT.replace("TIMEZONE=auto", "TIMEZONE=Asia/Tokyo"))
        self.cli("init", "--interactive", answers=["2", "", ""])
        self.assertIn("TIMEZONE=Asia/Tokyo\n", self.config.read_text())


class TimezoneTests(unittest.TestCase):
    def test_system_timezone_sources(self):
        with tempfile.TemporaryDirectory() as work:
            etc = Path(work)
            zones = etc / "zoneinfo"
            target = zones / "Europe/Berlin"
            target.parent.mkdir(parents=True)
            target.touch()
            self.assertEqual(s.system_timezone(etc, zones), "UTC")
            (etc / "timezone").write_text("Asia/Tokyo\n")
            self.assertEqual(s.system_timezone(etc, zones), "Asia/Tokyo")
            (etc / "localtime").symlink_to("zoneinfo/Europe/Berlin")
            self.assertEqual(s.system_timezone(etc, zones), "Europe/Berlin")
            (etc / "localtime").unlink()
            (etc / "timezone").unlink()
            (etc / "localtime").write_bytes(b"unknown")
            with self.assertRaisesRegex(ValueError, "TIMEZONE"):
                s.system_timezone(etc, zones)

    def test_auto_and_legacy_config_feed_both_outputs(self):
        for field in ("TIMEZONE=auto", "TIMEZONE=", ""):
            with self.subTest(field=field), patch("settings.system_timezone", return_value="Asia/Tokyo") as detect:
                config = s.parse_env(DEFAULT.replace("TIMEZONE=auto", field), [])
                env = deploy.environment(config, [], {}, "amd64")
                profile = json.loads(s.claude_settings(config, "client"))
                self.assertEqual(env["CVPS_TIMEZONE"], "Asia/Tokyo")
                self.assertEqual(profile["env"]["TZ"], env["CVPS_TIMEZONE"])
                detect.assert_called_once_with()

    def test_manual_zone_bypasses_detection(self):
        with patch("settings.system_timezone") as detect:
            for name in ("UTC", "Etc/GMT+5", "America/New_York"):
                config = s.parse_env(DEFAULT.replace("TIMEZONE=auto", "TIMEZONE=" + name), [])
                self.assertEqual(config["TIMEZONE"], name)
            detect.assert_not_called()

    def test_reject_invalid_zone(self):
        for value in ("Mars/Olympus", "/etc/localtime", "../UTC", "right/UTC", "localtime", "posixrules",
                      "Europe/Berlin#other", "${TZ}", "UTC\nTIMEZONE=Asia/Tokyo"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                s.parse_env(DEFAULT.replace("TIMEZONE=auto", "TIMEZONE=" + value), [])

    def test_verify_rejects_mismatched_cpa_zone(self):
        items = {"cpa": {"Config": {"Env": ["TZ=UTC"]}}}
        with patch("deploy.containers", return_value=items), patch("deploy.check_network"), \
                self.assertRaisesRegex(ValueError, "Часовой пояс"):
            deploy.verify(cfg(TIMEZONE="Asia/Tokyo"), [])


class ClaudeSettingsTests(unittest.TestCase):
    def test_api_url_and_client_traffic(self):
        for api in ("", "api.test"):
            config = cfg(API_DOMAIN=api, PANEL_DOMAIN="panel.test", PANEL_ALLOW="192.0.2.1")
            profile = json.loads(s.claude_settings(config, 'key-"with-quotes"'))
            env = profile["env"]
            self.assertEqual(env["ANTHROPIC_AUTH_TOKEN"], 'key-"with-quotes"')
            self.assertEqual(env["ANTHROPIC_BASE_URL"],
                             "https://api.test" if api else "http://127.0.0.1:8317")
            for name in ("CLAUDE_CODE_ENABLE_GATEWAY_MODEL_DISCOVERY",
                         "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
                         "CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL",
                         "DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING"):
                self.assertEqual(env[name], "1")
            self.assertIs(profile["skipWebFetchPreflight"], True)
            self.assertNotIn("permissions", profile)

    def test_key_comes_only_from_access_and_is_checked(self):
        data = {"access": {"api-keys": ["first", "second"]}, "api-keys": {"claude": ["upstream"]}}
        with patch("checks.cpa_config", return_value=data), patch("checks.request") as request:
            request.return_value = (200, b"{}", None)
            self.assertEqual(checks.client_key("management"), "first")
            request.assert_called_once_with(8317, "/v1/models", "first")
            request.return_value = (401, b"", None)
            with self.assertRaises(ValueError):
                checks.client_key("management")
            request.reset_mock()
            for keys in ([], ["management"], [""], "not-a-list", ["line\nbreak"]):
                data["access"]["api-keys"] = keys
                with self.assertRaises(ValueError):
                    checks.client_key("management")
            request.assert_not_called()

    def test_private_export_and_rotation(self):
        with tempfile.TemporaryDirectory() as work, patch("host.key", return_value="management"), \
                patch("deploy.compose", side_effect=['"client-one"', '"client-two"']) as compose:
            path = Path(work) / "claude/settings.json"
            with patch.object(deploy, "CLAUDE_SETTINGS", path):
                deploy.write_claude_settings(cfg())
                original = path.read_text()
                self.assertNotIn("management", original)
                self.assertEqual(json.loads(original)["env"]["ANTHROPIC_AUTH_TOKEN"], "client-one")
                self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                changes = {}
                deploy.write_claude_settings(cfg(API_DOMAIN="api.test", TIMEZONE="Asia/Tokyo"), changes)
                self.assertEqual(json.loads(path.read_text())["env"]["ANTHROPIC_AUTH_TOKEN"], "client-two")
                self.assertEqual(json.loads(path.read_text())["env"]["TZ"], "Asia/Tokyo")
                self.assertTrue(compose.call_args.kwargs["capture"])
                self.assertNotIn("management", compose.call_args.args)
                deploy.restore(changes)
                self.assertEqual(path.read_text(), original)


class SettingsTests(unittest.TestCase):
    def test_local_default(self):
        self.assertEqual(s.caddy(cfg()), "")
        self.assertEqual(s.parse_outbounds("[]"), [])
        self.assertEqual(s.urls(ROWS)["two"], "socks5://127.0.0.1:10802")
        seed = s.initial_cpa("id", "secret", "client", s.urls(ROWS)["one"])
        for value in ('host: "0.0.0.0"', 'port: 8317', 'allow-remote: false',
                      'proxy-url: "socks5://127.0.0.1:10801"', 'secret-key: "secret"'):
            self.assertIn(value, seed)

    def test_config_strict(self):
        for fields in [dict(PANEL="bad"), dict(PANEL_PROXY="missing"), dict(CPA_PROXY="missing"),
                       dict(API_DOMAIN="localhost"), dict(PANEL_DOMAIN="a.test"),
                       dict(PANEL_ALLOW="192.0.2.1"), dict(API_DOMAIN="foo.test{"),
                       dict(PANEL_DOMAIN="p.test", API_DOMAIN="p.test", PANEL_ALLOW="192.0.2.1"),
                       dict(PANEL_DOMAIN="p.test", PANEL_ALLOW="0.0.0.0/0"),
                       dict(PANEL_DOMAIN="p.test", PANEL_ALLOW="::/0"),
                       dict(PANEL_DOMAIN="p.test", PANEL_ALLOW="192.0.2.3/32,")]:
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                cfg(**fields)
        for extra in ("PANEL=omc", "WHO=$(id)", "UNKNOWN=1"):
            with self.assertRaises(ValueError):
                s.parse_env(DEFAULT + extra, [])

    def test_caddy(self):
        rendered = s.caddy(cfg(API_DOMAIN="api.test", PANEL_DOMAIN="panel.test",
                               PANEL_ALLOW="192.0.2.1,2001:db8::1"))
        self.assertIn("remote_ip 192.0.2.1/32 2001:db8::1/128", rendered)
        self.assertIn("respond 403", rendered)
        self.assertIn("respond 404", rendered)
        self.assertNotIn("management", rendered)
        self.assertNotIn("1080", rendered)
        self.assertIn("reverse_proxy cpa:18317", rendered)
        self.assertNotIn("18317", s.caddy(cfg(API_DOMAIN="api.test")))
        self.assertNotIn(":8317", s.caddy(cfg(PANEL_DOMAIN="p.test", PANEL_ALLOW="192.0.2.1")))

    def test_panel_selection(self):
        self.assertEqual(deploy.rendered(cfg(PANEL="management"), []), {})
        omc = s.omc_config(cfg(PANEL_DOMAIN="p.test", PANEL_ALLOW="192.0.2.1"))
        self.assertIn("OMCPA_LISTEN_ADDR=0.0.0.0:18317", omc)
        self.assertIn("OMCPA_PUBLIC_URL=https://p.test", omc)
        for role in ("omc", "management"):
            panel = cfg(PANEL=role, PANEL_PROXY="two")
            env = deploy.environment(panel, ROWS, {}, "amd64")
            self.assertEqual(env.get("CVPS_PANEL_PROXY"), s.urls(ROWS)["two"] if role == "omc" else None)
            self.assertEqual(env["COMPOSE_PROFILES"], role + ",xray")
            self.assertEqual(deploy.services(panel, []), ["cpa", role])
        self.assertEqual(deploy.services(cfg(API_DOMAIN="api.test"), ROWS),
                         ["cpa", "omc", "xray", "caddy"])

    def test_management_center_checks_html_and_v8(self):
        with patch("checks.request") as request:
            page = (200, b'<title>CLI Proxy API Management Center</title>', None)
            request.side_effect = [page, (200, b'{"server":{"port":8317}}', None)]
            self.assertTrue(checks.panel_ready("management", "test-token"))
            self.assertEqual(request.call_args_list[0].args, (18317, "/management.html"))
            self.assertEqual(request.call_args_list[1].args, (18317, "/v8/management/config", "test-token"))
            request.side_effect = [page, (403, b'', None)]
            self.assertFalse(checks.panel_ready("management", "test-token"))

    def test_legacy_cleanup_scoped_to_project(self):
        labels = {"com.docker.compose.project": "other", "com.docker.compose.service": "cpamp"}
        items = {"cpamp": {"Config": {"Labels": labels}, "Id": "previous-panel"}}
        with patch("host.run") as run, patch("builtins.print"):
            with self.assertRaises(ValueError):
                deploy.remove_legacy_panel(items)
            run.assert_not_called()
            labels["com.docker.compose.project"] = host.PROJECT
            deploy.remove_legacy_panel(items)
            self.assertEqual([call.args for call in run.call_args_list],
                             [("docker", "stop", "previous-panel"), ("docker", "rm", "previous-panel")])

    def test_multiple_outbounds(self):
        rows = s.parse_outbounds(json.dumps(ROWS))
        config = s.xray(rows)
        self.assertEqual(config["outbounds"][0]["protocol"], "blackhole")
        self.assertEqual([o["tag"] for o in config["outbounds"]], ["block", "one", "two"])
        for inbound, rule, item in zip(config["inbounds"], config["routing"]["rules"], rows):
            self.assertEqual(inbound["listen"], "127.0.0.1")
            self.assertEqual(inbound["port"], item["port"])
            self.assertFalse(inbound["settings"]["udp"])
            self.assertEqual(rule["inboundTag"], [inbound["tag"]])
            self.assertEqual(rule["outboundTag"], item["name"])
        self.assertEqual(ROWS[0]["outbound"]["tag"], "ignored")

    def test_reject_unsafe_rows(self):
        for value in [{}, [row(), row("two")], [row(), row(port=10802)], [row("bad name")],
                      [row(port=8317)], [row(port=18317)], [row(port=54545)], [row(port=8787)], [row(port=443)], [row(port=65536)],
                      [row(port=True)], [dict(row(), listen="0.0.0.0")],
                      [dict(row(), outbound={**row()["outbound"], "inbounds": []})],
                      [dict(row(), outbound={"protocol": "freedom"})],
                      [dict(row(), outbound={**row()["outbound"], "streamSettings":
                                             {"sockopt": {"dialerProxy": "other"}}})]]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                s.parse_outbounds(json.dumps(value))
        with self.assertRaises(ValueError):
            s.parse_outbounds('[{"name":"a","name":"b"}]')
        with self.assertRaises(ValueError):
            s.parse_outbounds((s.ROOT / "examples/outbounds.json").read_text())

    def test_vless_example(self):
        raw = (s.ROOT / "examples/outbounds.json").read_text()
        raw = raw.replace("REPLACE_UUID", "a46f6a98-b168-4954-a858-1f24bf475087")
        raw = raw.replace("REPLACE_SERVER_NAME", "proxy.test").replace("REPLACE_", "sample")
        self.assertEqual(s.xray(s.parse_outbounds(raw))["outbounds"][2]["protocol"], "vless")

    def test_init_and_plan_no_leaks(self):
        with tempfile.TemporaryDirectory() as work:
            for name in ("config.env.example", "deploy.sh", "deploy.py", "settings.py", "host.py", "wizard.py", "preflight.py", "cpa_config.py", "reverse_proxy.py", "tls.py", "renewal.py", "remnanode.py", "node_guard.py"):
                shutil.copy2(s.ROOT / name, work)
            def run(command):
                return subprocess.run(["./deploy.sh", command], cwd=work, text=True,
                                      stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            self.assertEqual(run("init").returncode, 0)
            path = Path(work) / "outbounds.json"
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            item = row()
            item["outbound"]["settings"].update(user="bob", **{"pass": "do-not-print-me"})
            path.write_text(json.dumps([item]))
            self.assertEqual(run("init").returncode, 0)
            plan = run("plan")
            self.assertEqual(plan.returncode, 0, plan.stdout)
            self.assertIn("10801", plan.stdout)
            self.assertIn(s.system_timezone(), plan.stdout)
            self.assertNotIn("do-not-print-me", plan.stdout)
            path.chmod(0o644)
            self.assertNotEqual(run("plan").returncode, 0)

    def test_port_guard(self):
        for addr, proto in [("00000000", "tcp"), ("0100007F", "udp"), ("0" * 32, "tcp6")]:
            with patch("checks.listeners", return_value=[(proto, addr, 10801)]):
                with self.assertRaises(ValueError):
                    checks.private_ports({10801})
        with patch("checks.listeners", return_value=[("tcp", "0100007F", 10801)]):
            self.assertTrue(checks.private_ports({10801}))
            self.assertFalse(checks.private_ports({10801, 10802}))

    def test_docker_bindings(self):
        bindings = {f"{port}/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(port)}]
                    for port in (8317, 18317)}
        def item(mode, ports):
            return {"Id": "id", "State": {"Running": True, "Restarting": False, "Health": {"Status": "healthy"}},
                    "HostConfig": {"NetworkMode": mode, "PortBindings": ports}}
        items = {"cpa": item("bridge", bindings), "omc": item("container:id", {}),
                 "xray": item("container:id", {})}
        deploy.check_network(items, items)
        for target in ["8317/tcp", "18317/tcp", "10801/tcp", "54545/tcp"]:
            with patch.dict(bindings, {target: [{"HostIp": "", "HostPort": target.split("/")[0]}]}):
                with self.assertRaises(ValueError):
                    deploy.check_network(items, items)
        for mode in ["host", "bridge", "container:other"]:
            with patch.dict(items, xray=item(mode, {})):
                with self.assertRaises(ValueError):
                    deploy.check_network(items, items)

    def test_proxy_patch_is_scoped(self):
        with patch("checks.request") as request:
            checks.configure_proxy(None, "key", True)
            request.assert_not_called()
            target = s.urls(ROWS)["two"]
            expected = {"requests": {"proxy-url": target}}
            request.side_effect = [(200, b'{}', '"a"'), (200, b'{}', '"b"'),
                                   (200, json.dumps(expected), '"b"')]
            checks.configure_proxy(target, "key", True)
            self.assertEqual(request.call_args_list[1].args[3:], (expected, '"a"'))

    def test_no_key_regeneration_over_existing_data(self):
        with tempfile.TemporaryDirectory() as work, patch.object(host, "DATA", Path(work)), \
                patch.object(host, "ETC", Path(work)):
            for name, db in [("management.key", "cpa/config.yaml"), ("omc.key", "omc/oh-my-cpa.db")]:
                path = Path(work) / db
                path.parent.mkdir()
                path.touch()
                with self.assertRaises(ValueError):
                    host.key(name)
                self.assertFalse((Path(work) / name).exists())

    def test_service_rollback(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / ".env"
            config = Path(work) / "xray.json"
            host.atomic(path, "new")
            host.atomic(config, "invalid")
            deploy.restore({path: "old", config: None})
            self.assertEqual(path.read_text(), "old")
            self.assertFalse(config.exists())

    @unittest.skipUnless(shutil.which("docker"), "Docker CLI is not installed")
    def test_compose_profiles(self):
        for role in ("omc", "management"):
            for extra in ("", ",xray,https"):
                command = ["docker", "compose", "-p", "cvps-test", "-f", "compose.yaml",
                           "--env-file", os.devnull, "config", "--format", "json"]
                output = subprocess.check_output(command, cwd=s.ROOT, env={
                    **os.environ, "COMPOSE_PROFILES": role + extra, "CVPS_PANEL_PROXY": s.urls(ROWS)["one"],
                    "CVPS_TIMEZONE": "Asia/Tokyo", "TZ": "UTC"})
                services = json.loads(output)["services"]
                self.assertEqual(services["cpa"]["environment"]["TZ"], "Asia/Tokyo")
                for name in services.keys() - {"cpa"}:
                    self.assertNotIn("TZ", services[name].get("environment", {}))
                self.assertEqual(set(services), {"cpa", role} | ({"caddy", "xray"} if extra else set()))
                for name, service in services.items():
                    self.assertTrue(service["read_only"])
                    self.assertEqual(service["cap_drop"], ["ALL"])
                    if name in (role, "xray"):
                        self.assertNotIn("ports", service)
                        self.assertEqual(service["network_mode"], "service:cpa")
                self.assertEqual({(p["host_ip"], p["published"]) for p in services["cpa"]["ports"]},
                                 {("127.0.0.1", "8317"), ("127.0.0.1", "18317")})
                if role == "management":
                    self.assertNotIn("volumes", services[role])
                    self.assertNotIn("HTTPS_PROXY", services[role]["environment"])
                    self.assertEqual(services[role]["build"]["target"], "management")
                    self.assertEqual(services[role]["build"]["args"]["ROLE"], "caddy")
                else:
                    self.assertEqual(services[role]["environment"]["HTTPS_PROXY"], s.urls(ROWS)["one"])
                    self.assertIn("127.0.0.1", services[role]["environment"]["NO_PROXY"])

    def test_management_offline_download(self):
        with tempfile.TemporaryDirectory() as work, patch.object(host, "ROOT", Path(work)):
            root = Path(work)
            caddy = root / "build/caddy/app"
            caddy.parent.mkdir(parents=True)
            caddy.write_bytes(b"test-caddy")
            page = root / "downloads/management.html"
            page.parent.mkdir()
            page.write_bytes(b"test-ui")
            pins = json.loads((s.ROOT / "releases.json").read_text())
            pins["caddy"]["amd64"]["binary_sha256"] = host.digest(caddy)
            pins["management"]["sha256"] = host.digest(page)
            (root / "releases.json").write_text(json.dumps(pins))
            target = root / "build/management/management.html"
            with patch("host.run") as run:
                page.write_bytes(b"invalid")
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    host.install("management", "amd64")
                self.assertFalse(target.exists())
                page.write_bytes(b"test-ui")
                host.install("management", "amd64")
                self.assertEqual(target.read_bytes(), page.read_bytes())
                self.assertEqual(target.stat().st_mode & 0o777, 0o644)
                run.assert_not_called()

    def test_pins(self):
        pins = json.loads((s.ROOT / "releases.json").read_text())
        reference = pins.pop("node_reference")
        self.assertEqual(host.digest(s.ROOT / "examples/remnawave/LICENSE.eGames"), reference["license_sha256"])
        for reference in pins.pop("images").values():
            self.assertRegex(reference, r"@sha256:[a-f0-9]{64}$")
        self.assertRegex(pins.pop("host_source")["sha256"], "^[a-f0-9]{64}$")
        self.assertEqual(set(pins), {"management", "omc", "cpa", "xray", "caddy"})
        center = pins.pop("management")
        self.assertRegex(center["url"], r"^https://github\.com/router-for-me/Cli-Proxy-API-Management-Center/releases/download/v[\d.]+/management\.html$")
        self.assertRegex(center["sha256"], "^[a-f0-9]{64}$")
        for versions in pins.values():
            self.assertEqual(set(versions), {"amd64", "arm64"})
            for item in versions.values():
                self.assertRegex(item["url"], r"^https://github\.com/[^/]+/[^/]+/releases/download/v")
                for field in ("sha256", "binary_sha256"):
                    self.assertRegex(item[field], "^[a-f0-9]{64}$")


if __name__ == "__main__":
    unittest.main()

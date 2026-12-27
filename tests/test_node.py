import base64
import json
import os
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import host
import node_guard
import remnanode
import tls

POLICY = {"table": "cvps_0123456789ab", "port": 2222, "panel": "192.0.2.1"}


class NodeFirewall(unittest.TestCase):
    def test_only_one_address_then_dual_stack_drop(self):
        for addr, family in [("192.0.2.1", "ip"), ("2001:db8::1", "ip6")]:
            rules = node_guard.table(dict(POLICY, panel=addr))
            allow = f"tcp dport 2222 {family} saddr {addr} accept"
            self.assertLess(rules.index(allow), rules.index("tcp dport 2222 drop"))
            self.assertNotIn("flush", rules)
        for override in [dict(table="foreign"), dict(port=22), dict(panel="::"),
                         dict(panel="127.0.0.1"), dict(panel="2001:db8::1%bad")]:
            with self.assertRaises(ValueError):
                node_guard.table(POLICY | override)

    def test_no_changes_on_conflict(self):
        for output in ["some other chain", node_guard.table(POLICY)]:
            with patch("node_guard.nft", side_effect=["table inet " + POLICY["table"], output]) as nft:
                with self.assertRaises(ValueError):
                    node_guard.transaction(POLICY, apply=True)
                self.assertEqual(nft.call_count, 2)
        with patch("subprocess.check_output", return_value=b"occupied"), patch("node_guard.nft") as nft:
            with self.assertRaises(ValueError):
                node_guard.start(POLICY)
            nft.assert_not_called()

    def test_atomic_replacement_and_noop(self):
        with patch("node_guard.present", return_value=True), patch("node_guard.nft") as nft:
            node_guard.transaction(POLICY, POLICY, apply=True)
            nft.assert_not_called()
            node_guard.transaction(dict(POLICY, port=2323), POLICY, apply=True)
            dry, apply = nft.call_args_list
            self.assertEqual(dry.args, ("-c", "-f", "-"))
            self.assertEqual(dry.kwargs, apply.kwargs)
            self.assertIn("delete table inet " + POLICY["table"], apply.kwargs["script"])
            self.assertIn("tcp dport 2323 drop", apply.kwargs["script"])

    def test_connection_requires_panel_ip(self):
        with patch("host.run", return_value="0 0 [::]:2222 [::ffff:192.0.2.1]:7900"):
            self.assertTrue(remnanode.connected(POLICY))
            self.assertFalse(remnanode.connected(dict(POLICY, panel="192.0.2.2")))

    def test_rollback_restores_live_table_not_just_saved_policy(self):
        # After disable, the on-disk policy may equal the failed install's candidate.
        for previous in (None, POLICY, dict(POLICY, port=2323)):
            change = remnanode.Change.__new__(remnanode.Change)
            change.changed = change.switched = True
            change.was_running = False
            change.was_guarded = previous is not None
            change.old = previous or POLICY
            change.new = POLICY
            with tempfile.TemporaryDirectory() as work, patch("remnanode.HOME", Path(work) / "missing"), \
                    patch("remnanode.UNIT", Path(work) / "absent"), patch("node_guard.transaction") as nft:
                change.rollback()
                nft.assert_called_once_with(previous, POLICY, apply=True)


class NodeFiles(unittest.TestCase):
    def test_no_credentials_or_private_proxy_mounts(self):
        content = remnanode.compose_config(remnanode.image(), 2222)
        service = json.loads(content)["services"]["remnanode"]
        self.assertIn("@sha256:", service["image"])
        self.assertNotIn("ports", service)
        self.assertEqual(service["restart"], "no")
        self.assertEqual(service["environment"], {"NODE_PORT": "2222"})
        self.assertEqual({m["target"]: m["read_only"] for m in service["volumes"]},
                         {"/run/node.key": True, "/run/proxy": False, "/run/stub": True})
        self.assertNotIn("state/etc", content)
        self.assertIn("ExecStartPre=", remnanode.unit())
        self.assertIn("--pull never", remnanode.unit())

    def test_key_must_be_private_and_valid(self):
        with tempfile.TemporaryDirectory() as work, patch("remnanode.KEY", Path(work) / "key"):
            key = remnanode.KEY
            host.atomic(key, "private-value")
            with self.assertRaises(ValueError) as error:
                remnanode.secret()
            self.assertNotIn("private-value", str(error.exception))
            encoded = base64.b64encode(json.dumps({name: "-----BEGIN TEST-----" for name in
                ("caCertPem", "jwtPublicKey", "nodeCertPem", "nodeKeyPem")}).encode()).decode()
            host.atomic(key, encoded)
            self.assertEqual(remnanode.secret(), encoded + "\n")
            key.chmod(0o644)
            with self.assertRaises(ValueError):
                remnanode.secret()

    def test_foreign_installation(self):
        with tempfile.TemporaryDirectory() as work, patch("remnanode.HOME", Path(work)):
            foreign = Path(work) / "compose.json"
            foreign.write_text("external")
            with self.assertRaises(ValueError):
                remnanode.owned()
            self.assertEqual(foreign.read_text(), "external")

    def test_socket_modes_and_symlink(self):
        with tempfile.TemporaryDirectory() as work, patch("tls.RUN", Path(work) / "run"):
            tls.sockets(prepare=True)
            path = tls.RUN / "xray/xray.sock"
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(str(path))
                if os.geteuid() == 0:
                    os.chown(path, 0, host.GID)
                path.chmod(0o660)
                tls.sockets()
                path.chmod(0o666)
                with self.assertRaises(ValueError):
                    tls.sockets()
                path.chmod(0o660)
                (tls.RUN / "stub/stub.sock").symlink_to(path)
                with self.assertRaises(ValueError):
                    tls.sockets(prepare=True)

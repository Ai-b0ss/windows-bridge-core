import http.server
import json
import os
import socketserver
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

import bridge_cli


class _StatusHandler(http.server.BaseHTTPRequestHandler):
    mode = "ok"

    def do_GET(self):
        if self.mode == "ok":
            body = json.dumps({"ok": True, "service": "mock-svc", "version": "1.2.3"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        elif self.mode == "auth":
            self.send_response(403)
            self.end_headers()
        elif self.mode == "rpc":
            self.send_response(501)
            self.end_headers()

    def log_message(self, format, *args):
        pass


class BridgeCliTests(unittest.TestCase):
    def _start_mock_server(self, mode: str):
        class Handler(_StatusHandler):
            pass
        Handler.mode = mode
        srv = socketserver.TCPServer(("127.0.0.1", 0), Handler)
        port = srv.server_address[1]
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        return srv, port

    def test_probe_endpoint_200_auth_rpc_and_down(self):
        srv_ok, p_ok = self._start_mock_server("ok")
        srv_auth, p_auth = self._start_mock_server("auth")
        srv_rpc, p_rpc = self._start_mock_server("rpc")
        try:
            r_ok = bridge_cli.probe_endpoint(p_ok)
            self.assertEqual(r_ok["state"], "UP")
            self.assertIn("mock-svc v1.2.3", r_ok["detail"])

            r_auth = bridge_cli.probe_endpoint(p_auth)
            self.assertEqual(r_auth["state"], "UP")
            self.assertIn("auth-protected", r_auth["detail"])

            r_rpc = bridge_cli.probe_endpoint(p_rpc)
            self.assertEqual(r_rpc["state"], "UP")
            self.assertIn("rpc-ready", r_rpc["detail"])

            r_ready = bridge_cli.probe_endpoint(None, None)
            self.assertEqual(r_ready["state"], "READY")
        finally:
            srv_ok.shutdown()
            srv_ok.server_close()
            srv_auth.shutdown()
            srv_auth.server_close()
            srv_rpc.shutdown()
            srv_rpc.server_close()

        r_down = bridge_cli.probe_endpoint(p_ok, timeout=0.3)
        self.assertEqual(r_down["state"], "DOWN")

    def test_validate_plugin_manifest(self):
        good = {"name": "demo", "version": "1.0.0", "scope": "public", "description": "Demo plugin", "port": 39100}
        self.assertEqual(bridge_cli.validate_plugin_manifest(good), [])

        bad = {"name": "", "version": "1.0.0", "scope": "secret", "description": "x", "port": 99999}
        errs = bridge_cli.validate_plugin_manifest(bad)
        self.assertEqual(len(errs), 3)

    def test_plugins_init_discover_status_and_doctor(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            plugins_dir = tmp_path / "plugins"
            rc = bridge_cli.main([
                "plugins", "init", "sample-addon",
                "--dir", str(plugins_dir),
                "--scope", "public",
                "--description", "Sample addon",
            ])
            self.assertEqual(rc, 0)
            self.assertTrue((plugins_dir / "sample-addon" / "plugin.json").is_file())

            srv, port = self._start_mock_server("ok")
            try:
                reg_path = tmp_path / "bridge-registry.json"
                reg_data = {
                    "plugin_dirs": [str(plugins_dir)],
                    "core_services": [
                        {"id": "bridge-core", "name": "Bridge Core", "port": port, "required": True},
                    ],
                    "devices": [
                        {"name": "WORKSTATION-A", "os": "Windows", "role": "primary", "transport": "cloudflare-mcp"}
                    ],
                }
                reg_path.write_text(json.dumps(reg_data), encoding="utf-8")

                st = bridge_cli.build_status(reg_data, reg_path, include_tasks=False)
                self.assertEqual(len(st["core"]), 1)
                self.assertEqual(st["core"][0]["state"], "UP")
                self.assertEqual(len(st["plugins"]), 1)
                self.assertEqual(st["plugins"][0]["name"], "sample-addon")
                self.assertEqual(st["plugins"][0]["state"], "READY")

                doc = bridge_cli.build_doctor(st)
                self.assertTrue(doc["ok"])
            finally:
                srv.shutdown()
                srv.server_close()

            # CLI subprocess smoke for --json
            p = subprocess.run(
                [sys.executable, str(REPO_ROOT / "tools" / "bridge_cli.py"), "--registry", str(reg_path), "devices", "--json"],
                capture_output=True, text=True, check=True,
            )
            payload = json.loads(p.stdout)
            self.assertEqual(len(payload["devices"]), 1)
            self.assertEqual(payload["devices"][0]["name"], "WORKSTATION-A")


    def test_init_and_pair_idempotent(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            rc = bridge_cli.main(["init", "--root", str(tmp_path), "--role", "primary", "--json"])
            self.assertEqual(rc, 0)
            reg_path = tmp_path / "bridge-registry.json"
            self.assertTrue(reg_path.is_file())
            self.assertTrue((tmp_path / "plugins").is_dir())

            # Pair a new device and then update it without duplicating
            rc2 = bridge_cli.main([
                "--registry", str(reg_path),
                "pair", "FRIEND-LAPTOP",
                "--os", "macOS",
                "--role", "friend",
                "--transport", "cloudflare-mcp",
                "--notes", "Initial",
                "--json",
            ])
            self.assertEqual(rc2, 0)
            rc3 = bridge_cli.main([
                "--registry", str(reg_path),
                "pair", "FRIEND-LAPTOP",
                "--os", "macOS",
                "--role", "friend",
                "--transport", "github-issues",
                "--notes", "Updated",
                "--json",
            ])
            self.assertEqual(rc3, 0)
            data = json.loads(reg_path.read_text(encoding="utf-8"))
            friends = [d for d in data["devices"] if d["name"] == "FRIEND-LAPTOP"]
            self.assertEqual(len(friends), 1)
            self.assertEqual(friends[0]["transport"], "github-issues")
            self.assertEqual(friends[0]["notes"], "Updated")

if __name__ == "__main__":
    unittest.main()

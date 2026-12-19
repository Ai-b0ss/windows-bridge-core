"""Only synthetic peer state. No sockets or real process probes."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "runtime" / "bridge-v3"))
import ff_win_v3_agent as core
import ff_win_process_identity as identity


def birth(ms):
    return (ms + 11_644_473_600_000) * 10_000


class PeerLifetimeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "peers.json"
        self.births = {42: birth(10), 43: birth(12), 44: birth(13)}
        for obj, attr, value in (
            (core, "PEERS_PATH", self.path),
            (core.os, "getpid", lambda: 42),
            (core, "process_creation_token", self.births.get),
            (identity, "process_creation_token", self.births.get),
        ):
            patcher = patch.object(obj, attr, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def publish(self, records):
        self.path.write_text(json.dumps(records), encoding="utf-8")

    def test_dead_and_reused_pids_excluded_before_next_write(self):
        records = {
            "42": {"port": 5000, "started": 12, "creation_token": birth(10)},
            "43": {"port": 5001, "started": 13, "creation_token": birth(12)},
            "44": {"port": 5002, "started": 17, "creation_token": birth(8)},
            "45": {"port": 5003, "started": 17, "creation_token": birth(9)},
        }
        self.publish(records)
        self.assertEqual(core._peer_ports(), [5001])
        self.assertEqual(json.loads(self.path.read_text()), records)
        core._write_peer(None)
        self.assertEqual(json.loads(self.path.read_text()), {"43": records["43"]})

    def test_old_peer_stays_routable_and_acquires_exact_identity_on_write(self):
        self.births[43] += 9999  # FILETIME within the same millisecond
        self.publish({"43": {"port": 5050, "started": 12},
                      "44": {"port": 5051, "started": 12},
                      "45": {"port": 5052, "started": 12}})
        self.assertEqual(core._peer_ports(), [5050])
        entry = {"port": 5053, "started": 15, "creation_token": self.births[42]}
        core._write_peer(entry)
        saved = json.loads(self.path.read_text())
        self.assertEqual(saved, {"42": entry, "43": {"port": 5050, "started": 12,
                                                    "creation_token": self.births[43]}})
        self.births[43] = birth(16)
        self.assertEqual(core._peer_ports(), [])

    def test_corrupt_rows_cannot_fall_back_to_legacy_or_duplicate_ports(self):
        for row in (None, {}, {"started": 15, "port": True}, {"started": 15, "port": 65536},
                    {"started": True, "port": 5100}, {"started": 15, "port": 5100, "creation_token": None}):
            self.publish({"43": row})
            self.assertEqual(core._peer_ports(), [])
        entry = {"started": 16, "port": 5151}
        self.publish({"43": entry, "44": entry, "0043": entry, "x": entry})
        self.assertEqual(core._peer_ports(), [5151])
        self.publish([entry])
        self.assertEqual(core._peer_ports(), [])
        self.path.write_text("{", encoding="utf-8")
        self.assertEqual(core._peer_ports(), [])

    def test_unreadable_registry_is_not_overwritten(self):
        with patch.object(Path, "read_text", side_effect=PermissionError):
            self.assertEqual(core._peer_ports(), [])
            with self.assertRaises(PermissionError):
                core._write_peer(None)
        self.assertFalse(self.path.exists())

    def test_failed_registration_does_not_transfer_or_leave_listener(self):
        state = Mock(draining=False, drain_requested=False)
        private = Mock(server_address=("127.0.0.1", 5555))
        probe = {"ok": True, "result": {"pid": 43, "standby_waiting": True, "socket_handover_v1": True}}
        with patch.object(core, "os", Mock(name="os", getpid=lambda: 42)) as system, \
                patch.object(core, "STATE", state), patch.object(core, "client_request", return_value=probe), \
                patch.object(core, "BridgeHTTPServer", return_value=private), patch.object(core.threading, "Thread"), \
                patch.object(core, "_write_peer", side_effect=PermissionError) as write:
            system.name = "nt"
            with self.assertRaises(core.RPCError):
                core._op_drain_exclusive({"standby_port": 5556})
            write.assert_called_once()
            self.assertEqual(write.call_args.args[0]["creation_token"], self.births[42])
            state.server.socket.share.assert_not_called()
            private.shutdown.assert_called_once()
            private.server_close.assert_called_once()
            self.assertIsNone(state.drain_private_port)
            self.assertIsNone(state.private_server)

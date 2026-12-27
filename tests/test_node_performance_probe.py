# SPDX-License-Identifier: Apache-2.0
"""Readiness probes must distinguish fast responses from synchronized nodes."""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest import mock


SPEC = importlib.util.spec_from_file_location(
    "node_performance_probe",
    Path(__file__).resolve().parents[1] / "scripts/check_node_performance.py",
)
PROBE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PROBE)


class NodePerformanceProbeTests(unittest.TestCase):
    def run_probe(self, data=None, error=None, flags=(), elapsed=0.001, success=True):
        payload = {"success": success, "data": data or {"running": True, "chain_synced": True}}
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(payload).encode()
        opener = mock.Mock()
        opener.open.return_value = response
        opener.open.side_effect = error
        output = io.StringIO()
        ticks = [tick for i in range(4) for tick in (i * 10, i * 10 + elapsed)]
        with mock.patch.object(PROBE.urllib.request, "build_opener", return_value=opener), \
                mock.patch.object(PROBE.time, "monotonic", side_effect=ticks), \
                mock.patch("sys.argv", ["probe", "--samples", "1", *flags]), \
                contextlib.redirect_stdout(output):
            code = PROBE.main()
        return code, json.loads(output.getvalue())

    def test_synced_fast_node_passes(self):
        code, result = self.run_probe(flags=("--require-synced",))
        self.assertEqual(code, 0)
        self.assertTrue(result["synced_on_all_observations"])

    def test_unsynced_node_fails_readiness(self):
        code, result = self.run_probe(
            data={"running": True, "chain_synced": False}, flags=("--require-synced",))
        self.assertEqual(code, 1)
        self.assertFalse(result["synced_on_all_observations"])

    def test_catchup_can_measure_latency_without_claiming_readiness(self):
        code, result = self.run_probe(data={"running": True, "chain_synced": False})
        self.assertEqual(code, 0)
        self.assertFalse(result["synced_on_all_observations"])

    def test_connection_failure_never_reports_synced(self):
        code, result = self.run_probe(error=OSError("connection refused"))
        self.assertEqual(code, 1)
        self.assertFalse(result["synced_on_all_observations"])
        self.assertTrue(result["routes"]["health"]["errors"])

    def test_slow_success_fails_latency_gate(self):
        code, result = self.run_probe(elapsed=1.1)
        self.assertEqual(code, 1)
        self.assertGreater(result["routes"]["health"]["max_ms"], 1000)

    def test_api_failure_does_not_pass_probe(self):
        code, result = self.run_probe(success=False)
        self.assertEqual(code, 1)
        self.assertFalse(result["passed"])


if __name__ == "__main__":
    unittest.main()

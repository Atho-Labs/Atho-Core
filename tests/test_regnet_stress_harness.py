# SPDX-License-Identifier: Apache-2.0
# Copyright (c) Atho contributors

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "regnet_stress_tested", ROOT / "scripts/regnet_stress.py"
)
STRESS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(STRESS)


class StressHarnessTests(unittest.TestCase):
    def test_tie_selection_uses_work_not_height(self) -> None:
        cases = [
            ([(0, (71, "a"), 100), (2, (71, "b"), 100)], (0, 100)),
            ([(0, (71, "a"), 100), (2, (71, "b"), 101)], None),
            ([(3, (80, "a"), 100), (2, (71, "b"), 100)], (2, 100)),
            ([(0, (71, "a"), 100), (2, (71, "a"), 100)], None),
            ([(0, (71, "a"), 100), (2, (71, "b"), 100), (3, (70, "c"), 101)], None),
            ([(0, None, 100), (2, (71, "b"), 100)], None),
            ([(0, (71, "a"), None), (2, (71, "b"), 100)], None),
            ([], None),
        ]
        for views, expected in cases:
            with self.subTest(views=views):
                self.assertEqual(STRESS.tied_heaviest_tip(views), expected)

    def test_chainwork_reader_rejects_missing_malformed_or_negative_work(self) -> None:
        node = object.__new__(STRESS.Node)
        for raw, expected in [
            (json.dumps({"chainwork": "18804f2"}), int("18804f2", 16)),
            (json.dumps({"chainwork": "0"}), 0),
            (json.dumps({"chainwork": "-1"}), None),
            (json.dumps({"chainwork": "not-hex"}), None),
            (json.dumps({"chainwork": 42}), None),
            ("{}", None),
            ("[]", None),
            ("bad-json", None),
            (None, None),
        ]:
            with self.subTest(raw=raw), patch.object(node, "rpc_call", return_value=raw):
                self.assertEqual(node.chainwork(), expected)

    def campaign(self):
        campaign = object.__new__(STRESS.Campaign)
        campaign.nodes = [
            SimpleNamespace(index=0, tip=Mock(return_value=(71, "a")), chainwork=Mock(return_value=100)),
            SimpleNamespace(index=2, tip=Mock(return_value=(71, "b")), chainwork=Mock(return_value=100)),
        ]
        campaign.miners = {}
        campaign.start_miner = Mock()
        campaign.stop_miner = Mock()
        return campaign

    def test_stable_equal_work_tie_is_resolved_without_waiting_out_the_deadline(self) -> None:
        campaign = self.campaign()

        def mine(check, deadline):
            self.assertEqual(deadline, 120)
            campaign.nodes[0].chainwork.return_value = 101
            for node in campaign.nodes:
                node.tip.return_value = (72, "successor")
            return check()

        campaign.wait_for = Mock(side_effect=mine)
        with patch.object(STRESS.time, "sleep", return_value=None):
            ok, detail = campaign.converge(deadline=1)
        self.assertTrue(ok, detail)
        self.assertIn("additional verified PoW", detail)
        campaign.start_miner.assert_called_once_with(0)
        campaign.stop_miner.assert_called_once_with(0)

    def test_failed_tie_mining_is_not_reported_as_convergence(self) -> None:
        campaign = self.campaign()
        campaign.wait_for = Mock(return_value=False)
        with patch.object(STRESS.time, "sleep", return_value=None):
            ok, detail = campaign.converge(deadline=1)
        self.assertFalse(ok)
        self.assertIn("did not produce greater verified work", detail)
        campaign.stop_miner.assert_called_once_with(0)

    def test_uniquely_heavier_fork_is_not_hidden_by_extra_mining(self) -> None:
        campaign = self.campaign()
        campaign.nodes[1].chainwork.return_value = 101
        campaign.wait_for = Mock()
        with patch.object(STRESS.time, "sleep", return_value=None), patch.object(
            STRESS.time, "time", side_effect=[0, 0, 0.5, 2]
        ):
            ok, _ = campaign.converge(deadline=1)
        self.assertFalse(ok)
        campaign.start_miner.assert_not_called()
        campaign.stop_miner.assert_not_called()
        campaign.wait_for.assert_not_called()

    def test_changed_tip_during_work_sampling_does_not_trigger_mining(self) -> None:
        campaign = self.campaign()
        campaign.nodes[0].tip.side_effect = [(71, "a"), (71, "a"), (72, "new"), (72, "new")]
        campaign.wait_for = Mock()
        with patch.object(STRESS.time, "sleep", return_value=None), patch.object(
            STRESS.time, "time", side_effect=[0, 0, 0.1, 0.2, 2]
        ):
            ok, _ = campaign.converge(deadline=1)
        self.assertFalse(ok)
        campaign.start_miner.assert_not_called()
        campaign.stop_miner.assert_not_called()

    def test_active_miners_are_not_interrupted_or_duplicated(self) -> None:
        campaign = self.campaign()
        campaign.miners = {2: object()}
        with patch.object(STRESS.time, "sleep", return_value=None), patch.object(
            STRESS.time, "time", side_effect=[0, 0, 0.5, 2]
        ):
            ok, _ = campaign.converge(deadline=1)
        self.assertFalse(ok)
        campaign.start_miner.assert_not_called()
        campaign.stop_miner.assert_not_called()
        for node in campaign.nodes:
            node.chainwork.assert_not_called()


if __name__ == "__main__":
    unittest.main()

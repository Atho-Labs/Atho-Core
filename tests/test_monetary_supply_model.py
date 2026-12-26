from __future__ import annotations

import pathlib
import sys
import unittest
from decimal import Decimal


ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import render_monetary_supply_model as monetary  # noqa: E402


class MonetarySupplyModelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.model = monetary.load_model()

    def test_frozen_schedule_matches_consensus_constants(self) -> None:
        self.assertEqual(self.model.atoms_per_atho, 100_000_000)
        self.assertEqual(self.model.block_time_seconds, 35)
        self.assertEqual(self.model.blocks_per_day, 2_468)
        self.assertEqual(self.model.blocks_per_year, 900_820)
        self.assertEqual(self.model.halving_interval_blocks, 1_000_000)
        self.assertEqual(self.model.bootstrap_era_count, 7)
        self.assertEqual(self.model.bootstrap_blocks, 7_000_000)
        self.assertEqual(self.model.tail_start_height, 7_000_001)
        self.assertEqual(self.model.bootstrap_supply_atho, Decimal(15_875_000))
        self.assertEqual(self.model.tail_reward_atho, Decimal("0.0625"))
        self.assertEqual(self.model.annual_tail_issuance, Decimal("56301.2500"))
        self.assertIsNone(self.model.max_supply_atho)
        self.assertIsNone(self.model.final_subsidy_height)

    def test_selected_supply_checkpoints_are_exact(self) -> None:
        expected = {
            5: Decimal(15_252_050),
            10: Decimal("16000512.5000"),
            25: Decimal("16845031.2500"),
            50: Decimal("18252562.5000"),
            100: Decimal("21067625.0000"),
            150: Decimal("23882687.5000"),
        }
        for year, supply in expected.items():
            self.assertEqual(self.model.supply_at_year(year), supply)

    def test_annual_schedule_is_monotonic_with_permanent_tail(self) -> None:
        supplies = [self.model.supply_at_year(year) for year in range(1, 151)]
        self.assertTrue(all(left < right for left, right in zip(supplies, supplies[1:])))
        self.assertEqual(self.model.supply_at_year(150), Decimal("23882687.5000"))
        self.assertGreater(self.model.annualized_rate(150), Decimal(0))

    def test_model_source_is_current_documentation(self) -> None:
        self.assertTrue(monetary.SOURCE.is_file())
        self.assertEqual(
            monetary.SOURCE,
            ROOT / "docs" / "monetary-supply-150-years.md",
        )
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        docs_home = (ROOT / "docs" / "README.md").read_text(encoding="utf-8")
        self.assertIn(monetary.SOURCE.name, readme)
        self.assertIn(monetary.SOURCE.name, docs_home)
        self.assertFalse((ROOT / "docs_dont_belong").exists())


if __name__ == "__main__":
    unittest.main()

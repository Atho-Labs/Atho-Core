import unittest

from scripts import verify_consensus_freeze


class MonetaryPolicyFreezeTests(unittest.TestCase):
    def test_launch_v1_monetary_sources_match_freeze(self) -> None:
        self.assertEqual(verify_consensus_freeze.verify(), [])

    def test_only_monetary_and_cadence_sources_are_pinned(self) -> None:
        entries = verify_consensus_freeze.load_manifest()
        self.assertEqual(set(entries), verify_consensus_freeze.EXPECTED_MONETARY_FILES)


if __name__ == "__main__":
    unittest.main()

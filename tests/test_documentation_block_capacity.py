"""Pin the published canonical payment examples, not measured network TPS."""
import unittest


class PublishedBlockCapacityTests(unittest.TestCase):
    def test_published_endpoint_counts_and_raw_totals(self):
        examples = (
            (1_000_000, 1669, 0, 3_011_280, 1, 0),
            (1_000_000, 0, 458, 3_723_486, 0, 1),
            (1_000_000, 359, 359, 3_566_351, 1, 1),
            (3_000_000, 5009, 0, 9_036_640, 1, 0),
            (3_000_000, 0, 1375, 11_177_779, 0, 1),
            (3_000_000, 1079, 1079, 10_718_111, 1, 1),
        )
        for limit, lattice, hashed, expected_raw, add_l, add_h in examples:
            with self.subTest(limit=limit, lattice=lattice, hashed=hashed):
                raw = 404 + 1804*lattice + 8129*hashed
                weight = 1598 + 2395*lattice + 8720*hashed
                work = lattice + 64*hashed
                budget = 31_000*limit // 1_000_000
                self.assertEqual(raw, expected_raw)
                self.assertLess(raw, 12_000_000)
                self.assertLessEqual((weight+3)//4, limit)
                self.assertLessEqual(work, budget)
                self.assertGreater(
                    (weight + 2395*add_l + 8720*add_h + 3)//4, limit
                )
                self.assertLessEqual(raw + 1804*add_l + 8129*add_h, 12_000_000)
                self.assertLessEqual(work + add_l + 64*add_h, budget)


if __name__ == "__main__":
    unittest.main()

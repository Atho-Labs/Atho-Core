# SPDX-License-Identifier: Apache-2.0

import unittest

from scripts import verify_fn_dsa_vendor


class FnDsaVendorTests(unittest.TestCase):
    def test_vendored_sources_match_integrity_manifest(self) -> None:
        self.assertEqual(verify_fn_dsa_vendor.verify(), [])

    def test_manifest_governs_every_vendored_rust_source_and_manifest(self) -> None:
        self.assertEqual(
            set(verify_fn_dsa_vendor.load_manifest()),
            verify_fn_dsa_vendor.governed_files(),
        )


if __name__ == "__main__":
    unittest.main()

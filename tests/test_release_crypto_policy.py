"""Keep the narrowly scoped upstream advisory workaround reviewable."""
from pathlib import Path
import tomllib
import unittest

ROOT = Path(__file__).resolve().parents[1]


class ReleaseCryptoPolicyTests(unittest.TestCase):
    def test_reference_build_uses_documented_unaffected_backend(self):
        config = tomllib.loads((ROOT / '.cargo/config.toml').read_text())
        self.assertEqual(config['build']['rustflags'],
                         ['--cfg', 'curve25519_dalek_backend="serial"'])
        toolchain = tomllib.loads((ROOT / 'rust-toolchain.toml').read_text())
        self.assertEqual(toolchain['toolchain']['channel'], '1.95.0')
        workflow = (ROOT / '.github/workflows/release-build.yml').read_text()
        self.assertIn('RUSTFLAGS: \'--cfg curve25519_dalek_backend="serial"\'', workflow)

    def test_exception_requires_review_when_curve_dependency_changes(self):
        lock = tomllib.loads((ROOT / 'Cargo.lock').read_text())
        versions = {p['version'] for p in lock['package'] if p['name'] == 'curve25519-dalek'}
        self.assertEqual(versions, {'4.1.3'}, 'Review/remove the advisory exception for the new dependency')
        self.assertNotIn('ed25519-dalek', {p['name'] for p in lock['package']})

    def test_only_reviewed_advisory_is_excepted(self):
        config = tomllib.loads((ROOT / '.cargo/audit.toml').read_text())
        self.assertEqual(config['advisories']['ignore'], ['RUSTSEC-2026-0620'])
        workflow = (ROOT / '.github/workflows/production-readiness.yml').read_text()
        self.assertIn('ignore: RUSTSEC-2026-0620', workflow)

    def test_replacement_font_dependencies_use_matching_interfaces(self):
        lock = tomllib.loads((ROOT / 'Cargo.lock').read_text())
        versions = {p['name']: tuple(map(int, p['version'].split('.')))
                    for p in lock['package']
                    if p['name'] in {'owned_ttf_parser', 'ab_glyph', 'pin-project-lite'}}
        self.assertGreaterEqual(versions['owned_ttf_parser'], (0, 25, 3))
        self.assertGreaterEqual(versions['ab_glyph'], (0, 2, 33))
        self.assertGreaterEqual(versions['pin-project-lite'], (0, 2, 19))


if __name__ == '__main__':
    unittest.main()

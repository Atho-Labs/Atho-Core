"""Release inventory, versions and native-format checks; no production keys."""
import importlib.util
from pathlib import Path
import struct
import sys
import tempfile
import unittest
import tomllib

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
SPEC = importlib.util.spec_from_file_location('native_package',ROOT/'scripts/package_native_release.py')
PACKAGE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(PACKAGE)


class NativePackageTests(unittest.TestCase):
    def test_all_local_versions_match_workspace(self):
        version = tomllib.loads((ROOT / 'Cargo.toml').read_text())['workspace']['package']['version']
        PACKAGE.check_versions(ROOT, version)
        with self.assertRaises(ValueError):
            PACKAGE.check_versions(ROOT,'9.9.9')

    def test_native_architecture_is_checked_not_guessed_from_name(self):
        fixtures = {}
        for target,machine in [('linux-x86_64',62),('linux-aarch64',183)]:
            data=bytearray(64);data[:6]=b'\x7fELF\x02\x01';data[18:20]=struct.pack('<H',machine)
            fixtures[target]=bytes(data)
        for target,machine in [('darwin-x86_64',0x01000007),('darwin-aarch64',0x0100000c)]:
            fixtures[target]=b'\xcf\xfa\xed\xfe'+struct.pack('<I',machine)+bytes(56)
        data=bytearray(128);data[:2]=b'MZ';data[60:64]=struct.pack('<I',64);data[64:70]=b'PE\x00\x00\x64\x86'
        fixtures['windows-x86_64']=bytes(data)
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp).resolve()/'binary'
            for target,data in fixtures.items():
                path.write_bytes(data)
                PACKAGE.check_architecture(path,target)
                for other in fixtures.keys()-{target}:
                    with self.assertRaises(ValueError):
                        PACKAGE.check_architecture(path,other)
            path.write_bytes(b'not an executable')
            for target in fixtures:
                with self.assertRaises(ValueError):
                    PACKAGE.check_architecture(path,target)


if __name__=='__main__':
    unittest.main()

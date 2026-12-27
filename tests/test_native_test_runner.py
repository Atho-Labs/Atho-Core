# SPDX-License-Identifier: Apache-2.0
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    'native_test_runner', Path(__file__).resolve().parents[1] / 'scripts/run_native_tests.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class NativeTestInventoryTests(unittest.TestCase):
    def test_operator_paths_are_overridden_without_mutating_parent(self):
        with patch.dict(runner.os.environ, {
            'ATHO_DATA_DIR': '/operator/node',
            'ATHO_WALLET_DIR': '/operator/wallet',
            'XDG_DATA_HOME': '/operator/data',
            'XDG_CONFIG_HOME': '/operator/config',
        }):
            env = runner.isolated_environment('/disposable')
            for name, child in [('ATHO_DATA_DIR', 'node'),
                                ('ATHO_WALLET_DIR', 'wallet'),
                                ('XDG_DATA_HOME', 'xdg-data'),
                                ('XDG_CONFIG_HOME', 'xdg-config')]:
                self.assertEqual(env[name], str(Path('/disposable') / child))
                self.assertTrue(runner.os.environ[name].startswith('/operator/'))
            for name in ['TMP', 'TEMP', 'TMPDIR']:
                self.assertEqual(env[name], str(Path('/disposable')))

    def test_all_workspace_libraries_are_selected_but_not_dependencies_or_bins(self):
        metadata = {
            'workspace_members': ['node', 'gui', 'derive', 'bin'],
            'packages': [
                {'id': 'node', 'name': 'atho-node', 'targets': [{'kind': ['lib']}]},
                {'id': 'gui', 'name': 'atho-qt', 'targets': [{'kind': ['rlib']}]},
                {'id': 'derive', 'name': 'derive', 'targets': [{'kind': ['proc-macro']}]},
                {'id': 'bin', 'name': 'bin', 'targets': [{'kind': ['bin']}]},
                {'id': 'external', 'name': 'external', 'targets': [{'kind': ['lib']}]},
            ],
        }
        self.assertEqual(runner.library_packages(metadata), ['atho-node', 'atho-qt', 'derive'])

    def test_empty_workspace_selects_no_dependencies(self):
        self.assertEqual(runner.library_packages({'workspace_members': [], 'packages': []}), [])

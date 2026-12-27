#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run native library tests with disposable, per-package filesystem fixtures.

Windows allocates LMDB map space on disk. Isolating each test process avoids
retaining every package's database fixtures until the CI runner is destroyed.
Test failures and fixture-cleanup failures remain release-blocking.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile


def library_packages(metadata):
    members = set(metadata['workspace_members'])
    return sorted(p['name'] for p in metadata['packages']
                  if p['id'] in members and any(
                      set(t['kind']) & {'lib', 'rlib', 'proc-macro'}
                      for t in p['targets']))


def isolated_environment(temporary):
    root = Path(temporary)
    return dict(os.environ, TMP=str(root), TEMP=str(root), TMPDIR=str(root),
                ATHO_DATA_DIR=str(root / 'node'),
                ATHO_WALLET_DIR=str(root / 'wallet'),
                XDG_DATA_HOME=str(root / 'xdg-data'),
                XDG_CONFIG_HOME=str(root / 'xdg-config'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument('--workspace', action='store_true')
    selection.add_argument('--package')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    metadata = json.loads(subprocess.check_output(
        ['cargo', 'metadata', '--locked', '--no-deps', '--format-version', '1'],
        cwd=root, text=True))
    packages = library_packages(metadata)
    if args.package:
        if args.package not in packages:
            parser.error('Package is not a workspace library')
        packages = [args.package]
    failed = []
    for package in packages:
        with tempfile.TemporaryDirectory(prefix='atho-native-',
                                         dir=os.environ.get('RUNNER_TEMP')) as temporary:
            env = isolated_environment(temporary)
            print(f'Native library tests: {package}', flush=True)
            result = subprocess.run(
                ['cargo', 'test', '--locked', '-p', package, '--lib', '--no-fail-fast'],
                cwd=root, env=env)
            if result.returncode:
                failed.append(package)
    if failed:
        raise SystemExit('Native test failures: ' + ', '.join(failed))
    print(f'PASS: {len(packages)} library package(s); owned fixtures cleaned.', flush=True)


if __name__ == '__main__':
    main()

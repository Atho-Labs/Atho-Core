#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Package checked native CI builds. This never signs or publishes a release."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat
import struct
import subprocess
import tempfile
import tomllib
from set_version import valid_version
import zipfile

import release_checksums as checksums

ROOT = Path(__file__).resolve().parents[1]
PLATFORMS = {'linux-x86_64', 'linux-aarch64', 'windows-x86_64',
             'darwin-x86_64', 'darwin-aarch64'}


def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT, text=True).strip()


def check_versions(root, version):
    workspace = tomllib.loads((root/'Cargo.toml').read_text())
    names = set()
    for member in workspace['workspace']['members']:
        package = tomllib.loads((root/member/'Cargo.toml').read_text())['package']
        if package['version'] != {'workspace':True}:
            raise ValueError('Package does not inherit the workspace version: '+package['name'])
        names.add(package['name'])
    packages = tomllib.loads((root/'Cargo.lock').read_text())['package']
    found = {p['name'] for p in packages if p['name'] in names and 'source' not in p}
    if found != names or any(p['version'] != version for p in packages
                             if p['name'] in names and 'source' not in p):
        raise ValueError('Workspace and lockfile versions differ.')


def check_architecture(path, target):
    """Reject accidentally packaging a different OS/CPU, not just a bad name."""
    checksums.reject_symlinks(path.absolute())
    with path.open('rb') as source:
        head = source.read(64)
        if target.startswith('linux-'):
            expected = 62 if target.endswith('x86_64') else 183
            valid = (len(head) >= 20 and head[:6] == b'\x7fELF\x02\x01'
                     and struct.unpack('<H', head[18:20])[0] == expected)
        elif target.startswith('windows-'):
            valid = False
            if len(head) >= 64 and head[:2] == b'MZ':
                offset = struct.unpack('<I', head[60:64])[0]
                if offset <= 1024 * 1024:
                    source.seek(offset)
                    valid = source.read(6) == b'PE\x00\x00\x64\x86'
        else:
            expected = 0x01000007 if target.endswith('x86_64') else 0x0100000c
            valid = (len(head) >= 8 and head[:4] == b'\xcf\xfa\xed\xfe'
                     and struct.unpack('<I', head[4:8])[0] == expected)
    if not valid:
        raise ValueError('Wrong or invalid native executable: ' + path.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--platform', choices=sorted(PLATFORMS), required=True)
    args = parser.parse_args()
    machine = {'amd64': 'x86_64', 'arm64': 'aarch64'}.get(platform.machine().lower(), platform.machine().lower())
    if args.platform != platform.system().lower() + '-' + machine:
        raise SystemExit('Packaging must run on the matching native build runner.')
    if git('status', '--porcelain', '--untracked-files=all'):
        raise SystemExit('Packaging requires a clean source checkout.')
    version = tomllib.loads((ROOT/'Cargo.toml').read_text())['workspace']['package']['version']
    if not valid_version(version):
        raise SystemExit('Workspace version must be valid SemVer.')
    check_versions(ROOT, version)
    commit = git('rev-parse', 'HEAD')
    names = checksums.workspace_binary_names(ROOT)
    suffix = '.exe' if os.name == 'nt' else ''
    binaries = [ROOT/'target/release'/(name+suffix) for name in names]
    for binary in binaries:
        check_architecture(binary, args.platform)
    runtime_version = subprocess.check_output([str(ROOT/'target/release'/('athod'+suffix)), '--version'], text=True)
    if not re.fullmatch(r'athod ' + re.escape(version) + r' \(release build\)\s*', runtime_version):
        raise SystemExit('Built node version does not match v' + version + '.')
    entries = {('bin/'+path.name): path.read_bytes() for path in binaries}
    for name in ['LICENSE', 'README.md', 'scripts/release.py', 'scripts/release_checksums.py',
                 'scripts/checksum_and_sign.py', 'scripts/set_version.py', 'config/release-trust.json',
                 'config/release-public-v1.json', 'config/release-tag-ssh.pub',
                 'docs/release.md', 'docs/mainnet-genesis.md', 'docs/mainnet-readiness.md']:
        checksums.reject_symlinks(ROOT/name)
        entries[name] = (ROOT/name).read_bytes()
    info = {'schema':'atho.native-build.v1', 'version':version, 'source_commit':commit,
            'platform':args.platform, 'signing_status':'unsigned-candidate',
            'gpu_hardware_qualified':False, 'os_publisher_signed':False,
            'binaries':names, 'rustc':subprocess.check_output(['rustc','--version'],text=True).strip()}
    entries['BUILD_INFO.json'] = (json.dumps(info,sort_keys=True,indent=2)+'\n').encode()
    hashes = {name:hashlib.sha256(data).hexdigest() for name,data in entries.items()}
    entries['SHA256SUMS'] = ''.join(hashes[name]+'  '+name+'\n' for name in sorted(hashes)).encode()
    output = ROOT/'dist/native'
    checksums.reject_symlinks(output.absolute())
    output.mkdir(parents=True,exist_ok=True)
    stem = 'atho-v'+version+'-'+args.platform
    destination = output/(stem+'.zip')
    if destination.exists():
        raise SystemExit('Refusing to overwrite an existing release candidate.')
    # Fixed ZIP metadata; timestamps do not depend on when packaging executes.
    with tempfile.TemporaryDirectory(prefix='atho-package-') as temporary:
        archive = Path(temporary)/destination.name
        with zipfile.ZipFile(archive,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as bundle:
            for name in sorted(entries):
                item = zipfile.ZipInfo(stem+'/'+name, (2026,12,25,0,0,0))
                item.create_system = 3
                item.external_attr = ((stat.S_IFREG | (0o755 if name.startswith('bin/') else 0o644)) << 16)
                item.compress_type = zipfile.ZIP_DEFLATED
                bundle.writestr(item,entries[name])
        with zipfile.ZipFile(archive) as bundle:
            if set(bundle.namelist()) != {stem+'/'+name for name in entries}:
                raise SystemExit('Unexpected packaged entries.')
            for name,data in entries.items():
                if bundle.read(stem+'/'+name) != data:
                    raise SystemExit('Packaged file checksum failed: '+name)
        # Exclusive creation protects already-reviewed candidate bytes.
        with destination.open('xb') as target, archive.open('rb') as source:
            for chunk in iter(lambda:source.read(1024*1024), b''):
                target.write(chunk)
    digest = checksums.file_digest(destination,'sha256')
    with (output/(stem+'.zip.sha256')).open('x') as target:
        target.write(digest+'  '+destination.name+'\n')
    print('PASS: native OS/CPU, v'+version+', all '+str(len(names))+' binaries and every packaged byte verified.')
    print('UNSIGNED CANDIDATE: '+str(destination))


if __name__ == '__main__':
    main()

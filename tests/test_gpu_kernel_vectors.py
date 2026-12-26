# SPDX-License-Identifier: Apache-2.0
# Copyright (c) Atho contributors
"""CPU reference vectors against the real .cl source; no vendor-driver claim."""
import hashlib
import struct
import random
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


def parse_header_size(core):
    match=re.search(r'BLOCK_HEADER_CANONICAL_SIZE_WITHOUT_NONCE:\s*usize\s*=\s*([^;]+);',core)
    if match is None:
        raise AssertionError('canonical header constant not found')
    expression=match.group(1).strip()
    if not re.fullmatch(r'\d+(?:\s*\+\s*\d+)*',expression):
        raise AssertionError('unsupported canonical header expression; update vector harness')
    return sum(int(term.strip()) for term in expression.split('+'))


def canonical_header_size():
    return parse_header_size((ROOT/'crates/atho-core/src/block.rs').read_text())


class KernelHostVectors(unittest.TestCase):
    def test_header_size_parser_reads_the_complete_expression(self):
        self.assertEqual(canonical_header_size(),323)
        self.assertEqual(parse_header_size('BLOCK_HEADER_CANONICAL_SIZE_WITHOUT_NONCE: usize = 2 + 1 + 320;'),323)
        self.assertEqual(parse_header_size('BLOCK_HEADER_CANONICAL_SIZE_WITHOUT_NONCE: usize = 323;'),323)
        with self.assertRaises(AssertionError):
            parse_header_size('BLOCK_HEADER_CANONICAL_SIZE_WITHOUT_NONCE: usize = 2 + SOME_CONSTANT;')

    def test_fixed_and_template_kernels_match_independent_sha3(self):
        compiler=shutil.which('clang++') or shutil.which('g++')
        if not compiler:self.skipTest('C++ compiler unavailable')
        # Read the complete consensus expression, never its first numeric term only.
        size=canonical_header_size()
        rng=random.Random(0xA710)
        cases=[]
        # Exercise the actual frozen mainnet header through the real kernel source.
        from tests.test_mainnet_genesis import SOURCE, CONSTANTS, frozen_hex
        root=frozen_hex(SOURCE,'MAINNET_GENESIS_COINBASE_TXID')
        target=bytes.fromhex('00007f'+'ff'*45)
        header=struct.pack('<HBQ',1,1,0)+bytes(48)+root+root
        header+=frozen_hex(CONSTANTS,'FOUNDERS_HASH_SHA3_384')+frozen_hex(CONSTANTS,'FOUNDERS_HASH_SHA3_512')
        header+=struct.pack('<Q',1798256504)+target
        self.assertEqual(len(header),size)
        self.assertEqual(hashlib.sha3_384(header+struct.pack('<Q',208198)).digest(),frozen_hex(SOURCE,'MAINNET_GENESIS_BLOCK_HASH'))
        cases.append(('fixed',header,b'',208198,1,target))
        for nonce in [0,1,255,256,2**32-1,2**32,2**64-2,2**64-1]+[rng.getrandbits(64) for _ in range(32)]:
            header=rng.randbytes(size)
            digest=hashlib.sha3_384(header+nonce.to_bytes(8,'little')).digest()
            for target in [bytes([255])*48,digest,(int.from_bytes(digest,'big')-1).to_bytes(48,'big')]:
                cases.append(('fixed',header,b'',nonce,1,target))
        for length in [0,1,83,84,103,104,105,207,208,331,4096]:
            for nonce in [0,9,10,99,100,2**64-1]:
                prefix=rng.randbytes(length//2);suffix=rng.randbytes(length-length//2)
                digest=hashlib.sha3_384(prefix+str(nonce).encode()+suffix).digest()
                cases.extend([('template',prefix,suffix,nonce,1,digest),('template',prefix,suffix,nonce,1,bytes(48))])
        for batch in [2,7,31,64,65]:
            cases.append(('fixed',rng.randbytes(size),b'',17,batch,bytes([255])*48))
        for _ in range(12):
            cases.append(('fixed-parallel',rng.randbytes(size),b'',17,127,bytes([255])*48))
            cases.append(('template-parallel',rng.randbytes(105),rng.randbytes(104),99,127,bytes([255])*48))
        data=''.join(f'{mode} {a.hex() or "-"} {b.hex() or "-"} {n} {count} {target.hex()}\n' for mode,a,b,n,count,target in cases)
        with tempfile.TemporaryDirectory(prefix='atho-kernel-vectors-') as tmp:
            for optimization in ['-O0','-O2']:
                exe=Path(tmp)/'kernel-vectors'
                subprocess.run([compiler,'-std=c++17','-pthread',optimization,f'-DATHO_BLOCK_HEADER_BYTES_WITHOUT_NONCE={size}',str(ROOT/'tests/native/kernel_host_vectors.cpp'),'-o',str(exe)],check=True,capture_output=True)
                output=subprocess.run([str(exe)],input=data,text=True,capture_output=True,check=True).stdout.splitlines()
                self.assertEqual(len(output),len(cases))
                for result,(mode,a,b,start,count,target) in zip(output,cases):
                    expected=[]
                    for nonce in range(start,start+count):
                        message=a+nonce.to_bytes(8,'little') if mode.startswith('fixed') else a+str(nonce).encode()+b
                        digest=hashlib.sha3_384(message).digest()
                        if digest<=target:expected.append((nonce,digest.hex()))
                    if not expected:self.assertEqual(result,'none')
                    else:
                        nonce,digest=result.split()
                        self.assertIn((int(nonce),digest),expected)

    def test_opencl_c_12_syntax(self):
        compiler=shutil.which('clang')
        if not compiler:self.skipTest('Clang unavailable')
        subprocess.run([compiler,'-x','cl','-cl-std=CL1.2',f'-DATHO_BLOCK_HEADER_BYTES_WITHOUT_NONCE={canonical_header_size()}','-fsyntax-only',str(ROOT/'crates/atho-node/native/gpu/sha3_384.cl')],check=True,capture_output=True)

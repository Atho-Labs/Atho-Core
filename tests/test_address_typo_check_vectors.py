#!/usr/bin/env python3
"""Independent SHA3 implementation for the shared address typo-check vectors."""

import hashlib
import json
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
VECTORS = (
    ROOT
    / "crates"
    / "atho-core"
    / "tests"
    / "fixtures"
    / "address_typo_check_vectors.json"
)
DOMAIN = b"ATHO_TYPO_CHECK_V1"


def independent_typo_check(network_id: int, genesis: bytes, payload: bytes) -> str:
    if not 0 <= network_id <= 255:
        raise ValueError("network_id must fit in one byte")
    if len(genesis) != 48:
        raise ValueError("genesis must be 48 bytes")
    if len(payload) != 32:
        raise ValueError("payload must be 32 bytes")
    digest = hashlib.sha3_256(DOMAIN + bytes([network_id]) + genesis + payload).digest()
    return format_digest(digest)


def independent_hash_typo_check(network_id: int, genesis: bytes, prefix: str, lock: bytes) -> str:
    if len(genesis) != 48 or len(lock) != 33 or lock[0] != 2 or prefix not in "ATRP":
        raise ValueError("invalid Hash check inputs")
    digest = hashlib.sha3_256(b"ATHO_SLH_TYPO_CHECK_V1\0" + bytes([network_id]) + genesis + prefix.encode("ascii") + lock).digest()
    return format_digest(digest)


def format_digest(digest: bytes) -> str:
    letters = []
    index = 0
    while len(letters) < 2:
        if index == len(digest):
            digest = hashlib.sha3_256(digest).digest()
            index = 0
        candidate = digest[index]
        index += 1
        if candidate < 234:
            letters.append(chr(ord("A") + candidate % 26))
        else:
            digest = hashlib.sha3_256(digest).digest()
            index = 0

    while True:
        digits = int.from_bytes(digest[:8], "big") & ((1 << 40) - 1)
        if digits < 1_000_000_000_000:
            break
        digest = hashlib.sha3_256(digest).digest()

    text = f"{digits:012d}"
    return f"{''.join(letters)}-{text[:4]}-{text[4:8]}-{text[8:]}"


class AddressTypoCheckVectorTests(unittest.TestCase):
    def test_published_profile_checks_match_current_vectors(self) -> None:
        document = (ROOT / "docs/address-typo-check.md").read_text(encoding="utf-8")
        vectors = json.loads((ROOT / "tests/vectors/dual_signature_addresses_v1.json").read_text())
        for vector in vectors:
            self.assertIn(vector["typo_check"], document)

    def test_both_profile_vectors_have_the_same_format_and_bind_the_profile(self) -> None:
        vectors = json.loads((ROOT / "tests/vectors/dual_signature_addresses_v1.json").read_text())
        self.assertEqual(len(vectors), 8)
        for vector in vectors:
            lock = bytes.fromhex(vector["lock"])
            genesis = bytes.fromhex(vector["genesis_hash"])
            actual = (independent_typo_check(vector["network_id"], genesis, lock[1:]) if lock[0] == 1
                      else independent_hash_typo_check(vector["network_id"], genesis, vector["address"][0], lock))
            self.assertEqual(actual, vector["typo_check"])
            self.assertRegex(actual, r"^[A-Z]{2}-[0-9]{4}-[0-9]{4}-[0-9]{4}$")
            self.assertEqual(len(vector["address"]), 53)

    def test_shared_vectors_match_independent_implementation(self) -> None:
        vectors = json.loads(VECTORS.read_text(encoding="utf-8"))
        self.assertEqual(len(vectors), 10)
        for vector in vectors:
            with self.subTest(network=vector["network"], payload=vector["payload"]):
                self.assertEqual(
                    independent_typo_check(
                        vector["network_id"],
                        bytes.fromhex(vector["genesis_hash"]),
                        bytes.fromhex(vector["payload"]),
                    ),
                    vector["expected"],
                )

    def test_hostile_shapes_fail_before_hashing(self) -> None:
        with self.assertRaises(ValueError):
            independent_typo_check(256, bytes(48), bytes(32))
        for bad_genesis, bad_payload in [(b"", bytes(32)), (bytes(48), b""), (bytes(47), bytes(33))]:
            with self.subTest(genesis=len(bad_genesis), payload=len(bad_payload)):
                with self.assertRaises(ValueError):
                    independent_typo_check(1, bad_genesis, bad_payload)


if __name__ == "__main__":
    unittest.main()

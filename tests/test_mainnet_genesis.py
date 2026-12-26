"""Independent SHA3/byte-layout check of the mainnet inscription anchor."""
import hashlib
import json
from pathlib import Path
import re
import struct
import unittest


ROOT = Path(__file__).resolve().parents[1]
SOURCE = (ROOT / "crates/atho-core/src/genesis.rs").read_text(encoding="utf-8")
CONSTANTS = (ROOT / "crates/atho-core/src/constants.rs").read_text(encoding="utf-8")


def frozen_hex(source, name):
    return bytes.fromhex(re.search(rf'const {name}:.*?hex!\("([0-9a-fA-F]+)"\)', source, re.S)[1])


class MainnetGenesisTests(unittest.TestCase):
    def test_other_network_anchors_remain_unchanged_independently(self):
        script = b"\x01" + frozen_hex(SOURCE, "TESTNET_GENESIS_REWARD_SCRIPT")
        body = struct.pack("<HIIQI", 1, 0, 1, 0, len(script)) + script + struct.pack("<I", 0)
        root = hashlib.sha3_384(body).digest()
        founders = frozen_hex(CONSTANTS, "FOUNDERS_HASH_SHA3_384") + frozen_hex(CONSTANTS, "FOUNDERS_HASH_SHA3_512")
        anchors = (
            (2, 1796012770, 118174, "00007f" + "ff" * 45, "00006f7abea3c676bff95b632e00dc0c4a4a2d1ba9339e54b288b650ffcd4cbec7ea46c09ec3331c35070eede5750786"),
            (3, 1789970031, 82319, "0000" + "ff" * 46, "0000f3cc3368e2413e8428680d352a6809787afeea952b07c631c6cd6e3049ca64b873918e2a6d3324a8a15f724b5823"),
            (4, 1789970032, 4116, "0000" + "ff" * 46, "0000098d6a6791a96a2506fc09c8cc7eb7c53583a00430f9af3a606174c7c225455ffb94b14f5c3c41d3f9b67d5c9317"),
        )
        for network, timestamp, nonce, target, expected in anchors:
            with self.subTest(network=network):
                header = struct.pack("<HBQ", 1, network, 0) + bytes(48) + root + root + founders
                header += struct.pack("<Q", timestamp) + bytes.fromhex(target) + struct.pack("<Q", nonce)
                self.assertEqual(hashlib.sha3_384(header).hexdigest(), expected)

    def test_previous_mainnet_proof_is_valid_but_is_not_the_new_identity(self):
        script = b"\x01" + frozen_hex(SOURCE, "MAINNET_GENESIS_REWARD_SCRIPT")
        body = struct.pack("<HIIQI", 1, 0, 1, 0, len(script)) + script + struct.pack("<I", 0)
        root = hashlib.sha3_384(body).digest()
        target = bytes.fromhex("00007f" + "ff" * 45)
        header = struct.pack("<HBQ", 1, 1, 0) + bytes(48) + root + root
        header += frozen_hex(CONSTANTS, "FOUNDERS_HASH_SHA3_384") + frozen_hex(CONSTANTS, "FOUNDERS_HASH_SHA3_512")
        header += struct.pack("<Q", 1795847150) + target + struct.pack("<Q", 259005)
        previous = hashlib.sha3_384(header).digest()
        self.assertEqual(previous.hex(), "0000521e2e2ad85055492d2cbcd33b61b76fcc9ac63eacdd4f638fd8878e1c7081925b50dacfc7e951cfa8bbf1ae1002")
        self.assertLessEqual(int.from_bytes(previous, "big"), int.from_bytes(target, "big"))
        self.assertNotEqual(previous, frozen_hex(SOURCE, "MAINNET_GENESIS_BLOCK_HASH"))

    def test_independent_serialization_matches_frozen_txid_and_pow(self):
        message = json.loads(re.search(r'pub const MAINNET_GENESIS_MESSAGE: &str = (".*");', SOURCE)[1]).encode("utf-8")
        data_script = b"\x6a\x4d" + struct.pack("<H", len(message)) + message
        reward_script = b"\x01" + frozen_hex(SOURCE, "MAINNET_GENESIS_REWARD_SCRIPT")
        # txid uses the original fixed-width body encoding, not relay CompactSize.
        body = struct.pack("<HII", 1, 0, 2)
        for script in (reward_script, data_script):
            body += struct.pack("<QI", 0, len(script)) + script
        body += struct.pack("<I", 0)
        txid = hashlib.sha3_384(body).digest()
        self.assertEqual(txid, frozen_hex(SOURCE, "MAINNET_GENESIS_COINBASE_TXID"))
        timestamp = int(re.search(r'const MAINNET_GENESIS_TIMESTAMP: u64 = ([\d_]+)', SOURCE)[1].replace("_", ""))
        nonce = int(re.search(r'const MAINNET_GENESIS_NONCE: u64 = ([\d_]+)', SOURCE)[1].replace("_", ""))
        self.assertEqual(timestamp, 1798256504)  # 2026-12-26T03:41:44Z
        self.assertEqual(nonce, 208198)
        target = bytes.fromhex("00007f" + "ff" * 45)
        header = (
            struct.pack("<HBQ", 1, 1, 0) + bytes(48) + txid + txid
            + frozen_hex(CONSTANTS, "FOUNDERS_HASH_SHA3_384")
            + frozen_hex(CONSTANTS, "FOUNDERS_HASH_SHA3_512")
            + struct.pack("<Q", timestamp) + target + struct.pack("<Q", nonce)
        )
        self.assertEqual(len(header), 331)
        block_hash = hashlib.sha3_384(header).digest()
        self.assertEqual(block_hash, frozen_hex(SOURCE, "MAINNET_GENESIS_BLOCK_HASH"))
        self.assertLessEqual(int.from_bytes(block_hash, "big"), int.from_bytes(target, "big"))
        self.assertIn(message, body)
        self.assertEqual(message.count(b"\n\n"), 3)
        self.assertNotIn(b"\r", message)


if __name__ == "__main__":
    unittest.main()

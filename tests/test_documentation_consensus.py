from __future__ import annotations

import pathlib
import json
import re
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
DOC_FILES = [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md"))]
WHITEPAPER = ROOT / "docs" / "whitepaper" / "ATHO_WHITE_PAPER.md"
TECHNICAL_SPECIFICATION = (
    ROOT / "docs" / "whitepaper" / "ATHO_TECHNICAL_SPECIFICATION.md"
)

CURRENT_GENESIS_HASHES = (
    "000049dbe2985cfffd77f44f96633536f97b2c7a8b125664dd2be4a9e96dfe21651222880fe5d5c45402084c066072a7",
    "00006f7abea3c676bff95b632e00dc0c4a4a2d1ba9339e54b288b650ffcd4cbec7ea46c09ec3331c35070eede5750786",
    "0000f3cc3368e2413e8428680d352a6809787afeea952b07c631c6cd6e3049ca64b873918e2a6d3324a8a15f724b5823",
    "0000098d6a6791a96a2506fc09c8cc7eb7c53583a00430f9af3a606174c7c225455ffb94b14f5c3c41d3f9b67d5c9317",
)

CURRENT_GENESIS_TIMESTAMPS = (
    "2026-12-26T03:41:44Z",
    "2026-11-30T04:26:10Z",
    "2026-09-21T05:53:51Z",
    "2026-09-21T05:53:52Z",
)

RETIRED_GENESIS_HASHES = (
    "00002523669609d6d5790a65f4477babe5210839b553f7366f9d7ca0554baadb1b547bdf0a94f57b2a228a889064e31f",
    "0000521e2e2ad85055492d2cbcd33b61b76fcc9ac63eacdd4f638fd8878e1c7081925b50dacfc7e951cfa8bbf1ae1002",
    "000098c3c92ebb8f3e7bbd9eb0ccaf4e27625a6cb872e32cd7f897c0dddba7412b66ad40fe129cf35d6ab74db4e771de",
    "000025033a2ff4ad6438a6be276303ec5bcbe763aa416bae6469b5982db9e1c7636cd676e9ccf630a3f5508c9970f02f",
    "00002e7a759b4cdd110233423ce6a86ace89241bef1c1d0127ea1a8456152a3d93719b01d2226a8645b110bb2ce13ecf",
    "0000347169b75a28f067fbc208a143e98e594709c4a3632ce44d48c7916dbabd50662e5e2e9073e5043d0455d6010af6",
    "0000ae35a6ec1c95c17c147d6bc11fd684315e66bc8f5a29dfc0392331eb74b0d8c4b1597874aaeff3d8dd86ac9580db",
    "000058f02ec407842ab13984e90a54d730b1dc74263223d5ca95b3a4ff6e800cb190ac1618d1aae2f254c7b0dee1eee8",
    "00008e1ff09e0822b13a5090254f50d47377e22a042bc57c8cc3934d658b2395c22a0e55fb2f07b9bf391d4e720851bb",
    "0000f2ad9aa32b62a6808b29df8447722229fa0471225099043f355a432b3908653c3919b87774027c4d0935e39166b4",
    "0000a8dbde778a17abb9f92a21360add6cfe8f9574c376e2b0cda4fa3f10088d4e717055092ac4967ec610523bf5d866",
    "000023ceb929bd1fe1b239ebd99b175ec0d065a83a36a2d079425f34b263125b92e1042c7ca61cada6a368c50422ee97",
    "000009580c8ca15912bebbc2b2fd28a2bed953e2e234dd00c80f21cefbe8a746a755da32deeb38c6daa951831f9b9463",
    "0000956dd57ed142e20f887d35dec8bb286cd071276de261927d3e7b013143a580d31ee2b861f4e170995eaf781cd77e",
    "0000f49af6309a757df7f9eca8e8f7e6fff0ffddec6c5563831eb60990ab4977ac30600c0a5a2bb7ea4c2cf704301317",
    "00002d2e426615a3120dcb65ca5d111a3bf548c11abec5ae85325f98079747114cb7c05cd47fbced4eb06ac239342885",
    "0000f1fc7e66238f4068201c3c25b80fa9e2ce8a6df744ee4fd1e0984c7fa9ebd546028acd3d81d0c4a7e8c0d17a9b1e",
    "00002eb00a5fc1d177b03a8b77348c5c1faef451fa9367a337863df7af37f61734ed202e321353fd80a319843bcfef6b",
    "00000bc9bd6fff756519b8e62f89a4baef483e7b297009bd9a574692c9e58ba442dc9418628fc1039d4856e086d5179b",
    "00002f76f518da66ae58f36498138606fbc48f8a35b0e931ee9af6696651260bdf91f68c310a7cb50779800b787fe3c5",
    "000071597c30a18003dc29fd927ec97b361a4fdb63a2bb2cd36e9e976f365f5a23273ed0570f400e3ea2531bb25fed26",
    "00000e524958487f70cfe350a65093d40e70bd15e2611451995c59c0d5b126e1aea7f51c4b099ea2393e9cfff45f9eb9",
    "00009210aef53e3df4d37945e7b8c8c862ed5c29fc36b0f60594115cad4603c42c1400825154b15f21518157e53566e8",
    "000076ce84de168b72cbcb309ade2a0b0e4db57a8db8ee8b3fb1d324349a27c45f1040de1ba5d37deba74d0af4d0f7c0",
)


class DocumentationConsensusTests(unittest.TestCase):
    def test_mainnet_inscription_document_matches_consensus_bytes(self) -> None:
        source = (ROOT / "crates/atho-core/src/genesis.rs").read_text(encoding="utf-8")
        match = re.search(r'pub const MAINNET_GENESIS_MESSAGE: &str = (".*");', source)
        self.assertIsNotNone(match)
        message = json.loads(match.group(1))
        document = (ROOT / "docs/mainnet-genesis.md").read_text(encoding="utf-8")
        wording = document.split("## Exact wording\n\n", 1)[1].split("\n\n## Encoding", 1)[0]
        self.assertEqual(wording.encode("utf-8"), message.encode("utf-8"))
        self.assertTrue(message.startswith("“Intelligence"))
        self.assertTrue(message.endswith("creations.”\n\n— Genull"))

    def test_docs_do_not_restore_retired_chain_identity_claims(self) -> None:
        corpus = "\n".join(path.read_text(encoding="utf-8") for path in DOC_FILES).lower()
        for stale_text in (
            "78 million",
            "78,000,000",
            "12-decimal",
            "12 decimal",
            "120-second",
            "120 seconds",
            "100-second",
            "100 seconds",
            "75-second",
            "75 seconds",
            "approx_tx_per_block / 75",
            "13.5m soft cap",
            "13.5 million atho",
            "100-block coinbase maturity",
            "immature for `100` blocks",
            "seven-era `16/8/4/2/1/0.5/0.25 atho`",
            "reward steps down from `16`",
            "seven 425,000-block eras",
            "permanent 0.125 atho tail",
            "0.50 ATHO tail reward from height `5,000,001`",
            "five-era",
            "five era",
            "840,000 blocks each",
            "permanent `0.25 ATHO` tail reward",
            "0.25 ATHO tail reward from height 4,200,001",
            "2,000,000 to 10,000,000 vbytes",
            "10,000,000-vbyte",
            "32,000,000-byte raw",
            "20,000 Falcon",
            "cap progress",
            "capped-emission",
            "capped halving",
            "ruleset v2 from height `0`",
            "v2 from-genesis reset",
            "v2 remains dormant",
            "dormant v3",
            "v3 placeholder",
            "adaptive raw-block",
            "adaptive raw allowance",
            "adaptive raw range",
            "2,000,000 to 32,000,000 raw",
            "| scheduled maximum supply | 21 million | 84 million | 168 million |",
            "| supply policy | 21 million | 84 million | 168 million |",
            "scheduled supplies follow the same 1×, 4×, and 8× relationship",
        ):
            self.assertNotIn(stale_text, corpus)
        for stale_hash in RETIRED_GENESIS_HASHES:
            self.assertNotIn(stale_hash, corpus)

    def test_consensus_and_specification_publish_current_chain_identity(self) -> None:
        consensus = (ROOT / "docs" / "consensus.md").read_text(encoding="utf-8")
        specification = TECHNICAL_SPECIFICATION.read_text(encoding="utf-8")
        for document in (consensus, specification):
            self.assertIn("35 seconds", document)
            self.assertIn("8 decimals", document)
            self.assertIn("1,000,000", document)
            self.assertIn("0.0625 ATHO", document)
            self.assertIn("15,875,000 ATHO", document)
            self.assertIn("15.875 million ATHO", document)
            self.assertIn("soft cap", document)
            self.assertIn("7,000,001", document)
            for genesis_hash in CURRENT_GENESIS_HASHES:
                self.assertIn(genesis_hash, document)
        for document in (consensus, specification):
            for timestamp in CURRENT_GENESIS_TIMESTAMPS:
                self.assertIn(timestamp, document)
            self.assertNotIn("2026-09-21T05:53:50Z", document)

    def test_public_monetary_documents_define_soft_cap_without_implying_hard_cap(self) -> None:
        monetary_documents = (
            ROOT / "README.md",
            ROOT / "docs" / "README.md",
            ROOT / "docs" / "consensus.md",
            ROOT / "docs" / "mining.md",
            ROOT / "docs" / "monetary-supply-150-years.md",
            WHITEPAPER,
            TECHNICAL_SPECIFICATION,
        )
        for path in monetary_documents:
            contents = path.read_text(encoding="utf-8")
            with self.subTest(path=path.relative_to(ROOT)):
                self.assertIn("15,875,000 ATHO", contents)
                self.assertRegex(contents, r"15\.875[- ]million ATHO")
                self.assertIn("soft cap", contents.lower())
                self.assertIn("hard maximum", contents.lower())
                self.assertRegex(contents, r"56,301\.25 ATHO")

    def test_current_docs_publish_v1_release_identity(self) -> None:
        current_docs = (
            ROOT / "README.md",
            ROOT / "docs" / "README.md",
            ROOT / "docs" / "release.md",
            WHITEPAPER,
            TECHNICAL_SPECIFICATION,
        )
        for path in current_docs:
            contents = path.read_text(encoding="utf-8")
            self.assertRegex(contents, r"v?1\.0\.0")
            self.assertNotIn("0.1.0", contents)

    def test_whitepaper_is_concise_and_delegates_exact_rules_to_specification(self) -> None:
        whitepaper = WHITEPAPER.read_text(encoding="utf-8")
        for heading in (
            "## Abstract",
            "## 1. Introduction",
            "## 2. Relationship to Bitcoin and Litecoin",
            "## 3. Transactions",
            "## 4. Timestamp Chain and Proof of Work",
            "## 5. Network",
            "## 6. Incentive and Monetary Policy",
            "## 12. Conclusion",
            "## References",
        ):
            self.assertIn(heading, whitepaper)
        self.assertIn("These parameters do not establish", whitepaper)
        self.assertIn(
            "| Target block frequency relative to Bitcoin | 1× | 4× | approximately 17.14× |",
            whitepaper,
        )
        self.assertIn(
            "| Supply policy | 21 million hard cap | 84 million hard cap | 15.875 million ATHO soft cap, then permanent tail |",
            whitepaper,
        )
        self.assertIn("15,875,000 ATHO through height 7,000,000", whitepaper)
        self.assertIn("ATHO_TECHNICAL_SPECIFICATION.md", whitepaper)
        self.assertIn("ATHO_TECHNICAL_SPECIFICATION.pdf", whitepaper)
        self.assertIn("double-SHA-256", whitepaper)
        self.assertIn("one SHA3-384 operation", whitepaper)
        self.assertLess(len(whitepaper.split()), 5_000)

    def test_signature_profile_migration_policy_is_explicit_and_non_activating(self) -> None:
        whitepaper = WHITEPAPER.read_text(encoding="utf-8")
        specification = TECHNICAL_SPECIFICATION.read_text(encoding="utf-8")
        migration = (ROOT / "docs" / "signature-profile-migration.md").read_text(
            encoding="utf-8"
        )
        normalized_specification = re.sub(r"\s+", " ", specification)
        normalized_migration = re.sub(r"\s+", " ", migration)

        self.assertIn("will not automatically replace those rules", whitepaper)
        self.assertIn(
            "Publication is an important evaluation event, not an automatic network upgrade",
            normalized_specification,
        )
        self.assertIn("does not declare a V2", migration)
        self.assertIn(
            "Lattice/Falcon V1 (ID 1) and independent Hash/SLH-DSA (ID 2)",
            normalized_migration,
        )
        for document in (whitepaper, specification, migration):
            self.assertIn("historical", document.lower())
            self.assertIn("practical", document.lower())
        for document in (specification, migration):
            self.assertIn("forg", document.lower())
        self.assertIn("V1 key bytes are not successor key bytes", migration)
        self.assertIn(
            "completely trustless forced migration may be impossible",
            normalized_migration,
        )

    def test_technical_specification_covers_public_documentation_and_hashing(self) -> None:
        specification = TECHNICAL_SPECIFICATION.read_text(encoding="utf-8")
        whitepaper = WHITEPAPER.read_text(encoding="utf-8")
        self.assertIn("Bitcoin's Double SHA-256 and Litecoin's Scrypt", specification)
        self.assertIn("Why Atho Uses One SHA3-384 Pass", specification)
        self.assertIn("It does not wrap the proof-of-work result", specification)
        self.assertIn("one SHA3-384 operation", specification)
        self.assertIn("Appendix H. Documentation Coverage and Authority", specification)

        for path in sorted((ROOT / "docs").glob("*.md")):
            self.assertIn(path.name, specification, str(path))

        version = re.search(
            r"Technical Specification \| Version (\d+\.\d+) \|", specification
        )
        self.assertIsNotNone(version)
        self.assertEqual(version.group(1), "1.0")
        self.assertIn(f"Version {version.group(1)}, 2026", whitepaper)
        self.assertIn("White Paper | Version 1.0 |", whitepaper)

    def test_both_profiles_have_equal_documented_workflows_not_hidden_types(self) -> None:
        guide = (ROOT / "docs/signature-profiles.md").read_text(encoding="utf-8")
        messages = (ROOT / "docs/message-signing.md").read_text(encoding="utf-8")
        for text in (guide, messages):
            self.assertIn("Falcon-512", text)
            self.assertIn("SLH-DSA-SHAKE-128s", text)
            self.assertIn("mnemonic", text)
            self.assertIn("stateless", text)
        for path in (WHITEPAPER, TECHNICAL_SPECIFICATION, ROOT / "docs/wallet.md"):
            text = path.read_text(encoding="utf-8")
            self.assertIn("XX-XXXX-XXXX-XXXX", text, str(path))
            self.assertNotIn("XXX-XXXX-XXXX-XXXX", text, str(path))
            self.assertIn("decoding", text.lower(), str(path))
        self.assertIn("Equal features do not mean equal", guide)

    def test_launch_rules_and_block_budgets_are_current(self) -> None:
        corpus = "\n".join(path.read_text(encoding="utf-8") for path in DOC_FILES)
        specification = TECHNICAL_SPECIFICATION.read_text(encoding="utf-8")
        self.assertIn("Launch V1", corpus)
        self.assertIn("No future ruleset version is declared", corpus)
        self.assertIn("1,000,000 to 3,000,000 vbytes", specification)
        self.assertIn("12,000,000 raw", specification)
        self.assertIn("12,000,000 weight", specification)
        self.assertIn("31,000–93,000", specification)
        self.assertIn("B(V) = floor(V * 31_000 / 1_000_000)", specification)
        self.assertIn("ASW1", specification)

    def test_timestamp_and_difficulty_hardening_is_published_consistently(self) -> None:
        constants = (ROOT / "crates" / "atho-core" / "src" / "constants.rs").read_text(
            encoding="utf-8"
        )
        pow_source = (
            ROOT / "crates" / "atho-core" / "src" / "consensus" / "pow.rs"
        ).read_text(encoding="utf-8")
        consensus = (ROOT / "docs" / "consensus.md").read_text(encoding="utf-8")
        specification = TECHNICAL_SPECIFICATION.read_text(encoding="utf-8")
        self.assertIn("POW_AVERAGING_WINDOW_INTERVALS: u64 = 24", constants)
        self.assertNotIn("MAX_BLOCK_TIMESTAMP_AHEAD_OF_MEDIAN_TIME_PAST_SECS", constants)
        self.assertIn(
            "MAX_FUTURE_BLOCK_TIMESTAMP_DRIFT_SECS: u64 = 30 * 60", constants
        )
        for network in ("MAINNET", "TESTNET", "REGNET", "PRUNETEST"):
            self.assertIn(
                f"{network}_STALL_HARDENING_ACTIVATION_HEIGHT: u64 = 1",
                pow_source,
            )
        for document in (consensus, specification):
            self.assertIn("840", document)
            self.assertIn("24", document)
            self.assertRegex(document, r"`?30`? minutes")

        corpus = "\n".join(path.read_text(encoding="utf-8") for path in DOC_FILES)
        self.assertNotIn("bounded 17-block averaging window", corpus)
        self.assertNotIn("more than two hours ahead", corpus.lower())

    def test_representative_payment_size_matches_canonical_policy_shape(self) -> None:
        documents = (
            ROOT / "docs" / "consensus.md",
            TECHNICAL_SPECIFICATION,
        )
        for path in documents:
            contents = path.read_text(encoding="utf-8")
            self.assertIn("1,800", contents, str(path))
            self.assertIn("595", contents, str(path))
            self.assertIn("8,125", contents, str(path))
            self.assertIn("2,176", contents, str(path))

        corpus = "\n".join(path.read_text(encoding="utf-8") for path in DOC_FILES)
        self.assertNotIn("1,774 raw bytes", corpus)
        self.assertNotIn("1,774 | 562", corpus)

    def test_exact_representative_block_packing_is_published(self) -> None:
        consensus = (ROOT / "docs" / "consensus.md").read_text(encoding="utf-8")
        testing = (ROOT / "docs" / "testing.md").read_text(encoding="utf-8")
        technical_specification = TECHNICAL_SPECIFICATION.read_text(encoding="utf-8")
        public_whitepaper = WHITEPAPER.read_text(encoding="utf-8")

        exact_capacity_markers = (
            "1,669",
            "999,714",
            "3,011,280",
            "5,009",
            "2,999,539",
            "9,036,640",
            "998,840",
            "3,723,486",
            "997,971",
            "3,566,351",
            "47.69",
        )
        for document in (consensus, testing, technical_specification):
            for marker in exact_capacity_markers:
                self.assertIn(marker, document)
        for marker in (
            "2,176",
            "458",
            "1,375",
            "5,009",
            "143.11",
            "2,158",
            "47.69",
        ):
            self.assertIn(marker, public_whitepaper)

        real_block_markers = (
            "1,805",
            "999,919",
            "1,000,472",
        )
        for document in (consensus, testing, technical_specification):
            for marker in real_block_markers:
                self.assertIn(marker, document)

        corpus = "\n".join(path.read_text(encoding="utf-8") for path in DOC_FILES)
        self.assertNotIn("1 million vbytes | 1,683", corpus)
        self.assertNotIn("2 million vbytes | 3,367", corpus)
        self.assertNotIn("`1,999,998` vbytes", corpus)
        self.assertNotIn("1,671", corpus)
        self.assertNotIn("2,990,401", corpus)
        self.assertNotIn("3,024,922", corpus)

    def test_repository_excludes_retired_reports_and_research(self) -> None:
        current_doc_names = {path.name for path in DOC_FILES}
        for archived_name in (
            "CONSENSUS_NETWORK_HARDENING_AUDIT.md",
            "CRITICAL_RELEASE_AUDIT_2026-08-27.md",
            "DEEP_SECURITY_AUDIT_2026-08-28.md",
            "FALCON_SIDE_CHANNEL_SMOKE_2026-08-28.md",
            "FULL_SYSTEM_AUDIT_2026-08-27.md",
            "FULL_SYSTEM_AUDIT_2026-08-28.md",
            "NEW_SYSTEMS_LIGHT_AUDIT_2026-08-27.md",
            "ATHO_BITCOIN_COMPARISON.md",
            "ATHO_TECHNICAL_COMPILATION.md",
            "PERFORMANCE_HARDENING.md",
            "SCALE_BENCHMARK.md",
        ):
            self.assertNotIn(archived_name, current_doc_names)

        self.assertFalse((ROOT / "docs" / "research").exists())
        self.assertFalse((ROOT / "docs" / "hardware-wallet").exists())
        self.assertFalse((ROOT / "docs" / "aips").exists())
        self.assertFalse(any((ROOT / "docs" / "archive").glob("*.md")))
        self.assertFalse((ROOT / "docs" / "legacy").exists())
        self.assertFalse((ROOT / "docs_dont_belong").exists())
        for retired_renderer in (
            "render_esc_whitepaper.py",
            "render_pqc_private_tx_whitepaper.py",
            "render_unified_private_esc_whitepaper.py",
            "render_technical_compilation.py",
        ):
            self.assertFalse((ROOT / "scripts" / retired_renderer).exists())

    def test_repository_keeps_current_public_papers(self) -> None:
        # Keep only the current public protocol papers at the repository root.
        self.assertEqual(
            sorted(path.name for path in ROOT.glob("*.pdf")),
            [
                "ATHO_TECHNICAL_SPECIFICATION.pdf",
                "ATHO_WHITE_PAPER.pdf",
            ],
        )
        self.assertEqual(list((ROOT / "docs").rglob("*.pdf")), [])
        self.assertFalse((ROOT / "audit-evidence").exists())
        self.assertFalse((ROOT / "docs/audits").exists())
        self.assertFalse((ROOT / "scripts/render_cloak_documents.py").exists())
        self.assertEqual(list((ROOT / "docs/whitepaper/figures").glob("atho-cloak-*.svg")), [])
        self.assertFalse((ROOT / "scripts/render_febal_audit.py").exists())
        self.assertFalse(
            (ROOT / "ATHO_FALCON_1024_VAULT_WALLET_SPECIFICATION.md").exists()
        )
        self.assertFalse(
            (
                ROOT
                / "docs"
                / "whitepaper"
                / "ATHO_FALCON_1024_VAULT_WALLET_SPECIFICATION.md"
            ).exists()
        )

    def test_legacy_transaction_work_fields_stay_absent(self) -> None:
        constants = (ROOT / "crates" / "atho-core" / "src" / "constants.rs").read_text(
            encoding="utf-8"
        )
        transaction = (ROOT / "crates" / "atho-core" / "src" / "transaction.rs").read_text(
            encoding="utf-8"
        )
        api = (ROOT / "crates" / "atho-node" / "src" / "api.rs").read_text(
            encoding="utf-8"
        )
        legacy_prefix = "TX" + "_POW_"
        legacy_nonce = "tx" + "_pow_nonce"
        legacy_bits = "tx" + "_pow_bits"
        legacy_api = '"transaction' + '_pow"'
        self.assertNotIn(legacy_prefix, constants)
        self.assertNotIn(legacy_nonce, transaction)
        self.assertNotIn(legacy_bits, transaction)
        self.assertNotIn(legacy_api, api)

    def test_reorg_and_double_spend_policy_is_published_consistently(self) -> None:
        reorg = (ROOT / "docs" / "reorg-safety.md").read_text(encoding="utf-8")
        api = (ROOT / "docs" / "api.md").read_text(encoding="utf-8")
        consensus = (ROOT / "docs" / "consensus.md").read_text(encoding="utf-8")
        whitepaper = TECHNICAL_SPECIFICATION.read_text(encoding="utf-8")

        for document in (reorg, api):
            self.assertIn("replacement_policy=disabled_first_seen", document)
            self.assertIn("zero_confirmation_safe=false", document)
            self.assertIn("4,096", document)
        for document in (reorg, consensus, whitepaper):
            self.assertIn("Pending", document)
            self.assertIn("Confirmed", document)
            self.assertIn("Reorged", document)
            self.assertIn("Conflicted", document)
            self.assertIn("fail-closed", document)

        self.assertIn("settlement_confirmations_required", reorg)
        self.assertIn("parent/child", consensus)

    def test_prune_and_reorg_horizon_is_published_consistently(self) -> None:
        constants = (
            ROOT / "crates" / "atho-core" / "src" / "constants.rs"
        ).read_text(encoding="utf-8")
        documents = (
            ROOT / "README.md",
            ROOT / "docs" / "consensus.md",
            ROOT / "docs" / "configuration.md",
            ROOT / "docs" / "reorg-safety.md",
            TECHNICAL_SPECIFICATION,
        )

        self.assertIn("PRUNE_DEPTH_BLOCKS: u64 = 500_000", constants)
        self.assertIn("MAX_REORG_DEPTH_BLOCKS: u64 = PRUNE_DEPTH_BLOCKS", constants)
        self.assertIn("FINALIZATION_DEPTH_BLOCKS: u64 = MAX_REORG_DEPTH_BLOCKS", constants)
        for path in documents:
            self.assertIn("500,000", path.read_text(encoding="utf-8"), str(path))


if __name__ == "__main__":
    unittest.main()

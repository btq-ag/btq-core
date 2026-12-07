#!/usr/bin/env python3
# Copyright (c) 2026 The BTQ Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test independent post-quantum Dilithium wallet root (issue #354).

Verifies:
1. New descriptor wallets derive Dilithium keys from an independent 32-byte
   PQ root, so exposing private secp256k1 descriptors (listdescriptors true)
   does not reproduce any receive or change Dilithium/P2MR address.
2. Exporting and importing the PQ root (getdilithiumroot / importdilithiumroot)
   recovers both receive and change P2MR addresses and spendable funds.
3. backupwallet / restorewallet preserves the independent PQ root (both
   unencrypted and encrypted).
4. Born-encrypted wallets, encryptwallet rotation, walletpassphrasechange,
   and SQLite wallet.dat storage keep the PQ root encrypted with no plaintext
   secret left on disk.
5. Pre-fix testnet wallets without a PQ root keep working on the legacy
   descriptor-key fallback, and can optionally adopt an independent root.
6. Non-LEGACY and multisig descriptors work with an independent PQ root.
7. migratewallet gives migrated legacy wallets an independent PQ root while
   keeping historical legacy Dilithium UTXOs spendable.
"""

from decimal import Decimal
import sqlite3
import struct

from test_framework.descriptors import descsum_create
from test_framework.test_framework import BTQTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)

TPRV_A = (
    "tprv8ZgxMBicQKsPd7Uf69XL1XwhmjHopUGep8GuEiJDZmbQz6o58LninorQAfcKZWARbtRtfn"
    "LcJ5MQ2AtHcQJCCRUcMRvmDUjyEmNUWwx8UbK"
)
TPRV_B = (
    "tprv8ZgxMBicQKsPfHCsTwkiM1KT56RXbGGTqvc2hgqzycpwbHqqpcajQeMRZoBD35kW4RtyCe"
    "mu6j34Ku5DEspmgjKdt2qe4SvRch5Kk8B8A2v"
)


def import_all_descriptors(source, target):
    requests = []
    for desc in source.listdescriptors(True)["descriptors"]:
        req = {
            "desc": desc["desc"],
            "timestamp": "now",
            "active": desc["active"],
        }
        if "internal" in desc:
            req["internal"] = desc["internal"]
        if "range" in desc:
            begin, end = desc["range"]
            next_index = desc.get("next_index", begin)
            if next_index > end:
                end = next_index
            req["range"] = [begin, end]
            req["next_index"] = next_index
        requests.append(req)
    res = target.importdescriptors(requests)
    for row in res:
        assert_equal(row.get("error"), None)


def sqlite_keys(wallet_path):
    conn = sqlite3.connect(str(wallet_path))
    try:
        rows = conn.execute("SELECT key, value FROM main").fetchall()
    finally:
        conn.close()
    return rows


class WalletDilithiumRootTest(BTQTestFramework):
    def add_options(self, parser):
        self.add_wallet_options(parser, descriptors=True, legacy=False)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-blockfilterindex=1", "-deprecatedrpc=create_bdb"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        self.skip_if_no_sqlite()

    def test_independence_and_recovery(self, node, miner):
        self.log.info("1. Independent PQ root: private descriptors alone do not derive Dilithium keys")
        node.createwallet(wallet_name="pq_src", descriptors=True)
        src = node.get_wallet_rpc("pq_src")

        root_info = src.getdilithiumroot()
        assert_equal(len(root_info["root"]), 64)
        assert_equal(len(root_info["root_id"]), 64)
        assert_equal(root_info["derivation_path"], "m/360'/1'/0'/<branch>'/<index>'")

        recv0 = src.getnewdilithiumaddress("r0")
        recv1 = src.getnewdilithiumaddress("r1")
        miner.sendtoaddress(recv0["address"], Decimal("2.0"))
        miner.sendtoaddress(recv1["address"], Decimal("1.5"))
        self.generate(node, 1)

        # Spend from recv0 so a P2MR change output is minted on the internal branch.
        src.sendtoaddress(miner.getnewaddress(), Decimal("0.5"))
        self.generate(node, 1)
        src_p2mr_addrs = {e["address"] for e in src.listp2mr()}
        assert recv0["address"] in src_p2mr_addrs
        assert recv1["address"] in src_p2mr_addrs
        change_addrs = src_p2mr_addrs - {recv0["address"], recv1["address"]}
        assert len(change_addrs) >= 1, f"Expected P2MR change address, got {src_p2mr_addrs}"
        src_balance = src.getbalance()

        # An attacker with ALL private secp256k1 descriptors gets zero Dilithium addresses.
        node.createwallet(wallet_name="ecdsa_only", blank=True, descriptors=True)
        ecdsa_only = node.get_wallet_rpc("ecdsa_only")
        import_all_descriptors(src, ecdsa_only)
        leaked_ext = {row["address"] for row in ecdsa_only.recoverdilithiumkeys(0, 10)}
        leaked_int = {row["address"] for row in ecdsa_only.recoverdilithiumkeys(0, 10, True)}
        assert_equal(src_p2mr_addrs & (leaked_ext | leaked_int), set())

        # Restoring with descriptors + independent PQ root recovers receive AND change funds.
        node.createwallet(wallet_name="pq_restored", blank=True, descriptors=True)
        restored = node.get_wallet_rpc("pq_restored")
        import_all_descriptors(src, restored)
        imp = restored.importdilithiumroot(root_info["root"])
        assert_equal(imp["root_id"], root_info["root_id"])
        assert_equal(imp["replaced"], False)

        rec_ext = {row["address"] for row in restored.recoverdilithiumkeys(0, 10)}
        rec_int = {row["address"] for row in restored.recoverdilithiumkeys(0, 10, True)}
        assert recv0["address"] in rec_ext
        assert recv1["address"] in rec_ext
        assert change_addrs.issubset(rec_int)
        restored.rescanblockchain()
        assert_equal(restored.getbalance(), src_balance)

        # Spend recovered P2MR balance on-chain to verify signing keys match.
        txid = restored.sendtoaddress(miner.getnewaddress(), Decimal("1.0"))
        self.generate(node, 1)
        assert_equal(restored.gettransaction(txid)["confirmations"], 1)

        self.log.info("2. backupwallet / restorewallet preserves the independent PQ root")
        backup_path = node.datadir_path / "pq_src.bak"
        src.backupwallet(str(backup_path))
        node.restorewallet("pq_from_backup", str(backup_path))
        from_backup = node.get_wallet_rpc("pq_from_backup")
        assert_equal(from_backup.getdilithiumroot(), root_info)
        # Future key derivation continues along the exact same PQ root sequence.
        assert_equal(
            src.getnewdilithiumaddress()["address"],
            from_backup.getnewdilithiumaddress()["address"],
        )

    def test_encryption_and_sqlite_storage(self, node, miner):
        self.log.info("3. Born-encrypted wallet, encryptwallet rotation, passphrase change, and SQLite audit")
        node.createwallet(
            wallet_name="born_enc",
            disable_private_keys=False,
            blank=False,
            passphrase="born-pass",
            descriptors=True,
        )
        born = node.get_wallet_rpc("born_enc")
        assert_raises_rpc_error(-13, "walletpassphrase", born.getdilithiumroot)
        born.walletpassphrase("born-pass", 120)
        born_root = born.getdilithiumroot()
        born_addr = born.getnewdilithiumaddress()["address"]
        miner.sendtoaddress(born_addr, Decimal("1.0"))
        self.generate(node, 1)

        self.restart_node(0)
        node.loadwallet("miner")
        miner = node.get_wallet_rpc("miner")
        node.loadwallet("born_enc")
        born = node.get_wallet_rpc("born_enc")
        assert_raises_rpc_error(-13, "walletpassphrase", born.getdilithiumroot)
        born.walletpassphrase("born-pass", 120)
        assert_equal(born.getdilithiumroot(), born_root)
        born_txid = born.sendtoaddress(miner.getnewaddress(), Decimal("0.25"))
        self.generate(node, 1)
        assert_equal(born.gettransaction(born_txid)["confirmations"], 1)

        # Unencrypted -> encryptwallet rotates PQ root and scrubs plaintext from wallet.dat.
        node.createwallet(wallet_name="enc_rot", descriptors=True)
        enc = node.get_wallet_rpc("enc_rot")
        root_before = enc.getdilithiumroot()
        addr_before = enc.getnewdilithiumaddress()["address"]
        miner.sendtoaddress(addr_before, Decimal("1.0"))
        self.generate(node, 1)

        enc.encryptwallet("pass-v1")
        assert_raises_rpc_error(-13, "walletpassphrase", enc.getdilithiumroot)
        enc.walletpassphrase("pass-v1", 120)
        root_after = enc.getdilithiumroot()
        assert root_after["root"] != root_before["root"]
        assert root_after["root_id"] != root_before["root_id"]

        # Pre-encryption P2MR address must remain spendable after root rotation.
        spend_txid = enc.sendtoaddress(miner.getnewaddress(), Decimal("0.4"))
        self.generate(node, 1)
        assert_equal(enc.gettransaction(spend_txid)["confirmations"], 1)

        # Passphrase change preserves the encrypted PQ root across restart.
        enc.walletpassphrasechange("pass-v1", "pass-v2")
        node.unloadwallet("enc_rot")

        wallet_file = node.wallets_path / "enc_rot" / "wallet.dat"
        rows = sqlite_keys(wallet_file)
        has_plain = any(b"dilithiumroot" in k for k, _ in rows)
        has_crypted = any(b"dilithiumcroot" in k for k, _ in rows)
        assert not has_plain, "Plaintext dilithiumroot record must not exist in encrypted wallet.dat"
        assert has_crypted, "Encrypted dilithiumcroot record must exist in encrypted wallet.dat"
        raw_bytes = wallet_file.read_bytes()
        assert bytes.fromhex(root_before["root"]) not in raw_bytes
        assert bytes.fromhex(root_after["root"]) not in raw_bytes

        node.loadwallet("enc_rot")
        enc = node.get_wallet_rpc("enc_rot")
        assert_raises_rpc_error(-14, "passphrase", enc.walletpassphrase, "pass-v1", 60)
        enc.walletpassphrase("pass-v2", 120)
        assert_equal(enc.getdilithiumroot(), root_after)

        # Backup/restore of an encrypted wallet preserves the encrypted PQ root.
        enc_bak = node.datadir_path / "enc_rot.bak"
        enc.backupwallet(str(enc_bak))
        node.restorewallet("enc_rot_restored", str(enc_bak))
        enc_rest = node.get_wallet_rpc("enc_rot_restored")
        enc_rest.walletpassphrase("pass-v2", 120)
        assert_equal(enc_rest.getdilithiumroot(), root_after)
        return miner

    def test_legacy_testnet_compat_and_multisig(self, node, miner):
        self.log.info("4. Pre-fix testnet compatibility (legacy descriptor fallback) and upgrade")
        desc = descsum_create(f"pkh({TPRV_A}/*)")
        node.createwallet(wallet_name="legacy_desc_a", blank=True, descriptors=True)
        leg_a = node.get_wallet_rpc("legacy_desc_a")
        res = leg_a.importdescriptors([{"desc": desc, "timestamp": "now", "active": True, "range": [0, 10]}])
        assert_equal(res[0].get("error"), None)

        assert_raises_rpc_error(-4, "does not have an independent Dilithium root secret", leg_a.getdilithiumroot)
        leg_addr0 = leg_a.getnewdilithiumaddress()["address"]
        miner.sendtoaddress(leg_addr0, Decimal("0.8"))
        self.generate(node, 1)

        # A second blank wallet importing the same descriptor reproduces the exact
        # same legacy-derived Dilithium key (backward-compatible recovery).
        node.createwallet(wallet_name="legacy_desc_b", blank=True, descriptors=True)
        leg_b = node.get_wallet_rpc("legacy_desc_b")
        res_b = leg_b.importdescriptors([{"desc": desc, "timestamp": "now", "active": True, "range": [0, 10]}])
        assert_equal(res_b[0].get("error"), None)
        recovered_b = {row["address"] for row in leg_b.recoverdilithiumkeys(0, 3)}
        assert leg_addr0 in recovered_b

        # Simulate a non-blank pre-fix descriptor wallet (no WALLET_FLAG_DILITHIUM_ROOT
        # and no dilithiumroot record) and verify encryptwallet rotates classical
        # descriptors without stamping mandatory WALLET_FLAG_DILITHIUM_ROOT or
        # writing dilithiumcroot (preserves rollback compatibility with older releases).
        WALLET_FLAG_DILITHIUM_ROOT = 1 << 38
        node.createwallet(wallet_name="prefix_compat", descriptors=True)
        pre_compat = node.get_wallet_rpc("prefix_compat")
        descs_before = {d["desc"] for d in pre_compat.listdescriptors()["descriptors"]}
        node.unloadwallet("prefix_compat")
        compat_db = node.wallets_path / "prefix_compat" / "wallet.dat"
        conn = sqlite3.connect(str(compat_db))
        try:
            conn.execute("DELETE FROM main WHERE key = ?", (b"\x0ddilithiumroot",))
            (flags_bytes,) = conn.execute("SELECT value FROM main WHERE key = ?", (b"\x05flags",)).fetchone()
            (flags_val,) = struct.unpack("<Q", flags_bytes)
            assert flags_val & WALLET_FLAG_DILITHIUM_ROOT
            conn.execute(
                "UPDATE main SET value = ? WHERE key = ?",
                (struct.pack("<Q", flags_val & ~WALLET_FLAG_DILITHIUM_ROOT), b"\x05flags"),
            )
            conn.commit()
        finally:
            conn.close()

        node.loadwallet("prefix_compat")
        pre_compat = node.get_wallet_rpc("prefix_compat")
        assert_raises_rpc_error(-4, "does not have an independent Dilithium root secret", pre_compat.getdilithiumroot)
        pre_compat.encryptwallet("compat-pass")
        node.unloadwallet("prefix_compat")

        compat_rows = sqlite_keys(compat_db)
        assert not any(b"dilithiumroot" in k for k, _ in compat_rows)
        assert not any(b"dilithiumcroot" in k for k, _ in compat_rows)
        flags_after = dict(compat_rows)[b"\x05flags"]
        (flags_after_val,) = struct.unpack("<Q", flags_after)
        assert_equal(flags_after_val & WALLET_FLAG_DILITHIUM_ROOT, 0)

        node.loadwallet("prefix_compat")
        pre_compat = node.get_wallet_rpc("prefix_compat")
        pre_compat.walletpassphrase("compat-pass", 60)
        descs_after = {d["desc"] for d in pre_compat.listdescriptors()["descriptors"]}
        assert descs_after != descs_before
        assert_raises_rpc_error(-4, "does not have an independent Dilithium root secret", pre_compat.getdilithiumroot)
        assert pre_compat.getnewaddress("after_enc", "bech32")

        # Upgrading a pre-fix wallet via importdilithiumroot keeps old funds spendable
        # while deriving new keys from the independent PQ root.
        fixed_root = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        imp = leg_a.importdilithiumroot(fixed_root)
        assert_equal(imp["replaced"], False)
        assert_equal(leg_a.getdilithiumroot()["root"], fixed_root)
        new_pq_addr = leg_a.getnewdilithiumaddress()["address"]
        assert new_pq_addr != leg_addr0
        txid = leg_a.sendtoaddress(miner.getnewdilithiumaddress()["address"], Decimal("0.3"))
        self.generate(node, 1)
        assert_equal(leg_a.gettransaction(txid)["confirmations"], 1)

        self.log.info("5. Non-LEGACY and multisig descriptors work with an independent PQ root")
        wpkh_desc = descsum_create(f"wpkh({TPRV_A}/84h/1h/0h/0/*)")
        node.createwallet(wallet_name="wpkh_pq", blank=True, descriptors=True)
        wpkh = node.get_wallet_rpc("wpkh_pq")
        assert_equal(wpkh.importdescriptors([{"desc": wpkh_desc, "timestamp": "now", "active": True, "range": [0, 10]}])[0].get("error"), None)
        wpkh.importdilithiumroot(fixed_root)
        # Same PQ root -> exact same index-0 Dilithium P2MR address despite totally different descriptor.
        assert_equal(wpkh.getnewdilithiumaddress()["address"], new_pq_addr)
        assert_equal(wpkh.recoverdilithiumkeys(0, 0)[0]["address"], new_pq_addr)

        multi_desc = descsum_create(f"sh(multi(1,{TPRV_A}/*,{TPRV_B}/*))")
        node.createwallet(wallet_name="multi_pq", blank=True, descriptors=True)
        multi = node.get_wallet_rpc("multi_pq")
        assert_equal(multi.importdescriptors([{"desc": multi_desc, "timestamp": "now", "active": False, "range": [0, 10]}])[0].get("error"), None)
        multi.importdilithiumroot(fixed_root)
        assert_equal(multi.getnewdilithiumaddress()["address"], new_pq_addr)
        assert_equal(multi.recoverdilithiumkeys(0, 0)[0]["address"], new_pq_addr)
        return miner

    def test_rpc_validation_and_migratewallet(self, node, miner):
        self.log.info("6. RPC validation, replace semantics, watch-only, and migratewallet")
        node.createwallet(wallet_name="watchonly", disable_private_keys=True, descriptors=True)
        wo = node.get_wallet_rpc("watchonly")
        assert_raises_rpc_error(-4, "Private keys are disabled", wo.getdilithiumroot)
        assert_raises_rpc_error(-4, "private keys disabled", wo.importdilithiumroot, "11" * 32)

        node.createwallet(wallet_name="val_wallet", descriptors=True)
        val = node.get_wallet_rpc("val_wallet")
        orig = val.getdilithiumroot()

        assert_raises_rpc_error(-8, "64 hex characters", val.importdilithiumroot, "abcd")
        assert_raises_rpc_error(-8, "64 hex characters", val.importdilithiumroot, "zz" * 32)
        assert_raises_rpc_error(-4, "must not be all zeros", val.importdilithiumroot, "00" * 32, True)
        # Idempotent re-import of identical root without replace=True succeeds.
        same = val.importdilithiumroot(orig["root"])
        assert_equal(same["root_id"], orig["root_id"])
        assert_equal(same["replaced"], False)
        # Distinct root without replace=True is refused.
        other_root = "aa" * 32
        assert_raises_rpc_error(-4, "replace=true", val.importdilithiumroot, other_root)
        # Distinct root with replace=True succeeds and resets derivation to index 0.
        val.getnewdilithiumaddress()
        rep = val.importdilithiumroot(other_root, True)
        assert_equal(rep["replaced"], True)
        assert_equal(val.getdilithiumroot()["root"], other_root)
        assert_equal(
            val.getnewdilithiumaddress()["address"],
            val.recoverdilithiumkeys(0, 0)[0]["address"],
        )

        if self.is_bdb_compiled():
            node.createwallet(wallet_name="legacy_mig", descriptors=False)
            leg = node.get_wallet_rpc("legacy_mig")
            assert_raises_rpc_error(-4, "requires a descriptor wallet", leg.getdilithiumroot)
            assert_raises_rpc_error(-4, "requires a descriptor wallet", leg.importdilithiumroot, other_root)

            pre_mig_addr = leg.getnewdilithiumaddress()["address"]
            miner.sendtoaddress(pre_mig_addr, Decimal("1.0"))
            self.generate(node, 1)

            leg.migratewallet()
            # Migrated descriptor wallet gets an independent PQ root.
            mig_root = leg.getdilithiumroot()
            assert_equal(len(mig_root["root"]), 64)
            post_mig_addr = leg.getnewdilithiumaddress()["address"]
            assert post_mig_addr != pre_mig_addr

            # Pre-migration Dilithium funds remain spendable.
            mig_txid = leg.sendtoaddress(miner.getnewaddress(), Decimal("0.5"))
            self.generate(node, 1)
            assert_equal(leg.gettransaction(mig_txid)["confirmations"], 1)

            # Leaking migrated descriptors (including combo(master_xpub/0h/0h/*h))
            # must NOT reproduce post-migration Dilithium keys.
            node.createwallet(wallet_name="mig_ecdsa_leak", blank=True, descriptors=True)
            leak = node.get_wallet_rpc("mig_ecdsa_leak")
            import_all_descriptors(leg, leak)
            leaked = {row["address"] for row in leak.recoverdilithiumkeys(0, 5)}
            assert post_mig_addr not in leaked

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="miner", descriptors=True)
        miner = node.get_wallet_rpc("miner")
        self.generatetoaddress(node, 110, miner.getnewaddress())

        self.test_independence_and_recovery(node, miner)
        miner = self.test_encryption_and_sqlite_storage(node, miner)
        miner = self.test_legacy_testnet_compat_and_multisig(node, miner)
        self.test_rpc_validation_and_migratewallet(node, miner)


if __name__ == "__main__":
    WalletDilithiumRootTest().main()

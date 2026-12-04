#!/usr/bin/env python3
# Copyright (c) 2026 The BTQ Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Verify the draft single-signer #353 vector without a running node."""

import hmac
from hashlib import sha256
from io import BytesIO
import unittest

from test_framework.messages import CTransaction, CTxInWitness
from test_framework.script import CScript, OP_0, p2mr_construct
from test_framework.segwit_addr import encode_segwit_address


ROOT = bytes(range(32))
TESTNET = bytes.fromhex("000000e99ba14ab7b5feb7f2f290931e22472a69714c7081a2c6fe82b0d48ee2")[::-1]
MAINNET = bytes.fromhex("000003194a90d8d8eff8b39a7ad4e2490729b97a6772b7f4c4cb8887dffd1ae4")[::-1]
POLICY = bytes(range(32, 64))
BRANCH = 1
INDEX = 0x01020304
LEAF_VERSION = 0xC2

REVEAL_TX = bytes.fromhex(
    "0200000001"
    "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
    "0300000000feffffff0140e2010000000000225220"
    "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
    "00000000"
)
EXPECTED_SECRET = bytes.fromhex("f3d9eb83d5ddc2b26d22e10136db886ab31e2f64304d8e968bf3663390953c43")
EXPECTED_RECORD = bytes.fromhex(
    "2ee6154e46077689799455cfa34c40317b4d16401af08244c150a3ed0c51b341"
    "98f258a97500e5ee0e9039c9f1aece692f88ab61ddf1a42f5920bf6b670fd60a"
    "e352cb182d04f8f5ac32bfb41fbfc59965c517704880bdd136201530ec761989"
)


def derive_recovery_secret(root, network, policy, branch, index):
    """Apply RFC 5869 extract and the first SHA-512 expand block."""
    info = network + policy + bytes([branch]) + index.to_bytes(4, "big")
    prk = hmac.digest(b"BTQ/migration-recovery/v1", root, "sha512")
    return hmac.digest(prk, info + b"\x01", "sha512")[:32]


def commitment_record(secret, tx):
    record_id = sha256(b"BTQ/migration-id/v1" + secret).digest()
    txid = bytes.fromhex(tx.rehash())[::-1]
    binding = sha256(b"BTQ/migration-bind/v1" + secret + txid).digest()
    return record_id + txid + binding


class MigrationLeafVectorTest(unittest.TestCase):
    def test_derivation_and_p2mr_address(self):
        secret = derive_recovery_secret(ROOT, TESTNET, POLICY, BRANCH, INDEX)
        self.assertEqual(secret, EXPECTED_SECRET)

        commitment = sha256(b"BTQ/migration-leaf/v1" + secret).digest()
        self.assertEqual(commitment.hex(), "b48fc2efac9cc85d262d563f1e21cf75df12e46cc3cfccbca97483064e2f746c")

        tree = p2mr_construct([
            ("fixture", CScript([OP_0])),
            ("migration", commitment, LEAF_VERSION),
        ])
        leaf = tree.leaves["migration"]
        control_block = bytes([leaf.version | 1]) + leaf.merklebranch
        self.assertEqual(leaf.leaf_hash.hex(), "b53681da00063462e029bd0b0030fa24038e5e132da9df941bf389451f059f58")
        self.assertEqual(control_block.hex(), "c3e7e4d593fcb72926eedbe0d1e311f41acd6f6ef161dcba081a75168ec4dcd379")
        self.assertEqual(tree.scriptPubKey.hex(), "52200d3e4b5289f27461ebebcd0edeca5de5cb0b1b2dcb6aa8c7942609f5bc5f8279")
        self.assertEqual(
            encode_segwit_address("tbtq", 2, tree.merkle_root),
            "tbtq1zp5lyk55f7f6xr6lte58dajjauh9skxeded4233u5ycylt0zlsfusqdvj8u",
        )

    def test_derivation_separates_address_contexts(self):
        contexts = {
            "network": (MAINNET, POLICY, BRANCH, INDEX),
            "policy": (TESTNET, bytes(range(64, 96)), BRANCH, INDEX),
            "branch": (TESTNET, POLICY, 0, INDEX),
            "index": (TESTNET, POLICY, BRANCH, INDEX + 1),
        }
        for field, context in contexts.items():
            with self.subTest(field=field):
                self.assertNotEqual(derive_recovery_secret(ROOT, *context), EXPECTED_SECRET)

    def test_commitment_commits_to_reveal_destination(self):
        tx = CTransaction()
        tx.deserialize(BytesIO(REVEAL_TX))
        self.assertEqual(tx.serialize_without_witness(), REVEAL_TX)
        self.assertEqual(commitment_record(EXPECTED_SECRET, tx), EXPECTED_RECORD)

        witness = CTxInWitness()
        witness.scriptWitness.stack = [b"draft witness bytes"]
        tx.wit.vtxinwit = [witness]
        self.assertNotEqual(tx.serialize_with_witness(), REVEAL_TX)
        self.assertEqual(commitment_record(EXPECTED_SECRET, tx), EXPECTED_RECORD)

        tx.vout[0].scriptPubKey = bytes.fromhex("5220") + bytes(range(0x80, 0xA0))
        changed_record = commitment_record(EXPECTED_SECRET, tx)
        self.assertEqual(changed_record[:32], EXPECTED_RECORD[:32])
        self.assertNotEqual(changed_record[32:64], EXPECTED_RECORD[32:64])
        self.assertNotEqual(changed_record[64:], EXPECTED_RECORD[64:])


if __name__ == "__main__":
    unittest.main()

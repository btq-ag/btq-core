#!/usr/bin/env python3
# Copyright (c) 2026 The BTQ Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Verify the draft single-signer #353 vector without a running node."""

import hmac
from hashlib import sha256
import unittest

from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, hash256
from test_framework.script import CScript, OP_0, OP_2, p2mr_construct
from test_framework.segwit_addr import encode_segwit_address


ROOT = bytes(range(32))
# Genesis hashes from src/kernel/chainparams.cpp, in wire byte order.
TESTNET = bytes.fromhex("000000e99ba14ab7b5feb7f2f290931e22472a69714c7081a2c6fe82b0d48ee2")[::-1]
MAINNET = bytes.fromhex("000003194a90d8d8eff8b39a7ad4e2490729b97a6772b7f4c4cb8887dffd1ae4")[::-1]
REGTEST = bytes.fromhex("5a6c309a7e9bb2fa314e63630520ca3c598c86a91dd2c6737e160cfadfc50f38")[::-1]
POLICY = bytes(range(32, 64))
BRANCH = 1
INDEX = 0x01020304
LEAF_VERSION = 0xC2

EXPECTED_SECRET = bytes.fromhex("f3d9eb83d5ddc2b26d22e10136db886ab31e2f64304d8e968bf3663390953c43")
EXPECTED_FUNDING_TX = bytes.fromhex(
    "0200000001"
    "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
    "0300000000feffffff01d0fb010000000000225220"
    "0d3e4b5289f27461ebebcd0edeca5de5cb0b1b2dcb6aa8c7942609f5bc5f8279"
    "00000000"
)
EXPECTED_REVEAL_TX = bytes.fromhex(
    "0200000001"
    "5dc9414018bd98a3bb60bf3a1d6b9be8849399f73fbe4eff5681bb3d1e2b35d5"
    "0000000000feffffff0140e2010000000000225220"
    "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
    "00000000"
)
EXPECTED_WITNESS = bytes.fromhex(
    "0320f3d9eb83d5ddc2b26d22e10136db886ab31e2f64304d8e968bf3663390953c43"
    "20b48fc2efac9cc85d262d563f1e21cf75df12e46cc3cfccbca97483064e2f746c"
    "21c3e7e4d593fcb72926eedbe0d1e311f41acd6f6ef161dcba081a75168ec4dcd379"
)
EXPECTED_RECORD = bytes.fromhex(
    "2ee6154e46077689799455cfa34c40317b4d16401af08244c150a3ed0c51b341"
    "eea4d2fe1f11f02a76aec8e95fe388239ee0b06c96e0c84cb75a7b430038f214"
    "45e6f5410ff20ce26ec3cdf6c76a3b9dc14e2a7e2b2e108447fb7fe37d40d81a"
)


def derive_recovery_secret(root, network, policy, branch, index):
    """Apply RFC 5869 extract and the first SHA-512 expand block."""
    info = network + policy + bytes([branch]) + index.to_bytes(4, "big")
    prk = hmac.digest(b"BTQ/migration-recovery/v1", root, "sha512")
    return hmac.digest(prk, info + b"\x01", "sha512")[:32]


def commitment_record(secret, tx):
    record_id = sha256(b"BTQ/migration-id/v1" + secret).digest()
    txid = hash256(tx.serialize_without_witness())
    binding = sha256(b"BTQ/migration-bind/v1" + secret + txid).digest()
    return record_id + txid + binding


class MigrationLeafVectorTest(unittest.TestCase):
    def setUp(self):
        self.secret = derive_recovery_secret(ROOT, TESTNET, POLICY, BRANCH, INDEX)
        self.commitment = sha256(b"BTQ/migration-leaf/v1" + self.secret).digest()
        self.tree = p2mr_construct([
            ("fixture", CScript([OP_0])),
            ("migration", self.commitment, LEAF_VERSION),
        ])
        self.leaf = self.tree.leaves["migration"]
        self.control_block = bytes([self.leaf.version | 1]) + self.leaf.merklebranch

    def build_reveal(self):
        funding = CTransaction()
        funding.vin = [
            CTxIn(COutPoint(int.from_bytes(bytes(range(0x40, 0x60)), "little"), 3), nSequence=0xFFFFFFFE),
        ]
        funding.vout = [CTxOut(130_000, self.tree.scriptPubKey)]
        funding.calc_sha256()

        reveal = CTransaction()
        reveal.vin = [CTxIn(COutPoint(funding.sha256, 0), nSequence=0xFFFFFFFE)]
        reveal.vout = [CTxOut(123_456, CScript([OP_2, bytes(range(0x60, 0x80))]))]
        return funding, reveal

    def test_derivation_and_p2mr_address(self):
        self.assertEqual(self.secret, EXPECTED_SECRET)
        self.assertEqual(self.commitment.hex(), "b48fc2efac9cc85d262d563f1e21cf75df12e46cc3cfccbca97483064e2f746c")
        self.assertEqual(self.leaf.leaf_hash.hex(), "b53681da00063462e029bd0b0030fa24038e5e132da9df941bf389451f059f58")
        self.assertEqual(
            self.control_block.hex(),
            "c3e7e4d593fcb72926eedbe0d1e311f41acd6f6ef161dcba081a75168ec4dcd379",
        )
        self.assertEqual(
            self.tree.scriptPubKey.hex(),
            "52200d3e4b5289f27461ebebcd0edeca5de5cb0b1b2dcb6aa8c7942609f5bc5f8279",
        )
        self.assertEqual(
            encode_segwit_address("tbtq", 2, self.tree.merkle_root),
            "tbtq1zp5lyk55f7f6xr6lte58dajjauh9skxeded4233u5ycylt0zlsfusqdvj8u",
        )

    def test_derivation_separates_address_contexts(self):
        contexts = {
            "mainnet": (MAINNET, POLICY, BRANCH, INDEX),
            "regtest": (REGTEST, POLICY, BRANCH, INDEX),
            "policy": (TESTNET, bytes(range(64, 96)), BRANCH, INDEX),
            "branch": (TESTNET, POLICY, 0, INDEX),
            "index": (TESTNET, POLICY, BRANCH, INDEX + 1),
        }
        for field, context in contexts.items():
            with self.subTest(field=field):
                self.assertNotEqual(derive_recovery_secret(ROOT, *context), EXPECTED_SECRET)

    def test_reveal_witness_and_record(self):
        funding, reveal = self.build_reveal()
        self.assertEqual(funding.serialize_without_witness(), EXPECTED_FUNDING_TX)
        self.assertEqual(reveal.serialize_without_witness(), EXPECTED_REVEAL_TX)
        self.assertEqual(bytes.fromhex(reveal.rehash())[::-1], EXPECTED_RECORD[32:64])
        self.assertEqual(commitment_record(self.secret, reveal), EXPECTED_RECORD)

        witness = CTxInWitness()
        witness.scriptWitness.stack = [self.secret, self.leaf.script, self.control_block]
        reveal.wit.vtxinwit = [witness]
        self.assertEqual(witness.serialize(), EXPECTED_WITNESS)
        self.assertEqual(
            reveal.serialize_with_witness(),
            EXPECTED_REVEAL_TX[:4] + bytes.fromhex("0001")
            + EXPECTED_REVEAL_TX[4:-4] + EXPECTED_WITNESS + EXPECTED_REVEAL_TX[-4:],
        )
        self.assertEqual(
            bytes.fromhex(reveal.getwtxid())[::-1].hex(),
            "09b14e40fb10fa77a5b1ef103c3acea194750ee4ec68d821426f309bbb13322b",
        )
        self.assertEqual(commitment_record(self.secret, reveal), EXPECTED_RECORD)

    def test_record_binds_transaction_fields(self):
        _, reveal = self.build_reveal()
        changed_destination = CTransaction(reveal)
        changed_destination.vout[0].scriptPubKey = CScript([OP_2, bytes(range(0x80, 0xA0))])
        changed_amount = CTransaction(reveal)
        changed_amount.vout[0].nValue += 1
        changed_prevout = CTransaction(reveal)
        changed_prevout.vin[0].prevout.n += 1
        changed_locktime = CTransaction(reveal)
        changed_locktime.nLockTime += 1

        variants = {
            "destination": changed_destination,
            "amount": changed_amount,
            "prevout": changed_prevout,
            "locktime": changed_locktime,
        }
        for field, changed in variants.items():
            with self.subTest(field=field):
                record = commitment_record(self.secret, changed)
                self.assertEqual(record[:32], EXPECTED_RECORD[:32])
                self.assertNotEqual(record[32:64], EXPECTED_RECORD[32:64])
                self.assertNotEqual(record[64:], EXPECTED_RECORD[64:])


if __name__ == "__main__":
    unittest.main()

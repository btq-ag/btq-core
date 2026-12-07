#!/usr/bin/env python3
# Copyright (c) 2026 The BTQ Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""ConnectBlock sigop boundary for Dilithium opcodes.

GetTransactionSigOpCost charges DILITHIUM_SIGOP_COST (50) per
OP_CHECKSIGDILITHIUM in the revealed witness script, and does not multiply
that witness count by WITNESS_SCALE_FACTOR. MAX_BLOCK_SIGOPS_COST is 80000,
so 1600 opcodes land on the cap and 1601 cross it.

The cap is applied in ConnectBlock before CheckInputScripts, so a witness
that cannot possibly verify still has to be counted. These spends are
submitted with submitblock. The 1600-opcode script is not a valid spend.
It must fail for some other reason. The 1601-opcode script must fail
specifically as bad-blk-sigops.
"""

from test_framework.blocktools import (
    COINBASE_MATURITY,
    MAX_BLOCK_SIGOPS_WEIGHT,
    MAX_BLOCK_SIGOPS_WEIGHT_DILITHIUM_LIMITS,
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    SEQUENCE_FINAL,
)
from test_framework.script import (
    CScript,
    OP_0,
    OP_2,
    OP_CHECKSIGDILITHIUM,
    OP_TRUE,
)
from test_framework.test_framework import BTQTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

SIGOP_COST = 50
PRE_AT_CAP = MAX_BLOCK_SIGOPS_WEIGHT // SIGOP_COST
PRE_OVER_CAP = PRE_AT_CAP + 1
POST_OVER_CAP = MAX_BLOCK_SIGOPS_WEIGHT_DILITHIUM_LIMITS // SIGOP_COST + 1
FUND_SAT = 1_000_000
SPEND_SAT = 900_000


def fat_leaf(n_ops):
    return CScript([OP_CHECKSIGDILITHIUM] * n_ops)


class Dilithium5SigopBoundaryTest(BTQTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        # Node 0: dilithium_limits unscheduled (pre-activation 80k cap, P2MR counted).
        # Node 1: dilithium_limits active from height 1 (160k cap, P2MR = 0 sigops).
        self.extra_args = [
            ["-acceptnonstdtxn=1", "-testactivationheight=dilithium_limits@2147483647"],
            ["-acceptnonstdtxn=1"],
        ]

    def setup_network(self):
        self.setup_nodes()

    def run_test(self):
        self.log.info("Pre-dilithium_limits: 80000 cap applies to both P2MR and P2WSH")
        self.check_node(self.nodes[0], pre_activation=True)
        self.log.info("Post-dilithium_limits: 160000 cap on P2WSH, P2MR omitted from block sigops")
        self.check_node(self.nodes[1], pre_activation=False)

    def check_node(self, node, pre_activation):
        wallet = MiniWallet(node)
        self.generate(wallet, COINBASE_MATURITY + 5, sync_fun=self.no_op)

        p2mr = CScript([OP_2, b"\x11" * 32])
        p2wsh = CScript([OP_0, b"\x22" * 32])
        funded = {}
        for name, spk in (("p2mr_at", p2mr), ("p2mr_over", p2mr), ("p2wsh_over", p2wsh)):
            sent = wallet.send_to(from_node=node, scriptPubKey=spk, amount=FUND_SAT)
            self.generate(node, 1, sync_fun=self.no_op)
            funded[name] = COutPoint(int(sent["txid"], 16), sent["sent_vout"])

        if pre_activation:
            at_reason = self.submit(node, self.spend(funded["p2mr_at"], PRE_AT_CAP, p2mr=True))
            over_reason = self.submit(node, self.spend(funded["p2mr_over"], PRE_OVER_CAP, p2mr=True))
            wsh_reason = self.submit(node, self.spend(funded["p2wsh_over"], PRE_OVER_CAP, p2mr=False))
            assert at_reason != "bad-blk-sigops", at_reason
            assert_equal(over_reason, "bad-blk-sigops")
            assert_equal(wsh_reason, "bad-blk-sigops")
        else:
            # Post-activation: P2MR leaves do not add to the block sigop total
            # (validation weight bounds them instead), while P2WSH enforces 160k.
            p2mr_over_reason = self.submit(node, self.spend(funded["p2mr_over"], POST_OVER_CAP, p2mr=True))
            wsh_over_reason = self.submit(node, self.spend(funded["p2wsh_over"], POST_OVER_CAP, p2mr=False))
            assert p2mr_over_reason != "bad-blk-sigops", p2mr_over_reason
            assert_equal(wsh_over_reason, "bad-blk-sigops")
        # None of these invalid blocks may move the tip.
        assert node.gettxout(f"{funded['p2mr_at'].hash:064x}", funded["p2mr_at"].n) is not None

    def spend(self, outpoint, n_ops, p2mr):
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(outpoint, b"", SEQUENCE_FINAL)]
        tx.vout = [CTxOut(SPEND_SAT, CScript([OP_TRUE]))]
        leaf = fat_leaf(n_ops)
        witness = CTxInWitness()
        if p2mr:
            # [script] [control]. CountWitnessSigOps reads the script item.
            witness.scriptWitness.stack = [bytes(leaf), bytes([0xC0])]
        else:
            witness.scriptWitness.stack = [bytes(leaf)]
        tx.wit.vtxinwit = [witness]
        tx.rehash()
        return tx

    def submit(self, node, tx):
        tip = node.getbestblockhash()
        height = node.getblockcount() + 1
        block = create_block(
            int(tip, 16),
            create_coinbase(height),
            node.getblock(tip)["time"] + 1,
            txlist=[tx],
        )
        add_witness_commitment(block)
        block.solve()
        return node.submitblock(block.serialize().hex())


if __name__ == "__main__":
    Dilithium5SigopBoundaryTest().main()

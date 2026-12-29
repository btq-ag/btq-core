// Distributed under the MIT software license, see the accompanying file COPYING.
#include <addresstype.h>
#include <coins.h>
#include <consensus/params.h>
#include <consensus/tx_verify.h>
#include <script/interpreter.h>
#include <script/solver.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <iostream>

BOOST_FIXTURE_TEST_CASE(btq_compare_SigOps, BasicTestingSetup)
{
    const COutPoint prev{uint256S("01"), 0};
    const CScript redeem = CScript() << OP_CHECKSIG << OP_CHECKSIG;
    for (int kind = 0; kind < 3; ++kind) {
        CCoinsView empty;
        CCoinsViewCache coins{&empty};
        const auto prev_script = kind == 1 ? GetScriptForDestination(ScriptHash(redeem)) :
            GetScriptForDestination(WitnessV0ScriptHash(redeem));
        coins.AddCoin(prev, Coin{CTxOut{5, prev_script}, 1, false}, false);
        for (int n : {0, 1, 2, 3, 15, 16, 17, 4999, 5000, 5001, 9999, 10000, 10001}) {
            CMutableTransaction tx;
            tx.vin.resize(1);
            if (kind != 0) tx.vin[0].prevout = prev;
            if (kind == 1) tx.vin[0].scriptSig << std::vector<unsigned char>(redeem.begin(), redeem.end());
            if (kind == 2) tx.vin[0].scriptWitness.stack.emplace_back(redeem.begin(), redeem.end());
            CScript out;
            for (int i = 0; i < n; ++i) out << OP_CHECKSIG;
            tx.vout.emplace_back(1, out);
            for (int mode = 0; mode < 3; ++mode) {
                for (int wide : {0, 1}) {
                    uint32_t flags = 0;
                    if (mode >= 1) flags |= SCRIPT_VERIFY_P2SH;
                    if (mode == 2) flags |= SCRIPT_VERIFY_WITNESS;
                    if (wide) flags |= SCRIPT_VERIFY_DILITHIUM_LIMITS;
                    Consensus::Params params{};
                    params.nDilithiumLimitsHeight = 1;
                    const auto cost = GetTransactionSigOpCost(CTransaction{tx}, coins, flags);
                    std::cout << "BTQ_VECTOR SigOps " << kind << '/' << n << '/' << mode << '/' << wide
                              << ' ' << cost << ' ' << (cost <= params.MaxBlockSigOpsCost(0))
                              << ' ' << (cost <= params.MaxBlockSigOpsCost(1)) << '\n';
                }
            }
        }
    }
}

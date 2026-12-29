// Distributed under the MIT software license, see the accompanying file COPYING.
#include <coins.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <iostream>

BOOST_FIXTURE_TEST_CASE(btq_compare_Inputs, BasicTestingSetup)
{
    const uint256 hash{uint256S("01")};
    for (int mask = 0; mask < 8; ++mask) {
        for (int cb = 0; cb < 4; ++cb) {
            for (int spend : {10, 109, 110, 111, 200}) {
                for (int a = 0; a < 3; ++a) {
                    for (int b = 0; b < 3; ++b) {
                        CCoinsView empty;
                        CCoinsViewCache coins{&empty};
                        for (uint32_t k = 0; k < 3; ++k) {
                            if (mask & (1 << k)) {
                                coins.AddCoin(COutPoint{hash, k}, Coin{CTxOut{1, CScript{}},
                                              10 + k, (cb & (1 << k)) != 0}, false);
                            }
                        }
                        CMutableTransaction t;
                        t.vin.emplace_back(hash, a);
                        t.vin.emplace_back(hash, b);
                        t.vout.emplace_back(1, CScript{});
                        const CTransaction tx{t};
                        CAmount fee{0};
                        TxValidationState state;
                        const bool ok = CheckTransaction(tx, state) &&
                            Consensus::CheckTxInputs(tx, state, coins, spend, fee);
                        if (ok) {
                            for (const auto& in : tx.vin) BOOST_REQUIRE(coins.SpendCoin(in.prevout));
                        }
                        std::cout << "BTQ_VECTOR Inputs " << mask << '/' << cb << '/' << spend
                                  << '/' << a << '/' << b << ' ' << ok;
                        for (uint32_t k = 0; k < 3; ++k) std::cout << ' ' << coins.HaveCoin(COutPoint{hash, k});
                        std::cout << '\n';
                    }
                }
            }
        }
    }
}

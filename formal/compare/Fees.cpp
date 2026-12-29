// Distributed under the MIT software license, see the accompanying file COPYING.
#include <coins.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <iostream>

BOOST_FIXTURE_TEST_CASE(btq_compare_Fees, BasicTestingSetup)
{
    const uint256 hash{uint256S("01")};
    const std::vector<CAmount> values{0, 1, 2, MAX_MONEY / 2, MAX_MONEY - 1, MAX_MONEY, MAX_MONEY + 1};
    for (CAmount a : values) {
        for (CAmount b : values) {
            CCoinsView empty;
            CCoinsViewCache coins{&empty};
            coins.AddCoin(COutPoint{hash, 0}, Coin{CTxOut{a, CScript{}}, 1, false}, false);
            coins.AddCoin(COutPoint{hash, 1}, Coin{CTxOut{b, CScript{}}, 1, false}, false);
            for (CAmount c : values) {
                for (CAmount d : std::vector<CAmount>{-1, 0, 1, MAX_MONEY / 2, MAX_MONEY}) {
                    CMutableTransaction t;
                    t.vin.emplace_back(hash, 0);
                    t.vin.emplace_back(hash, 1);
                    t.vout.emplace_back(c, CScript{});
                    t.vout.emplace_back(d, CScript{});
                    const CTransaction tx{t};
                    CAmount fee{-1};
                    TxValidationState state;
                    const bool ok = CheckTransaction(tx, state) &&
                        Consensus::CheckTxInputs(tx, state, coins, 100, fee);
                    std::cout << "BTQ_VECTOR Fees " << a << '/' << b << '/' << c << '/' << d
                              << ' ' << ok << ' ' << (ok ? fee : -1) << '\n';
                }
            }
        }
    }
}

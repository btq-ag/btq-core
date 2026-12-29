// Distributed under the MIT software license, see the accompanying file COPYING.
#include <chain.h>
#include <consensus/consensus.h>
#include <consensus/tx_verify.h>
#include <primitives/transaction.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <iostream>

BOOST_FIXTURE_TEST_CASE(btq_compare_SequenceLocks, BasicTestingSetup)
{
    std::vector<CBlockIndex> chain(21);
    for (int h = 0; h <= 20; ++h) {
        chain[h].pprev = h ? &chain[h - 1] : nullptr;
        chain[h].nHeight = h;
        chain[h].nTime = h * 512;
    }
    const std::vector<uint32_t> seq{0, 1, 2, 19, 20, 21, 65535, 0x400000, 0x400001, 0x40000e,
                                     0x40000f, 0x40ffff, 0x7fbf0002, 0x80000001, 0xffffffff};
    for (int ver : {-1, 0, 1, 2, 3}) {
        for (int flag : {0, 1}) {
            for (int height : {0, 1, 10, 19, 20}) {
                for (uint32_t a : seq) {
                    for (uint32_t b : {0U, 11U, 0x40000aU, 0xffffffffU}) {
                        CMutableTransaction t;
                        t.nVersion = ver;
                        t.vin.resize(2);
                        t.vin[0].nSequence = a;
                        t.vin[1].nSequence = b;
                        std::vector<int> heights{height, 10};
                        const int flags = flag ? LOCKTIME_VERIFY_SEQUENCE : 0;
                        const auto pair = CalculateSequenceLocks(CTransaction{t}, flags, heights, chain.back());
                        std::cout << "BTQ_VECTOR SequenceLocks " << ver << '/' << flag << '/' << height << '/'
                                  << a << '/' << b << ' ' << pair.first << ' ' << pair.second << ' '
                                  << EvaluateSequenceLocks(chain.back(), pair) << '\n';
                    }
                }
            }
        }
    }
}

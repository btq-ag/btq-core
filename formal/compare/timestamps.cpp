// Distributed under the MIT software license, see the accompanying file COPYING.
#include <chain.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <iostream>

BOOST_FIXTURE_TEST_CASE(btq_compare_Timestamps, BasicTestingSetup)
{
    for (uint32_t seed = 0; seed < 64; ++seed) {
        std::vector<CBlockIndex> chain(24);
        for (uint32_t i = 0; i < chain.size(); ++i) {
            auto& p = chain[i];
            p.pprev = i ? &chain[i - 1] : nullptr;
            p.nHeight = i;
            const auto r = (seed * 1777 + i * 313 + i * i * seed) % 23;
            p.nTime = seed == 0 ? 0 : seed == 1 ? UINT32_MAX :
                seed == 2 ? (i % 2 ? UINT32_MAX : 0) : seed % 2 ? r : UINT32_MAX - r;
            std::cout << "BTQ_VECTOR Timestamps " << seed << '/' << i << ' '
                      << p.nTime << ' ' << p.GetMedianTimePast() << '\n';
        }
    }
}

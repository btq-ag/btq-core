// Distributed under the MIT software license, see the accompanying file COPYING.
#include <arith_uint256.h>
#include <chain.h>
#include <consensus/params.h>
#include <pow.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <iostream>

BOOST_FIXTURE_TEST_CASE(btq_compare_Lwma, BasicTestingSetup)
{
    Consensus::Params p{};
    p.nLWMAWindow = 144;
    p.nPowTargetSpacing = 60;
    p.powLimit = uint256S("00000377ae000000000000000000000000000000000000000000000000000000");
    const auto limit = UintToArith256(p.powLimit);
    for (int height : {0, 1, 143, 144, 145, 177}) {
        for (int seed = 0; seed < 64; ++seed) {
            std::vector<CBlockIndex> chain(height + 1);
            int64_t time = 1'000'000;
            for (int i = 0; i <= height; ++i) {
                auto& block = chain[i];
                block.nHeight = i;
                block.pprev = i == 0 ? nullptr : &chain[i - 1];
                int step = (i * 137 + seed * 131 + i * seed * 97) % 1101 - 550;
                if (seed % 8 < 4) step = std::vector<int>{-500, 0, 60, 361}[seed % 8];
                if (i != 0) time += step;
                block.nTime = time;
                const uint64_t small = (i * 65537 + seed * 76543) % 1'000'000 + 1;
                const arith_uint256 n{small};
                // All generating targets are exactly representable in compact form.
                const auto target = seed < 8 ? limit : seed < 16 ? arith_uint256{n << 216} : n;
                block.nBits = target.GetCompact();
                BOOST_REQUIRE(arith_uint256{}.SetCompact(block.nBits) == target);
            }
            std::cout << "BTQ_VECTOR Lwma " << height << '/' << seed << ' '
                      << LwmaGetNextWorkRequired(&chain.back(), nullptr, p) << '\n';
        }
    }
}

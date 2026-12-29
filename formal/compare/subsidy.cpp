// Distributed under the MIT software license, see the accompanying file COPYING.
#include <consensus/params.h>
#include <validation.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <iostream>

BOOST_FIXTURE_TEST_CASE(btq_compare_Subsidy, BasicTestingSetup)
{
    for (int interval : {1, 1500, 2'100'000}) {
        Consensus::Params p{};
        p.nSubsidyHalvingInterval = interval;
        for (int era = 0; era <= 70; ++era) {
            for (int delta = -1; delta <= 1; ++delta) {
                const int h = era * interval + delta;
                if (h < 0) continue;
                std::cout << "BTQ_VECTOR Subsidy " << interval << '/' << era << '/' << (delta + 1)
                          << ' ' << h << ' ' << GetBlockSubsidy(h, p) << '\n';
            }
        }
        std::cout << "BTQ_VECTOR Subsidy " << interval << "/max 2147483647 "
                  << GetBlockSubsidy(2'147'483'647, p) << '\n';
    }
}

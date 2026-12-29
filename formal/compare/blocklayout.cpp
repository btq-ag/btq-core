// Distributed under the MIT software license, see the accompanying file COPYING.
#include <consensus/validation.h>
#include <primitives/block.h>
#include <protocol.h>
#include <streams.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <iostream>

BOOST_FIXTURE_TEST_CASE(btq_compare_BlockLayout, BasicTestingSetup)
{
    const std::vector<std::vector<size_t>> stacks{
        {}, {0}, {12}, {13}, {252}, {253}, {65535}, {65536}, {4628, 2596, 1},
    };
    for (int script : {0, 1, 252, 253, 65535, 65536, 499854, 499855, 499856}) {
        for (int inputs : {1, 2, 252, 253}) {
            for (size_t k = 0; k < stacks.size(); ++k) {
                CMutableTransaction tx;
                tx.vin.resize(inputs);
                tx.vout.emplace_back(0, CScript{});
                tx.vout[0].scriptPubKey.resize(script);
                for (auto n : stacks[k]) tx.vin.back().scriptWitness.stack.emplace_back(n, 0);
                CBlock block;
                block.vtx.push_back(MakeTransactionRef(std::move(tx)));
                CDataStream base{SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS};
                CDataStream full{SER_NETWORK, PROTOCOL_VERSION};
                base << block;
                full << block;
                std::cout << "BTQ_VECTOR BlockLayout " << script << '/' << inputs << '/' << k << ' '
                          << base.size() << ' ' << full.size() << ' ' << GetBlockWeight(block) << '\n';
            }
        }
    }
}

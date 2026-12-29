// Distributed under the MIT software license, see the accompanying file COPYING.
#include <chain.h>
#include <chainparams.h>
#include <script/interpreter.h>
#include <validation.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <iostream>

BOOST_FIXTURE_TEST_CASE(btq_compare_Activation, TestingSetup)
{
    auto& chainman = *Assert(m_node.chainman);
    auto& params = const_cast<Consensus::Params&>(chainman.GetConsensus());
    const uint256 hash{uint256S("42")};
    BOOST_REQUIRE(params.script_flag_exceptions.count(hash) == 0);
    const std::vector<SigVersion> ctx{SigVersion::BASE, SigVersion::WITNESS_V0,
                                      SigVersion::TAPSCRIPT, SigVersion::P2MR_TAPSCRIPT};
    const std::vector<opcodetype> ops{OP_CHECKSIGDILITHIUM, OP_CHECKSIGDILITHIUMVERIFY,
                                      OP_CHECKMULTISIGDILITHIUM, OP_CHECKMULTISIGDILITHIUMVERIFY};
    for (int h : {0, 1, 2}) {
        CBlockIndex block;
        block.nHeight = h;
        block.phashBlock = &hash;
        // Regtest's actual heights, with every projection of an exception
        // payload onto bits 21..24 and a separate missing-entry case.
        for (int mode = 0; mode <= 16; ++mode) {
            if (mode != 0) params.script_flag_exceptions[hash] = ((mode - 1) << 21) | SCRIPT_VERIFY_P2SH;
            const unsigned int f = GetBlockScriptFlags(block, chainman);
            params.script_flag_exceptions.erase(hash);
            for (size_t i = 0; i < ctx.size(); ++i) {
                for (size_t j = 0; j < ops.size(); ++j) {
                    ScriptError err{};
                    std::vector<std::vector<unsigned char>> stack;
                    const bool ok = EvalScript(stack, CScript() << ops[j], f, BaseSignatureChecker{}, ctx[i], &err);
                    BOOST_REQUIRE(!ok);
                    const int result = err == SCRIPT_ERR_TAPSCRIPT_DILITHIUM ? 0 :
                        err == SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE ? 1 :
                        err == SCRIPT_ERR_INVALID_STACK_OPERATION ? 2 : -1;
                    std::cout << "BTQ_VECTOR Activation " << h << '/' << mode << '/' << i << '/' << j
                              << ' ' << ((f >> 21) & 15) << ' ' << result << '\n';
                }
            }
        }
    }
}

// Distributed under the MIT software license, see the accompanying file COPYING.
#include <script/interpreter.h>
#include <script/script.h>
#include <uint256.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <iostream>

BOOST_FIXTURE_TEST_CASE(btq_compare_Witness, BasicTestingSetup)
{
    constexpr unsigned int flags{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_P2MR};
    const std::vector<unsigned char> script{OP_TRUE};
    const uint256 leaf = ComputeTapleafHash(TAPROOT_LEAF_TAPSCRIPT, script);
    for (int depth = 0; depth <= 129; ++depth) {
        for (int mode : {0, 1, 2, 3}) {
            const size_t n = 32 * depth + (mode == 2 ? 0 : mode == 3 ? 2 : 1);
            std::vector<unsigned char> control(n);
            if (n) control.front() = TAPROOT_LEAF_TAPSCRIPT | (mode == 1 ? 0 : 1);
            // A matching commitment and OP_TRUE isolate the structural checks.
            uint256 root = leaf;
            if (n >= 1 && n <= 4097 && (n - 1) % 32 == 0) root = ComputeP2MRMerkleRoot(control, leaf);
            const CScript program = CScript() << OP_2 << std::vector<unsigned char>(root.begin(), root.end());
            for (int annex : {0, 1}) {
                CScriptWitness w;
                w.stack = {script, control};
                if (annex) w.stack.push_back({ANNEX_TAG, 0});
                ScriptError error{};
                const bool ok = VerifyScript(CScript{}, program, &w, flags, BaseSignatureChecker{}, &error);
                std::cout << "BTQ_VECTOR Witness " << depth << '/' << mode << '/' << annex << ' '
                          << n << ' ' << ok << '\n';
            }
        }
    }
    const CScript program = CScript() << OP_2 << std::vector<unsigned char>(leaf.begin(), leaf.end());
    for (int count : {0, 1, 2}) {
        CScriptWitness w;
        if (count) w.stack.push_back(script);
        if (count == 2) w.stack.push_back({ANNEX_TAG});
        std::cout << "BTQ_VECTOR Witness short" << count << ' '
                  << VerifyScript(CScript{}, program, &w, flags, BaseSignatureChecker{}) << '\n';
    }
}

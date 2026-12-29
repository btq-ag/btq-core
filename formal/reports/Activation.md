# BTQ-307 · Dilithium opcode context gates

[LaTeX preprint](BTQ-307-activation.tex) · [Lean source](../BTQ/Consensus/Activation.lean) · [Build and audit instructions](../README.md)

For any of the four opcodes, reaching the stack checks requires the Dilithium enable bit and the allowed execution context. Once both heights have been reached, only P2MR tapscript satisfies these gates, even under a zero flag exception.

* [GetBlockScriptFlags](../../src/validation.cpp#L2123-L2168) applies the exception before forcing deployment bits. `projection` uses a 32-bit exception word and proves the three observed [bits](../../src/script/interpreter.h#L146-L155). Nonexception baseline flags are clear on these three positions. P2MR is unconditional. Enable and P2MR-only are each the corresponding exception bit OR the [inclusive deployment test](../../src/deploymentstatus.h#L26-L31) at independent heights. Thus a pre-set bit may apply early. Other flags are outside the projection.
* The [single-signature](../../src/script/interpreter.cpp#L1269-L1284) and [multisignature](../../src/script/interpreter.cpp#L1311-L1326) opcode pairs share the same two guards. `context_iff` checks all four for arbitrary flags. `activation_iff` composes the guards with the word projection. With bit 23 clear, only TAPSCRIPT fails the context test. With it set, only P2MR_TAPSCRIPT passes. The check for a disabled opcode follows the context test.
* The five SigVersion values include the Taproot key path to distinguish it from TAPSCRIPT. These are local guard results for a supplied context. They imply neither reachability of a script interpreter from a key path nor success of a stack, key, or signature check.

Run `src/test/test_btq --run_test=validation_tests,dilithium_p2mr_only_tests` for [flag exceptions](../../src/test/validation_tests.cpp#L160-L199) and [opcode cases](../../src/test/dilithium_p2mr_only_tests.cpp#L124-L168). Fixtures test absent, zero, P2SH-only and pre-set words, both activation orders and contexts before, at and after the P2MR-only threshold.

## Executable contexts and independent cost activation

`dispatch_iff` excludes Taproot key spends by the [interpreter precondition](../../src/script/interpreter.cpp#L470). `mainnet` and `default_testnet` specialize to the shipped heights. `limits_iff` covers the separate bit 24 for cost accounting, and `independent_gate` proves that it leaves the opcode gate unchanged. [Testnet](../../src/kernel/chainparams.cpp#L198-L218) may override its restriction height. The default and mainnet settings are different. A pre-set exception can force an early bit in the model. The shipped exception map has no such entry.

## Comparing 816 cases with compiled Core

Core's `GetBlockScriptFlags` and `EvalScript` run at regtest heights 0, 1 and 2 with no exception and with each of 16 projections of a synthetic exception. Four opcodes and four admissible interpreter versions are tested. An empty stack distinguishes the context error, disabled opcode and arrival at the stack check without evaluating signatures. Each row also compares bits 21–24.

Run `python3 formal/compare.py Activation` after building the test binary. See the [C++ cases](../compare/Activation.cpp), [Lean cases](../compare/Activation.lean), and [recorded transcript digest](../checks/Activation.json).

Build the standalone preprint with `tectonic formal/reports/BTQ-307-activation.tex`. The proof links refer to the preceding checked revision.

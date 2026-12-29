# BTQ-303 · Outpoint uniqueness and coinbase maturity

[LaTeX preprint](BTQ-303-inputs.tex) · [Lean source](../BTQ/Consensus/Inputs.lean) · [Build and audit instructions](../README.md)

A non-coinbase transaction passes these checks exactly when every input key is unique, every lookup returns an unspent coin, and every coinbase coin is at least 100 blocks old.

* [COutPoint](../../src/primitives/transaction.h#L35-L60) compares an opaque 256-bit ID and a 32-bit output index. `same_key` requires both. For the [insertion loop](../../src/consensus/tx_check.cpp#L35-L44), `insert_iff` proves a stronger invariant with arbitrary initial membership. `distinct_iff` instantiates it at the empty set. This models the membership semantics of a set and assumes the standard comparator contract.
* [HaveInputs](../../src/coins.cpp#L303-L313) and [CheckTxInputs](../../src/consensus/tx_verify.cpp#L177-L201) use the same fixed view. `coin_iff` separates absent, spent, ordinary and coinbase cases. `inputs_iff` combines the passes. Assume heights are valid, creation is no later than spending, and amounts are valid. The separate nonempty, value, script and block-update checks are outside this result.

Run `src/test/test_btq --run_test=transaction_tests` and `python3 test/functional/feature_block.py`. Fixtures compare the [duplicate case](../../src/test/transaction_tests.cpp#L403-L413) and [immature spend cases](../../test/functional/feature_block.py#L297-L320), plus two distinct indices of one transaction, missing and spent coins, immediate ordinary spends and mixed inputs at depths 99, 100 and 101.

## State after consumption

`consume_eq` proves pure validation equivalent to consuming one coin at a time. `effect` states exactly which keys disappear. `no_second_spend` rules out any shared key in two successive accepted lists even when the spend heights differ. `batch_eq` and `batch_iff` extend this to a list of transactions at one height when no outputs are added between them. The projection is the consumption part of [UpdateCoins](../../src/validation.cpp#L1803-L1818). In-block creation and spending of new outputs needs a separate transition.

## Comparing 1,440 cases with compiled Core

A real `CCoinsViewCache` holds subsets of three keys. `CheckTransaction` and `Consensus::CheckTxInputs` run on all ordered pairs of keys at five heights and with four coinbase masks. The fixture uses `SpendCoin` only on acceptance and compares all three remaining lookup results, including unchanged keys after a rejection.

Run `python3 formal/compare.py Inputs` after building the test binary. See the [C++ cases](../compare/Inputs.cpp), [Lean cases](../compare/Inputs.lean), and [recorded transcript digest](../checks/Inputs.json).

Build the standalone preprint with `tectonic formal/reports/BTQ-303-inputs.tex`. The proof links refer to the preceding checked revision.

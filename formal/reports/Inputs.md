# BTQ-303 · Outpoint uniqueness and coinbase maturity

[Lean source](../BTQ/Consensus/Inputs.lean) · [Build and audit instructions](../README.md)

A non-coinbase transaction passes these checks exactly when every input key is unique, every lookup returns an unspent coin, and every coinbase coin is at least 100 blocks old.

* [COutPoint](../../src/primitives/transaction.h#L35-L60) compares an opaque 256-bit ID and a 32-bit output index. `same_key` requires both. For the [insertion loop](../../src/consensus/tx_check.cpp#L35-L44), `insert_iff` proves a stronger invariant with arbitrary initial membership. `distinct_iff` instantiates it at the empty set. This models the membership semantics of a set and assumes the standard comparator contract.
* [HaveInputs](../../src/coins.cpp#L303-L313) and [CheckTxInputs](../../src/consensus/tx_verify.cpp#L177-L201) use the same fixed view. `coin_iff` separates absent, spent, ordinary and coinbase cases. `inputs_iff` combines the passes. Assume heights are valid, creation is no later than spending, and amounts are valid. The separate nonempty, value, script and block-update checks are outside this result.

Run `src/test/test_btq --run_test=transaction_tests` and `python3 test/functional/feature_block.py`. Fixtures compare the [duplicate case](../../src/test/transaction_tests.cpp#L403-L413) and [immature spend cases](../../test/functional/feature_block.py#L297-L320), plus two distinct indices of one transaction, missing and spent coins, immediate ordinary spends and mixed inputs at depths 99, 100 and 101.

# BTQ-300 · Halvings and total scheduled issuance

[Lean source](../BTQ/Consensus/Subsidy.lean) · [Build and audit instructions](../README.md)

Mainnet schedules **2,099,999,972,700,000 satoshis** over heights 0 through 60,899,999. This is 27,300,000 satoshis below MAX_MONEY. Every later term is zero. The theorem counts height zero and makes no assumptions about whether a reward was claimed or is spendable.

* [GetBlockSubsidy](../../src/validation.cpp#L1648-L1659) divides a nonnegative height by a positive interval. `guarded` covers the explicit return starting at era 64. `formula` reduces the nonnegative right shift to division by a power of two. Since 2²⁹ exceeds 500,000,000, `zero_from_29` also covers the earlier shift-to-zero cases. `antitone`, `halving` and `regtest` give monotonicity and exact integer halving at each era boundary.
* [Mainnet](../../src/kernel/chainparams.cpp#L77) uses 2,100,000 heights per era. `within_era` and `complete_eras` relate an ordinary sum over individual heights to the faster era sum by induction. `era_total` evaluates 29 eras, then proves stability. `mainnet_total` handles every later prefix, including partial eras, and compares against the [amount limit](../../src/consensus/amount.h#L14-L27).
* The schedule extends mathematically to natural heights. Its C++ interpretation assumes valid representable heights and intervals. The initial positive amount fits in int64_t. No evaluated shift count reaches 64.

Run `src/test/test_btq --run_test=validation_tests` for the [node comparison](../../src/test/validation_tests.cpp#L22-L65). The node sums in steps of 1,000 that divide the mainnet interval. The Lean proof counts each height. Fixtures include both sides of the first mainnet and regtest halvings and eras 28, 29, 63 and 64.

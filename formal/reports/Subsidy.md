# BTQ-300 · Halvings and total scheduled issuance

[LaTeX preprint](BTQ-300-subsidy.tex) · [Lean source](../BTQ/Consensus/Subsidy.lean) · [Build and audit instructions](../README.md)

Mainnet schedules **2,099,999,972,700,000 satoshis** over heights 0 through 60,899,999. This is 27,300,000 satoshis below MAX_MONEY. Every later term is zero. The theorem counts height zero and makes no assumptions about whether a reward was claimed or is spendable.

* [GetBlockSubsidy](../../src/validation.cpp#L1648-L1659) divides a nonnegative height by a positive interval. `guarded` covers the explicit return starting at era 64. `formula` reduces the nonnegative right shift to division by a power of two. Since 2²⁹ exceeds 500,000,000, `zero_from_29` also covers the earlier shift-to-zero cases. `antitone`, `halving` and `regtest` give monotonicity and exact integer halving at each era boundary.
* [Mainnet](../../src/kernel/chainparams.cpp#L77) uses 2,100,000 heights per era. `within_era` and `complete_eras` relate an ordinary sum over individual heights to the faster era sum by induction. `era_total` evaluates 29 eras, then proves stability. `mainnet_total` handles every later prefix, including partial eras, and compares against the [amount limit](../../src/consensus/amount.h#L14-L27).
* The schedule extends mathematically to natural heights. Its C++ interpretation assumes valid representable heights and intervals. The initial positive amount fits in int64_t. No evaluated shift count reaches 64.

Run `src/test/test_btq --run_test=validation_tests` for the [node comparison](../../src/test/validation_tests.cpp#L22-L65). The node sums in steps of 1,000 that divide the mainnet interval. The Lean proof counts each height. Fixtures include both sides of the first mainnet and regtest halvings and eras 28, 29, 63 and 64.

## Exact prefix and parameter bounds

`shift_exact` interprets the guarded arithmetic shift at signed width 64. `all_prefixes` proves every mainnet cumulative sum is exact at that width. For every positive interval I, `universal_total` gives 999,999,987 × I after 29 complete eras. `scheduled_change` locates the final increase. `max_safe_interval` proves that all mathematical prefixes stay within MAX_MONEY exactly when I ≤ 2,100,000. This is a parameter sensitivity result for the fixed five-coin starting reward.

## Comparing 639 cases with compiled Core

`GetBlockSubsidy` runs with intervals 1, 1,500 and 2,100,000. For eras 0 through 70 the comparison checks the boundary and both neighbors whenever the height is nonnegative, plus INT_MAX. The interval of one is synthetic.

Run `python3 formal/compare.py Subsidy` after building the test binary. See the [C++ cases](../compare/Subsidy.cpp), [Lean cases](../compare/Subsidy.lean), and [recorded transcript digest](../checks/Subsidy.json).

Build the standalone preprint with `tectonic formal/reports/BTQ-300-subsidy.tex`. The proof links refer to the preceding checked revision.

# BTQ-304 · Fee conservation and the reward cap

[LaTeX preprint](BTQ-304-fees.tex) · [Lean source](../BTQ/Consensus/Fees.lean) · [Build and audit instructions](../README.md)

A successful non-genesis block can create at most its subsidy in net output value. Underclaims are allowed. The subsidy is an input in [0, MAX_MONEY]. The coinbase is separate from the list of ordinary transactions.

* `amounts_safe` shows that every element and every running sum, including every prefix decomposition, passes [MoneyRange](../../src/consensus/amount.h#L26-L27). This covers [outputs](../../src/consensus/tx_check.cpp#L22-L33) and [inputs](../../src/consensus/tx_verify.cpp#L197-L217). `transaction` proves the input sum equals outputs plus an in-range fee. For valid operands, `signed_safe` bounds each addition and subtraction even if the result will fail the next range check. Twice MAX_MONEY fits int64_t.
* For the [fee loop](../../src/validation.cpp#L2391-L2415) the model checks transactions and then their fees in list order. On a fixed sequence of supplied values success is the conjunction of both pure passes. Checking each fee again is redundant after `valid`. `conservation` adds the per-transaction equations mathematically. The node does not have to represent aggregate gross inputs or outputs.
* `reward_iff` gives the exact [claim test](../../src/validation.cpp#L2470-L2474) after the other checks, including coinbase output validity. `block` bounds all fee prefixes and the signed reward sum, then eliminates fees. Assume distinct available inputs, valid source amounts and one coinbase. UTXO updates, scripts, transaction shape and genesis are outside this model.

Run `python3 test/functional/feature_block.py` for [overspending](../../test/functional/feature_block.py#L815-L821) and [overclaims](../../test/functional/feature_block.py#L225-L244). Lean fixtures cover zero fees, a one-satoshi deficit, negative outputs, over-limit prefixes, aggregate fees at and above MAX_MONEY, and partial, exact and one-over claims.

## Order of operations and signed values

`input_add_safe` addresses the actual input order. The node adds before it checks the value, so the stored operand must have sufficient signed headroom. Every valid amount meets this condition. `count_exact` and `transaction_word` relate 64-bit running sums and subtraction to the pure decision. `collect_eq` interleaves fee checks with transactions. `machine_iff` and `net_iff` give the exact net bound once the independent checks succeed. The model does not claim defined C++ behavior for arbitrary corrupt amounts.

## Comparing 1,715 cases with compiled Core

`CheckTransaction` and `Consensus::CheckTxInputs` validate two-input, two-output transactions. Cases cover negative outputs, totals at and above MAX_MONEY, and a one-satoshi deficit. The observable is the decision and the fee on success. The aggregate block reward equation is checked in Lean and covered separately by the node suites.

Run `python3 formal/compare.py Fees` after building the test binary. See the [C++ cases](../compare/Fees.cpp), [Lean cases](../compare/Fees.lean), and [recorded transcript digest](../checks/Fees.json).

Build the standalone preprint with `tectonic formal/reports/BTQ-304-fees.tex`. The proof links refer to the preceding checked revision.

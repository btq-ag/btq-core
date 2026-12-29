# BTQ-302 · Signature operation budgets

[LaTeX preprint](BTQ-302-sigops.tex) · [Lean source](../BTQ/Consensus/SigOps.lean) · [Build and audit instructions](../README.md)

For nonnegative costs, every prefix fits exactly when the total fits. The
arithmetic flag and the activation height are separate inputs.

* [GetTransactionSigOpCost](../../src/consensus/tx_verify.cpp#L147-L175) supplies two unsigned 32-bit counts. `product_fits` proves their individual products by 16 fit a signed 64-bit word. `scale_eq` proves the narrow branch reduces each product modulo 2³². `cost_eq` shows that the sum itself is never narrowed. Only enabled P2SH counts are included and the per-input witness costs are already scaled. Coinbase returns immediately after the legacy term.
* [MaxBlockSigOpsCost](../../src/consensus/params.h#L164-L167) selects 80,000 below activation and 160,000 starting at activation. [ConnectBlock](../../src/validation.cpp#L2431-L2439) rejects on strict excess. `prefixes_iff` inducts on the list with the running sum as an accumulator. `block_iff` instantiates it at zero for either flag mode.
* The script counters, flags and valid inputs are supplied. The machine theorem below supplies a sufficient condition for all additions. Script interpretation and deriving the counters from arbitrary bytecode remain outside the proof.

Run `src/test/test_btq --run_test=sigopcount_tests` for the [node comparison](../../src/test/sigopcount_tests.cpp#L477-L503). The same 268,436,000 legacy count costs 8,704 or 4,294,976,000. The Lean fixtures also check equality and one over either cap, independent narrowing of both terms, a sum above 2³², disabled P2SH and ignored coinbase witness.

## Signed accumulation and the preliminary check

`scale_word_exact` and `cost_encoded` track both products and every addition. Under a witness sum below 2⁶² per transaction, `headroom` and `word_check_eq` justify the signed block comparison even on the first rejection. `machine_iff` gives the exact cap test. For widened arithmetic, `preliminary` derives a bound of 10,000 legacy operations from successful final accounting and proves the [preliminary unsigned calculation](../../src/validation.cpp#L3739-L3744) is exact. No such implication is asserted for historical narrowing.

## Comparing 234 cases with compiled Core

`GetTransactionSigOpCost` runs on constructed coinbase, P2SH and P2WSH transactions. Thirteen operation counts cross both cap boundaries under three script flag settings and both arithmetic modes. The comparison checks the signed cost and both height-selected cap decisions. The larger historical wrap is covered by Core's separate regression fixture.

Run `python3 formal/compare.py SigOps` after building the test binary. See the [C++ cases](../compare/sigops.cpp), [Lean cases](../compare/SigOps.lean), and [recorded transcript digest](../checks/SigOps.json).

Build the standalone preprint with `tectonic formal/reports/BTQ-302-sigops.tex`. The proof links refer to the preceding checked revision.

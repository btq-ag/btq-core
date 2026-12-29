# BTQ-302 · Signature operation budgets

[Lean source](../BTQ/Consensus/SigOps.lean) · [Build and audit instructions](../README.md)

For nonnegative costs, every prefix fits exactly when the total fits. The
arithmetic flag and the activation height are separate inputs.

* [GetTransactionSigOpCost](../../src/consensus/tx_verify.cpp#L147-L175) supplies two unsigned 32-bit counts. `product_fits` proves their individual products by 16 fit a signed 64-bit word. `scale_eq` proves the narrow branch reduces each product modulo 2³². `cost_eq` shows that the sum itself is never narrowed. Only enabled P2SH counts are included and the per-input witness costs are already scaled. Coinbase returns immediately after the legacy term.
* [MaxBlockSigOpsCost](../../src/consensus/params.h#L164-L167) selects 80,000 below activation and 160,000 starting at activation. [ConnectBlock](../../src/validation.cpp#L2431-L2439) rejects on strict excess. `prefixes_iff` inducts on the list with the running sum as an accumulator. `block_iff` instantiates it at zero for either flag mode.
* The script counters, flags and valid inputs are supplied. All running cost additions must be representable in signed 64 bits. No claim is made about script interpretation or the separate preliminary legacy check.

Run `src/test/test_btq --run_test=sigopcount_tests` for the [node comparison](../../src/test/sigopcount_tests.cpp#L477-L503). The same 268,436,000 legacy count costs 8,704 or 4,294,976,000. The Lean fixtures also check equality and one over either cap, independent narrowing of both terms, a sum above 2³², disabled P2SH and ignored coinbase witness.

# BTQ-305 · BIP68 relative sequence locks

[LaTeX preprint](BTQ-305-sequence-locks.tex) · [Lean source](../BTQ/Consensus/SequenceLocks.lean) · [Build and audit instructions](../README.md)

[ConnectBlock](../../src/validation.cpp#L2417-L2428) supplies one creation height per input. [CalculateSequenceLocks and EvaluateSequenceLocks](../../src/consensus/tx_verify.cpp#L39-L114) jointly enforce exactly the enabled individual delays.

* `enabled` casts the signed version to a 32-bit word and tests the SEQUENCE flag. `sequence_iff` expresses this as reduction modulo 2³² before comparison with two. Bit 31 skips an input. The auxiliary overwrite of a skipped height has no effect on the returned pair.
* `units` proves the [16-bit mask and nine-bit shift](../../src/primitives/transaction.h#L106-L127) select the count and multiply it by 512 without wrapping. With bit 22 clear the required height is creation plus count. With bit 22 set the required time is MTP at max(creation − 1, 0) plus those seconds. Natural subtraction implements the clamp at genesis.
* `last_invalid` and `step_iff` explain why a strict comparison with a maximum of requirements minus one admits the very first eligible candidate. `fold_iff` proves the property for any list and starting bounds. Initial bounds of −1 impose no requirement on nonnegative heights or timestamps.

Assume valid ancestor lookups, valid input heights, nonnegative parent MTP and representable signed additions and subtractions. The MTP oracle and candidate parent MTP are supplied. Run `python3 test/functional/feature_bip68_sequence.py` and `src/test/test_btq --run_test=miner_tests` for the [sequence](../../test/functional/feature_bip68_sequence.py#L89-L218) and [miner](../../src/test/miner_tests.cpp#L445-L499) comparisons. Fixtures cover disabled enforcement, all disabled inputs, negative signed version, unused bits, zero delays, mixed locks, and one before versus exactly at each boundary.

## Word-level locks

`height_word` and `time_word` form the sum at width 32 or 64 before subtracting one. `machine_calculate` carries this through the list and `parent_iff` selects the parent median from the same oracle used for input times. `reserved` proves invariance under changes outside the controlling bits. `room` requires the height sum before decrement to be below 2³¹ or the chosen time to fit an unsigned header. Disabled inputs impose no arithmetic premise.

## Comparing 3,000 cases with compiled Core

`CalculateSequenceLocks` and `EvaluateSequenceLocks` run on a chain with 512-second spacing. The matrix combines five versions (including −1), both flag values, five creation heights and 60 ordered sequence pairs. The comparison observes both signed last-invalid bounds and the final decision. The auxiliary mutation of the previous-height vector is outside the observable.

Run `python3 formal/compare.py SequenceLocks` after building the test binary. See the [C++ cases](../compare/sequencelocks.cpp), [Lean cases](../compare/SequenceLocks.lean), and [recorded transcript digest](../checks/SequenceLocks.json).

Build the standalone preprint with `tectonic formal/reports/BTQ-305-sequence-locks.tex`. The proof links refer to the preceding checked revision.

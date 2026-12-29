# BTQ-306 · P2MR witness and control structure

[LaTeX preprint](BTQ-306-witness.tex) · [Lean source](../BTQ/Consensus/Witness.lean) · [Build and audit instructions](../README.md)

The model starts inside the [native v2 branch](../../src/script/interpreter.cpp#L2248-L2279), assuming a 32-byte program, no P2SH wrapping, and P2MR enabled. The result records arrival at the commitment call. Hashing is opaque. No result about commitment validity or later script execution follows.

* Stacks use bottom-to-top order. `strip` works on a reversed view to pop from the top. `annex_iff` identifies the exact trailing item, requiring at least two original items and a nonempty item starting with [0x50](../../src/script/script.h#L60). `removal` reconstructs the entire original list from the remaining stack and optional annex. Only one pass is made.
* `size_iff` proves the size and modulus tests equivalent to 1 + 32d for natural d ≤ 128, using the [control constants](../../src/script/interpreter.h#L248-L261). `control_iff` includes the odd first byte. `commitment_iff` characterizes each possible call result with the original argument order. `singleton` rules out any one-item path.

Run `python3 test/functional/feature_p2mr.py` for [no key path](../../test/functional/feature_p2mr.py#L206-L234) and [control cases](../../test/functional/feature_p2mr.py#L452-L550). Lean checks empty, single and annex-bearing witnesses, empty last items, two ordered arguments, both low bits and lengths 0, 1, 32, 33, 4,097 and 4,098.

## Canonical witness and byte offsets

`original_iff` characterizes the input before stripping an annex and `construct` and `construct_annex` give the reverse direction. `unique_depth` rules out two depths for one valid length. `control_path` proves every [32-byte subspan](../../src/script/interpreter.cpp#L2117-L2129) is in range, and that joining all siblings reconstructs exactly the tail. `encoded_path` proves the converse for well-sized nodes. These are structural results alone.

## Comparing 1,043 cases with compiled Core

The fixture uses `VerifyScript`, an OP_TRUE leaf, and the node's own commitment calculation for each legal size. With and without an annex it checks depths 0 through 129, odd and even parity, and both adjacent incorrect lengths. It adds three short-stack cases. The simple successful script and matching roots isolate the modeled conditions. General commitment or signature validity is outside this comparison.

Run `python3 formal/compare.py Witness` after building the test binary. See the [C++ cases](../compare/Witness.cpp), [Lean cases](../compare/Witness.lean), and [recorded transcript digest](../checks/Witness.json).

Build the standalone preprint with `tectonic formal/reports/BTQ-306-witness.tex`. The proof links refer to the preceding checked revision.

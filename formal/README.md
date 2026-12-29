# BTQ consensus proofs in Lean 4

Run `python3 formal/check.py` from the repository root with Python 3 and
Lean 4.19.0 on PATH (or elan). See [proof modules](BTQ/Consensus) and
[verification reports and LaTeX sources](reports). Each report identifies
the model boundary, assumptions, source lines and comparison tests.
No Lean dependency is needed for the node.

The block weight proof is the original baseline. For an additional model
`BTQ/Consensus/Name.lean`, add `checks/Name.json` listing the public theorem
names under `BTQ.Name` and selected whitespace-normalized C++ fragments.
Each fragment must appear once unless an explicit count is given. These text
checks flag edits for review. They do not establish semantic equivalence.

Lake builds the library including all submodules. The Python driver imports
the additional modules and inserts their required theorem names into the audit
in memory. Use the driver for the full audit. Running `Audit.lean` directly
checks only the original block weight imports. The audit permits just
`propext`, `Quot.sound` and `Classical.choice`, rejects project axioms, and
replays safe, total project declarations in a fresh kernel environment over
`Std`. Replay uses the same Lean kernel.

## Comparing Lean with compiled BTQ Core

Each file in [compare](compare) has a C++ Boost fixture and a Lean evaluator.
They produce ordered transcripts with unique case IDs. Run the following on
a Linux host with a native GNU make build and the dependencies in
[build-unix.md](../doc/build-unix.md).

```sh
./autogen.sh
./configure --without-gui --disable-bench --disable-wallet
make -C src -j4 test/test_btq
python3 formal/check.py
python3 formal/compare.py
```

The runner links temporary fixtures against the test binary's objects.
It compares the full output row by row and checks the number of rows and
SHA-256 digest of the LF-terminated transcript recorded in each manifest.
Use `--save DIR` to retain matched rows. Pass one or more module names to
select a subset. A second configured tree can be selected with
`--build-dir DIR` when both tracked src trees are clean and share the
same Git tree object. Rebuild stale objects before comparison.

`python3 formal/compare.py --lean-only` runs without compiling Core.
This is the CI replay of the recorded observations. It checks the Lean
output against the existing digests. After changes to the C++ or generators,
run the live comparison and review the actual cases before updating the
record. Neither the finite examples nor the source guards establish universal
equivalence to C++. The theorem statements apply to the explicit Lean models.

## BTQ-301 verification report · Block weight

**Result.** Every block size pair that fits the final weight budget passes the early stripped-size comparison. The converse fails. Lean 4.19.0 checked the result and its machine arithmetic. The node's production code is unchanged.

Reviewed [btq-core at `a7c4d8156b`](https://github.com/btq-ag/btq-core/tree/a7c4d8156be8b88d022d520a8fddad396bd5fb3a) on 24 December 2026. The [proof and C++ fixtures](https://github.com/btq-ag/btq-core/commit/3a25e9898cedf00946d0e46cf015bc2cd83cfa3f) are checked together in this repository.

- [Lean definitions and theorems](BTQ/Consensus/BlockWeight.lean)
- [Kernel replay and dependency audit](Audit.lean)
- [Academic paper](reports/block-weight-paper.typ) and [one-page lightpaper](reports/block-weight-lightpaper.typ)

## What is proved

Let `S` and `T` be the stripped and full serialized lengths, in bytes, with `S ≤ T`. Extra bytes include witness framing. Over the natural numbers the following conditions are equivalent.

1. The early size term `16 S` and final weight `15 S + T` are each at most 8,000,000.
2. The final weight alone is at most 8,000,000.
3. `S ≤ 500,000` and `T − S ≤ 8,000,000 − 16 S`.

Equality passes. The third condition guards subtraction because Lean natural subtraction truncates at zero. The maximum full length in the model is `8,000,000 − 15 S` at each admissible stripped size. Existence of a consensus-valid block at every size is outside the claim.

| Proof in `BTQ.BlockWeight` | Evidence |
| --- | --- |
| `serialization` | Induction over the transaction list gives full length equal to common prefix plus base lengths plus witness contributions. |
| `decomposition`, `bounds` | Weight is 16 times stripped length plus the extra bytes. A fitting block has at most 500,000 stripped bytes and at most 8,000,000 total bytes. |
| `final_iff`, `both_iff` | The independent budget characterizes the final comparison alone and both comparisons together. |
| `marginal_cost`, `frontier`, `fixtures` | The two marginal costs, the exact boundary at each stripped size and a counterexample to the converse. |
| `exact_words`, `machine_iff` | Bit-vector multiplication, addition and the signed 64-bit return preserve the arithmetic and decisions when the unsigned width is at least 32 and `T < 2^28`. |
| `no_false_rejection` | A budget-compliant pair already satisfies that input bound. No independent size restriction is needed in this direction. |
| `block_iff` | Composition of the length model and machine theorem for an arbitrary finite list of transactions. |

## Where the proof meets the source

| Implementation | Lean interpretation |
| --- | --- |
| [Constants](../src/consensus/consensus.h#L12-L25) | `scale = 16`, `limit = 8,000,000`. The similarly valued buffer size constant is separate. |
| [Block layout](../src/primitives/block.h#L88-L91), [transaction layout](../src/primitives/transaction.h#L256-L281), [size counter](../src/serialize.h#L1081-L1129) | The common prefix includes header and transaction count. `TxSize` supplies stripped lengths and optional encoded input stack lengths. Witness serialization adds two bytes for marker and flag. |
| [CheckBlock](../src/validation.cpp#L3712-L3718) | `earlyWord` models only the stripped-length product. Nonempty and transaction-count checks are separate. |
| [GetBlockWeight](../src/consensus/validation.h#L152-L155), [ContextualCheckBlock](../src/validation.cpp#L3941-L3943) | `weightWord` models the unsigned expression. `signedWeight` models the return. Rejection uses strict greater-than. |

**Trust boundary.** The proof starts with lengths. It assumes the translation of the reviewed expressions, faithful component lengths, witness-mode selection, a common serialization of base data and the stated integer types. The size counter, serializer, compiler, validation control flow and other consensus rules have no end-to-end proof here. [check.py](check.py) checks selected whitespace-normalized C++ text to call attention to edits. It cannot detect every semantic change. Revisit the mapping if the serialization, limits, types or checks change.

The proof uses Lean's standard library with no third-party packages. The audit independently states the expected machine-level equivalence, checks dependency closures and replays safe, total project declarations in a fresh kernel environment over `Std`. It permits only `propext`, `Quot.sound` and `Classical.choice`. No project axiom, `sorry` or native decision oracle is required. The second pass uses the same Lean kernel.

## Reproduce the evidence

From the repository root with Python 3 and Lean 4.19.0 on PATH (or elan using [lean-toolchain](lean-toolchain)), run

```sh
python3 formal/check.py
```

The script checks the C++ fragments, runs `lake build` with warnings treated as errors, then runs `lake env lean -DwarningAsError=true --stdin` from this directory. Expect `BTQ axiom audit and kernel replay passed`. Lean is optional for normal node builds.

The following commands reproduce the targeted C++ and node checks in a clean checkout with the [Unix build prerequisites](../doc/build-unix.md). The local run used Ubuntu 24.04 x86-64, GCC 13.3 and Python 3.12.

```sh
./autogen.sh
./configure --without-gui --disable-bench --disable-wallet CXXFLAGS="-O0 -g0" CFLAGS="-O1 -g0"
make -C src -j4 test/test_btq btqd
src/test/test_btq --run_test=validation_block_tests
python3 test/functional/feature_block.py
python3 test/functional/p2p_segwit.py
```

**Observed results.** All four cases in the Boost suite and both functional scripts passed. The [new Boost case](../src/test/validation_block_tests.cpp#L328-L361) measures both serialized streams, compares them with the size counter and checks the production weight function. Its synthetic blocks only test serialization. The [base size](../test/functional/feature_block.py#L327-L349) and [witness size](../test/functional/p2p_segwit.py#L915-L942) tests exercise actual node decisions.

| Stripped bytes | Full bytes | Extra bytes | Weight | Size comparisons |
| ---: | ---: | ---: | ---: | --- |
| 500,000 | 500,000 | 0 | 8,000,000 | Both pass |
| 500,001 | 500,001 | 0 | 8,000,016 | Both fail individually |
| 499,999 | 500,015 | 16 | 8,000,000 | Both pass |
| 499,999 | 500,016 | 17 | 8,000,001 | Early passes, final fails |

**Negative controls.** In separate temporary copies, changing the modeled scale to 15 broke `lake build`, appending an unused `axiom unprovedAssertion : False` failed the audit, and changing the C++ final comparison from `>` to `>=` failed the source check. These deliberate changes are absent from the submitted code.

## Render the papers

With Typst 0.13.1 and its bundled fonts, run from the repository root

```sh
for paper in block-weight-paper block-weight-lightpaper; do
    typst compile --ignore-system-fonts "formal/reports/$paper.typ" "$paper.pdf"
done
```

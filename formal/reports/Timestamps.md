# BTQ-299 · Header timestamps and median time past

[LaTeX preprint](BTQ-299-header-time.tex) · [Lean source](../BTQ/Consensus/Timestamps.lean) · [Build and audit instructions](../README.md)

For a non-genesis header, the admissible times are strictly above the parent’s median time past and at most 900 seconds ahead of the node clock. At a fixed clock the interval can be empty.

* [GetMedianTimePast](../../src/chain.h#L287-L301) walks from the parent toward genesis. `gather_eq` accounts for the backwards buffer writes. `sort_spec` proves insertion sort preserves the multiset and orders it, including duplicates. `window` combines the two results. The model uses the ordering contract of `std::sort`.
* `median_index` proves the lookup succeeds at the zero-based index ⌊min(11, history length) / 2⌋. With two samples this is the larger timestamp. `older_irrelevant` shows that appending any number of older ancestors after an already full window preserves both the median and all time decisions.
* [ContextualCheckBlockHeader](../../src/validation.cpp#L3840-L3847) and [the future allowance](../../src/chain.h#L24) give `bounds`. Assume a valid nonempty parent chain, timestamps expressed in seconds and representable clock arithmetic. The empty-list default is outside this domain.

Run `python3 test/functional/feature_block.py` for the [node comparison](../../test/functional/feature_block.py#L650-L702). The fixtures check histories of 1, 2, 10, 11 and 12 entries, tied times, equality with MTP and its successor, and the 900/901-second boundary.

## Uniqueness and representability

`sorted_unique` proves two nondecreasing permutations coincide. `interchangeable` therefore allows any conforming sort. `rank` shows the result occurs in the window and bounds elements on both sides of it. `header_range` proves representability for nonempty histories of unsigned 32-bit times. `word_iff` covers signed clock addition when `now + 900` fits, and `feasible` characterizes when at least one representable candidate exists.

## Comparing 1,536 cases with compiled Core

`GetMedianTimePast` is called on every prefix of 64 histories of length 24, including all-zero, all-maximum and alternating histories. The paired result compares the median. Full contextual header validation is exercised separately by the functional test.

Run `python3 formal/compare.py Timestamps` after building the test binary. See the [C++ cases](../compare/Timestamps.cpp), [Lean cases](../compare/Timestamps.lean), and [recorded transcript digest](../checks/Timestamps.json).

Build the standalone preprint with `tectonic formal/reports/BTQ-299-header-time.tex`. The proof links refer to the preceding checked revision.

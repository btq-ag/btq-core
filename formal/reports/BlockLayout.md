# BTQ-301 · Transaction fields and block weight

[LaTeX preprint](BTQ-301-block-weight.tex) · [Lean source](../BTQ/Consensus/BlockLayout.lean) · [Build and audit instructions](../README.md)

This extends the merged [BlockWeight model](../BTQ/Consensus/BlockWeight.lean).
The serializer follows [CBlock](../../src/primitives/block.h#L37-L90),
[transaction encoding](../../src/primitives/transaction.h#L254-L282) and
[CompactSize](../../src/serialize.h#L319-L351). Script and element contents
are abstract because only their lengths enter the calculation.
The size_t width is at least 32 and each modeled length is a natural number.

## From transaction fields to both comparisons

`field_sizes` and `stream_eq` derive both stream sizes from script lengths and bottom-to-top witness item lengths. The model counts each CompactSize prefix, the conditional marker and flag, and even empty stacks on other inputs when one input carries witness data. `count_bound` gives a lower bound of 81 + 10n stripped bytes for n transactions. `all_checks` combines nonemptiness, the transaction-count bound, the early check and the signed final comparison. `wire_checks` specializes the result to a single [protocol message](../../src/net.h#L69-L81) of at most 9,000,000 bytes. `valid_size` derives both checks from a valid nonempty budget with no prior size assumption. This is a size model. Deserialization, allocation, and the validity of the transactions themselves remain separate.

## Comparing 324 cases with compiled Core

The fixture serializes a block into two actual byte streams and also calls `GetBlockWeight`. The matrix has nine output script lengths, four input counts and nine witness shapes. It crosses the 252/253 and 65,535/65,536 boundaries and includes a three-item stack of 7,233 serialized bytes. The one-byte transition from 8,000,000 to 8,000,001 weight units appears in `field_frontier`.

Run `python3 formal/compare.py BlockLayout` after building the test binary. See the [C++ cases](../compare/blocklayout.cpp), [Lean cases](../compare/BlockLayout.lean), and [recorded transcript digest](../checks/BlockLayout.json).

Build the standalone preprint with `tectonic formal/reports/BTQ-301-block-weight.tex`. The proof links refer to the preceding checked revision.

# BTQ-298 · Mainnet difficulty adjustment

[LaTeX preprint](BTQ-298-lwma.tex) · [Lean source](../BTQ/Consensus/Lwma.lean) · [Build and audit instructions](../README.md)

[LwmaGetNextWorkRequired](../../src/pow.cpp#L62-L121) returns the supplied compact encoding of the mainnet limit if the parent height is below 144. Otherwise the decoded result before encoding is

```
A = floor(sum(targets) / 144)
W = max(1, sum(i × clamp(time[i] − time[i−1], −360, 360)))  for i = 1,…,144
result = min(powLimit, floor(A × W / 626400))
```

Use the [mainnet configuration](../../src/kernel/chainparams.cpp#L89-L102) and [window size](../../src/consensus/params.h#L157). Supply a valid chain with 145 consecutive unsigned 32-bit timestamps. The first belongs to the ancestor at height h − 144. The list contains the following 144 timestamps and decoded targets, oldest first. Assume valid ancestor lookup and target decoding with each target at most the mainnet limit. The generic formula accepts any encoder. The word-level result below instantiates the unsigned compact encoding. Dispatch to LWMA and chain validity remain outside both claims.

## Arithmetic argument

1. `scan_spec` maintains 144 times the quotient sum plus the remainder sum equal to the running target total. It separately relates the accumulator to the signed sum of clamped intervals. `average_eq` and `weight_eq` recover A and W. These algebraic identities apply even to prefixes.
2. `split_exact` distributes multiplication over the quotient and remainder before the final floor. `rescale_eq` shows the shortcut condition implies that the quotient product alone exceeds the limit. When it does not, the final comparison still caps the sum. `early` and `formula` compose the two branches with the encoder.
3. `time_width` bounds timestamp subtraction. The sum of indices 1 through 144 is 10,440. `prefix_bounds` bounds every prefix by ±3,758,400 seconds, every quotient sum and average by the limit, and every remainder sum by 20,592. The per-interval product has absolute value at most 360 × 144. The denominator is 144 × 145 × 60 / 2. All are inside signed 64-bit range. W is positive.
4. `widths` bounds the products used to recover the remainders by their minuends. It proves the two rescaling products and their final sum fit unsigned 256 bits and both scalar casts fit unsigned 32 bits. Only the mathematical specification multiplies A by W directly.

Run `src/test/test_btq --run_test=pow_lwma_tests` for the [reference comparison](../../src/test/pow_lwma_tests.cpp#L207-L365). Lean fixtures use the identity encoder, checking heights 143/144, steady 60-second spacing, flat and falling times, both clamp endpoints, remainder carry and both saturation paths.

## From signed samples to the encoded header

The signed 64-bit recurrence in `time_exact` bounds each subtraction, clamped product and accumulated sum. `target_word` uses 256-bit division, remainder reconstruction, products and addition. `computed_eq` connects these steps to the 32-bit output. `compact_fields` and `compact_rounding` apply to every unsigned value below 2²⁵⁶. For exponent e, the value recovered from the compact field is the input rounded down to a multiple of 256^max(e−3,0). The unsigned codec models [GetCompact](../../src/arith_uint256.cpp#L218-L238). It does not validate arbitrary incoming fields.

## Comparing 384 cases with compiled Core

The fixture calls `LwmaGetNextWorkRequired` on six parent heights with 64 deterministic histories per height. Heights 0, 1 and 143 exercise the early return. Heights 144, 145 and 177 exercise complete windows, including nonzero offsets. The generating targets are checked to round-trip through Core's compact format before the comparison. The observable is the actual compact result.

Run `python3 formal/compare.py Lwma` after building the test binary. See the [C++ cases](../compare/lwma.cpp), [Lean cases](../compare/Lwma.lean), and [recorded transcript digest](../checks/Lwma.json).

Build the standalone preprint with `tectonic formal/reports/BTQ-298-lwma.tex`. The proof links refer to the preceding checked revision.

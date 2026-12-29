// Build with Typst 0.13.1 and its bundled fonts.
#let ink = rgb("#122a3c")
#let accent = rgb("#006960")
#let subtle = rgb("#456072")
#let tint = rgb("#eef6f4")
#let hair = rgb("#b4c9cb")
#let base = "https://github.com/btq-ag/btq-core/blob/a7c4d8156be8b88d022d520a8fddad396bd5fb3a/"
#let proof = "https://github.com/btq-ag/btq-core/blob/3a25e9898cedf00946d0e46cf015bc2cd83cfa3f/"
#let src(path, body) = text(fill: accent, link(base + path, body))
#let artifact(path, body) = text(fill: accent, link(proof + path, body))
#let labeltext(body) = text(font: "DejaVu Sans Mono", size: 8pt, fill: accent, tracking: 0.2pt, body)
#let divider = line(length: 100%, stroke: 0.55pt + hair)
#let result(body) = block(fill: tint, inset: (x: 12pt, y: 9pt), width: 100%,
  stroke: (left: 2pt + accent), body)
#let title = [An exact bound for BTQ block weight]
#set document(title: "An exact bound for BTQ block weight", date: none)
#set page(paper: "a4", margin: (x: 23mm, top: 24mm, bottom: 23mm),
  header: [
    #labeltext[BTQ CORE   /   FORMAL VERIFICATION] #h(1fr) #labeltext[BTQ-301   /   PREPRINT]
    #v(4pt)#divider
  ],
  footer: [
    #divider
    #v(3pt)
    #text(size: 9pt, fill: subtle)[Block weight in Lean 4 #h(1fr) 24 December 2026 #h(1fr) #context counter(page).display("1 / 1", both: true)]
  ])
#set text(font: "Libertinus Serif", size: 12pt, fill: ink, lang: "en")
#set par(justify: true, leading: 0.65em, spacing: 1.00em)
#show raw: set text(font: "DejaVu Sans Mono", size: 0.82em, fill: accent)
#show link: set text(fill: accent)
#show heading.where(level: 1): set text(size: 17pt, fill: ink)
#show heading.where(level: 2): set text(size: 13pt, fill: accent)
#set heading(numbering: "1.1")
#set math.equation(numbering: "(1)")

#text(size: 28pt, weight: "bold", title)
#v(3pt)
#text(size: 14pt, fill: accent)[A Lean 4 proof of the two block size checks and their machine arithmetic]
#v(10pt)
#labeltext[IMPLEMENTATION  a7c4d8156b      PROOF  3a25e9898c      LEAN  4.19.0]

#heading(level: 2, numbering: none)[Abstract]
BTQ Core first limits the size of a block with its witness data removed. It later checks a weighted size that includes the witness. We prove that every size pair satisfying the second check also satisfies the first. We characterize the exact remaining witness capacity at every stripped size and show when the C++ integer operations preserve that characterization. The abstract proof applies to all ordered natural sizes. The machine proof covers unsigned widths of at least 32 bits for full encodings below $2^28$ bytes. The implication from budget compliance to passing both checks needs no separate upper bound. Four C++ serialization fixtures and two node tests connect the proof to the implementation. The proof starts from encoded lengths and covers the two size comparisons only.

= Question and specification
A block contains data that determines transaction effects and witness data that helps validate spends. Segregated Witness introduced separate base and total sizes in Bitcoin \[1\]. BTQ sets its own scale and limit \[2\]. A witness byte consumes one weight unit. A byte retained in the stripped encoding consumes sixteen.

Let $S$ be the byte length of the stripped block, $T$ that of the full block and $E = T - S$. We first assume $S ≤ T$. Both sizes include the header and the encoded transaction count. The two relevant C++ expressions \[3\] are
$ A(S) = 16 S, quad W(S,T) = 15 S + T, quad L = 8 thin 000 thin 000. $
The first check rejects when $A > L$. The second rejects when $W > L$. We study the size terms in isolation. An empty block, an excessive transaction count or an invalid witness commitment can independently cause rejection.

#result[
  *Main result.* For every ordered pair of sizes, the following three conditions are equivalent in exact arithmetic.
  #set math.equation(numbering: none)
  $ (A ≤ L and W ≤ L) quad <==> quad W ≤ L $
  $ <==> quad S ≤ 500 thin 000 and E ≤ L - 16 S. $
]
Equality passes. In particular a block with 499,999 stripped bytes has room for exactly 16 additional bytes. With 17 additional bytes the same block passes the early size check but fails the final weight check.

*Scope.* The implication has operational value. A node may reject an oversized stripped encoding before inspecting witness data without losing any size pair that the final weight rule would permit. The converse fails. A node that checks only stripped size cannot enforce the total budget.

#pagebreak()
= A proof over encoded lengths
== From transactions to a block
Let $H$ be the common length of the header and transaction count. For transaction $i$, take the stripped length $b_i$ as input. If the full encoding uses witness serialization, let $ell_(i j)$ include the encoded lengths and contents of input $j$’s witness stack. The marker and flag together cost two bytes \[4\]. Define
$ e_i = cases(0 & "without witness serialization", 2 + sum_j ell_(i j) & "with witness serialization".) $
The full length of the transaction is $b_i + e_i$. The block serializer processes the same transaction list in each mode. For every finite list the following identity holds.
$ T = H + sum_i (b_i + e_i) = underbrace(H + sum_i b_i, S) + sum_i e_i. $
*Proof.* The empty list contributes zero to both sums. Prepending one transaction adds $b_i + e_i$ on the left and $b_i$ and $e_i$ to the two sums on the right. Associativity and commutativity preserve equality. This is the induction in `serialization`. Nonnegative lengths give $S ≤ T$ and $E = sum_i e_i$. The choice of witness mode and the component lengths are supplied to this model.

== Equivalence and sharpness
*Theorem 1.* Assume $S ≤ T$. The final weight is exactly $16 S + E$. A passing final check implies $S ≤ 500 thin 000$ and $T ≤ L$. Both size checks pass if and only if the stated budget holds.

*Proof.* Substitute $T = S + E$ in (1). Since $E ≥ 0$, $A ≤ W$. Also $T ≤ W$ since $15 S ≥ 0$. Thus $W ≤ L$ implies both bounds. Subtract $16 S$ from the final inequality to obtain $E ≤ L - 16 S$. Conversely, $S ≤ 500 thin 000$ guarantees $16 S ≤ L$, so adding $16 S$ back recovers $W ≤ L$. This guard matters in Lean because subtraction of natural numbers stops at zero. Without it, zero extra bytes could satisfy the residual inequality even at an excessive stripped size. #h(1fr) $square$

#result[
  *Corollary.* At fixed $S ≤ 500 thin 000$ the largest full size in this arithmetic model is $T_"max" = L - 15 S$. At that size the weight equals $L$. Adding one additional witness byte yields $L + 1$.
]

The theorem `frontier` proves this for every stripped size in the interval. It makes no claim that a valid block exists for each pair. The companion result `marginal_cost` shows why one additional stripped byte raises weight by 16. It increases both $S$ and $T$ by one while the difference $E$ stays fixed.

== A counterexample to the converse
Take $S = 499 thin 999$ and $T = 500 thin 016$. The stripped term is $7 thin 999 thin 984$, below the limit. The extra bytes add 17 units, bringing the total to $8 thin 000 thin 001$. Removing just one witness byte leaves the first test unchanged and reverses the second decision. Section 4 realizes both sizes with actual C++ serializations.

#pagebreak()
= Refinement to machine integers
The C++ size counter returns `size_t`. Both products and the addition in the size expressions use unsigned arithmetic under the usual 32-bit and 64-bit data models. The final helper returns `int64_t`. The positive cap fits in all three types. To compare with the mathematical rule, the model must justify each intermediate result, including the conversion of the final unsigned word.

== Exactness of the operations
Let $U_n(x)$ denote conversion to an unsigned $n$-bit word. Addition and multiplication of words reduce modulo $2^n$. The model computes the following words using Lean’s `BitVec` operations \[5\].
$ A_n = U_n(S) dot U_n(16), quad W_n = U_n(S) dot U_n(15) + U_n(T). $
The model reads $A_n$ as unsigned and converts $W_n$ to a 64-bit word before reading it as signed. The comparison with $L$ takes place after these interpretations.

*Theorem 2.* If $n ≥ 32$ and $0 ≤ S ≤ T < 2^28$, the unsigned results in (4) equal the natural results in (1). The signed return equals $W$.

*Proof.* The operands are representable. The entire calculation satisfies
$ 0 ≤ 15 S ≤ 16 S ≤ 15 S + T ≤ 16 T < 2^32 ≤ 2^n. $
No product or sum reaches the modulus. Reducing each operand and intermediate result therefore leaves its value unchanged. Since $W < 2^32 < 2^63$, conversion to 64 bits preserves its value and its sign bit is zero. The theorem `exact_words` checks these steps with the definitions of unsigned and signed interpretation. #h(1fr) $square$

== Domain of the machine theorem
The bound $T < 2^28$ is sufficient for every pair in the range, including blocks that exceed the budget. It is a proof hypothesis, independent of any assumption that validation succeeds. The proof deliberately makes no claim about arbitrary out-of-range inputs to the machine expressions.

#result[
  *Theorem 3.* For $n ≥ 32$ every ordered pair satisfying the budget passes both modeled machine comparisons, with no additional size premise.
]

*Proof.* By Theorem 1, budget compliance implies $T ≤ 8 thin 000 thin 000$. This is strictly below $2^28$, so Theorem 2 applies. Lean checks the implication as `no_false_rejection`. The result `machine_iff` gives both directions in the bounded domain. Finally `block_iff` composes that result with the length identity (3) for any finite list of transactions. #h(1fr) $square$

== Reading the bound in the node
The machine theorem allows full sizes through 268,435,455 bytes. This range comes from the arithmetic proof. The protocol limit stays unchanged. It includes the #src("src/net.h#L69-L80")[9,000,000-byte message bound] and the #src("src/validation.cpp#L4713-L4716")[8,000,000-byte import bound] in the source revision. These examples give scale. The argument does not infer a universal precondition on all callers from either constant.

#pagebreak()
= Implementation evidence and limitations
The Boost case `block_weight_boundaries` builds four synthetic blocks with one input and one output \[6\]. Each has 145 fixed stripped bytes, including a five-byte length prefix for the output script. In rows three and four a 12- or 13-byte witness item adds four framing bytes. The test writes both streams, checks their lengths against `GetSerializeSize` and compares `GetBlockWeight` with Lean’s `fixtures`.

#figure(
  table(columns: (1fr, 1fr, 0.8fr, 1.2fr, 1.45fr), align: (right, right, right, right, center),
    inset: 5pt, stroke: (x: none, y: 0.45pt + hair), fill: (_, y) => if y == 0 { tint },
    table.header([*Stripped*], [*Full*], [*Extra*], [*Weight*], [*Size checks*]),
    [500,000], [500,000], [0], [8,000,000], [Both pass],
    [500,001], [500,001], [0], [8,000,016], [Both fail],
    [499,999], [500,015], [16], [8,000,000], [Both pass],
    [499,999], [500,016], [17], [8,000,001], [Final fails]),
  caption: [Measured sizes in bytes and weight in units. Outcomes describe the two predicates applied separately, independent of other block rules.])
#v(3pt)
*Results.* On Ubuntu 24.04 x86-64 with GCC 13.3, all four cases in the validation block suite passed. The node tests `feature_block.py` and `p2p_segwit.py` also passed \[7\]. They exercise rejection at 16 units over and one unit over, respectively, and acceptance at equality. The fixtures establish concrete correspondence. The universal result comes from the proof.

*Assurance.* Lean 4.19.0 checked twelve named theorems \[8\]. The audit replayed the safe, total declarations in a fresh kernel environment over `Std`. Their only axiom dependencies were propositional extensionality, quotient soundness and classical choice \[5\]. Replay uses the same kernel implementation. The trusted boundary includes Lean, the supplied lengths and the manual translation of the C++ expressions. No verified compiler or complete serializer proof is assumed. The result cannot establish full block validity.

*Reproduction.* Check out the proof revision \[8\], select the pinned toolchain and run `python3 formal/check.py`. The source comparison detects edits to reviewed expressions. It does not establish semantic equivalence. The accompanying verification report gives the node test commands and three negative controls.

#v(3pt)
#text(size: 13pt, weight: "bold", fill: accent)[References and reproducibility artifacts]
#v(2pt)
#block[
#set par(justify: false, leading: 0.49em, spacing: 0.45em)
#set text(size: 10.2pt)
\[1\] E. Lombrozo, J. Lau and P. Wuille (2015). #link("https://bips.dev/141/")[BIP 141, Segregated Witness]. \
\[2\] BTQ Core, revision a7c4d8156b. #src("doc/protocol/block-capacity.md")[Block capacity] and #src("src/consensus/consensus.h#L12-L25")[consensus constants]. \
\[3\] BTQ Core. #src("src/consensus/validation.h#L152-L155")[GetBlockWeight], #src("src/validation.cpp#L3712-L3718")[CheckBlock] and #src("src/validation.cpp#L3941-L3943")[ContextualCheckBlock]. \
\[4\] BTQ Core. #src("src/serialize.h#L1081-L1129")[Size counter], #src("src/primitives/block.h#L88-L91")[block layout] and #src("src/primitives/transaction.h#L256-L281")[transaction serialization]. \
\[5\] Lean Language Reference. #link("https://lean-lang.org/doc/reference/latest/Basic-Types/Bitvectors/")[Bitvectors] and #link("https://lean-lang.org/doc/reference/latest/Axioms/")[Axioms]. \
\[6\] BTQ Core. #artifact("src/test/validation_block_tests.cpp#L328-L361")[Block weight boundary test], revision 3a25e9898c. \
\[7\] BTQ Core. #src("test/functional/feature_block.py#L327-L349")[Block size functional test] and #src("test/functional/p2p_segwit.py#L915-L942")[witness size functional test]. \
\[8\] BTQ Core, revision 3a25e9898c. #artifact("formal/BTQ/Consensus/BlockWeight.lean")[Lean proofs] and #artifact("formal/Audit.lean")[kernel replay and axiom audit].
]

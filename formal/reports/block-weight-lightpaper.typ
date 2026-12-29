// Build with Typst 0.13.1 and its bundled fonts.
#let ink = rgb("#122a3c")
#let green = rgb("#006960")
#let warm = rgb("#a63e20")
#let slate = rgb("#425d71")
#let pale = rgb("#eaf4f1")
#let hair = rgb("#b4c9cb")
#let mono(body) = text(font: "DejaVu Sans Mono", size: 8.5pt, tracking: 0.15pt, fill: green, body)
#let rule = line(length: 100%, stroke: 0.55pt + hair)
#let squares(n, color) = grid(columns: 17, gutter: 2pt,
  ..range(n).map(i => rect(width: 11pt, height: 13pt, radius: 1pt,
    fill: if i == 16 { warm } else { color })))
#let smalltitle(body) = block(above: 19pt, below: 10pt, text(size: 17pt, weight: "bold", body))
#set document(title: "When one byte changes the answer", date: none)
#set page(paper: "a4", margin: (x: 22mm, top: 24mm, bottom: 22mm),
  header: [
    #mono[BTQ CORE   /   LIGHTPAPER] #h(1fr) #mono[BTQ-301   /   BLOCK WEIGHT]
    #v(4pt)#rule
  ],
  footer: [
    #rule
    #v(3pt)
    #text(size: 9.5pt, fill: slate)[24 December 2026 #h(1fr) #link("https://github.com/btq-ag/btq-core/blob/3a25e9898cedf00946d0e46cf015bc2cd83cfa3f/formal/BTQ/Consensus/BlockWeight.lean")[Read the proof] #h(10pt) / #h(10pt) #link("https://github.com/btq-ag/btq-core/blob/3a25e9898cedf00946d0e46cf015bc2cd83cfa3f/src/test/validation_block_tests.cpp#L328-L361")[See the test blocks]]
  ])
#set text(font: "Libertinus Serif", size: 13.6pt, fill: ink, lang: "en")
#set par(leading: 0.67em, spacing: 0.96em)
#show link: set text(fill: green)
#text(size: 29pt, weight: "bold")[When one byte changes the answer]
#v(2pt)
#text(size: 15pt, fill: green)[A BTQ block can pass the first size check and still be too heavy. Here’s how one extra byte makes the difference.]

#smalltitle[Two prices for space]
A block groups transactions together. BTQ software checks each block against a budget of *8,000,000 weight units*. The cost of a byte depends on what it contains.

#block(width: 100%, fill: pale, inset: 12pt)[
  #grid(columns: (1fr, 1.1fr), column-gutter: 17pt,
    [#text(size: 16pt, weight: "bold", fill: green)[16 units per byte] \
    The base data includes the header and records of which coins move where.],
    [#text(size: 16pt, weight: "bold", fill: green)[1 unit per byte] \
    Witness data includes signatures and the extra bytes used to package them.])
]

#smalltitle[Imagine a nearly full block]
Suppose the base data takes up *499,999 bytes*. At 16 units each, that uses 7,999,984 units. The block has exactly *16 units left*. Each square below represents one more unit of weight.

#block(width: 100%, inset: (y: 8pt))[
#grid(columns: (1fr, auto, 0.43fr), column-gutter: 10pt, row-gutter: 12pt, align: (left + horizon, left + horizon, right + horizon),
  [16 witness bytes], squares(16, green), text(fill: green, weight: "bold")[Fits],
  [17 witness bytes], squares(17, green), text(fill: warm, weight: "bold")[1 over])
]
Both versions have the same base data. The first check sees only that data, so both pass. The full check counts the witness too. It accepts exactly 8,000,000 units and rejects 8,000,001.

#smalltitle[What the proof tells us]
The first check can safely rule out blocks with *more than 500,000 base bytes*. At 500,000 bytes, the base data uses the entire budget. Adding witness data can only increase the weight. Blocks that pass the first check still need the second.

We used Lean, a program that checks mathematical reasoning, to verify this rule for every pair of sizes in the model. We also ran the BTQ software on examples at the limit and just above it. These checks cover the weight calculation. A block still has to pass other rules, including checks on signatures and spending.

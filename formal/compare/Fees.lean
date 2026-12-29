/- Distributed under the MIT software license, see the accompanying file COPYING. -/
import BTQ.Consensus.Fees

open BTQ.Fees

def main : IO Unit := do
  let values := [0, 1, 2, maximum / 2, maximum - 1, maximum, maximum + 1]
  for a in values do
    for b in values do
      for c in values do
        for d in [-1, 0, 1, maximum / 2, maximum] do
          let t : Tx := ⟨[a,b], [c,d]⟩
          let result := transactionWord t
          IO.println s!"BTQ_VECTOR Fees {a}/{b}/{c}/{d} {result.isSome.toNat} {result.getD (-1)}"

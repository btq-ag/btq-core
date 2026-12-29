/- Distributed under the MIT software license, see the accompanying file COPYING. -/
import BTQ.Consensus.Inputs

open BTQ.Inputs

def key (i : Nat) : Outpoint := ⟨1, BitVec.ofNat 32 i⟩

def main : IO Unit := do
  for mask in [:8] do
    for cb in [:4] do
      let v : View := fun p =>
        let k := p.index.toNat
        if mask.testBit k then some ⟨10 + k, cb.testBit k, false⟩ else none
      for spend in [10, 109, 110, 111, 200] do
        for a in [:3] do
          for b in [:3] do
            let update := consume spend v [key a, key b]
            let rem := fun k => (available (update.getD v) (key k)).toNat
            let id := s!"{mask}/{cb}/{spend}/{a}/{b}"
            IO.println s!"BTQ_VECTOR Inputs {id} {update.isSome.toNat} {rem 0} {rem 1} {rem 2}"

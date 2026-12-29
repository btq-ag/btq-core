/- Distributed under the MIT software license, see the accompanying file COPYING. -/
import BTQ.Consensus.SigOps

open BTQ.SigOps

def main : IO Unit := do
  for kind in [:3] do
    for n in [0, 1, 2, 3, 15, 16, 17, 4999, 5000, 5001, 9999, 10000, 10001] do
      for mode in [:3] do
        for wide in [:2] do
          let c : Counts := ⟨BitVec.ofNat 32 n, if kind = 1 then 2 else 0,
            [if kind = 2 && mode = 2 then 2 else 0], kind == 0⟩
          let v := (costWord (wide == 1) (mode != 0) c).toInt
          let ok := fun h => (wordCheck (cap 1 h) (wide == 1) (mode != 0) 0 [c]).toNat
          IO.println s!"BTQ_VECTOR SigOps {kind}/{n}/{mode}/{wide} {v} {ok 0} {ok 1}"

/- Distributed under the MIT software license, see the accompanying file COPYING. -/
import BTQ.Consensus.Witness

open BTQ.Witness

def main : IO Unit := do
  for depth in [:130] do
    for mode in [:4] do
      let n := 32 * depth + (if mode = 2 then 0 else if mode = 3 then 2 else 1)
      let c : Item := if n = 0 then [] else
        (if mode = 1 then 0xc0 else 0xc1) :: List.replicate (n-1) 0
      for tag in [:2] do
        let xs : Stack := [[0x51], c] ++ (if tag = 1 then [[0x50, 0]] else [])
        let ok := (commitment xs).isSome
        IO.println s!"BTQ_VECTOR Witness {depth}/{mode}/{tag} {n} {ok.toNat}"
  let small : List Stack := [[], [[0x51]], [[0x51], [0x50]]]
  for (w,i) in small.zipIdx do
    IO.println s!"BTQ_VECTOR Witness short{i} {(commitment w).isSome.toNat}"

/- Distributed under the MIT software license, see the accompanying file COPYING. -/
import BTQ.Consensus.BlockLayout

open BTQ.BlockLayout

def main : IO Unit := do
  let stacks : List (List Nat) :=
    [[], [0], [12], [13], [252], [253], [65535], [65536], [4628, 2596, 1]]
  for s in [0, 1, 252, 253, 65535, 65536, 499854, 499855, 499856] do
    for n in [1, 2, 252, 253] do
      for (w, k) in stacks.zipIdx do
        let inputs : List Input := List.replicate (n - 1) ⟨0, []⟩ ++ [⟨0, w⟩]
        let block : List Tx := [⟨inputs, [s]⟩]
        let a := bytes false block
        let b := bytes true block
        IO.println s!"BTQ_VECTOR BlockLayout {s}/{n}/{k} {a} {b} {BTQ.BlockWeight.signedWeight 64 a b}"

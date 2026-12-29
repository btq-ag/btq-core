/- Distributed under the MIT software license, see the accompanying file COPYING. -/
import BTQ.Consensus.Timestamps

open BTQ.Timestamps

def main : IO Unit := do
  for seed in [:64] do
    let mut xs : List Int := []
    for i in [:24] do
      let r := (seed * 1777 + i * 313 + i * i * seed) % 23
      let high := 4294967295
      let t := if seed = 0 then 0 else if seed = 1 then high else
        if seed = 2 then (if i % 2 = 1 then high else 0) else if seed % 2 = 1 then r else high - r
      xs := Int.ofNat t :: xs
      IO.println s!"BTQ_VECTOR Timestamps {seed}/{i} {t} {mtp xs}"

/- Distributed under the MIT software license, see the accompanying file COPYING. -/
import BTQ.Consensus.Lwma

open BTQ.Lwma

def main : IO Unit := do
  for h in [0, 1, 143, 144, 145, 177] do
    for s in [:64] do
      let mut t : Int := 1000000
      let mut start := t
      let mut xs : List Sample := []
      for i in [1:h+1] do
        let r := Int.ofNat ((i * 137 + s * 131 + i * s * 97) % 1101) - 550
        let step := [(-500 : Int), 0, 60, 361].getD (s % 8) r
        t := t + step
        let n := (i * 65537 + s * 76543) % 1000000 + 1
        let a := if s < 8 then limit else if s < 16 then n * 2^216 else n
        if i + 144 ≤ h then start := t else xs := ⟨t, a⟩ :: xs
      let out := if h < 144 then compact limit else (computed start xs.reverse).toNat
      IO.println s!"BTQ_VECTOR Lwma {h}/{s} {out}"

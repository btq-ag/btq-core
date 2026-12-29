/- Distributed under the MIT software license, see the accompanying file COPYING. -/
import BTQ.Consensus.SequenceLocks

open BTQ.SequenceLocks

def medianAt (h : Nat) : Nat := (h - min 5 (h / 2)) * 512

def main : IO Unit := do
  let seq := [0, 1, 2, 19, 20, 21, 65535, 0x400000, 0x400001, 0x40000e,
              0x40000f, 0x40ffff, 0x7fbf0002, 0x80000001, 0xffffffff]
  for v in [(-1 : Int), 0, 1, 2, 3] do
    for flag in [:2] do
      for h in [0, 1, 10, 19, 20] do
        for a in seq do
          for b in [0, 11, 0x40000a, 0xffffffff] do
            let ins := [Input.mk h (BitVec.ofNat 32 a), ⟨10, BitVec.ofNat 32 b⟩]
            let pair := machineCalculate v (flag == 1) medianAt ins
            let ok := evaluate 20 (medianAt 19) pair
            let id := s!"{v}/{flag}/{h}/{a}/{b}"
            IO.println s!"BTQ_VECTOR SequenceLocks {id} {pair.1} {pair.2} {ok.toNat}"

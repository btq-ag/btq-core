/- Distributed under the MIT software license, see the accompanying file COPYING. -/
import BTQ.Consensus.Subsidy

open BTQ.Subsidy

def main : IO Unit := do
  for i in [1, 1500, mainnet] do
    for k in [:71] do
      for d in [:3] do
        if k * i + d = 0 then continue
        let h := k * i + d - 1
        IO.println s!"BTQ_VECTOR Subsidy {i}/{k}/{d} {h} {(machine (h / i)).toInt}"
    IO.println s!"BTQ_VECTOR Subsidy {i}/max 2147483647 {subsidy i 2147483647}"

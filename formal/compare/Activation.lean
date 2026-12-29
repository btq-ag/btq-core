/- Distributed under the MIT software license, see the accompanying file COPYING. -/
import BTQ.Consensus.Activation

open BTQ.Activation

def main : IO Unit := do
  let ctx := [Context.legacy, .witnessV0, .tapscript, .p2mr]
  let ops := [Opcode.checkSig, .checkSigVerify, .checkMultiSig, .checkMultiSigVerify]
  for h in [:3] do
    for m in [:17] do
      let exc := if m = 0 then none else some (BitVec.ofNat 32 ((m - 1) * 2^21 + 1))
      let f := withLimits h 1 1 1 exc
      for (c,i) in ctx.zipIdx do
        for (op,j) in ops.zipIdx do
          let r := match enter op f c with
          | .badContext => 0
          | .disabled => 1
          | .stack => 2
          IO.println s!"BTQ_VECTOR Activation {h}/{m}/{i}/{j} {f.toNat / 2^21 % 16} {r}"

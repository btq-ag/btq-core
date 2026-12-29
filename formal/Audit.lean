import Lean.Elab.Command
import Lean.Replay
import Lean.Util.CollectAxioms
import BTQ

open Lean BTQ.BlockWeight

-- Pin the advertised statement independently of the project's constants.
example {n s t : Nat} (hn : 32 ≤ n) (hst : s ≤ t) (ht : t < 2^28) :
    ((BitVec.ofNat n s * BitVec.ofNat n 16).toNat ≤ 8_000_000 ∧
     ((BitVec.ofNat n s * BitVec.ofNat n 15 + BitVec.ofNat n t).setWidth 64).toInt
       ≤ 8_000_000) ↔
    (s ≤ 500_000 ∧ t - s ≤ 8_000_000 - 16 * s) :=
  machine_iff hn hst ht

-- Audit all safe, total declarations from the proof modules, including private helpers.
-- Replay the proof terms in a fresh kernel environment containing only Std.
run_cmd do
  let env ← getEnv
  let allowed := #[``propext, ``Quot.sound, ``Classical.choice]
  let mut decls : Std.HashMap Name ConstantInfo := {}
  for mod in env.header.moduleNames, data in env.header.moduleData do
    unless (`BTQ).isPrefixOf mod do continue
    for info in data.constants do
      let name := info.name
      -- Match Environment.replay. Compiler-only specializations can be
      -- unsafe. Their declarations cannot justify a safe theorem.
      if info.isUnsafe || info.isPartial then continue
      if let .axiomInfo _ := info then throwError "Local axiom {name}"
      let deps ← collectAxioms name
      let unexpected := deps.filter fun dep => !allowed.contains dep
      unless unexpected.isEmpty do
        throwError "{name} depends on unapproved axioms {unexpected}"
      if info.isTheorem && name.getPrefix.getPrefix == `BTQ then
        logInfo m!"{name} uses {deps}"
      decls := decls.insert name info
  for name in #[``decomposition, ``bounds, ``final_iff, ``both_iff, ``marginal_cost, ``frontier,
      ``serialization, ``exact_words, ``machine_iff, ``no_false_rejection, ``block_iff, ``fixtures
      -- additional theorems
    ] do
    unless (decls[name]?).any (·.isTheorem) do
      throwError "Missing theorem {name}"
  let base ← importModules #[{module := `Std}] {}
  let checked ← base.replay decls
  for (name, info) in decls do
    if info.isTheorem && !checked.contains name then
      throwError "Missing theorem after kernel replay: {name}"
  logInfo "BTQ axiom audit and kernel replay passed"

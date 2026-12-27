import Lean
/-! The projections of every structure of a module and of `Ui`, by which `translate` knows what fields are called: `lake env lean --run run/Names.lean Board`. After `all` those of everything in the libraries, for a log's spec. -/
open Lean

def main (args : List String) : IO Unit := do
  let (all, args) := match args with | "all" :: rest => (true, rest) | _ => (false, args)
  initSearchPath (← findSysroot)
  let env ← importModules (args.toArray.map fun a => { module := a.toName }) {}
  -- By these one writes a screen and proves something of it. No app is made of them
  let lib := fun (m : Name) => (`Ui).isPrefixOf m && ![`Ui.Jsx, `Ui.Tactic, `Ui.Attr].contains m
  let ours := fun (m : Name) => lib m || args.any (·.toName.isPrefixOf m)
  for (name, info) in env.constants.map₁.toList do
    if all then
      if let some i := env.getModuleIdxFor? name then
        if lib env.header.moduleNames[i.toNat]! && (`Ui).isPrefixOf name && !info.isUnsafe && !info.isPartial then IO.println s!"{name}"
    if let .inductInfo _ := info then
      if let some i := env.getModuleIdxFor? name then
        if ours env.header.moduleNames[i.toNat]! then
          if let some s := getStructureInfo? env name then
            for f in s.fieldNames do IO.println s!"{name ++ f}"

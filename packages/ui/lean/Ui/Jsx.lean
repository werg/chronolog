import Lean
import Ui.Core

/-!
# A screen as one writes it for React, with commands placed directly in the view

Local handlers (`onClick`, `onChange`, `onClose`, `onMove`) produce `E` and cannot send commands.
Sending places (`send`, `sendForm`, `sendSheet`, `sendChange`, `sendEnter`, `sendMove`, `sendPick`)
carry a command `C` directly in the view; the Guard checks `means` and the renderer fills the sending place.
-/

namespace Ui.Jsx
open Lean Elab Term Meta Parser

initialize table : Json ← IO.ofExcept (Json.parse (include_str "elements.json"))
initialize radixTable : Json ← IO.ofExcept (Json.parse (include_str "radix.json"))

declare_syntax_cat jsx
declare_syntax_cat jsxChild
declare_syntax_cat jsxAttr
declare_syntax_cat jsxValue
/-- What a program in JavaScript would write as `{ gap: 2, xs: 12 }` or `[1, 2]`, and any term. -/
declare_syntax_cat jsxData

syntax str : jsxValue
syntax "{" jsxData "}" : jsxValue
syntax jsxName := rawIdent (noWs "-" noWs rawIdent)?
syntax (priority := low) term : jsxData
syntax (priority := high) "{" sepBy(group(jsxName ":" jsxData), ",", ", ", allowTrailingSep) "}" : jsxData
syntax (priority := high) "[" jsxData,*,? "]" : jsxData
syntax jsxName ("=" jsxValue)? : jsxAttr

def jsxText : Parser := withAntiquot (mkAntiquot "jsxText" `Ui.Jsx.jsxText) {
  fn := fun c s =>
    let start := s.pos
    mkNodeToken `Ui.Jsx.jsxText start true c (takeWhile1Fn (fun ch => !"<>{}".contains ch) "a text" c s) }
@[combinator_formatter Ui.Jsx.jsxText] def jsxText.formatter : PrettyPrinter.Formatter := PrettyPrinter.Formatter.visitAtom ``jsxText
@[combinator_parenthesizer Ui.Jsx.jsxText] def jsxText.parenthesizer : PrettyPrinter.Parenthesizer := PrettyPrinter.Parenthesizer.visitToken

syntax "<" rawIdent jsxAttr* "/>" : jsx
syntax "<" rawIdent jsxAttr* ">" jsxChild* "</" rawIdent ">" : jsx
syntax jsxText : jsxChild
syntax "{" term "}" : jsxChild
syntax jsx : jsxChild
syntax:max (name := jsxTerm) jsx : term

private def names (j : Json) (at_ : String) : List String := match j.getObjVal? at_ with
  | .ok (.arr xs) => xs.toList.filterMap (·.getStr?.toOption)
  | .ok (.obj o) => o.toList.map (·.1)
  | _ => []
private def says? (j : Json) (at_ : String) : Option String := (j.getObjValAs? String at_).toOption
private def is (j : Json) (at_ : String) : Bool := (j.getObjValAs? Bool at_).toOption.getD false
private partial def among (shape : Json) : Option (List String) := match shape with
  | .str "text" => none
  | .str _ => some []
  | _ => match shape.getObjVal? "any" with
    | .ok (.arr xs) => xs.toList.foldl (fun all x => do pure ((← all) ++ (← among x))) (some [])
    | _ => some (names shape "one")

private def tidy (text : String) (after : Bool) : String :=
  let lines := text.splitOn "\n"
  let last := lines.length - 1
  let trimmed := lines.zipIdx.map fun (l, i) => (if i = 0 then l else l.trimAsciiStart.toString) |> fun l => if i = last then l else l.trimAsciiEnd.toString
  (if after then " " else "") ++ " ".intercalate (trimmed.zipIdx.filterMap fun (l, i) => if l.isEmpty && (i = 0 || i = last || true) then none else some l)

private def spaced (before : Syntax) : Bool := match before.getTrailing? with
  | some t => !t.toString.isEmpty && !t.toString.contains '\n'
  | none => false

private def isText (t : Term) : TermElabM Bool := do
  if t.raw.isStrLit?.isSome then return true
  if t.raw.isOfKind ``jsxTerm then return false
  let was ← saveState
  try return (← whnfR (← inferType (← withoutErrToSorry <| elabTerm t none))).isConstOf ``String
  catch _ => return false
  finally was.restore

private def named (n : Syntax) : String := (n.reprint.getD "").trimAscii.toString
private partial def data (d : Syntax) : TermElabM Term := do
  if d.getNumArgs = 1 then `(($(⟨d[0]⟩) : Ui.Val))
  else if d[0].isToken "[" then let xs ← d[1].getSepArgs.mapM data; `(Ui.Val.list [$xs,*])
  else
    let xs ← d[1].getSepArgs.mapM fun f => do `(($(quote (named f[0])), $(← data f[2])))
    `(Ui.Val.fields [$xs,*])

private def isModalTag (name : String) : Bool :=
  ["Dialog", "Drawer", "Menu", "Popover", "RxDialog"].contains name

private def build (tag : TSyntax `Lean.Parser.Term.rawIdent) (name : String) (attrs : Array (TSyntax `jsxAttr)) (children : Array (TSyntax `jsxChild)) : TermElabM Term := do
  let kind? := ((table.getObjVal? "elements").bind (·.getObjVal? name)).toOption
    <|> ((radixTable.getObjVal? "elements").bind (·.getObjVal? name)).toOption
  let some kind := kind? | do
    let allNames := names table "elements" ++ names radixTable "elements"
    let near := allNames.filter fun n => n.toLower.startsWith (name.toLower.take 3).toString
    throwErrorAt tag "The library has no `{name}`{if near.isEmpty then "" else s!". There is {", ".intercalate near}"}"
  let mut says : Array Term := #[]
  let mut looks : Array Term := #[]
  let mut on : Array Term := #[]
  let mut inside : Array Term := #[]
  let mut value : Term ← `(none)
  let mut place : Term ← `(none)
  let mut off : Term ← `(false)
  let mut shut : Term ← if is kind "closed" then `(true) else `(false)
  let modal : Term ← if is kind "modal" || isModalTag name then `(true) else `(false)
  let mut casRef : Term ← `(none)
  let mut linkRef : Term ← `(none)
  let mut key : Option Term := none
  let mut has : List String := []
  -- Pre-scan parsed attributes for `type="password"` (or non-literal `type` on typed inputs) and `after`
  let mut parsed : Array (Syntax × String × Term × Option String × Bool × Option (TSyntax `jsxValue)) := #[]
  let mut secret := false
  let mut afterHere : Option Term := none
  let mut afterFn : Option Term := none
  let mut afterMove : Option Term := none
  for a in attrs do
    let `(jsxAttr| $n:jsxName $[= $v?:jsxValue]?) := a | throwUnsupportedSyntax
    let prop := named n
    if has.contains prop then throwErrorAt n "`{prop}` is there twice"
    has := prop :: has
    let (v, literal, plain) : Term × Option String × Bool ← match v? with
      | none => pure (← `(true), none, true)
      | some v =>
        if v.raw.getNumArgs = 1 then pure (⟨v.raw[0]⟩, v.raw[0].isStrLit?, true)
        else let d := v.raw[1]; if d.getNumArgs = 1 then pure (⟨d[0]⟩, d[0].isStrLit?, true) else pure (← data d, none, false)
    if prop = "type" && (literal == some "password" || (is kind "typed" && literal.isNone)) then secret := true
    if prop = "after" then afterHere := some v
    else if prop = "afterChange" then afterFn := some v
    else if prop = "afterMove" then afterMove := some v
    else parsed := parsed.push (a, prop, v, literal, plain, v?)

  for (a, prop, v, literal, plain, v?) in parsed do
    let q := quote prop
    if prop = "key" then key := some v
    else if some prop = says? kind "known" then value ← `(some $v)
    else if some prop = says? kind "place" then place ← `(some $v)
    else if prop = "disabled" && is kind "off" then off := v
    else if some prop = says? kind "opens" then shut ← `(!$v)
    else if prop = "cas" && ((kind.getObjVal? "looks").bind (·.getObjVal? "cas")).isOk then
      casRef ← `(some $v)
      looks := looks.push (← `(($q, Ui.Val.text $v)))
    else if prop = "send" || prop = "sendForm" || prop = "sendSheet" then
      let pk ← match prop with
        | "sendForm" => `(Ui.PlaceKind.form)
        | "sendSheet" => `(Ui.PlaceKind.sheet)
        | _ => `(Ui.PlaceKind.action)
      let evName := if ((kind.getObjVal? "on").bind (·.getObjVal? "onClick")).isOk then "onClick"
        else if ((kind.getObjVal? "on").bind (·.getObjVal? "onClose")).isOk then "onClose"
        else "onClick"
      let aft ← match afterHere with | some e => `(some $e) | none => `(none)
      on := on.push (← `(Ui.On.sendHere $(quote evName) $pk $v $aft))
    else if prop = "sendEnter" then
      let aft ← match afterHere with | some e => `(some $e) | none => `(none)
      on := on.push (← `(Ui.On.sendHere "onEnter" Ui.PlaceKind.form $v $aft))
    else if prop = "sendChange" then
      let some how := (kind.getObjVal? "on").bind (·.getObjValAs? String "onChange") |>.toOption
        | throwErrorAt a "`{name}` has no `onChange` for `sendChange`"
      on := on.push (← match how with
        | "text" => match afterFn with
          | some af => `(Ui.On.sendText "onChange" Ui.PlaceKind.input $v (fun x => some ($af x)))
          | none => `(Ui.On.sendText "onChange" Ui.PlaceKind.input $v)
        | "flag" => match afterFn with
          | some af => `(Ui.On.sendFlag "onChange" Ui.PlaceKind.input $v (fun x => some ($af x)))
          | none => `(Ui.On.sendFlag "onChange" Ui.PlaceKind.input $v)
        | "num" => match afterFn with
          | some af => `(Ui.On.sendNum "onChange" Ui.PlaceKind.input $v (fun x => some ($af x)))
          | none => `(Ui.On.sendNum "onChange" Ui.PlaceKind.input $v)
        | "picks" => match afterFn with
          | some af => `(Ui.On.sendPicks "onChange" Ui.PlaceKind.input $v (fun x => some ($af x)))
          | none => `(Ui.On.sendPicks "onChange" Ui.PlaceKind.input $v)
        | _ => throwErrorAt a "`sendChange` is not supported on `{name}`")
    else if prop = "sendMove" then
      let some "moves" := (kind.getObjVal? "on").bind (·.getObjValAs? String "onMove") |>.toOption
        | throwErrorAt a "`{name}` has no `onMove` for `sendMove`"
      on := on.push (← match afterMove with
        | some af => `(Ui.On.sendMoves "onMove" Ui.PlaceKind.action $v (fun x y => some ($af x y)))
        | none => `(Ui.On.sendMoves "onMove" Ui.PlaceKind.action $v))
    else if (names kind "slots").contains prop then
      if literal.isSome then says := says.push (← `(($q, $v)))
      else if v.raw.isOfKind ``jsxTerm then inside := inside.push (← `(Ui.View.slot $q $v))
      else
        if ← isText v then says := says.push (← `(($q, $v))) else inside := inside.push (← `(Ui.View.slot $q $v))
    else if prop = "value" && is kind "typed" then
      if secret then looks := looks.push (← `(($q, Ui.Val.text $v))) else says := says.push (← `(($q, $v)))
    else if let .ok shape := (kind.getObjVal? "looks").bind (·.getObjVal? prop) then
      if prop = "href" then linkRef ← `(some $v)
      if let (some s, some all) := (literal, among shape) then
        unless all.contains s do throwErrorAt a "`{prop}` of `{name}` can't be \"{s}\"{if all.isEmpty then "" else s!". It can be {", ".intercalate all}"}"
      if let (.str "style", some v) := (shape, v?) then for f in v.raw[1][1].getSepArgs do
        unless (names table "styles").contains (named f[0]) do throwErrorAt f[0] "`sx` can't say `{named f[0]}`. It can say {", ".intercalate (names table "styles")}"
      looks := looks.push (← if !plain then `(($q, $v)) else match shape with
        | .str "flag" => `(($q, Ui.Val.flag $v))
        | .str "text" => `(($q, Ui.Val.text $v))
        | _ => if literal.isSome || (shape.getObjVal? "one").isOk then `(($q, Ui.Val.text $v)) else `(($q, ($v : Ui.Val))))
    else if let .ok how := (kind.getObjVal? "on").bind (·.getObjValAs? String prop) then
      on := on.push (← match how with
        | "here" => `(Ui.On.here $q $v)
        | "text" => `(Ui.On.text $q $v)
        | "flag" => `(Ui.On.flag $q $v)
        | "num" => `(Ui.On.num $q $v)
        | "picks" => `(Ui.On.picks $q fun k => some ($v k))
        | _ => `(Ui.On.moves $q fun a b => some ($v a b)))
    else
      let all := names kind "slots" ++ names kind "on" ++ ["send", "sendForm", "sendSheet", "sendChange", "sendEnter", "sendMove"] ++ (if is kind "off" then ["disabled"] else []) ++ (says? kind "opens").toList ++ (says? kind "known").toList ++ (says? kind "place").toList ++ (if is kind "typed" then ["value"] else []) ++ names kind "looks"
      throwErrorAt a "`{name}` can't be given `{prop}`. It has {", ".intercalate all}"
  if let some opens := says? kind "opens" then unless has.contains opens do throwErrorAt tag "Say of `{name}` whether it is `{opens}`"
  let mut before := false
  let mut line : Option Term := none
  for c in children do
    let part : Option Term ← if c.raw[0].isOfKind ``jsxText then
        let text := tidy c.raw[0][0].getAtomVal before
        if text.trimAscii.isEmpty then pure none else some <$> `($(quote text))
      else if c.raw.getNumArgs = 3 then
        let term : Term := ⟨c.raw[1]⟩
        if ← isText term then if before && line.isSome then some <$> `(" " ++ $term) else pure (some term)
        else
          if let some l := line then inside := inside.push (← `(Ui.View.text $l))
          line := none; inside := inside.push term; pure none
      else
        if let some l := line then inside := inside.push (← `(Ui.View.text $l))
        line := none; inside := inside.push ⟨mkNode ``jsxTerm #[c.raw[0]]⟩; pure none
    if let some p := part then line ← match line with | some l => some <$> `($l ++ $p) | none => pure (some p)
    before := spaced c
  if let some l := line then inside := inside.push (← `(Ui.View.text $l))
  let all : Term ← match inside.toList.reverse with
    | [] => `(Ui.View.nothing)
    | last :: rest => rest.foldlM (fun all x => `(Ui.View.both $x $all)) last
  let el ← `(Ui.View.el $(quote name) { says := [$says,*], looks := [$looks,*], value := $value, place := $place, off := $off, shut := $shut, modal := $modal, cas := $casRef, link := $linkRef } [$on,*] $all)
  match key with
  | some k => `(Ui.View.named $k $el)
  | none => pure el

@[term_elab jsxTerm] def elabJsx : TermElab := fun stx expected => do
  let e := stx[0]
  if e.getNumArgs = 8 then unless named e[1] = named e[6] do throwErrorAt e[6] "`{named e[1]}` ends as `{named e[6]}`"
  let made ← build ⟨e[1]⟩ (named e[1]) (e[2].getArgs.map (⟨·⟩)) (if e.getNumArgs = 8 then e[4].getArgs.map (⟨·⟩) else #[])
  withMacroExpansion stx made <| elabTerm made expected

end Ui.Jsx

/-
  The second evaluator of who is drawn, and of how likely a group can read (docs/PRIVATE_COMPUTE_PHASE2-4.md §6). It was written from that document and not from
  rust/private/draw, and is slow and plain on purpose: one person after the other into the first group with room, and binomials as exact numbers.

  `lean --run Draw.lean CASES` answers each line of a file anew and compares. A line is a word and whole numbers. Before a list stands how long it is.
  A person is four numbers: the two halves of their place, their name, their provider.

    hour n k many PEOPLE  GROUPS names-of-each  LEFT names       people come in any order
    seat k SITS GONE names PEOPLE  name                          0: nobody
    risk n k awake bad  chance                                   in parts of 2^95
    parts k replaced PEOPLE SITS  PARTS                      PEOPLE are who was there, and SITS a group of them. A part is two numbers: its people and its seats
    figure k bad PARTS  chance
-/

structure Person where
  place : Nat
  name : Nat
  provider : Nat

/-- "fewer than ⌊(k − 1)/2⌋ of their declared provider" are there already. -/
def fits (k : Nat) (group : List Person) (p : Person) : Bool :=
  (group.filter (·.provider == p.provider)).length < (k - 1) / 2

/-- "put one by one into the first group that has room". Who finds none stays out. -/
def sit (n k : Nat) (p : Person) : List (List Person) → List (List Person)
  | [] => []
  | g :: gs => if g.length < n && fits k g p then (g ++ [p]) :: gs else g :: sit n k p gs

def byPlace (people : List Person) : List Person := people.mergeSort (fun a b => a.place ≤ b.place)

/-- The names in each group of the hour, and of those who sit in none. "Groups that aren't full are dropped." -/
def hour (n k many : Nat) (people : List Person) : List (List Nat) × List Nat :=
  let inOrder := byPlace people
  let full := (inOrder.foldl (fun gs p => sit n k p gs) (List.replicate many [])).filter (·.length == n)
  let seated := full.map (·.map (·.name))
  (seated, (inOrder.map (·.name)).filter fun x => !seated.any (·.contains x))

/-- "the next of the draw": nobody who sits there or left. 0: there is none. -/
def nextSeat (k : Nat) (sits : List Person) (gone : List Nat) (people : List Person) : Nat :=
  match (byPlace people).find? (fun p => !gone.contains p.name && !sits.any (·.name == p.name) && fits k sits p) with
  | some p => p.name
  | none => 0

def choose (n k : Nat) : Nat := if k > n then 0 else (List.range k).foldl (fun w i => w * (n - i) / (i + 1)) 1

/-- How many groups of `n` among `awake` people have `k` or more of the `bad`. -/
def reading (n k awake bad : Nat) : Nat :=
  (List.range (n + 1)).foldl (fun sum i => if k ≤ i then sum + choose bad i * choose (awake - bad) (n - i) else sum) 0

def one : Nat := 2 ^ 95

/-- `said` is the chance for a group of `n`, not too small, and at most rounded up once for each person drawn. -/
def right (n k awake bad said : Nat) : Bool :=
  if n > awake || bad > awake then said == one else
  let all := choose awake n
  let least := reading n k awake bad * one
  said ≤ one && least ≤ said * all && said * all ≤ least + n * all

/-- "Each provider with more people there than it may have seats is a part of its own, and everybody else is one part." "Each part counts `replaced` seats more", and no
more than it has people. A part without seats says nothing, but everybody else is always named. -/
def partsOf (k replaced : Nat) (people sits : List Person) : List (Nat × Nat) :=
  let larger := (people.map (·.provider)).eraseDups.filter fun p => (k - 1) / 2 < (people.filter (·.provider == p)).length
  let part (is : Person → Bool) := ((people.filter is).length, min (people.filter is).length ((sits.filter is).length + replaced))
  (larger.map fun p => part (·.provider == p)).filter (·.2 != 0) ++ [part fun s => !larger.contains s.provider]

/-- One part more, in a table of how many ways there are at most to draw `need` bad ones with `b` of them about: `x` of those are in this part. -/
def oneMore (k bad : Nat) (before : Array (Array Nat)) (part : Nat × Nat) : Array (Array Nat) :=
  (Array.range (bad + 1)).map fun b => (Array.range (k + 1)).map fun need =>
    (List.range (min b part.1 + 1)).foldl (fun most x => max most ((List.range (part.2 + 1)).foldl
      (fun sum i => sum + choose x i * choose (part.1 - x) (part.2 - i) * before[b - x]![need - i]!) 0)) 0
def worst (k bad : Nat) (parts : List (Nat × Nat)) : Nat :=
  let start := (Array.range (bad + 1)).map fun _ => (Array.range (k + 1)).map fun need => if need == 0 then 1 else 0
  (parts.foldl (oneMore k bad) start)[bad]![k]!

/-- `said` isn't too small for the worst spread of the bad ones. From 64 on "they are reckoned with in heaps", and each part's heaps are rounded up. -/
def rightOf (k bad : Nat) (parts : List (Nat × Nat)) (said : Nat) : Bool :=
  if parts.any (fun p => p.1 < p.2) then said == one else
  let all := (parts.map fun p => choose p.1 p.2).foldl (· * ·) 1
  let heap := bad / 64 + 1
  let most := if heap == 1 then bad else bad + parts.length * heap
  let seats := (parts.map (·.2)).foldl (· + ·) 0
  said ≤ one && worst k bad parts * one ≤ said * all && said * all ≤ worst k most parts * one + seats * all

abbrev Read := StateT (List Nat) (Except String)
def number : Read Nat := do
  match ← get with
  | [] => throw "the line is too short"
  | x :: xs => set xs; pure x
def times {α : Type} (n : Nat) (read : Read α) : Read (List α) := (List.range n).mapM fun _ => read
def listed {α : Type} (read : Read α) : Read (List α) := do times (← number) read
def person : Read Person := do
  let high ← number
  let low ← number
  let name ← number
  let provider ← number
  pure ⟨high * 2 ^ 128 + low, name, provider⟩
def share : Read (Nat × Nat) := do
  let people ← number
  let seats ← number
  pure (people, seats)

/-- Whether the answer in a line is ours too. -/
def same (word : String) : Read Bool := do
  match word with
  | "hour" =>
    let n ← number
    let k ← number
    let many ← number
    let people ← listed person
    let groups ← listed (times n number)
    let left ← listed number
    pure (hour n k many people == (groups, left))
  | "seat" =>
    let k ← number
    let sits ← listed person
    let gone ← listed number
    let people ← listed person
    pure (nextSeat k sits gone people == (← number))
  | "risk" =>
    let n ← number
    let k ← number
    let awake ← number
    let bad ← number
    pure (right n k awake bad (← number))
  | "parts" =>
    let k ← number
    let replaced ← number
    let people ← listed person
    let sits ← listed person
    let parts ← listed share
    pure ((partsOf k replaced people sits).isPerm parts)
  | "figure" =>
    let k ← number
    let bad ← number
    let parts ← listed share
    pure (rightOf k bad parts (← number))
  | _ => throw "no such case"

def check (line : String) : Except String Bool := do
  match line.splitOn " " with
  | [] => throw "an empty line"
  | word :: rest =>
    let numbers ← rest.mapM fun (t : String) => match t.toNat? with
      | some n => Except.ok n
      | none => Except.error s!"not a number: {t}"
    let (answer, left) ← (same word).run numbers
    if left.isEmpty then pure answer else throw "the line is too long"

def main (args : List String) : IO UInt32 := do
  let [file] := args
    | IO.eprintln "Draw.lean CASES"
      return 1
  let lines := (← IO.FS.lines file).toList
  let mut seen : List String := []
  for line in lines do
    match check line with
    | .ok true => seen := (line.splitOn " ").headD "" :: seen
    | .ok false => IO.eprintln s!"another answer: {line}"; return 1
    | .error why => IO.eprintln s!"{why}: {line}"; return 1
  for word in ["hour", "seat", "risk", "parts", "figure"] do
    let n := (seen.filter (· == word)).length
    if n < 100 then
      IO.eprintln s!"only {n} cases of {word}"
      return 1
  IO.println s!"{lines.length} cases, all the same"
  return 0

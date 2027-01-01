/-
  Programs over hidden values (docs/SECRET_PROGRAMS.md §5): one interpreter over a kind of value (Lean 4, core only, zero `sorry`).

  `step` is the interpreter. It is the same for every kind of value, as `chronolog-wires` is: with `numbers` it runs a program, with `wires` it makes expressions of the hidden inputs.
  Shown here, for every program and every start:
  * `same`: if the run on wires ends, then for every secret the run on numbers ends too, goes the same way, uses the same memory, and has what the expressions give;
  * `nothing_shown`: so two secrets can't be told apart by where a program goes and which memory it uses. A program that branches on a secret has no run on wires: `step` is `none` there;
  * `folded`, `chosen`, `wires_read`: doing what is known at once keeps what `same` needs of the gates.

  What this file doesn't show, and what stands for it:
  * it is a model. The Rust has more instructions, each of them several gates (`word.rs`), bytes in memory, and calls. That it does what WebAssembly does is tested against wasmi;
  * that each of the Rust's simpler gates gives the same as the gate itself (`Reads.gate` for `Wires::gate`) is tried on every input of small random graphs (`tests/rules.rs`).
-/

namespace Chronolog.SecretPrograms

/-- Instructions over registers. `O` are the gates with two operands. -/
inductive Instr (O : Type) where
  | num (d n : Nat)
  | bin (o : O) (d a b : Nat)
  | pick (d c a b : Nat)
  | load (d a : Nat)
  | store (a v : Nat)
  | jump (t : Nat)
  | branch (c t : Nat)

/-- A kind of value: the trait `Values`. -/
structure Values (O V : Type) where
  number : Nat → V
  known : V → Option Nat
  gate : O → V → V → V
  pick : V → V → V → V

structure State (V : Type) where
  pc : Nat
  reg : Nat → V
  mem : Nat → V

def set {V : Type} (g : Nat → V) (i : Nat) (v : V) : Nat → V := fun j => if j = i then v else g j

/-- One instruction: the next state, and which memory was used. `none`: something that isn't known would steer it. -/
def step {O V : Type} (x : Values O V) (i : Instr O) (s : State V) : Option (State V × Option Nat) :=
  match i with
  | .num d n => some (⟨s.pc + 1, set s.reg d (x.number n), s.mem⟩, none)
  | .bin o d a b => some (⟨s.pc + 1, set s.reg d (x.gate o (s.reg a) (s.reg b)), s.mem⟩, none)
  | .pick d c a b => some (⟨s.pc + 1, set s.reg d (x.pick (s.reg c) (s.reg a) (s.reg b)), s.mem⟩, none)
  | .load d a =>
    match x.known (s.reg a) with
    | none => none
    | some k => some (⟨s.pc + 1, set s.reg d (s.mem k), s.mem⟩, some k)
  | .store a v =>
    match x.known (s.reg a) with
    | none => none
    | some k => some (⟨s.pc + 1, s.reg, set s.mem k (s.reg v)⟩, some k)
  | .jump t => some (⟨t, s.reg, s.mem⟩, none)
  | .branch c t =>
    match x.known (s.reg c) with
    | none => none
    | some k => some (⟨if k = 0 then s.pc + 1 else t, s.reg, s.mem⟩, none)

/-- Runs until there is no instruction, for at most so many steps. What is seen of a run: each place it was at, and the memory used there. -/
def run {O V : Type} (x : Values O V) (p : Nat → Option (Instr O)) : Nat → State V → Option (List (Nat × Option Nat) × State V)
  | 0, _ => none
  | n + 1, s =>
    match p s.pc with
    | none => some ([], s)
    | some i =>
      match step x i s with
      | none => none
      | some (s', seen) =>
        match run x p n s' with
        | none => none
        | some (l, e) => some ((s.pc, seen) :: l, e)

/-- Plain numbers, in which everything is known. `f` says what the gates give. -/
def numbers {O : Type} (f : O → Nat → Nat → Nat) : Values O Nat where
  number n := n
  known n := some n
  gate := f
  pick c a b := if c = 0 then b else a

/-- `h` reads values as numbers, and the gates are what they should be under it. -/
structure Reads {O V : Type} (x : Values O V) (f : O → Nat → Nat → Nat) (h : V → Nat) : Prop where
  number : ∀ n, h (x.number n) = n
  known : ∀ v n, x.known v = some n → h v = n
  gate : ∀ o a b, h (x.gate o a b) = f o (h a) (h b)
  pick : ∀ c a b, h (x.pick c a b) = if h c = 0 then h b else h a

def State.read {V : Type} (h : V → Nat) (s : State V) : State Nat := ⟨s.pc, fun j => h (s.reg j), fun j => h (s.mem j)⟩

theorem set_read {V : Type} (h : V → Nat) (g : Nat → V) (i : Nat) (v : V) :
    (fun j => h (set g i v j)) = set (fun j => h (g j)) i (h v) := by
  funext j
  by_cases e : j = i <;> simp [set, e]

theorem same_step {O V : Type} {x : Values O V} {f : O → Nat → Nat → Nat} {h : V → Nat} (r : Reads x f h)
    (i : Instr O) (s s' : State V) (seen : Option Nat) (e : step x i s = some (s', seen)) :
    step (numbers f) i (s.read h) = some (s'.read h, seen) := by
  cases i with
  | num d n =>
    simp only [step] at e
    cases e
    have m := set_read h s.reg d (x.number n)
    rw [r.number] at m
    exact congrArg (fun q => some ((⟨s.pc + 1, q, fun j => h (s.mem j)⟩ : State Nat), (none : Option Nat))) m.symm
  | bin o d a b =>
    simp only [step] at e
    cases e
    have m := set_read h s.reg d (x.gate o (s.reg a) (s.reg b))
    rw [r.gate] at m
    exact congrArg (fun q => some ((⟨s.pc + 1, q, fun j => h (s.mem j)⟩ : State Nat), (none : Option Nat))) m.symm
  | pick d c a b =>
    simp only [step] at e
    cases e
    have m := set_read h s.reg d (x.pick (s.reg c) (s.reg a) (s.reg b))
    rw [r.pick] at m
    exact congrArg (fun q => some ((⟨s.pc + 1, q, fun j => h (s.mem j)⟩ : State Nat), (none : Option Nat))) m.symm
  | load d a =>
    simp only [step] at e
    split at e
    · cases e
    · rename_i k hk
      cases e
      have hk := r.known _ _ hk
      subst hk
      exact congrArg (fun q => some ((⟨s.pc + 1, q, fun j => h (s.mem j)⟩ : State Nat), some (h (s.reg a)))) (set_read h s.reg d (s.mem (h (s.reg a)))).symm
  | store a v =>
    simp only [step] at e
    split at e
    · cases e
    · rename_i k hk
      cases e
      have hk := r.known _ _ hk
      subst hk
      exact congrArg (fun q => some ((⟨s.pc + 1, fun j => h (s.reg j), q⟩ : State Nat), some (h (s.reg a)))) (set_read h s.mem (h (s.reg a)) (s.reg v)).symm
  | jump t =>
    simp only [step] at e
    cases e
    rfl
  | branch c t =>
    simp only [step] at e
    split at e
    · cases e
    · rename_i k hk
      cases e
      have hk := r.known _ _ hk
      subst hk
      rfl

/-- The circuit gives what the program gives, and the program goes the same way whatever is hidden. -/
theorem same {O V : Type} {x : Values O V} {f : O → Nat → Nat → Nat} {h : V → Nat} (r : Reads x f h) (p : Nat → Option (Instr O)) :
    ∀ (n : Nat) (s : State V) (l : List (Nat × Option Nat)) (e : State V),
      run x p n s = some (l, e) → run (numbers f) p n (s.read h) = some (l, e.read h) := by
  intro n
  induction n with
  | zero =>
    intro s l e k
    exact absurd k (by simp [run])
  | succ n ih =>
    intro s l e k
    have at_same : (s.read h).pc = s.pc := rfl
    simp only [run] at k
    split at k
    · rename_i hi
      cases k
      simp only [run, at_same, hi]
    · rename_i i hi
      split at k
      · cases k
      · rename_i s' seen hs
        split at k
        · cases k
        · rename_i l' e' hr
          cases k
          have a := same_step r i s s' seen hs
          have b := ih s' l' e hr
          simp only [run, at_same, hi, a, b]

/-- What a circuit is made of. -/
inductive Wire (O : Type) where
  | num (n : Nat)
  | hidden (i : Nat)
  | gate (o : O) (a b : Wire O)
  | pick (c a b : Wire O)

/-- What it gives for the secrets `σ`. -/
def Wire.eval {O : Type} (f : O → Nat → Nat → Nat) (σ : Nat → Nat) : Wire O → Nat
  | .num n => n
  | .hidden i => σ i
  | .gate o a b => f o (Wire.eval f σ a) (Wire.eval f σ b)
  | .pick c a b => if Wire.eval f σ c = 0 then Wire.eval f σ b else Wire.eval f σ a

/-- What is known is done at once. -/
def fold {O : Type} (f : O → Nat → Nat → Nat) (o : O) (a b : Wire O) : Wire O :=
  match a, b with
  | .num m, .num n => .num (f o m n)
  | a, b => .gate o a b

def choose {O : Type} (c a b : Wire O) : Wire O :=
  match c with
  | .num n => if n = 0 then b else a
  | c => .pick c a b

theorem folded {O : Type} (f : O → Nat → Nat → Nat) (σ : Nat → Nat) (o : O) (a b : Wire O) :
    Wire.eval f σ (fold f o a b) = f o (Wire.eval f σ a) (Wire.eval f σ b) := by
  cases a <;> cases b <;> rfl

theorem chosen {O : Type} (f : O → Nat → Nat → Nat) (σ : Nat → Nat) (c a b : Wire O) :
    Wire.eval f σ (choose c a b) = if Wire.eval f σ c = 0 then Wire.eval f σ b else Wire.eval f σ a := by
  cases c with
  | num n => by_cases e : n = 0 <;> simp [choose, Wire.eval, e]
  | hidden i => rfl
  | gate o x y => rfl
  | pick x y z => rfl

def Wire.known {O : Type} : Wire O → Option Nat
  | .num n => some n
  | _ => none

def wires {O : Type} (f : O → Nat → Nat → Nat) : Values O (Wire O) where
  number := .num
  known := Wire.known
  gate := fold f
  pick := choose

theorem wires_read {O : Type} (f : O → Nat → Nat → Nat) (σ : Nat → Nat) : Reads (wires f) f (Wire.eval f σ) where
  number _ := rfl
  known v n e := by
    cases v with
    | num m =>
      have e' : some m = some n := e
      cases e'
      rfl
    | hidden i =>
      have e' : (none : Option Nat) = some n := e
      cases e'
    | gate o a b =>
      have e' : (none : Option Nat) = some n := e
      cases e'
    | pick c a b =>
      have e' : (none : Option Nat) = some n := e
      cases e'
  gate o a b := folded f σ o a b
  pick c a b := chosen f σ c a b

/-- For any two secrets a program that has a circuit goes the same way and uses the same memory. -/
theorem nothing_shown {O : Type} (f : O → Nat → Nat → Nat) (p : Nat → Option (Instr O)) (n : Nat) (s e : State (Wire O))
    (l : List (Nat × Option Nat)) (made : run (wires f) p n s = some (l, e)) (σ τ : Nat → Nat) :
    (run (numbers f) p n (s.read (Wire.eval f σ))).map Prod.fst = (run (numbers f) p n (s.read (Wire.eval f τ))).map Prod.fst := by
  rw [same (wires_read f σ) p n s l e made, same (wires_read f τ) p n s l e made] <;> rfl

/-- A control: a program that branches on a secret has no circuit. -/
theorem refused (f : Unit → Nat → Nat → Nat) (n : Nat) :
    run (wires f) (fun pc => if pc = 0 then some (.branch 0 7) else none) n ⟨0, fun i => .hidden i, fun _ => .num 0⟩ = none := by
  cases n <;> rfl

end Chronolog.SecretPrograms

#print axioms Chronolog.SecretPrograms.same
#print axioms Chronolog.SecretPrograms.nothing_shown
#print axioms Chronolog.SecretPrograms.refused

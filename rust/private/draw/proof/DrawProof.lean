import Draw
/-! Who is drawn, proved about the Rust itself: `Draw` is made from `src/lib.rs`. -/
open Aeneas Aeneas.Std Result
namespace DrawProof

theorem told {α : Type} {x : Result α} {a : α} {p : α → Prop} (e : x = ok a) (s : WP.spec x p) : p a := by
  rw [e] at s; simpa using s
theorem deref_val {α : Type} (v : alloc.vec.Vec α) : (alloc.vec.Vec.deref v).val = v.val := by
  first | rfl | simp [alloc.vec.Vec.deref] | (simp [alloc.vec.Vec.deref, Slice.val, alloc.vec.Vec.val])
theorem at_eq {α : Type} {l : List α} {i j : Nat} (hi : i < l.length) (hj : j < l.length) (e : i = j) : l[i] = l[j] := by subst e; rfl

/-! ## Names and places -/
theorem key_eq {a b : draw.Key} (h : a.high.val = b.high.val) (l : a.low.val = b.low.val) : a = b := by
  obtain ⟨ah, al⟩ := a
  obtain ⟨bh, bl⟩ := b
  have h1 : ah = bh := UScalar.eq_of_val_eq h
  have l1 : al = bl := UScalar.eq_of_val_eq l
  rw [h1, l1]
theorem alike_says (a b : draw.Key) : draw.alike a b ⦃ r => r = true ↔ a = b ⦄ := by
  unfold draw.alike
  split
  · rename_i h
    simp only [WP.spec_ok, decide_eq_true_eq]
    exact ⟨fun l => key_eq (by rw [h]) (by rw [l]), fun e => by rw [e]⟩
  · rename_i h
    simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
    exact fun e => h (by rw [e])

/-- As numbers of 256 bits, `a` is less than `b`. -/
def under (a b : draw.Key) : Prop := a.high.val < b.high.val ∨ a.high.val = b.high.val ∧ a.low.val < b.low.val
theorem under_self (a) : ¬ under a a := by unfold under; omega
theorem under_not {a b} (h : under a b) : ¬ under b a := by unfold under at *; omega
theorem under_trans {a b c} (h : under a b) (k : under b c) : under a c := by unfold under at *; omega
theorem below_says (a b : draw.Key) : draw.below a b ⦃ r => r = true ↔ under a b ⦄ := by
  unfold draw.below
  split
  · rename_i h
    have h : a.high.val < b.high.val := by scalar_tac
    simp only [WP.spec_ok, true_iff]; exact Or.inl h
  · rename_i h
    have h : ¬ a.high.val < b.high.val := by scalar_tac
    split
    · rename_i e
      have e : a.high.val = b.high.val := by rw [e]
      simp only [WP.spec_ok, decide_eq_true_eq]
      constructor
      · intro l; exact Or.inr ⟨e, by scalar_tac⟩
      · rintro (l | ⟨_, l⟩)
        · exact absurd l h
        · scalar_tac
    · rename_i e
      have e : a.high.val ≠ b.high.val := fun x => e (UScalar.eq_of_val_eq x)
      simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
      rintro (l | ⟨l, _⟩)
      · exact h l
      · exact e l

/-- Each place is above all before it. -/
def Asc (l : List draw.Stand) : Prop := l.Pairwise fun a b => under a.place b.place
theorem ordered_says (pool : Slice draw.Stand) : draw.ordered pool ⦃ r => r = true ↔ Asc pool.val ⦄ := by
  unfold draw.ordered draw.ordered_loop
  have room := pool.property
  apply loop.spec_decr_nat (measure := fun (i : Usize) => pool.val.length - i.val)
    (inv := fun (i : Usize) => 1 ≤ i.val ∧ ∀ (a b : Nat) (ha : a < pool.val.length) (hb : b < pool.val.length), a < b → b < i.val →
      under pool.val[a].place pool.val[b].place)
  · rintro i ⟨h1, h⟩
    simp only [draw.ordered_loop.body]
    split
    · rename_i g
      have g : i.val < pool.val.length := by scalar_tac
      step as ⟨j, hj⟩
      have ej : j.val = i.val - 1 := by scalar_tac
      step as ⟨x, hx⟩
      step as ⟨y, hy⟩
      step with below_says as ⟨c, hc⟩
      have g1 : i.val - 1 < pool.val.length := by omega
      have ex : x = pool.val[i.val - 1] := hx.trans (at_eq _ _ ej)
      split
      · rename_i t
        have last : under pool.val[i.val - 1].place pool.val[i.val].place := by
          have t := hc.1 t
          rw [ex, hy] at t; exact t
        step as ⟨n, hn⟩
        refine ⟨by omega, fun a b ha hb ab bn => ?_, by omega⟩
        rcases Nat.lt_or_ge b i.val with c1 | c1
        · exact h a b ha hb ab c1
        · have eb : b = i.val := by omega
          subst eb
          rcases Nat.lt_or_ge a (i.val - 1) with c2 | c2
          · exact under_trans (h a (i.val - 1) ha g1 c2 (by omega)) last
          · have ea : a = i.val - 1 := by omega
            subst ea; exact last
      · rename_i t
        simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
        intro asc
        have u := (List.pairwise_iff_getElem.1 asc) (i.val - 1) i.val g1 g (by omega)
        exact t (hc.2 (by rw [ex, hy]; exact u))
    · rename_i g
      have g : pool.val.length ≤ i.val := by scalar_tac
      simp only [WP.spec_ok, true_iff]
      exact List.pairwise_iff_getElem.2 fun a b ha hb ab => h a b ha hb ab (by omega)
  · have e : (1#usize : Usize).val = 1 := by simp
    exact ⟨by omega, fun a b _ _ _ _ => by omega⟩

/-- Of the same people there is one order. -/
theorem one_order {a b : List draw.Stand} (p : a.Perm b) (ha : Asc a) (hb : Asc b) : a = b :=
  List.Perm.eq_of_pairwise (le := fun x y : draw.Stand => under x.place y.place) (fun _ _ _ _ h k => absurd k (under_not h)) ha hb p

/-! ## Who may sit -/
noncomputable instance : DecidableEq draw.Key := Classical.decEq _
/-- So many seats the provider `p` has. -/
noncomputable def seats (l : List draw.Stand) (p : draw.Key) : Nat := l.countP fun o => decide (o.provider = p)
theorem seats_none (p) : seats [] p = 0 := by simp [seats]
theorem seats_push (l : List draw.Stand) (o : draw.Stand) (p) : seats (l ++ [o]) p = seats l p + if o.provider = p then 1 else 0 := by
  unfold seats; rw [List.countP_append, List.countP_singleton]; simp
theorem seats_few (l : List draw.Stand) (p) : seats l p ≤ l.length := List.countP_le_length

/-- They don't sit there yet, and their provider has fewer than `m` seats. -/
def Room (sits : List draw.Stand) (s : draw.Stand) (m : Nat) : Prop := (∀ o ∈ sits, o.name ≠ s.name) ∧ seats sits s.provider < m
theorem room_says (sits : Slice draw.Stand) (s : draw.Stand) (most : Usize) : draw.room sits s most ⦃ r => r = true ↔ Room sits.val s most.val ⦄ := by
  unfold draw.room draw.room_loop
  have len := sits.property
  apply loop.spec_decr_nat (measure := fun (p : Usize × Usize) => sits.val.length - p.2.val)
    (inv := fun (p : Usize × Usize) => p.2.val ≤ sits.val.length ∧ (∀ o ∈ sits.val.take p.2.val, o.name ≠ s.name) ∧
      p.1.val = seats (sits.val.take p.2.val) s.provider)
  · rintro ⟨same, i⟩ ⟨hi, hn, hs⟩
    simp only at hi hn hs
    simp only [draw.room_loop.body]
    have few : same.val ≤ i.val := by
      rw [hs]; refine Nat.le_trans (seats_few _ _) ?_; rw [List.length_take]; omega
    split
    · rename_i g
      have g : i.val < sits.val.length := by scalar_tac
      step as ⟨o, ho⟩
      step with alike_says as ⟨b, hb⟩
      split
      · rename_i t
        simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
        rintro ⟨all, _⟩
        exact all o (by rw [ho]; exact List.getElem_mem g) (hb.1 t)
      · rename_i t
        have names : ∀ x ∈ sits.val.take (i.val + 1), x.name ≠ s.name := by
          intro x hx
          rw [List.take_succ_eq_append_getElem g, List.mem_append, List.mem_singleton] at hx
          rcases hx with hx | hx
          · exact hn x hx
          · rw [hx, ← ho]; exact fun e => t (hb.2 e)
        have count : seats (sits.val.take (i.val + 1)) s.provider = same.val + if o.provider = s.provider then 1 else 0 := by
          rw [List.take_succ_eq_append_getElem g, seats_push, ← ho, hs]
        step with alike_says as ⟨c, hc⟩
        split
        · rename_i y
          rw [if_pos (hc.1 y)] at count
          step as ⟨m, hm⟩
          step as ⟨j, hj⟩
          refine ⟨by omega, ?_, ?_, by omega⟩
          · rw [hj]; exact names
          · rw [hj, count]; omega
        · rename_i y
          rw [if_neg (fun e => y (hc.2 e))] at count
          step as ⟨j, hj⟩
          refine ⟨by omega, ?_, ?_, by omega⟩
          · rw [hj]; exact names
          · rw [hj, count]; omega
    · rename_i g
      have g : i.val = sits.val.length := by scalar_tac
      rw [g, List.take_length] at hn hs
      simp only [WP.spec_ok, decide_eq_true_eq]
      constructor
      · intro l; exact ⟨hn, by rw [← hs]; scalar_tac⟩
      · rintro ⟨_, l⟩; rw [← hs] at l; scalar_tac
  · simp [seats_none]

theorem takes_says (sits : Slice draw.Stand) (n : Usize) (s : draw.Stand) (most : Usize) :
    draw.takes sits n s most ⦃ r => r = true ↔ sits.val.length < n.val ∧ Room sits.val s most.val ⦄ := by
  simp only [draw.takes]
  split
  · rename_i g
    have g : n.val ≤ sits.val.length := by scalar_tac
    simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
    rintro ⟨l, _⟩; omega
  · rename_i g
    have g : sits.val.length < n.val := by scalar_tac
    exact WP.spec_mono (room_says sits s most) fun r h => h.trans ⟨fun x => ⟨g, x⟩, fun x => x.2⟩

theorem gone_says (gone : Slice draw.Key) (who : draw.Key) : draw.is_gone gone who ⦃ r => r = true ↔ who ∈ gone.val ⦄ := by
  unfold draw.is_gone draw.is_gone_loop
  have len := gone.property
  apply loop.spec_decr_nat (measure := fun (i : Usize) => gone.val.length - i.val)
    (inv := fun (i : Usize) => i.val ≤ gone.val.length ∧ who ∉ gone.val.take i.val)
  · rintro i ⟨hi, hn⟩
    simp only [draw.is_gone_loop.body]
    split
    · rename_i g
      have g : i.val < gone.val.length := by scalar_tac
      step as ⟨o, ho⟩
      step with alike_says as ⟨b, hb⟩
      split
      · rename_i t
        simp only [WP.spec_ok, true_iff]
        rw [← hb.1 t, ho]; exact List.getElem_mem g
      · rename_i t
        step as ⟨j, hj⟩
        refine ⟨by omega, ?_, by omega⟩
        rw [hj, List.take_succ_eq_append_getElem g, List.mem_append, List.mem_singleton]
        rintro (h | h)
        · exact hn h
        · exact t (hb.2 (ho.trans h.symm))
    · rename_i g
      have g : i.val = gone.val.length := by scalar_tac
      rw [g, List.take_length] at hn
      simp only [WP.spec_ok, Bool.false_eq_true, false_iff]; exact hn
  · simp

/-- They may have a seat beside `sits` that others, `gone`, can't have again. -/
def May (sits : List draw.Stand) (gone : List draw.Key) (s : draw.Stand) (m : Nat) : Prop := s.name ∉ gone ∧ Room sits s m
theorem may_says (sits : Slice draw.Stand) (gone : Slice draw.Key) (s : draw.Stand) (most : Usize) :
    draw.may_sit sits gone s most ⦃ r => r = true ↔ May sits.val gone.val s most.val ⦄ := by
  unfold draw.may_sit
  step with gone_says as ⟨b, hb⟩
  split
  · rename_i t
    simp only [WP.spec_ok, Bool.false_eq_true, false_iff]
    exact fun h => h.1 (hb.1 t)
  · rename_i t
    exact WP.spec_mono (room_says sits s most) fun r h => h.trans ⟨fun x => ⟨fun c => t (hb.2 c), x⟩, fun x => x.2⟩

/-- So many seats a provider may have at most, where `k` can read. -/
def cap (k : Nat) : Nat := (k - 1) / 2
theorem one_provider_says (k : Usize) : draw.of_one_provider k ⦃ m => m.val = cap k.val ⦄ := by
  unfold draw.of_one_provider
  split
  · rename_i h
    have h : k.val = 0 := by scalar_tac
    simp [cap, h]
  · rename_i h
    have h : k.val ≠ 0 := by scalar_tac
    step as ⟨a, ha⟩
    have ea : a.val = k.val - 1 := by scalar_tac
    step as ⟨m, hm⟩
    rw [hm, ea]; simp [cap]
/-- That is fewer than half of what it takes to read. So two providers together can't either. -/
theorem two_cannot_read {k : Nat} (h : 0 < k) : 2 * cap k < k := by unfold cap; omega

/-! ## One group -/

/-- One person more: they sit if there is room, and else they are left. -/
noncomputable def sit (n m : Nat) (now : List draw.Stand × List draw.Stand) (s : draw.Stand) : List draw.Stand × List draw.Stand :=
  open Classical in if now.1.length < n ∧ Room now.1 s m then (now.1 ++ [s], now.2) else (now.1, now.2 ++ [s])
theorem sit_yes {n m : Nat} {a b : List draw.Stand} {s : draw.Stand} (h : a.length < n ∧ Room a s m) : sit n m (a, b) s = (a ++ [s], b) := if_pos h
theorem sit_no {n m : Nat} {a b : List draw.Stand} {s : draw.Stand} (h : ¬ (a.length < n ∧ Room a s m)) : sit n m (a, b) s = (a, b ++ [s]) := if_neg h
/-- Who sits and who is left, after all of them. -/
noncomputable def filled (n m : Nat) (pool : List draw.Stand) : List draw.Stand × List draw.Stand := pool.foldl (sit n m) ([], [])
theorem filled_next (n m : Nat) (l : List draw.Stand) (s : draw.Stand) : filled n m (l ++ [s]) = sit n m (filled n m l) s := by
  unfold filled; rw [List.foldl_append, List.foldl_cons, List.foldl_nil]

/-- What holds of a group and of who is left, at each step: `whole` is who was looked at. -/
structure Sits (whole : List draw.Stand) (n m : Nat) (sits rest : List draw.Stand) : Prop where
  is : filled n m whole = (sits, rest)
  all : (sits ++ rest).Perm whole
  order : sits.Sublist whole
  orderLeft : rest.Sublist whole
  size : sits.length ≤ n
  names : sits.Pairwise fun a b => a.name ≠ b.name
  few : ∀ p, seats sits p ≤ m
theorem Sits.none (n m) : Sits [] n m [] [] :=
  ⟨rfl, List.Perm.refl _, List.Sublist.refl _, List.Sublist.refl _, Nat.zero_le _, List.Pairwise.nil, fun p => by rw [seats_none]; exact Nat.zero_le _⟩
theorem Sits.left {w n m s r} (h : Sits w n m s r) {o : draw.Stand} (no : ¬ (s.length < n ∧ Room s o m)) : Sits (w ++ [o]) n m s (r ++ [o]) where
  is := by rw [filled_next, h.is]; exact sit_no no
  all := by rw [← List.append_assoc]; exact List.Perm.append_right [o] h.all
  order := h.order.trans (List.sublist_append_left _ _)
  orderLeft := h.orderLeft.append_right [o]
  size := h.size
  names := h.names
  few := h.few
theorem Sits.add {w n m s r} (h : Sits w n m s r) {o : draw.Stand} (l : s.length < n) (y : Room s o m) : Sits (w ++ [o]) n m (s ++ [o]) r where
  is := by rw [filled_next, h.is]; exact sit_yes ⟨l, y⟩
  all := by
    have a : (s ++ [o] ++ r).Perm (s ++ (r ++ [o])) := by rw [List.append_assoc]; exact List.Perm.append_left s List.perm_append_comm
    refine a.trans ?_
    rw [← List.append_assoc]; exact List.Perm.append_right [o] h.all
  order := h.order.append_right [o]
  orderLeft := h.orderLeft.trans (List.sublist_append_left _ _)
  size := by rw [List.length_append, List.length_singleton]; omega
  names := List.pairwise_append.2 ⟨h.names, List.pairwise_singleton _ _, fun x hx z hz => by rw [List.mem_singleton.1 hz]; exact y.1 x hx⟩
  few := fun p => by
    rw [seats_push]
    split
    · rename_i e; have := y.2; rw [e] at this; omega
    · exact h.few p

/-- A group of `n` from those who were there, in their order, where `k` can read. Whoever isn't in it is left. -/
structure Group (pool : List draw.Stand) (n k : Nat) (sits rest : List draw.Stand) : Prop where
  ordered : Asc pool
  made : Sits pool n (cap k) sits rest
  full : sits.length = n

theorem drawn_all_says (pool : Slice draw.Stand) (n k : Usize) :
    draw.drawn pool n k ⦃ r => (∀ d, r = some d → Group pool.val n.val k.val d.sits.val d.rest.val) ∧
      (r = none → ¬ Asc pool.val ∨ (filled n.val (cap k.val) pool.val).1.length ≠ n.val) ⦄ := by
  unfold draw.drawn
  have room := pool.property
  step with ordered_says as ⟨o, ho⟩
  split
  · rename_i y
    have asc := ho.1 y
    step with one_provider_says as ⟨m, hm⟩
    unfold draw.drawn_loop
    apply WP.spec_bind (Pₘ := fun (r : alloc.vec.Vec draw.Stand × alloc.vec.Vec draw.Stand) => Sits pool.val n.val m.val r.1.val r.2.val)
    · apply loop.spec_decr_nat (measure := fun (p : alloc.vec.Vec draw.Stand × alloc.vec.Vec draw.Stand × Usize) => pool.val.length - p.2.2.val)
        (inv := fun (p : alloc.vec.Vec draw.Stand × alloc.vec.Vec draw.Stand × Usize) => p.2.2.val ≤ pool.val.length ∧
          Sits (pool.val.take p.2.2.val) n.val m.val p.1.val p.2.1.val)
      · rintro ⟨s, r, i⟩ ⟨hi, h⟩
        simp only at hi h
        simp only [draw.drawn_loop.body]
        have both : s.val.length + r.val.length = i.val := by
          have := h.all.length_eq
          rw [List.length_append, List.length_take] at this; omega
        split
        · rename_i g
          have g : i.val < pool.val.length := by scalar_tac
          step as ⟨x, hx⟩
          step with takes_says as ⟨b, hb⟩
          try rw [deref_val] at hb
          have next : pool.val.take (i.val + 1) = pool.val.take i.val ++ [x] := by rw [List.take_succ_eq_append_getElem g, ← hx]
          split
          · rename_i t
            have t := hb.1 t
            step as ⟨v, hv⟩
            step as ⟨j, hj⟩
            refine ⟨by omega, ?_, by omega⟩
            rw [hj, next, hv]; exact h.add t.1 t.2
          · rename_i t
            step as ⟨v, hv⟩
            step as ⟨j, hj⟩
            refine ⟨by omega, ?_, by omega⟩
            rw [hj, next, hv]; exact h.left fun c => t (hb.2 c)
        · rename_i g
          have g : i.val = pool.val.length := by scalar_tac
          rw [g, List.take_length] at h
          simp only [WP.spec_ok]; exact h
      · refine ⟨by simp, ?_⟩
        simpa using Sits.none n.val m.val
    · rintro ⟨s, r⟩ h
      simp only at h
      show WP.spec (if alloc.vec.Vec.len s = n then (ok (some { sits := s, rest := r }) : Result (Option draw.Drawn)) else ok none) _
      split
      · rename_i e
        have e : s.val.length = n.val := by scalar_tac
        simp only [WP.spec_ok]
        refine ⟨fun d hd => ?_, fun c => by cases c⟩
        cases hd
        exact ⟨asc, by rw [← hm]; exact h, e⟩
      · rename_i e
        have e : ¬ s.val.length = n.val := by scalar_tac
        simp only [WP.spec_ok]
        refine ⟨fun d hd => (by cases hd), fun _ => Or.inr ?_⟩
        rw [← hm, h.is]; exact e
  · rename_i y
    simp only [WP.spec_ok]
    exact ⟨fun d hd => (by cases hd), fun _ => Or.inl fun a => y (ho.2 a)⟩
theorem drawn_says (pool : Slice draw.Stand) (n k : Usize) :
    draw.drawn pool n k ⦃ r => ∀ d, r = some d → Group pool.val n.val k.val d.sits.val d.rest.val ⦄ :=
  WP.spec_mono (drawn_all_says pool n k) fun _ h => h.1

/-! ## The laws of a group -/

/-- **Everybody draws the same group:** from the same people, in order, whatever order they came in. -/
theorem same_for_all {a b : Slice draw.Stand} (p : a.val.Perm b.val) (ha : Asc a.val) (hb : Asc b.val) (n k : Usize) : draw.drawn a n k = draw.drawn b n k := by
  rw [(Slice.eq_iff a b).2 (one_order p ha hb)]
/-- **The cap holds** for whatever provider, as declared. -/
theorem cap_holds {pool : Slice draw.Stand} {n k : Usize} {d} (e : draw.drawn pool n k = ok (some d)) (p : draw.Key) : seats d.sits.val p ≤ cap k.val :=
  (told e (drawn_says pool n k) d rfl).made.few p
/-- **Nobody sits twice** in a group, even if a pool has somebody twice. -/
theorem one_seat {pool : Slice draw.Stand} {n k : Usize} {d} (e : draw.drawn pool n k = ok (some d)) : (d.sits.val.map (·.name)).Nodup := by
  have h := (told e (drawn_says pool n k) d rfl).made.names
  unfold List.Nodup; rw [List.pairwise_map]; exact h
theorem all_seats {pool : Slice draw.Stand} {n k : Usize} {d} (e : draw.drawn pool n k = ok (some d)) :
    d.sits.val.length = n.val ∧ ∀ s ∈ d.sits.val, s ∈ pool.val := by
  have h := told e (drawn_says pool n k) d rfl
  exact ⟨h.full, fun s hs => h.made.order.subset hs⟩

/-! ## People whom the draw can't tell apart -/

/-- Two people at the same place. If either is at a provider that counts as large, both are at the same one. -/
def Same (large : draw.Key → Prop) (x y : draw.Stand) : Prop := x.place = y.place ∧ (large x.provider ∨ large y.provider → x.provider = y.provider)

theorem seats_first (o : draw.Stand) (l : List draw.Stand) (p) : seats (o :: l) p = seats l p + if o.provider = p then 1 else 0 := by
  unfold seats; rw [List.countP_cons]; simp
theorem both_next {R : draw.Stand → draw.Stand → Prop} {a b : List draw.Stand} {x y : draw.Stand} (h : List.Forall₂ R a b) (r : R x y) :
    List.Forall₂ R (a ++ [x]) (b ++ [y]) := by
  induction h with
  | nil => exact List.Forall₂.cons r List.Forall₂.nil
  | cons r1 _ ih => exact List.Forall₂.cons r1 ih
theorem both_long {R : draw.Stand → draw.Stand → Prop} {a b : List draw.Stand} (h : List.Forall₂ R a b) : a.length = b.length := by
  induction h with
  | nil => rfl
  | cons _ _ ih => rw [List.length_cons, List.length_cons, ih]
theorem same_seats_of {large : draw.Key → Prop} {a b : List draw.Stand} (h : List.Forall₂ (Same large) a b) {p : draw.Key} (l : large p) : seats a p = seats b p := by
  induction h with
  | nil => rfl
  | @cons x y a b r _ ih =>
    rw [seats_first, seats_first, ih]
    by_cases e : x.provider = p
    · have f : y.provider = p := (r.2 (Or.inl (by rw [e]; exact l))).symm.trans e
      rw [if_pos e, if_pos f]
    · have f : ¬ y.provider = p := fun f => e ((r.2 (Or.inr (by rw [f]; exact l))).trans f)
      rw [if_neg e, if_neg f]
theorem same_order {large : draw.Key → Prop} {a b : List draw.Stand} (h : List.Forall₂ (Same large) a b) : a.map (·.place) = b.map (·.place) := by
  induction h with
  | nil => rfl
  | cons r _ ih => rw [List.map_cons, List.map_cons, r.1, ih]

theorem same_filled {large : draw.Key → Prop} {n m : Nat} {a b : List draw.Stand} (h : List.Forall₂ (Same large) a b) : ∀ (s r s' r' : List draw.Stand),
    List.Forall₂ (Same large) s s' → List.Forall₂ (Same large) r r' → (s ++ a).Pairwise (fun x y => x.name ≠ y.name) → (s' ++ b).Pairwise (fun x y => x.name ≠ y.name) →
    (∀ p, ¬ large p → seats s p + seats a p ≤ m) → (∀ p, ¬ large p → seats s' p + seats b p ≤ m) →
    List.Forall₂ (Same large) (a.foldl (sit n m) (s, r)).1 (b.foldl (sit n m) (s', r')).1 ∧ List.Forall₂ (Same large) (a.foldl (sit n m) (s, r)).2 (b.foldl (sit n m) (s', r')).2 := by
  induction h with
  | nil => exact fun _ _ _ _ hs hr _ _ _ _ => ⟨hs, hr⟩
  | @cons x y a b xy _ ih =>
    intro s r s' r' hs hr na nb fa fb
    have n1 : ∀ o ∈ s, o.name ≠ x.name := fun o ho => (List.pairwise_append.1 na).2.2 o ho x List.mem_cons_self
    have n2 : ∀ o ∈ s', o.name ≠ y.name := fun o ho => (List.pairwise_append.1 nb).2.2 o ho y List.mem_cons_self
    have room : seats s x.provider < m ↔ seats s' y.provider < m := by
      by_cases g : large x.provider ∨ large y.provider
      · have e := xy.2 g
        have l : large y.provider := by
          rcases g with g | g
          · rw [← e]; exact g
          · exact g
        rw [e, same_seats_of hs l]
      · have h1 := fa x.provider fun l => g (Or.inl l)
        have h2 := fb y.provider fun l => g (Or.inr l)
        rw [seats_first, if_pos rfl] at h1 h2
        constructor <;> intro _ <;> omega
    have long := both_long hs
    have both : (s.length < n ∧ Room s x m) ↔ (s'.length < n ∧ Room s' y m) :=
      ⟨fun c => ⟨by omega, n2, room.1 c.2.2⟩, fun c => ⟨by omega, n1, room.2 c.2.2⟩⟩
    rw [List.foldl_cons, List.foldl_cons]
    by_cases c : s.length < n ∧ Room s x m
    · rw [sit_yes c, sit_yes (both.1 c)]
      refine ih _ _ _ _ (both_next hs xy) hr (by rw [List.append_assoc]; exact na) (by rw [List.append_assoc]; exact nb) (fun p l => ?_) (fun p l => ?_)
      · have f := fa p l
        rw [seats_first] at f
        rw [seats_push]; omega
      · have f := fb p l
        rw [seats_first] at f
        rw [seats_push]; omega
    · rw [sit_no c, sit_no fun d => c (both.2 d)]
      refine ih _ _ _ _ hs (both_next hr xy) (na.sublist ((List.sublist_cons_self x a).append_left s)) (nb.sublist ((List.sublist_cons_self y b).append_left s'))
        (fun p l => ?_) (fun p l => ?_)
      · have f := fa p l
        rw [seats_first] at f; omega
      · have f := fb p l
        rw [seats_first] at f; omega

/-- **The draw tells people apart by nothing but large providers.** `a` and `b` are two ways to put people on the same places. Where either has somebody of a large provider
the other has somebody of it too, and every other provider has no more people than it may have seats. Then the same places sit, and the same places are left, so it is so
for the next group of the hour too. So among all the orders that look alike in that way, each set of a part's people is as likely as any other to have its seats, and
that is what `risk_of` counts. -/
theorem same_seats {a b : Slice draw.Stand} {n k : Usize} {da} (e : draw.drawn a n k = ok (some da)) {large : draw.Key → Prop}
    (h : List.Forall₂ (Same large) a.val b.val) (na : a.val.Pairwise fun x y => x.name ≠ y.name) (nb : b.val.Pairwise fun x y => x.name ≠ y.name)
    (fa : ∀ p, ¬ large p → seats a.val p ≤ cap k.val) (fb : ∀ p, ¬ large p → seats b.val p ≤ cap k.val) :
    draw.drawn b n k ⦃ r => ∃ db, r = some db ∧ List.Forall₂ (Same large) da.sits.val db.sits.val ∧ List.Forall₂ (Same large) da.rest.val db.rest.val ⦄ := by
  have ga := told e (drawn_says a n k) da rfl
  have f := same_filled (n := n.val) (m := cap k.val) h [] [] [] [] List.Forall₂.nil List.Forall₂.nil na nb
    (fun p l => by rw [seats_none, Nat.zero_add]; exact fa p l) (fun p l => by rw [seats_none, Nat.zero_add]; exact fb p l)
  have f : List.Forall₂ (Same large) (filled n.val (cap k.val) a.val).1 (filled n.val (cap k.val) b.val).1 ∧
    List.Forall₂ (Same large) (filled n.val (cap k.val) a.val).2 (filled n.val (cap k.val) b.val).2 := f
  rw [ga.made.is] at f
  have asc : Asc b.val := by
    have p : (a.val.map (·.place)).Pairwise under := List.pairwise_map.2 ga.ordered
    rw [same_order h] at p
    exact List.pairwise_map.1 p
  refine WP.spec_mono (drawn_all_says b n k) fun r hr => ?_
  cases r with
  | none =>
    rcases hr.2 rfl with c | c
    · exact absurd asc c
    · exact absurd ((both_long f.1).symm.trans ga.full) c
  | some db =>
    have gb := hr.1 db rfl
    rw [gb.made.is] at f
    exact ⟨db, rfl, f.1, f.2⟩

/-! ## The groups of an hour -/

/-- One group after the other, each from those whom the ones before left. -/
inductive Hours (pool : List draw.Stand) (n k : Nat) : List (List draw.Stand) → List draw.Stand → Prop where
  | none : Hours pool n k [] pool
  | more {gs rest sits rest'} (h : Hours pool n k gs rest) (g : Group rest n k sits rest') : Hours pool n k (gs ++ [sits]) rest'

theorem groups_says (pool : alloc.vec.Vec draw.Stand) (n k many : Usize) : draw.groups pool n k many ⦃ r =>
    Hours pool.val n.val k.val (r.groups.val.map (·.val)) r.rest.val ∧ r.groups.val.length ≤ many.val ⦄ := by
  unfold draw.groups draw.groups_loop
  apply WP.spec_bind (Pₘ := fun (p : alloc.vec.Vec (alloc.vec.Vec draw.Stand) × alloc.vec.Vec draw.Stand) =>
    Hours pool.val n.val k.val (p.1.val.map (·.val)) p.2.val ∧ p.1.val.length ≤ many.val)
  rotate_left
  · rintro ⟨gs, rest⟩ h
    show WP.spec (ok ({ groups := gs, rest := rest } : draw.Hour)) _
    rw [WP.spec_ok]; exact h
  apply loop.spec_decr_nat (measure := fun (p : alloc.vec.Vec (alloc.vec.Vec draw.Stand) × alloc.vec.Vec draw.Stand) => many.val - p.1.val.length)
    (inv := fun (p : alloc.vec.Vec (alloc.vec.Vec draw.Stand) × alloc.vec.Vec draw.Stand) =>
      Hours pool.val n.val k.val (p.1.val.map (·.val)) p.2.val ∧ p.1.val.length ≤ many.val)
  · rintro ⟨gs, rest⟩ ⟨h, l⟩
    simp only at h l
    simp only [draw.groups_loop.body]
    split
    · rename_i g
      have g : gs.val.length < many.val := by scalar_tac
      have top : gs.val.length < Usize.max := by scalar_tac
      step with drawn_says as ⟨o, ho⟩
      rcases o with _ | d
      · simp only [WP.spec_ok]; exact ⟨h, l⟩
      · have hd := ho d rfl
        try rw [deref_val] at hd
        try simp only
        step as ⟨v, hv⟩
        have lv : v.val.length = gs.val.length + 1 := by rw [hv, List.length_append, List.length_singleton]
        refine ⟨?_, by omega, by omega⟩
        rw [hv, List.map_append, List.map_cons, List.map_nil]; exact .more h hd
    · simp only [WP.spec_ok]; exact ⟨h, l⟩
  · exact ⟨by simpa using (Hours.none : Hours pool.val n.val k.val [] pool.val), by simp⟩

theorem hours_all {pool n k gs rest} (h : Hours pool n k gs rest) : (gs.flatten ++ rest).Perm pool := by
  induction h with
  | none => simp
  | more _ g ih =>
    simp only [List.flatten_append, List.flatten_cons, List.flatten_nil, List.append_nil, List.append_assoc]
    exact (List.Perm.append_left _ g.made.all).trans ih
theorem hours_each {pool n k gs rest} (h : Hours pool n k gs rest) : ∀ g ∈ gs, g.length = n ∧ ∀ p, seats g p ≤ cap k := by
  induction h with
  | none => simp
  | more _ g ih =>
    intro x hx
    rcases List.mem_append.1 hx with hx | hx
    · exact ih x hx
    · rw [List.mem_singleton.1 hx]; exact ⟨g.full, g.made.few⟩

/-- Where a place follows from the name, as `place` makes it, nobody is in order twice. -/
theorem one_name {l : List draw.Stand} (a : Asc l) (same : ∀ x ∈ l, ∀ y ∈ l, x.name = y.name → x.place = y.place) : (l.map (·.name)).Nodup := by
  unfold List.Nodup; rw [List.pairwise_map]
  refine List.Pairwise.imp_of_mem ?_ a
  intro x y hx hy u e
  rw [same x hx y hy e] at u
  exact under_self _ u
/-- **One seat for a name** in all groups of an hour, and whoever has one isn't among those left, from whom the empty seats are filled. -/
theorem one_seat_an_hour {pool : alloc.vec.Vec draw.Stand} {n k many : Usize} {r} (e : draw.groups pool n k many = ok r) (a : Asc pool.val)
    (same : ∀ x ∈ pool.val, ∀ y ∈ pool.val, x.name = y.name → x.place = y.place) :
    (((r.groups.val.map (·.val)).flatten ++ r.rest.val).map (·.name)).Nodup := by
  have h := hours_all (told e (groups_says pool n k many)).1
  exact ((h.map _).nodup_iff).2 (one_name a same)
/-- Every group of an hour is full and keeps the cap. -/
theorem each_group {pool : alloc.vec.Vec draw.Stand} {n k many : Usize} {r} (e : draw.groups pool n k many = ok r) :
    r.groups.val.length ≤ many.val ∧ ∀ g ∈ r.groups.val, g.val.length = n.val ∧ ∀ p, seats g.val p ≤ cap k.val := by
  have h := told e (groups_says pool n k many)
  exact ⟨h.2, fun g hg => hours_each h.1 g.val (List.mem_map_of_mem hg)⟩
theorem same_hour {a b : alloc.vec.Vec draw.Stand} (p : a.val.Perm b.val) (ha : Asc a.val) (hb : Asc b.val) (n k many : Usize) :
    draw.groups a n k many = draw.groups b n k many := by
  rw [(alloc.vec.Vec.eq_iff a b).2 (one_order p ha hb)]

/-! ## An empty seat -/
theorem next_says (pool sits : Slice draw.Stand) (gone : Slice draw.Key) (k : Usize) : draw.next_seat pool sits gone k ⦃ r =>
    (∀ i, r = some i → Asc pool.val ∧ ∃ h : i.val < pool.val.length, May sits.val gone.val pool.val[i.val] (cap k.val) ∧
      ∀ (j : Nat) (l : j < i.val), ¬ May sits.val gone.val (pool.val[j]'(Nat.lt_trans l h)) (cap k.val)) ∧
    (r = none → Asc pool.val → ∀ s ∈ pool.val, ¬ May sits.val gone.val s (cap k.val)) ⦄ := by
  unfold draw.next_seat
  have room := pool.property
  step with ordered_says as ⟨o, ho⟩
  split
  · rename_i y
    have asc := ho.1 y
    step with one_provider_says as ⟨m, hm⟩
    unfold draw.next_seat_loop
    apply loop.spec_decr_nat (measure := fun (i : Usize) => pool.val.length - i.val)
      (inv := fun (i : Usize) => i.val ≤ pool.val.length ∧ ∀ (j : Nat) (h : j < pool.val.length), j < i.val → ¬ May sits.val gone.val pool.val[j] m.val)
    · rintro i ⟨hi, h⟩
      simp only [draw.next_seat_loop.body]
      split
      · rename_i g
        have g : i.val < pool.val.length := by scalar_tac
        step as ⟨x, hx⟩
        step with may_says as ⟨b, hb⟩
        split
        · rename_i t
          have t := hb.1 t
          rw [hx, hm] at t
          simp only [WP.spec_ok]
          refine ⟨fun z hz => ?_, fun c => by cases c⟩
          cases hz
          exact ⟨asc, g, t, fun j l => by rw [← hm]; exact h j _ l⟩
        · rename_i t
          step as ⟨n, hn⟩
          refine ⟨by omega, fun j hj l => ?_, by omega⟩
          rcases Nat.lt_or_ge j i.val with c | c
          · exact h j hj c
          · have ej : j = i.val := by omega
            subst ej
            rw [← hx]; exact fun z => t (hb.2 z)
      · rename_i g
        have g : i.val = pool.val.length := by scalar_tac
        simp only [WP.spec_ok]
        refine ⟨fun z hz => (by cases hz), fun _ _ s hs => ?_⟩
        obtain ⟨j, hj, rfl⟩ := List.getElem_of_mem hs
        rw [← hm]; exact h j hj (by omega)
    · exact ⟨Nat.zero_le _, fun j _ l => by simp at l⟩
  · rename_i y
    simp only [WP.spec_ok]
    exact ⟨fun z hz => (by cases hz), fun _ a => absurd (ho.2 a) y⟩

/-- **A group stays one when a seat passes on:** whoever takes it sat there never before, and the cap holds still. `sits` is who stayed. -/
theorem seat_keeps_the_laws {pool sits : Slice draw.Stand} {gone : Slice draw.Key} {k i : Usize} (e : draw.next_seat pool sits gone k = ok (some i))
    (names : (sits.val.map (·.name)).Nodup) (few : ∀ p, seats sits.val p ≤ cap k.val) :
    ∃ h : i.val < pool.val.length, pool.val[i.val].name ∉ gone.val ∧ ((sits.val ++ [pool.val[i.val]]).map (·.name)).Nodup ∧
      ∀ p, seats (sits.val ++ [pool.val[i.val]]) p ≤ cap k.val := by
  obtain ⟨_, h, ⟨new, other, l⟩, _⟩ := (told e (next_says pool sits gone k)).1 i rfl
  refine ⟨h, new, ?_, fun p => ?_⟩
  · unfold List.Nodup at names ⊢
    rw [List.pairwise_map] at names ⊢
    exact List.pairwise_append.2 ⟨names, List.pairwise_singleton _ _, fun x hx z hz => by rw [List.mem_singleton.1 hz]; exact other x hx⟩
  · rw [seats_push]
    split
    · rename_i c; rw [c] at l; omega
    · exact few p
/-- **The first who may have it gets it,** and everybody finds the same one. -/
theorem first_who_may {pool sits : Slice draw.Stand} {gone : Slice draw.Key} {k i : Usize} (e : draw.next_seat pool sits gone k = ok (some i)) :
    ∀ (j : Nat) (h : j < pool.val.length), j < i.val → ¬ May sits.val gone.val pool.val[j] (cap k.val) := by
  obtain ⟨_, _, _, f⟩ := (told e (next_says pool sits gone k)).1 i rfl
  exact fun j _ l => f j l
theorem same_seat {a b : Slice draw.Stand} (p : a.val.Perm b.val) (ha : Asc a.val) (hb : Asc b.val) (sits : Slice draw.Stand) (gone : Slice draw.Key) (k : Usize) :
    draw.next_seat a sits gone k = draw.next_seat b sits gone k := by
  rw [(Slice.eq_iff a b).2 (one_order p ha hb)]

#print axioms ordered_says
#print axioms drawn_says
#print axioms same_seats
#print axioms same_for_all
#print axioms cap_holds
#print axioms two_cannot_read
#print axioms one_seat
#print axioms all_seats
#print axioms one_seat_an_hour
#print axioms each_group
#print axioms same_hour
#print axioms seat_keeps_the_laws
#print axioms first_who_may
#print axioms same_seat
#print axioms next_says
end DrawProof

import Aeneas
import GaloisRing
import Sharing
import ChronologShares
import SharesProof
/-!
Who is named, proved about the Rust: `chronolog_shares.judge` is made from `src/judge.rs`, in a copy of the shares' crate. Everything holds for each kind of word that is `Lawful`.

What an honest seat says is `Honest` here: about another honest one they say the same, and its own sums are right. That the engine's `audit.rs` makes honest seats say that is tested and not proved.
-/
open Aeneas Aeneas.Std Result
open chronolog_shares
open Shares (Gal)
open SharesProof
namespace LifeProof

section
variable {W : Type} {i : word.Word W} {R : Type} [CommRing R] (L : Lawful i R)

/-! ## What the seats say, as numbers -/

/-- Row `a`, place `b`. -/
def _root_.SharesProof.Lawful.cell (l : List (alloc.vec.Vec (ring.Elem W))) (a b : ℕ) : Gal R :=
  match l[a]? with | some v => L.at' v.val b | none => 0
theorem cell_here {l : List (alloc.vec.Vec (ring.Elem W))} {a : ℕ} (h : a < l.length) (b : ℕ) : L.cell l a b = L.at' (l[a]).val b := by
  simp [Lawful.cell, List.getElem?_eq_getElem h]
/-- `n` rows of `n`. -/
def Full (l : List (alloc.vec.Vec (ring.Elem W))) (n : ℕ) : Prop := l.length = n ∧ ∀ a, ∀ h : a < l.length, (l[a]).val.length = n

/-! ## Two seats about one thing -/

theorem row_differs_says {a b : Slice (alloc.vec.Vec (ring.Elem W))} {n : ℕ} (fa : Full a.val n) (fb : Full b.val n) (k : Usize) (hk : k.val < n) :
    judge.row_differs i a b k ⦃ r => ∀ j, r = some j → j.val < n ∧ L.cell a.val k.val j.val ≠ L.cell b.val j.val k.val ⦄ := by
  have la := fa.1
  have lb := fb.1
  unfold judge.row_differs judge.row_differs_loop
  apply loop.spec_decr_nat (measure := fun (j : Usize) => b.val.length - j.val) (inv := fun (j : Usize) => j.val ≤ b.val.length)
  · rintro j hj
    simp only [judge.row_differs_loop.body]
    split
    · rename_i lt
      have lt : j.val < b.val.length := by scalar_tac
      have ka : k.val < a.val.length := by omega
      step as ⟨v, hv⟩
      step as ⟨w, hw⟩
      have lv : (alloc.vec.Vec.deref v).val.length = n := by rw [deref_val, hv]; exact fa.2 _ ka
      have lw : (alloc.vec.Vec.deref w).val.length = n := by rw [deref_val, hw]; exact fb.2 _ lt
      have jv : j.val < (alloc.vec.Vec.deref v).val.length := by omega
      have kw : k.val < (alloc.vec.Vec.deref w).val.length := by omega
      step as ⟨e, he⟩
      step as ⟨f, hf⟩
      step with same_says L as ⟨t, ht⟩
      have ee : L.val e = L.cell a.val k.val j.val := by
        rw [cell_here L ka, ← hv, ← deref_val v, at_here L jv, he]
      have ef : L.val f = L.cell b.val j.val k.val := by
        rw [cell_here L lt, ← hw, ← deref_val w, at_here L kw, hf]
      split
      · step as ⟨j', hj'⟩
        exact ⟨by omega, by omega⟩
      · rename_i no
        refine spec_here fun m hm => ?_
        obtain rfl := Option.some.inj hm
        exact ⟨by omega, fun c => no (ht.2 (by rw [ee, ef, c]))⟩
    · exact spec_here fun m hm => by cases hm
  · simp

/-- **Whoever `differ` names, one says something else than the other.** -/
theorem differ_says {a b : Slice (alloc.vec.Vec (ring.Elem W))} {n : ℕ} (fa : Full a.val n) (fb : Full b.val n) :
    judge.differ i a b ⦃ r => ∀ m, r = some m → m.one.val < n ∧ m.other.val < n ∧ L.cell a.val m.one.val m.other.val ≠ L.cell b.val m.other.val m.one.val ⦄ := by
  have la := fa.1
  unfold judge.differ judge.differ_loop
  apply loop.spec_decr_nat (measure := fun (k : Usize) => a.val.length - k.val) (inv := fun (k : Usize) => k.val ≤ a.val.length)
  · rintro k hk
    simp only [judge.differ_loop.body]
    split
    · rename_i lt
      have lt : k.val < a.val.length := by scalar_tac
      step with row_differs_says L fa fb k (by omega) as ⟨o, ho⟩
      cases o with
      | none =>
        try simp only
        step as ⟨k', hk'⟩
        exact ⟨by omega, by omega⟩
      | some j =>
        refine spec_here fun m hm => ?_
        obtain rfl := Option.some.inj hm
        obtain ⟨h1, h2⟩ := ho j rfl
        refine ⟨?_, h1, h2⟩
        show k.val < n
        omega
    · exact spec_here fun m hm => by cases hm
  · simp

/-! ## One seat by itself -/

def _root_.SharesProof.Lawful.added (l : List (ring.Elem W)) : Gal R := ∑ k ∈ Finset.range l.length, L.at' l k
theorem sum_says (s : Slice (ring.Elem W)) : judge.sum i s ⦃ e => L.val e = L.added s.val ⦄ := by
  unfold judge.sum
  step with zero_says L as ⟨z, hz⟩
  unfold judge.sum_loop
  apply loop.spec_decr_nat (measure := fun (x : ring.Elem W × Usize) => s.val.length - x.2.val)
    (inv := fun (x : ring.Elem W × Usize) => x.2.val ≤ s.val.length ∧ L.val x.1 = ∑ k ∈ Finset.range x.2.val, L.at' s.val k)
  · rintro ⟨all, k⟩ ⟨hk, h⟩
    simp only at hk h
    simp only [judge.sum_loop.body]
    split
    · rename_i lt
      have lt : k.val < s.val.length := by scalar_tac
      step as ⟨a, ha⟩
      step with add_says L as ⟨all', hs⟩
      step as ⟨k', hk'⟩
      refine ⟨by omega, ?_, by omega⟩
      rw [hk', Finset.sum_range_succ, ← h, hs, at_here L lt, ha]
    · rename_i ge
      have ge : k.val = s.val.length := by scalar_tac
      refine spec_here ?_
      show L.val all = ∑ k ∈ Finset.range s.val.length, L.at' s.val k
      rw [h, ge]
  · exact ⟨by simp, by simp [hz]⟩

/-- Row `a` of a list. -/
def row (l : List (alloc.vec.Vec (ring.Elem W))) (a : ℕ) : List (ring.Elem W) := match l[a]? with | some v => v.val | none => []
theorem row_here {l : List (alloc.vec.Vec (ring.Elem W))} {a : ℕ} (h : a < l.length) : row l a = (l[a]).val := by
  simp [row, List.getElem?_eq_getElem h]

theorem holds_says {held : Slice (alloc.vec.Vec (ring.Elem W))} {total : Slice (ring.Elem W)} {n : ℕ} (fh : Full held.val n) (lt : total.val.length = n)
    (inputs : Bool) (k : Usize) (hk : k.val < n) :
    judge.holds i held total inputs k ⦃ t => t = true ↔ (inputs = true ∨ L.added (row held.val k.val) = L.at' total.val k.val) ⦄ := by
  have lh := fh.1
  unfold judge.holds
  cases inputs with
  | true => exact spec_here (by simp)
  | false =>
    simp only [Bool.false_eq_true, if_false, false_or, ↓reduceIte]
    have kh : k.val < held.val.length := by omega
    have kt : k.val < total.val.length := by omega
    step as ⟨v, hv⟩
    step with sum_says L as ⟨s, hs⟩
    step as ⟨e, he⟩
    obtain ⟨t, et, ht⟩ := same_ok L s e
    rw [et]
    refine spec_here (ht.trans ?_)
    rw [hs, row_here kh, ← hv, deref_val, at_here L kt, he]

theorem sends_says {sent zeros : Slice (alloc.vec.Vec (ring.Elem W))} {due : Slice (ring.Elem W)} {n : ℕ} (fs : Full sent.val n) (fz : Full zeros.val n)
    (ld : due.val.length = n) (k : Usize) (hk : k.val < n) :
    judge.sends i sent zeros due k ⦃ t => t = true ↔ L.added (row sent.val k.val) = L.added (row zeros.val k.val) + L.at' due.val k.val ⦄ := by
  have ls := fs.1
  have lz := fz.1
  unfold judge.sends
  have ks : k.val < sent.val.length := by omega
  have kz : k.val < zeros.val.length := by omega
  have kd : k.val < due.val.length := by omega
  step as ⟨v, hv⟩
  step as ⟨w, hw⟩
  step with sum_says L as ⟨s, hs⟩
  step as ⟨e, he⟩
  step with add_says L as ⟨all, ha⟩
  step with sum_says L as ⟨o, ho⟩
  obtain ⟨t, et, ht⟩ := same_ok L o all
  rw [et]
  refine spec_here (ht.trans ?_)
  rw [ho, ha, hs, row_here ks, row_here kz, ← hv, ← hw, deref_val, deref_val, at_here L kd, he]

theorem opens_says {got : Slice (alloc.vec.Vec (ring.Elem W))} {said weights : Slice (ring.Elem W)} {n : ℕ} (fg : Full got.val n) (ls : said.val.length = n)
    (lw : weights.val.length = n) (k : Usize) (hk : k.val < n) :
    judge.opens i got said weights k ⦃ t => t = true ↔ L.total weights.val (row got.val k.val) = L.at' said.val k.val ⦄ := by
  have lg := fg.1
  unfold judge.opens
  have kg : k.val < got.val.length := by omega
  have ks : k.val < said.val.length := by omega
  step as ⟨v, hv⟩
  have lv : (alloc.vec.Vec.deref v).val.length = n := by rw [deref_val, hv]; exact fg.2 _ kg
  step with dot_says L as ⟨o, ho, ho'⟩
  cases o with
  | none =>
    obtain ⟨e, he⟩ := ho (by omega)
    cases he
  | some value =>
    have hx := (ho' value rfl).2
    try simp only
    step as ⟨e, he⟩
    obtain ⟨t, et, ht⟩ := same_ok L value e
    rw [et]
    refine spec_here (ht.trans ?_)
    rw [hx, row_here kg, ← hv, deref_val, at_here L ks, he]

theorem deals_says {gave others : Slice (alloc.vec.Vec (ring.Elem W))} {first : Slice (ring.Elem W)} {need : Usize} {n : ℕ} (fg : Full gave.val n)
    (ln : n = need.val + others.val.length) (lf : first.val.length = need.val) (k : Usize) (hk : k.val < n) :
    judge.deals i gave first others need k ⦃ t => t = true ↔ L.Fits others.val need.val (row gave.val k.val) others.val.length ⦄ := by
  have lg := fg.1
  unfold judge.deals
  have kg : k.val < gave.val.length := by omega
  step as ⟨v, hv⟩
  have lv : (alloc.vec.Vec.deref v).val.length = n := by rw [deref_val, hv]; exact fg.2 _ kg
  have er : row gave.val k.val = (alloc.vec.Vec.deref v).val := by rw [row_here kg, ← hv, deref_val]
  rw [er]
  step with opened_says L as ⟨o, ho, ho'⟩
  cases o with
  | none =>
    refine spec_here ⟨fun c => (by cases c), fun f => ?_⟩
    obtain ⟨e, he⟩ := ho (by omega) (by omega) f
    cases he
  | some e => exact spec_here ⟨fun _ => (ho' e rfl).2.1, fun _ => rfl⟩

theorem deals_nothing_says {gave : Slice (alloc.vec.Vec (ring.Elem W))} {weights : Slice (ring.Elem W)} {n : ℕ} (fg : Full gave.val n)
    (lw : weights.val.length = n) (k : Usize) (hk : k.val < n) :
    judge.deals_nothing i gave weights k ⦃ t => t = true ↔ L.total weights.val (row gave.val k.val) = 0 ⦄ := by
  have lg := fg.1
  unfold judge.deals_nothing
  have kg : k.val < gave.val.length := by omega
  step as ⟨v, hv⟩
  have lv : (alloc.vec.Vec.deref v).val.length = n := by rw [deref_val, hv]; exact fg.2 _ kg
  step with dot_says L as ⟨o, ho, ho'⟩
  cases o with
  | none =>
    obtain ⟨e, he⟩ := ho (by omega)
    cases he
  | some value =>
    have hx := (ho' value rfl).2
    try simp only
    step with zero_says L as ⟨z, hz⟩
    obtain ⟨t, et, ht⟩ := same_ok L value z
    rw [et]
    refine spec_here (ht.trans ?_)
    rw [hx, hz, row_here kg, ← hv, deref_val]

/-! ## All together -/

/-- As many of everything as there are seats. `naming.rs` makes them so, or refuses. -/
structure Whole (l : judge.Line W) (rows : judge.Rows W) (n : ℕ) : Prop where
  held : Full l.held.val n
  gave : Full l.gave.val n
  zeros : Full l.zeros.val n
  gave_zeros : Full l.gave_zeros.val n
  sent : Full l.sent.val n
  got : Full l.got.val n
  total : l.total.val.length = n
  due : l.due.val.length = n
  said : l.said.val.length = n
  all : rows.all.val.length = n
  first : rows.first.val.length = rows.need.val
  others : n = rows.need.val + rows.others.val.length
/-- What an honest seat's own words are: what it held is what it had to, what it sent is its products, masks and shares of 0, what it told is what it got, and what it dealt lies
on one polynomial, or is a share of 0. -/
def Right (l : judge.Line W) (rows : judge.Rows W) (inputs : Bool) (k : ℕ) : Prop :=
  (inputs = true ∨ L.added (row l.held.val k) = L.at' l.total.val k) ∧
  L.added (row l.sent.val k) = L.added (row l.zeros.val k) + L.at' l.due.val k ∧
  L.total rows.all.val (row l.got.val k) = L.at' l.said.val k ∧
  L.Fits rows.others.val rows.need.val (row l.gave.val k) rows.others.val.length ∧
  L.total rows.all.val (row l.gave_zeros.val k) = 0

theorem fits_says {l : judge.Line W} {rows : judge.Rows W} {n : ℕ} (w : Whole l rows n) (inputs : Bool) (k : Usize) (hk : k.val < n) :
    judge.fits i l rows inputs k ⦃ t => t = true ↔ Right L l rows inputs k.val ⦄ := by
  unfold judge.fits
  obtain ⟨t1, e1, h1⟩ := ran (holds_says L (held := alloc.vec.Vec.deref l.held) (total := alloc.vec.Vec.deref l.total) (by rw [deref_val]; exact w.held)
    (by rw [deref_val]; exact w.total) inputs k hk)
  obtain ⟨t2, e2, h2⟩ := ran (sends_says L (sent := alloc.vec.Vec.deref l.sent) (zeros := alloc.vec.Vec.deref l.zeros) (due := alloc.vec.Vec.deref l.due)
    (by rw [deref_val]; exact w.sent) (by rw [deref_val]; exact w.zeros) (by rw [deref_val]; exact w.due) k hk)
  obtain ⟨t3, e3, h3⟩ := ran (opens_says L (got := alloc.vec.Vec.deref l.got) (said := alloc.vec.Vec.deref l.said) (weights := alloc.vec.Vec.deref rows.all)
    (by rw [deref_val]; exact w.got) (by rw [deref_val]; exact w.said) (by rw [deref_val]; exact w.all) k hk)
  obtain ⟨t4, e4, h4⟩ := ran (deals_says L (gave := alloc.vec.Vec.deref l.gave) (first := alloc.vec.Vec.deref rows.first) (others := alloc.vec.Vec.deref rows.others)
    (need := rows.need) (by rw [deref_val]; exact w.gave) (by rw [deref_val]; exact w.others) (by rw [deref_val]; exact w.first) k hk)
  obtain ⟨t5, e5, h5⟩ := ran (deals_nothing_says L (gave := alloc.vec.Vec.deref l.gave_zeros) (weights := alloc.vec.Vec.deref rows.all)
    (by rw [deref_val]; exact w.gave_zeros) (by rw [deref_val]; exact w.all) k hk)
  simp only [deref_val] at h1 h2 h3 h4 h5
  simp only [e1, e2, e3, e4, e5, bind_ok, bind_tc_ok]
  unfold Right
  rw [← h1, ← h2, ← h3, ← h4, ← h5]
  cases t1 <;> cases t2 <;> cases t3 <;> cases t4 <;> cases t5 <;> simp [WP.spec_ok]

theorem alone_says {l : judge.Line W} {rows : judge.Rows W} {n : ℕ} (w : Whole l rows n) (inputs : Bool) :
    judge.alone i l rows inputs ⦃ r => ∀ m, r = some m → m.one = m.other ∧ m.one.val < n ∧ ¬ Right L l rows inputs m.one.val ⦄ := by
  have lt := w.total
  unfold judge.alone
  simp only
  unfold judge.alone_loop
  apply loop.spec_decr_nat (measure := fun (k : Usize) => n - k.val) (inv := fun (k : Usize) => k.val ≤ n)
  · rintro k hk
    simp only [judge.alone_loop.body]
    split
    · rename_i less
      have less : k.val < n := by scalar_tac
      step with fits_says L w inputs k less as ⟨t, ht⟩
      split
      · step as ⟨k', hk'⟩
        exact ⟨by omega, by omega⟩
      · rename_i no
        refine spec_here fun m hm => ?_
        obtain rfl := Option.some.inj hm
        exact ⟨rfl, less, fun c => no (ht.2 c)⟩
    · exact spec_here fun m hm => by cases hm
  · simp

/-- What the seats in `H` say if they are honest. Of all others nothing is known. -/
structure Honest (l : judge.Line W) (rows : judge.Rows W) (inputs : Bool) (H : ℕ → Prop) : Prop where
  sent : ∀ a b, H a → H b → L.cell l.sent.val a b = L.cell l.got.val b a
  held : ∀ a b, H a → H b → L.cell l.held.val a b = L.cell l.gave.val b a
  zeros : ∀ a b, H a → H b → L.cell l.zeros.val a b = L.cell l.gave_zeros.val b a
  right : ∀ a, H a → Right L l rows inputs a

/-- **Two honest seats are never named together, and none alone.** It always ends, whatever the others say. -/
theorem judge_says {l : judge.Line W} {rows : judge.Rows W} {n : ℕ} (w : Whole l rows n) {inputs : Bool} {H : ℕ → Prop} (h : Honest L l rows inputs H) :
    judge.judge i l rows inputs ⦃ r => ∀ m, r = some m → ¬ (H m.one.val ∧ H m.other.val) ⦄ := by
  unfold judge.judge
  obtain ⟨r1, e1, h1⟩ := ran (differ_says L (a := alloc.vec.Vec.deref l.sent) (b := alloc.vec.Vec.deref l.got) (n := n) (by rw [deref_val]; exact w.sent)
    (by rw [deref_val]; exact w.got))
  obtain ⟨r2, e2, h2⟩ := ran (differ_says L (a := alloc.vec.Vec.deref l.held) (b := alloc.vec.Vec.deref l.gave) (n := n) (by rw [deref_val]; exact w.held)
    (by rw [deref_val]; exact w.gave))
  obtain ⟨r3, e3, h3⟩ := ran (differ_says L (a := alloc.vec.Vec.deref l.zeros) (b := alloc.vec.Vec.deref l.gave_zeros) (n := n) (by rw [deref_val]; exact w.zeros)
    (by rw [deref_val]; exact w.gave_zeros))
  obtain ⟨r4, e4, h4⟩ := ran (alone_says L w inputs)
  simp only [deref_val] at h1 h2 h3
  simp only [e1, bind_ok, bind_tc_ok]
  cases r1 with
  | some x =>
    refine spec_here fun m hm => ?_
    obtain rfl := Option.some.inj hm
    exact fun c => (h1 x rfl).2.2 (h.sent _ _ c.1 c.2)
  | none =>
    simp only [e2, bind_ok, bind_tc_ok]
    cases r2 with
    | some x =>
      refine spec_here fun m hm => ?_
      obtain rfl := Option.some.inj hm
      exact fun c => (h2 x rfl).2.2 (h.held _ _ c.1 c.2)
    | none =>
      simp only [e3, bind_ok, bind_tc_ok]
      cases r3 with
      | some x =>
        refine spec_here fun m hm => ?_
        obtain rfl := Option.some.inj hm
        exact fun c => (h3 x rfl).2.2 (h.zeros _ _ c.1 c.2)
      | none =>
        rw [e4]
        exact spec_here fun m hm c => (h4 m hm).2.2 (h.right _ c.1)
end

/-! ## What the group says -/

theorem named_eq {a b : judge.Named} (h : a.one.val = b.one.val) (l : a.other.val = b.other.val) : a = b := by
  obtain ⟨x, y⟩ := a
  obtain ⟨z, w⟩ := b
  have h1 : x = z := UScalar.eq_of_val_eq h
  have l1 : y = w := UScalar.eq_of_val_eq l
  rw [h1, l1]
theorem says_says (v : Option judge.Named) (m : judge.Named) : judge.says v m ⦃ t => t = true ↔ v = some m ⦄ := by
  unfold judge.says
  cases v with
  | none => exact spec_here (by simp)
  | some x =>
    try simp only
    split
    · rename_i h
      refine spec_here ?_
      rw [decide_eq_true_eq]
      exact ⟨fun l => congrArg some (named_eq (by rw [h]) (by rw [l])), fun e => by rw [Option.some.inj e]⟩
    · rename_i h
      refine spec_here ⟨fun c => (by cases c), fun e => absurd (by rw [Option.some.inj e]) h⟩

noncomputable instance : DecidableEq judge.Named := Classical.decEq _
/-- Who of the first `n` says it. -/
noncomputable def voters (l : List (Option judge.Named)) (m : judge.Named) (n : ℕ) : Finset ℕ := (Finset.range n).filter fun k => l[k]? = some (some m)
theorem votes_says (l : Slice (Option judge.Named)) (m : judge.Named) : judge.votes l m ⦃ c => c.val = (voters l.val m l.val.length).card ⦄ := by
  unfold judge.votes judge.votes_loop
  have room := l.property
  have few : ∀ n, (voters l.val m n).card ≤ n := fun n => by
    unfold voters
    exact (Finset.card_filter_le _ _).trans (le_of_eq (Finset.card_range n))
  have grows : ∀ n, voters l.val m (n + 1) = if l.val[n]? = some (some m) then insert n (voters l.val m n) else voters l.val m n := by
    intro n
    unfold voters
    rw [Finset.range_add_one, Finset.filter_insert]
  have new : ∀ n, n ∉ voters l.val m n := by intro n; simp [voters]
  apply loop.spec_decr_nat (measure := fun (x : Usize × Usize) => l.val.length - x.2.val)
    (inv := fun (x : Usize × Usize) => x.2.val ≤ l.val.length ∧ x.1.val = (voters l.val m x.2.val).card)
  · rintro ⟨count, k⟩ ⟨hk, h⟩
    simp only at hk h
    have fk := few k.val
    simp only [judge.votes_loop.body]
    split
    · rename_i lt
      have lt : k.val < l.val.length := by scalar_tac
      step as ⟨v, hv⟩
      have at_k : l.val[k.val]? = some v := by rw [List.getElem?_eq_getElem lt, hv]
      step with says_says v m as ⟨t, ht⟩
      split
      · rename_i y
        have y := ht.1 y
        step as ⟨count', hc⟩
        step as ⟨k', hk'⟩
        refine ⟨by omega, ?_, by omega⟩
        rw [hk', grows, if_pos (by rw [at_k, y]), Finset.card_insert_of_notMem (new _), ← h, hc]
      · rename_i no
        step as ⟨k', hk'⟩
        refine ⟨by omega, ?_, by omega⟩
        rw [hk', grows, if_neg (fun c => no (ht.2 (Option.some.inj (at_k.symm.trans c)))), ← h]
    · rename_i ge
      have ge : k.val = l.val.length := by scalar_tac
      refine spec_here ?_
      show count.val = (voters l.val m l.val.length).card
      rw [h, ge]
  · exact ⟨by simp, by simp [voters]⟩

theorem agreed_says (l : Slice (Option judge.Named)) (k : Usize) :
    judge.agreed l k ⦃ r => ∀ m, r = some m → k.val ≤ (voters l.val m l.val.length).card ⦄ := by
  unfold judge.agreed judge.agreed_loop
  apply loop.spec_decr_nat (measure := fun (j : Usize) => l.val.length - j.val) (inv := fun (j : Usize) => j.val ≤ l.val.length)
  · rintro j hj
    simp only [judge.agreed_loop.body]
    split
    · rename_i lt
      have lt : j.val < l.val.length := by scalar_tac
      step as ⟨v, hv⟩
      cases v with
      | none =>
        try simp only
        step as ⟨j', hj'⟩
        exact ⟨by omega, by omega⟩
      | some x =>
        try simp only
        step with votes_says l x as ⟨c, hc⟩
        split
        · rename_i ge
          have ge : k.val ≤ c.val := by scalar_tac
          refine spec_here fun m hm => ?_
          obtain rfl := Option.some.inj hm
          omega
        · step as ⟨j', hj'⟩
          exact ⟨by omega, by omega⟩
    · exact spec_here fun m hm => by cases hm
  · simp

/-- **A pair that `k` seats name has a liar, if fewer than `k` lie.** `liars` are those of the group, and every other seat's verdict names no two honest ones (`judge_says`). A
seat that is named alone is a pair with itself, so it lied. -/
theorem named_has_a_liar {l : Slice (Option judge.Named)} {k : Usize} {m : judge.Named} (e : judge.agreed l k = ok (some m))
    (liars : Finset ℕ) (few : liars.card < k.val) (honest : ℕ → Prop)
    (own : ∀ v x, v ∉ liars → l.val[v]? = some (some x) → ¬ (honest x.one.val ∧ honest x.other.val)) : ¬ honest m.one.val ∨ ¬ honest m.other.val := by
  have many := told e (agreed_says l k) m rfl
  obtain ⟨v, hv, no⟩ := Finset.exists_mem_notMem_of_card_lt_card (few.trans_le many)
  have said : l.val[v]? = some (some m) := (Finset.mem_filter.1 (show v ∈ (Finset.range l.val.length).filter (fun k => l.val[k]? = some (some m)) from hv)).2
  exact not_and_or.1 (own v m no said)

/-! ## What is opened is uniform -/

/-- **From one honest dealer each list of what it is said to have dealt is as likely as any other.** `rest` is what everything else that it dealt adds up to for the check, a
polynomial, or whatever group its dealings form, and `cover` what it dealt for nothing but this check, times a unit. So whoever sees the sum sees a uniform element, and
`rest` may be anything. -/
theorem covered_is_uniform {A G : Type} [Ring A] [AddCommGroup G] [Module A G] (rest : G) (u : Aˣ) :
    Function.Bijective fun cover : G => rest + u • cover := by
  constructor
  · intro a b h
    have h : u • a = u • b := add_left_cancel h
    exact smul_left_cancel u h
  · intro y
    exact ⟨u⁻¹ • (y - rest), by simp⟩
/-- **And all dealers' together say no more than their sum,** which was known before: for any two sets of things that the covers hide, with one sum, each list fits both, with just
one list of covers each. -/
theorem pieces_say_nothing {G : Type} [AddCommGroup G] {D : Type} [Fintype D] (rest : D → G) (known : G) (seen : D → G) (fits : ∑ d, seen d = known) :
    ∃! cover : D → G, (∀ d, rest d + cover d = seen d) ∧ ∑ d, (rest d + cover d) = known := by
  refine ⟨fun d => seen d - rest d, ⟨fun d => by simp, by simpa using fits⟩, fun c hc => ?_⟩
  funext d
  rw [← hc.1 d]; simp

#print axioms differ_says
#print axioms fits_says
#print axioms judge_says
#print axioms votes_says
#print axioms agreed_says
#print axioms named_has_a_liar
#print axioms covered_is_uniform
#print axioms pieces_say_nothing
end LifeProof

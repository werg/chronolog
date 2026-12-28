//! One proof of a chain of folded slice proofs (`What::Slice`), of any length, proving that a job stepped
//! sequentially from `from_state` to `to_state` in `step_count` slices using only modules in `list_known_by`
//! (docs/WASM_NATIVE_FOLDING.md, "Long runs").
//!
//! It says what whoever checks a whole job has at hand: the job (`core::slices::job_digest`), the state before the
//! first slice and after the last one, the number of slices, and one digest of the list of what each was given and
//! gave (`core::slices::gave_digest`). No state in between is said.
//!
//! Built on the same `Family` recursion primitive as `batch.rs`:
//! - Leaf members verify a `What::Slice` folded proof (which shows `[run_name, from_state, to_state, job, gave, list_known_by]`)
//!   against the Merkle tree of pinned `What::Slice` circuits, and commit to `(job, from_state, to_state, gave, 1, list_known_by)`.
//! - The Join member verifies two partial `SliceChain` proofs in-circuit, enforcing `left.to_state == right.from_state`,
//!   `left.job == right.job` and `left.list_known_by == right.list_known_by`, computes `count = left.count + right.count`
//!   by exact non-overflowing 32-bit addition (`record::add_u32`), and joins the two lists' digests.
//!   The job is needed: two jobs that differ only in what their program hasn't looked at yet go through the same states.
//! - A slice in which a job ends has `ended_state(job)` as its `to_state`, which no state is, so nothing is joined after it.

use binius_verifier::config::B128;
use rand::CryptoRng;

use crate::{
    Error,
    family::{Dry, Family, Kin, Taken},
    fold::{Checker, Fold, Form},
    folded::{self, Folded, LAST, MIDDLE, Pin, What},
    record::{self, Num},
    slices::SHOWS,
};

/// Domain separator for `SliceChain` statement digests (1..5 are used by `batch.rs` and `listed.rs`).
const SLICE_CHAIN_LABEL: u128 = 6;
/// Domain separator for the nodes of the tree over what the slices gave.
const SLICE_GAVE_NODE_LABEL: u128 = 7;

fn cells(of: &[u8]) -> Vec<B128> {
    let all = of.as_chunks::<16>().0.iter();
    all.map(|c| B128::new(u128::from_le_bytes(*c))).collect()
}

/// Two neighbouring parts of the list, in the same order as `SliceChain::join`:
/// `blake3(SLICE_GAVE_NODE_LABEL(16 B LE) || left(32 B) || right(32 B))`.
pub fn combine_gave(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(16 + 32 + 32);
    msg.extend_from_slice(&SLICE_GAVE_NODE_LABEL.to_le_bytes());
    msg.extend_from_slice(left);
    msg.extend_from_slice(right);
    blake3::hash(&msg).into()
}

/// The digest of the list of what the slices were given and gave, in their order: the tree that `SliceChain::prove` makes by folding neighbours.
pub fn gave_root(gave: &[[u8; 32]]) -> Result<[u8; 32], Error> {
    if gave.is_empty() {
        return Err("an empty slice chain".into());
    }
    let mut level: Vec<[u8; 32]> = gave.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for chunk in level.chunks(2) {
            match chunk {
                [a, b] => next.push(combine_gave(a, b)),
                [only] => next.push(*only),
                _ => unreachable!(),
            }
        }
        level = next;
    }
    Ok(level[0])
}

/// Public statement digest committed to by a `SliceChain` proof:
/// `blake3(SLICE_CHAIN_LABEL(16 B) || job(32 B) || from(32 B) || to(32 B) || gave(32 B) || count(16 B LE) || list(32 B))`.
pub fn digest(job: &[u8; 32], from: &[u8; 32], to: &[u8; 32], gave: &[u8; 32], step_count: u32, list_known_by: &[u8; 32]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(16 + 4 * 32 + 16 + 32);
    msg.extend_from_slice(&SLICE_CHAIN_LABEL.to_le_bytes());
    for part in [job, from, to, gave] {
        msg.extend_from_slice(part);
    }
    msg.extend_from_slice(&(step_count as u128).to_le_bytes());
    msg.extend_from_slice(list_known_by);
    blake3::hash(&msg).into()
}

fn record_combine_gave(left: &[Num; 2], right: &[Num; 2]) -> [Num; 2] {
    record::hash_of(&[
        Num::from(B128::new(SLICE_GAVE_NODE_LABEL)),
        left[0],
        left[1],
        right[0],
        right[1],
    ])
}

fn record_chain_digest(job: &[Num; 2], from: &[Num; 2], to: &[Num; 2], gave: &[Num; 2], count: Num, list: &[Num; 2]) -> [Num; 2] {
    record::hash_of(&[
        Num::from(B128::new(SLICE_CHAIN_LABEL)),
        job[0],
        job[1],
        from[0],
        from[1],
        to[0],
        to[1],
        gave[0],
        gave[1],
        count,
        list[0],
        list[1],
    ])
}

fn publish_digest(d: [Num; 2]) {
    d.iter().for_each(|n| Num::public(n.value()).equals(n));
}

/// `What::Slice` circuits that share one `Form`.
struct Alike {
    any: Checker,
    roots: Vec<[B128; 2]>,
}

impl Alike {
    /// Verifies one `What::Slice` proof (`says` = `[run_name, from, to, job, gave, list]`, 32 bytes each)
    /// and emits `chain_digest(job, from, to, gave, 1, list)`.
    fn take(&self, says: &[u8], proof: Option<(usize, &[u8])>) -> Result<(), Error> {
        let says: Vec<Num> = cells(says).into_iter().map(Num::said).collect();
        assert_eq!(says.len(), (SHOWS + 32) / 16);
        let words: Vec<Num> = says.iter().flat_map(Num::halves).collect();
        let at = proof.map_or(0, |p| p.0);
        let root = self.roots[at].map(Num::said);
        let mut all = self.roots.clone();
        all.resize(all.len().next_power_of_two(), [B128::new(0); 2]);
        let (others, top) = record::path(&all, at);
        record::one_of(&top.map(Num::from), root, at, &others);
        let boundary = self.any.form.boundary_of(&words);
        let proof = proof.map(|p| [p.1.to_vec()]);
        (self.any.system).record_by(&[root], &[], &boundary, proof.as_ref().map(|p| &p[..]))?;
        // The run's name is of no chain: what it says is the states, the job and what was given and gave
        let [from, to, job, gave, list] = std::array::from_fn(|i| [says[2 * i + 2], says[2 * i + 3]]);
        let out = record_chain_digest(&job, &from, &to, &gave, Num::from(B128::new(1)), &list);
        publish_digest(out);
        Ok(())
    }
}

struct JoinWitness<'a> {
    left_gave: &'a [u8; 32],
    right_gave: &'a [u8; 32],
    from: &'a [u8; 32],
    mid: &'a [u8; 32],
    to: &'a [u8; 32],
    left_count: u32,
    right_count: u32,
    job: &'a [u8; 32],
    list: &'a [u8; 32],
}

fn join_step(kin: &Kin, w: JoinWitness<'_>, proofs: Option<[&Taken; 2]>) -> Result<(), Error> {
    let to_pair = |b: &[u8; 32]| -> [Num; 2] {
        let c = cells(b);
        [Num::said(c[0]), Num::said(c[1])]
    };
    let left_gave = to_pair(w.left_gave);
    let right_gave = to_pair(w.right_gave);
    let from = to_pair(w.from);
    let mid = to_pair(w.mid);
    let to = to_pair(w.to);
    let job = to_pair(w.job);
    let list = to_pair(w.list);
    let left_count = Num::said(B128::new(w.left_count as u128));
    let right_count = Num::said(B128::new(w.right_count as u128));

    // Shared `mid` enforces `left.to_state == right.from_state`; shared `job` and `list`, that both are of one job
    let left_digest = record_chain_digest(&job, &from, &mid, &left_gave, left_count, &list);
    let right_digest = record_chain_digest(&job, &mid, &to, &right_gave, right_count, &list);
    kin.take(&left_digest, proofs.map(|p| p[0]))?;
    kin.take(&right_digest, proofs.map(|p| p[1]))?;

    let gave = record_combine_gave(&left_gave, &right_gave);
    let total_count = record::add_u32(left_count, right_count);
    let out = record_chain_digest(&job, &from, &to, &gave, total_count, &list);
    publish_digest(out);
    Ok(())
}

/// Prover for chains of folded slice proofs.
pub struct SliceChain {
    alike: Vec<Alike>,
    family: Family,
    last: Fold,
}

/// Proof of a contiguous sub-chain of slices.
#[derive(Clone)]
pub struct Partial {
    pub job: [u8; 32],
    pub from: [u8; 32],
    pub to: [u8; 32],
    /// The digest of the list of what its slices were given and gave.
    pub gave: [u8; 32],
    pub count: u32,
    pub list: [u8; 32],
    proof: Taken,
}

/// One folded slice step in a chain.
pub struct Step<'a> {
    /// What the slice showed (`slices::shown`).
    pub shows: [u8; SHOWS],
    pub proof: &'a Folded,
}
impl Step<'_> {
    /// The `n`th of the 32 bytes that it shows.
    fn part(&self, n: usize) -> [u8; 32] {
        self.shows[32 * n..][..32].try_into().expect("32 bytes")
    }
    pub fn run_name(&self) -> [u8; 32] {
        self.part(0)
    }
    pub fn from(&self) -> [u8; 32] {
        self.part(1)
    }
    pub fn to(&self) -> [u8; 32] {
        self.part(2)
    }
    pub fn job(&self) -> [u8; 32] {
        self.part(3)
    }
    pub fn gave(&self) -> [u8; 32] {
        self.part(4)
    }
}

impl SliceChain {
    pub fn new() -> Result<Self, Error> {
        let this = Self::of(&folded::all_pins()?)?;
        if folded::slice_chain_pin() != Some(&this.pin()) {
            return Err("folded.pins is of another source: nobody would take these slice chain proofs".into());
        }
        Ok(this)
    }

    pub(crate) fn of(pins: &[(What, Pin)]) -> Result<Self, Error> {
        let mut alike: Vec<Alike> = vec![];
        for (what, pin) in pins {
            if *what != What::Slice {
                continue;
            }
            let root = <[B128; 2]>::try_from(cells(&pin.root)).expect("32 bytes");
            match alike.iter_mut().find(|a| a.any.form == pin.form) {
                Some(a) => a.roots.push(root),
                None => alike.push(Alike {
                    any: Checker::new(pin.form.clone(), pin.root, LAST, true),
                    roots: vec![root],
                }),
            }
        }
        if alike.is_empty() {
            return Err("no What::Slice circuits pinned".into());
        }
        let family = {
            let take = alike.iter().map(|a| move |_: &Kin| a.take(&[0u8; SHOWS + 32], None));
            let take: Vec<_> = take.collect();
            let zero = [0u8; 32];
            let join = |kin: &Kin| {
                join_step(
                    kin,
                    JoinWitness {
                        left_gave: &zero,
                        right_gave: &zero,
                        from: &zero,
                        mid: &zero,
                        to: &zero,
                        left_count: 1,
                        right_count: 1,
                        job: &zero,
                        list: &zero,
                    },
                    None,
                )
            };
            let members = take.iter().map(|t| t as Dry).chain([&join as Dry]);
            Family::new(MIDDLE, 2, &members.collect::<Vec<_>>())?
        };
        let last = Fold::new(&family.last(&[B128::new(0); 2], None)?, LAST, true);
        Ok(Self { alike, family, last })
    }

    pub(crate) fn pin(&self) -> Pin {
        Pin {
            root: self.last.root(),
            form: self.last.program.form(),
        }
    }

    pub fn form(&self) -> &Form {
        self.family.form()
    }

    /// Takes in one folded slice proof (`What::Slice`). Refuses if it does not verify.
    pub fn take(&self, step: &Step<'_>, list: &[u8; 32], rng: impl CryptoRng) -> Result<Partial, Error> {
        let says = [&step.shows[..], list].concat();
        folded::verify(What::Slice, &says, step.proof)?;
        let pin = folded::pin(What::Slice, step.proof.size).ok_or("a size that there isn't")?;
        let root = cells(&pin.root);
        let found = self.alike.iter().enumerate().find_map(|(i, a)| {
            let fits = a.any.form == pin.form;
            let at = a.roots.iter().position(|r| r[..] == root[..]);
            at.filter(|_| fits).map(|at| (i, a, at))
        });
        let (member, a, at) = found.ok_or("a circuit that isn't in the list")?;
        let check = |_: &Kin| a.take(&says, Some((at, &step.proof.proof)));
        Ok(Partial {
            job: step.job(),
            from: step.from(),
            to: step.to(),
            gave: step.gave(),
            count: 1,
            list: *list,
            proof: self.family.prove(member, check, rng)?,
        })
    }

    /// Joins two adjacent partial chains of one job, where `a.to == b.from` and `a.list == b.list`.
    pub fn join(&self, a: &Partial, b: &Partial, rng: impl CryptoRng) -> Result<Partial, Error> {
        if a.to != b.from {
            return Err("disjoint slices: left.to_state != right.from_state".into());
        }
        if a.list != b.list {
            return Err("slices of different module lists".into());
        }
        if a.job != b.job {
            return Err("slices of different jobs".into());
        }
        let count = a.count.checked_add(b.count).ok_or("slice count overflow")?;
        let both = Some([&a.proof, &b.proof]);
        let check = |kin: &Kin| {
            join_step(
                kin,
                JoinWitness {
                    left_gave: &a.gave,
                    right_gave: &b.gave,
                    from: &a.from,
                    mid: &a.to,
                    to: &b.to,
                    left_count: a.count,
                    right_count: b.count,
                    job: &a.job,
                    list: &a.list,
                },
                both,
            )
        };
        Ok(Partial {
            job: a.job,
            from: a.from,
            to: b.to,
            gave: combine_gave(&a.gave, &b.gave),
            count,
            list: a.list,
            proof: self.family.prove(self.alike.len(), check, rng)?,
        })
    }

    /// Produces the final compact proof (~0.75 MB) that leaves the prover.
    pub fn finish(&self, of: &Partial, rng: impl CryptoRng) -> Result<Vec<u8>, Error> {
        let d = digest(&of.job, &of.from, &of.to, &of.gave, of.count, &of.list);
        let tape = self.family.last(&cells(&d), Some(&of.proof))?;
        self.last.prove(&tape, rng)
    }

    /// Forges a `join` + `finish` proof WITHOUT any prover-side guards or `tape.wrong()` checks,
    /// returning `(circuit_rejected, forged_final_proof)` so tests can verify BOTH that the
    /// circuit's own constraints reject the cheating witness AND that the real Binius verifier
    /// rejects the resulting forged proof bytes even if a cheating prover skips every guard.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn forge_join_and_finish(
        &self,
        a: &Partial,
        b: &Partial,
        from: &[u8; 32],
        mid: &[u8; 32],
        to: &[u8; 32],
        left_gave: &[u8; 32],
        right_gave: &[u8; 32],
        left_count: u32,
        right_count: u32,
        job: &[u8; 32],
        list: &[u8; 32],
        mut rng: impl CryptoRng,
    ) -> Result<(bool, Vec<u8>), Error> {
        let both = Some([&a.proof, &b.proof]);
        let check = |kin: &Kin| {
            join_step(
                kin,
                JoinWitness {
                    left_gave,
                    right_gave,
                    from,
                    mid,
                    to,
                    left_count,
                    right_count,
                    job,
                    list,
                },
                both,
            )
        };
        // 1. Check whether the join circuit's own constraints (ignoring Rust pre-checks) fail.
        let circuit_rejected = self.family.prove(self.alike.len(), check, &mut rng).is_err();
        // 2. Ignore the constraint failure like a cheating prover and emit a forged Binius proof anyway.
        let forged_join = self
            .family
            .prove_unchecked(self.alike.len(), self.family.name(), check, &mut rng)?;
        let gave = combine_gave(left_gave, right_gave);
        let total_count = left_count.wrapping_add(right_count);
        let d = digest(job, from, to, &gave, total_count, list);
        let tape = self.family.last(&cells(&d), Some(&forged_join))?;
        let forged_final = self.last.prove_unchecked(&tape, &mut rng);
        Ok((circuit_rejected, forged_final))
    }

    /// Forges a leaf `take` + `finish` proof WITHOUT checking `folded::verify` or `tape.wrong()`,
    /// so tests can verify the leaf circuit's own constraints reject a tampered `What::Slice` statement.
    #[doc(hidden)]
    pub fn forge_take_and_finish(
        &self,
        step: &Step<'_>,
        list: &[u8; 32],
        mut rng: impl CryptoRng,
    ) -> Result<(bool, Vec<u8>), Error> {
        let says = [&step.shows[..], list].concat();
        let pin = folded::pin(What::Slice, step.proof.size).ok_or("a size that there isn't")?;
        let root = cells(&pin.root);
        let found = self.alike.iter().enumerate().find_map(|(i, a)| {
            let fits = a.any.form == pin.form;
            let at = a.roots.iter().position(|r| r[..] == root[..]);
            at.filter(|_| fits).map(|at| (i, a, at))
        });
        let (member, a, at) = found.ok_or("a circuit that isn't in the list")?;
        let check = |_: &Kin| a.take(&says, Some((at, &step.proof.proof)));
        let circuit_rejected = self.family.prove(member, check, &mut rng).is_err();
        let forged_take = self.family.prove_unchecked(member, self.family.name(), check, &mut rng)?;
        let d = digest(&step.job(), &step.from(), &step.to(), &step.gave(), 1, list);
        let tape = self.family.last(&cells(&d), Some(&forged_take))?;
        let forged_final = self.last.prove_unchecked(&tape, &mut rng);
        Ok((circuit_rejected, forged_final))
    }

    /// Folds an entire sequence of contiguous slice steps into one proof.
    pub fn prove(&self, steps: &[Step<'_>], list: &[u8; 32], mut rng: impl CryptoRng) -> Result<Vec<u8>, Error> {
        if steps.is_empty() {
            return Err("an empty slice chain".into());
        }
        let mut all: Vec<Partial> = steps
            .iter()
            .map(|s| self.take(s, list, &mut rng))
            .collect::<Result<_, _>>()?;
        while all.len() > 1 {
            let mut next = Vec::with_capacity(all.len().div_ceil(2));
            for chunk in all.chunks(2) {
                match chunk {
                    [a, b] => next.push(self.join(a, b, &mut rng)?),
                    [only] => next.push(only.clone()),
                    _ => unreachable!(),
                }
            }
            all = next;
        }
        self.finish(&all[0], rng)
    }
}

/// Verifies a `SliceChain` proof for `(job, from_state, to_state, gave, step_count, list_known_by)`.
pub fn verify(
    job: &[u8; 32],
    from: &[u8; 32],
    to: &[u8; 32],
    gave: &[u8; 32],
    step_count: u32,
    list_known_by: &[u8; 32],
    proof: &[u8],
) -> Result<(), Error> {
    if step_count == 0 {
        return Err("a slice chain must have at least one step".into());
    }
    let d = digest(job, from, to, gave, step_count, list_known_by);
    let pin = folded::slice_chain_pin().ok_or("this checker has no circuit for slice chains in its list")?;
    let checker = Checker::new(pin.form.clone(), pin.root, LAST, true);
    checker
        .verify(&cells(&d), proof)
        .map_err(|e| format!("not proved by the slice chain circuit in this checker's list: {e}").into())
}

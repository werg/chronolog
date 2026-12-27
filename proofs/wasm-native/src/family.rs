//! Folds that take each other's proofs, also those of their own kind: a run that contains another run's proof, which contains a third one's, and so on (docs/WASM_NATIVE_FOLDING.md).
//!
//! A circuit can't have its own root inside of it. So what all members of a family say begins with the *family*: the root of a tree over the roots of their pinned columns. A member that takes a proof
//! checks that the proof's circuit is in that tree, whichever it is, and that the proof says the same family. Whoever has a proof of a family that he knows then knows it of all proofs below. All members
//! have tables of the same sizes, so one check fits for each of them.

use binius_field::Field;
use binius_verifier::config::B128;
use rand::CryptoRng;

use crate::{
    Error,
    fold::{Fold, Form, KINDS, Kind, Program, split},
    record::{self, Num, Tape, record},
    system::System,
};

/// A proof of some member, for one that takes it.
#[derive(Clone, Debug)]
pub struct Taken {
    member: usize,
    root: [B128; 2],
    others: Vec<[B128; 2]>,
    pub proof: Vec<u8>,
}

/// What a check has at hand to take proofs of the family.
pub struct Kin<'a> {
    form: &'a Form,
    system: &'a System,
    /// The levels of the tree of the members' roots.
    levels: usize,
    /// In cells: the first of the numbers that a member says.
    family: [Num; 2],
}
impl Kin<'_> {
    pub fn family(&self) -> [Num; 2] {
        self.family
    }
    /// That there is a proof by a member which says `says`. The numbers are words of 64 bits, or whatever else the members say: nothing here makes sure of that. Without a proof, the same steps over zeros.
    pub fn take(&self, says: &[Num], proof: Option<&Taken>) -> Result<(), Error> {
        let zeros = vec![[B128::ZERO; 2]; self.levels];
        let (root, member, others) = match proof {
            None => ([B128::ZERO; 2], 0, &zeros),
            Some(p) if p.others.len() == self.levels => (p.root, p.member, &p.others),
            Some(_) => return Err("a proof of another family".into()),
        };
        let numbers = [&self.family, says].concat();
        if numbers.len() != self.form.n_public {
            return Err("another number of numbers".into());
        }
        let root = root.map(Num::said);
        record::one_of(&self.family, root, member, others);
        let boundary = self.form.boundary_of(&numbers);
        let proof = proof.map(|p| [p.proof.clone()]);
        (self.system).record_by(&[root], &[], &boundary, proof.as_ref().map(|p| &p[..]))
    }
}

/// How a member's check goes, over zeros. What it says are the numbers that it makes with `Num::public`, after the family's.
pub type Dry<'a> = &'a dyn Fn(&Kin) -> Result<(), Error>;

pub struct Family {
    form: Form,
    system: System,
    members: Vec<Fold>,
    roots: Vec<[B128; 2]>,
    name: [B128; 2],
}
impl Family {
    /// `n_says`: how many numbers each member says besides the family.
    pub fn new(log_inverse_rate: usize, n_says: usize, members: &[Dry]) -> Result<Self, Error> {
        assert!(!members.is_empty());
        let levels = levels(members.len());
        let mut form = Form {
            tables: vec![],
            n_public: 2 + n_says,
        };
        // Larger tables take a little more to check, so this comes to an end soon
        let mut rows = KINDS.map(|k| (k, 1usize));
        let (system, tapes) = loop {
            let sizes = |(k, n): &(Kind, usize)| split(*n).into_iter().map(|log| (*k, log)).collect::<Vec<_>>();
            form.tables = rows.iter().flat_map(sizes).collect();
            let system = form.system(log_inverse_rate, false).with_root([0; 32]);
            let mut tapes = vec![];
            for member in members {
                tapes.push(Self::tape(&form, &system, levels, [B128::ZERO; 2], member)?);
            }
            let before = rows;
            for (kind, n) in tapes.iter().flat_map(|t| Program::new(t).n_lines()) {
                let own = rows.iter_mut().find(|(k, _)| *k == kind).expect("a kind");
                own.1 = own.1.max(n);
            }
            let fits = |t: &Tape| Program::within(t, &form.tables).is_some();
            if rows == before || tapes.iter().all(fits) {
                break (system, tapes);
            }
        };
        let members: Vec<Fold> = tapes
            .iter()
            .map(|t| Fold::within(t, log_inverse_rate, false, &form.tables))
            .collect();
        let roots: Vec<_> = members.iter().map(|m| cells(m.root())).collect();
        let (_, name) = record::path(&padded(&roots), 0);
        Ok(Self {
            form,
            system,
            members,
            roots,
            name,
        })
    }

    fn tape(
        form: &Form,
        system: &System,
        levels: usize,
        name: [B128; 2],
        check: impl FnOnce(&Kin) -> Result<(), Error>,
    ) -> Result<Tape, Error> {
        let (out, tape) = record(|| {
            let family = name.map(Num::public);
            // Some row has to read each number, also of a member that takes no proof
            family.iter().for_each(|n| {
                n.halves();
            });
            check(&Kin {
                form,
                system,
                levels,
                family,
            })
        });
        out?;
        assert_eq!(tape.public.len(), form.n_public, "what a member says");
        Ok(tape)
    }

    /// What stands for all circuits of the family.
    pub fn name(&self) -> [B128; 2] {
        self.name
    }
    pub fn form(&self) -> &Form {
        &self.form
    }
    pub fn committed_words(&self) -> usize {
        self.system.committed_words()
    }

    /// A proof by one member. `check` does what the member's own check does, with the proofs and numbers.
    pub fn prove(
        &self,
        member: usize,
        check: impl FnOnce(&Kin) -> Result<(), Error>,
        rng: impl CryptoRng,
    ) -> Result<Taken, Error> {
        let tape = self.own_tape(self.name, check)?;
        let proof = self.members[member].prove(&tape, rng)?;
        Ok(self.taken(member, proof))
    }
    /// The same without looking whether it holds, for tests.
    pub fn prove_unchecked(
        &self,
        member: usize,
        name: [B128; 2],
        check: impl FnOnce(&Kin) -> Result<(), Error>,
        rng: impl CryptoRng,
    ) -> Result<Taken, Error> {
        let tape = self.own_tape(name, check)?;
        let proof = self.members[member].prove_unchecked(&tape, rng);
        Ok(self.taken(member, proof))
    }
    fn own_tape(
        &self,
        name: [B128; 2],
        check: impl FnOnce(&Kin) -> Result<(), Error>,
    ) -> Result<Tape, Error> {
        Self::tape(&self.form, &self.system, levels(self.members.len()), name, check)
    }
    fn taken(&self, member: usize, proof: Vec<u8>) -> Taken {
        let (others, _) = record::path(&padded(&self.roots), member);
        Taken {
            member,
            root: self.roots[member],
            others,
            proof,
        }
    }

    /// The check of one proof of the family, by whichever member, in a fold that can hide: what such a fold says is `says` alone. The family is a constant of it, so its root stands for all.
    pub fn last(&self, says: &[B128], proof: Option<&Taken>) -> Result<Tape, Error> {
        let (out, tape) = record(|| {
            let kin = Kin {
                form: &self.form,
                system: &self.system,
                levels: levels(self.members.len()),
                family: self.name.map(Num::from),
            };
            kin.take(&says.iter().map(|x| Num::public(*x)).collect::<Vec<_>>(), proof)
        });
        out.map(|()| tape)
    }
}
fn cells(root: [u8; 32]) -> [B128; 2] {
    [0, 1].map(|i| B128::new(u128::from_le_bytes(root.as_chunks::<16>().0[i])))
}
/// Of the tree over so many members.
fn levels(members: usize) -> usize {
    members.next_power_of_two().ilog2() as usize
}
/// Places that no member has are zero, and nobody knows columns with that root.
fn padded(roots: &[[B128; 2]]) -> Vec<[B128; 2]> {
    let mut all = roots.to_vec();
    all.resize(1 << levels(roots.len()), [B128::ZERO; 2]);
    all
}

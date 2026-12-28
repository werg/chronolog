//! One proof of any number of folded ones (`folded`), whoever made them: for whoever takes in many runs at once. It hides nothing new and shows nothing new, since what it takes are proofs that hide
//! already, and whoever makes it needs no secret.
//!
//! What it says is one digest of the list of what they say ([`digest`]), so there is one circuit for lists of any length, and a checker makes the digest from the list itself. The proofs are taken one by
//! one and joined in pairs by a family of circuits (`family`), and a last fold checks the one that is left.

use binius_verifier::config::B128;
use rand::CryptoRng;

use crate::{
    Error,
    family::{Dry, Family, Kin, Taken},
    fold::{Checker, Fold, Form},
    folded::{self, Folded, LAST, MIDDLE, Pin, What},
    record::{self, Num},
};

/// What one of the proofs says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// That the program that is known by `program` has a run with this name.
    Run { name: [u8; 32], program: [u8; 32] },
    /// That what a program is known by belongs to a module.
    Translation { program: [u8; 32] },
    /// That there is a run with this name which uses no modules but those of the list that is known by `list`.
    Process { name: [u8; 32], list: [u8; 32] },
}
impl Entry {
    fn what(&self) -> What {
        match self {
            Self::Run { .. } => What::Run,
            Self::Translation { .. } => What::Translation,
            Self::Process { .. } => What::Process,
        }
    }
    fn says(&self) -> Vec<u8> {
        match self {
            Self::Run { name, program } => [*name, *program].concat(),
            Self::Translation { program } => program.to_vec(),
            Self::Process { name, list } => [*name, *list].concat(),
        }
    }
}

/// What a digest is of. It stands first in what is hashed, in 16 bytes, so nothing of one kind can be read as one of another. 4 is for the modules of a list (`listed`).
const PAIR: u128 = 3;
fn label(what: What) -> u128 {
    match what {
        What::Run => 1,
        What::Translation => 2,
        What::Process => 5,
        What::Slice => unreachable!("slices are folded by SliceChain"),
    }
}
fn hash(label: u128, of: &[u8]) -> [u8; 32] {
    blake3::hash(&[&label.to_le_bytes()[..], of].concat()).into()
}
fn cells(of: &[u8]) -> Vec<B128> {
    let all = of.as_chunks::<16>().0.iter();
    all.map(|c| B128::new(u128::from_le_bytes(*c))).collect()
}
/// The digests in one row, joined in pairs until one is left. One without a partner goes up as it is.
fn joined<T: Clone, E>(mut all: Vec<T>, mut join: impl FnMut(&T, &T) -> Result<T, E>) -> Result<Option<T>, E> {
    while all.len() > 1 {
        let pairs = all.chunks(2).map(|two| match two {
            [a, b] => join(a, b),
            one => Ok(one[0].clone()),
        });
        all = pairs.collect::<Result<_, _>>()?;
    }
    Ok(all.pop())
}
/// What stands for a list, in this order. None for an empty one.
pub fn digest(of: &[Entry]) -> Option<[u8; 32]> {
    let all = of.iter().map(|e| hash(label(e.what()), &e.says())).collect();
    let Ok(one) = joined(all, |a, b| Ok::<_, std::convert::Infallible>(hash(PAIR, &[*a, *b].concat())));
    one
}

/// The same in cells, for a check that is written down.
fn record_digest(label: u128, of: &[Num]) {
    let all = [&[Num::from(B128::new(label))], of].concat();
    record::hash_of(&all)
        .iter()
        .for_each(|n| Num::public(n.value()).equals(n));
}

/// Circuits whose proofs have the same form, so that one check fits all of them.
struct Alike {
    what: What,
    any: Checker,
    roots: Vec<[B128; 2]>,
}
impl Alike {
    /// The check of a proof by one of these circuits, and that this is the digest of what it says.
    fn take(&self, says: &[u8], proof: Option<(usize, &[u8])>) -> Result<(), Error> {
        let says: Vec<Num> = cells(says).into_iter().map(Num::said).collect();
        let words: Vec<Num> = says.iter().flat_map(Num::halves).collect();
        let at = proof.map_or(0, |p| p.0);
        let root = self.roots[at].map(Num::said);
        let mut all = self.roots.clone();
        // The rest of a tree. Nobody knows columns with that root
        all.resize(all.len().next_power_of_two(), [B128::new(0); 2]);
        let (others, top) = record::path(&all, at);
        record::one_of(&top.map(Num::from), root, at, &others);
        let boundary = self.any.form.boundary_of(&words);
        let proof = proof.map(|p| [p.1.to_vec()]);
        (self.any.system).record_by(&[root], &[], &boundary, proof.as_ref().map(|p| &p[..]))?;
        record_digest(label(self.what), &says);
        Ok(())
    }
}
fn pair(kin: &Kin, digests: [&[u8; 32]; 2], proofs: Option<[&Taken; 2]>) -> Result<(), Error> {
    let said = digests.map(|d| cells(d).into_iter().map(Num::said).collect::<Vec<_>>());
    for (i, said) in said.iter().enumerate() {
        kin.take(said, proofs.map(|p| p[i]))?;
    }
    record_digest(PAIR, &said.concat());
    Ok(())
}

/// What makes such proofs. It takes a minute or so to make.
pub struct Batch {
    alike: Vec<Alike>,
    family: Family,
    last: Fold,
}
/// A proof of a part of the list, for [`Batch::join`] and [`Batch::finish`].
#[derive(Clone)]
pub struct Partial {
    digest: [u8; 32],
    proof: Taken,
}
impl Batch {
    pub fn new() -> Result<Self, Error> {
        let this = Self::of(&folded::all_pins()?)?;
        if folded::batch_pin() != Some(&this.pin()) {
            return Err("folded.pins is of another source: nobody would take these proofs".into());
        }
        Ok(this)
    }
    pub(crate) fn of(pins: &[(What, Pin)]) -> Result<Self, Error> {
        let mut alike: Vec<Alike> = vec![];
        for (what, pin) in pins {
            if *what == What::Slice {
                continue;
            }
            let root = <[B128; 2]>::try_from(cells(&pin.root)).expect("32 bytes");
            match alike.iter_mut().find(|a| a.what == *what && a.any.form == pin.form) {
                Some(a) => a.roots.push(root),
                None => alike.push(Alike {
                    what: *what,
                    any: Checker::new(pin.form.clone(), pin.root, LAST, true),
                    roots: vec![root],
                }),
            }
        }
        let family = {
            let take = alike
                .iter()
                .map(|a| move |_: &Kin| a.take(&vec![0; a.what.len()], None));
            let take: Vec<_> = take.collect();
            let join = |kin: &Kin| pair(kin, [&[0; 32]; 2], None);
            let members = take.iter().map(|t| t as Dry).chain([&join as Dry]);
            Family::new(MIDDLE, 2, &members.collect::<Vec<_>>())?
        };
        let last = Fold::new(&family.last(&[B128::new(0); 2], None)?, LAST, true);
        Ok(Self {
            alike,
            family,
            last,
        })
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

    /// Takes in one proof. It is an error if it doesn't hold.
    pub fn take(&self, of: &Entry, proof: &Folded, rng: impl CryptoRng) -> Result<Partial, Error> {
        let (what, says) = (of.what(), of.says());
        folded::verify(what, &says, proof)?;
        let pin = folded::pin(what, proof.size).ok_or("a size that there isn't")?;
        let root = cells(&pin.root);
        let found = self.alike.iter().enumerate().find_map(|(i, a)| {
            let fits = a.what == what && a.any.form == pin.form;
            let at = a.roots.iter().position(|r| r[..] == root[..]);
            at.filter(|_| fits).map(|at| (i, a, at))
        });
        let (member, a, at) = found.ok_or("a circuit that isn't in the list")?;
        let check = |_: &Kin| a.take(&says, Some((at, &proof.proof)));
        Ok(Partial {
            digest: hash(label(what), &says),
            proof: self.family.prove(member, check, rng)?,
        })
    }
    /// What the one says, then what the other does.
    pub fn join(&self, a: &Partial, b: &Partial, rng: impl CryptoRng) -> Result<Partial, Error> {
        let both = Some([&a.proof, &b.proof]);
        let check = |kin: &Kin| pair(kin, [&a.digest, &b.digest], both);
        Ok(Partial {
            digest: hash(PAIR, &[a.digest, b.digest].concat()),
            proof: self.family.prove(self.alike.len(), check, rng)?,
        })
    }
    /// The proof that leaves the prover.
    pub fn finish(&self, of: &Partial, rng: impl CryptoRng) -> Result<Vec<u8>, Error> {
        let tape = self.family.last(&cells(&of.digest), Some(&of.proof))?;
        self.last.prove(&tape, rng)
    }
    /// All of it, for a list.
    pub fn prove(&self, of: &[(Entry, &Folded)], mut rng: impl CryptoRng) -> Result<Vec<u8>, Error> {
        let taken = of.iter().map(|(entry, proof)| self.take(entry, proof, &mut rng));
        let taken = taken.collect::<Result<Vec<_>, _>>()?;
        let one = joined(taken, |a, b| self.join(a, b, &mut rng))?;
        self.finish(&one.ok_or("an empty list")?, rng)
    }
}

/// Whether this is a proof that all of the list holds, by the circuit of this source.
pub fn verify(of: &[Entry], proof: &[u8]) -> Result<(), Error> {
    let digest = digest(of).ok_or("an empty list")?;
    let pin = folded::batch_pin().ok_or("this checker has no circuit for batches in its list")?;
    let checker = Checker::new(pin.form.clone(), pin.root, LAST, true);
    let held = checker.verify(&cells(&digest), proof);
    held.map_err(|e| format!("not proved by the circuit that this checker has in its list: {e}").into())
}

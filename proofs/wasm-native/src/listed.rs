//! A list of modules with the roots of their lines and first cells (`known`), and how a fold shows that the roots which it took for granted are on it, without a word about which.
//!
//! Whoever checks such a fold has the digest of a list. He either made the list himself, from the modules, or has it from where he trusts it. It is never the proof that brings it: anybody can make a
//! root of lines that no module has.

use binius_verifier::config::B128;

use crate::{
    Error,
    known::Module,
    record::{self, Num},
    wide::Root,
};

/// The tree over the list has room for so many entries, as a power of two. It is the same for every list, so a circuit doesn't depend on how many there are.
pub const LEVELS: usize = 12;
/// Stands first in what an entry's digest is of, beside the numbers that `batch` has there.
const MODULE: u64 = 4;

/// Where the lines of a module are made to run, which they depend on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Beside {
    /// With what closes a run and nothing else.
    Nothing = 1,
    /// With the system: a program, or a library. Which one it is stands in what the system is told of it.
    System = 2,
    /// The same in slices.
    Slices = 3,
}

/// What a root is of, besides the module: a circuit has room for modules of one form, so it takes no other root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Form {
    pub beside: Beside,
    /// Rows of the table of lines and of that of cells, as powers of two.
    pub log_rows: [usize; 2],
    pub log_inverse_rate: usize,
}
impl Form {
    fn label(&self) -> B128 {
        let of = [self.beside as usize, self.log_rows[0], self.log_rows[1], self.log_inverse_rate];
        assert!(of.iter().all(|n| *n < 256));
        let form = of.iter().fold(0, |all, n| all << 8 | *n as u128);
        B128::new(form << 64 | MODULE as u128)
    }
}

/// A module, by the hash that a run knows it by, and one of its roots. One of several forms has several entries. So has a library: its lines are others where a program of the run has exceptions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub module: [u8; 32],
    pub form: Form,
    pub root: Root,
}
impl Entry {
    /// `hash`: the module's. It isn't looked at whether the cells say the same.
    pub fn new(hash: [u8; 32], beside: Beside, module: &Module, log_inverse_rate: usize) -> Self {
        let form = Form {
            beside,
            log_rows: module.log_rows,
            log_inverse_rate,
        };
        Self {
            module: hash,
            form,
            root: module.pin(log_inverse_rate).root,
        }
    }
    fn digest(&self) -> [B128; 2] {
        let label = u128::from(self.form.label()).to_le_bytes();
        cells(blake3::hash(&[&label[..], &self.module, &self.root].concat()).into())
    }
}
fn cells(of: [u8; 32]) -> [B128; 2] {
    [0, 1].map(|i| B128::new(u128::from_le_bytes(of.as_chunks::<16>().0[i])))
}

/// Entries in some order, which the digest depends on.
#[derive(Clone, Debug, Default)]
pub struct List {
    entries: Vec<Entry>,
}
impl List {
    pub fn new(entries: Vec<Entry>) -> Result<Self, Error> {
        if entries.len() > 1 << LEVELS {
            return Err("more modules than a list has room for".into());
        }
        Ok(Self { entries })
    }
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }
    /// Where the entry with this root is.
    pub fn find(&self, form: Form, root: &Root) -> Option<usize> {
        self.entries.iter().position(|e| e.root == *root && e.form == form)
    }
    /// The leaves of the tree. Nobody knows what has the digest zero, which those have that are empty.
    fn digests(&self) -> Vec<[B128; 2]> {
        let mut all: Vec<_> = self.entries.iter().map(Entry::digest).collect();
        all.resize(1 << LEVELS, [B128::new(0); 2]);
        all
    }
    /// What stands for the list.
    pub fn digest(&self) -> [B128; 2] {
        record::path(&self.digests(), 0).1
    }
    /// The same as bytes.
    pub fn known_by(&self) -> [u8; 32] {
        let [a, b] = self.digest().map(|half| u128::from(half).to_le_bytes());
        [a, b].concat().try_into().expect("32 bytes")
    }

    /// For modules of a run, by their places on the list, what a fold needs to show that they are there.
    pub fn show(&self, places: &[usize]) -> Result<Vec<Shown>, Error> {
        let digests = self.digests();
        let one = |place: &usize| {
            let entry = self.entries.get(*place).ok_or("a place that the list hasn't")?;
            Ok(Shown {
                entry: *entry,
                place: *place,
                others: record::path(&digests, *place).0,
            })
        };
        places.iter().map(one).collect()
    }
}

/// An entry and its way up to the digest.
#[derive(Clone, Debug)]
pub struct Shown {
    pub entry: Entry,
    pub place: usize,
    pub others: Vec<[B128; 2]>,
}

/// A module of the list, in cells, which only the prover knows.
pub struct Listed {
    pub module: [Num; 2],
    pub root: [Num; 2],
}
/// That the list with this digest has an entry of this form: the module and the root that it has. Without one, the same steps over zeros.
pub fn record(digest: &[Num; 2], form: Form, shown: Option<&Shown>) -> Result<Listed, Error> {
    let zeros = [B128::new(0); 2];
    let none = vec![zeros; LEVELS];
    let (module, root, place, others) = match shown {
        None => (zeros, zeros, 0, &none),
        Some(s) if s.others.len() == LEVELS => (cells(s.entry.module), cells(s.entry.root), s.place, &s.others),
        Some(_) => return Err("a list of another size".into()),
    };
    let (module, root) = (module.map(Num::said), root.map(Num::said));
    let own = record::hash_of(&[&[Num::from(form.label())][..], &module, &root].concat());
    record::one_of(digest, own, place, others);
    Ok(Listed { module, root })
}

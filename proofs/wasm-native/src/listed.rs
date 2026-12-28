//! The list of a run's modules by the roots of their lines and first cells (`known`), and how a fold says which one it is of.
//!
//! Whoever checks such a fold makes the list himself, from the modules or from roots that he trusts. It is never the proof that brings it: anybody can make a root of lines that no module has. Each entry
//! stands for one place of the run, and the circuit has the places in this order, so nobody can say that a module is somewhere else, there twice, or not there.

use binius_verifier::config::B128;

use crate::{
    known::Module,
    record::{self, Num},
    wide::Root,
};

/// Stands first in every entry, beside the numbers that `batch` has there.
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
    /// With the system, in a run whose proofs are folded: they have another rate, and a module has tables of one of a few sizes ([`crate::folded::rooted`]).
    Folded = 4,
    /// In slices whose proofs are folded: lowered with `slices` sites, at the folded rate and fixed table sizes.
    FoldedSlice = 5,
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

/// A module, by one of its roots. The hash that a run knows it by is among its cells. One of several forms has several entries. So has a library: its lines are others where a program of the run has exceptions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub form: Form,
    pub root: Root,
}
impl Entry {
    pub fn new(beside: Beside, module: &Module, log_inverse_rate: usize) -> Self {
        let form = Form {
            beside,
            log_rows: module.log_rows,
            log_inverse_rate,
        };
        Self {
            form,
            root: module.root(log_inverse_rate),
        }
    }
}

/// The modules of a run by their places, from place 1 on. All that a proof says of them is the digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List(pub Vec<Entry>);
impl List {
    /// What stands for the list, as bytes: BLAKE3 over all entries.
    pub fn known_by(&self) -> [u8; 32] {
        let entry = |e: &Entry| [&u128::from(e.form.label()).to_le_bytes()[..], &e.root].concat();
        blake3::hash(&self.0.iter().flat_map(entry).collect::<Vec<_>>()).into()
    }
}

/// The digest of the list with these roots, each in a cell and of the form that its place has: which place it is and which form are constants of the circuit.
pub fn record(forms: impl Iterator<Item = Form>, roots: &[[Num; 2]]) -> [Num; 2] {
    let all = forms.zip(roots).flat_map(|(form, root)| [Num::from(form.label()), root[0], root[1]]);
    let all: Vec<_> = all.collect();
    assert_eq!(all.len(), 3 * roots.len(), "a form for each place");
    record::hash_of(&all)
}

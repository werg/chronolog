//! The state tree of Chronolog's logs and ledgers (docs/STATE_TREE.md): maps, lists and values under one 32-byte root.
//!
//! - `node` and `keys` are all a circuit needs to build the same nodes.
//! - `Store` holds trees, whole or in part. `Store::open_witness` takes nodes somebody handed over and refuses them unless they make the
//!   expected root; `get` and `edit` then work as on the whole tree, and what was not handed over is `Error::Missing`.
//! - `DenseList` is a list that stays in memory as flat rows, for states that change a lot.
//!
//! packages/state-tree has the same rules once more, small and slow, as the oracle of the tests.
#![no_std]
extern crate alloc;

pub mod allowance;
pub mod cbor;
pub mod dense;
pub mod hash;
pub mod keys;
pub mod layout;
pub mod nodes;
pub mod seat;
mod store;
mod witness;

pub use dense::{DenseList, Touched, Trace};
pub use hash::node;
pub use layout::{depth, empties, record, Key, Kind, EMPTY, MAX_COUNT, MAX_DEPTH};
pub use store::{Edit, EditKey, EditKeys, Id, Keys, StateKeys, Store, What};
pub use witness::{Answer, Limits};

pub type Digest = [u8; 32];
/// The format's name, as a header names it beside the root.
pub const FORMAT: &str = "chronolog/state-tree/v1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The part with this digest would have to be known, and was not handed over. An answer rather than a fault.
    Missing(Digest),
    /// These nodes are refused.
    Witness(&'static str),
    /// An edit that makes no sense: through a place that is not there, twice at one place, past the end of a list, or with a wrong key among those of the edit.
    Edit(&'static str),
    /// None of the state's keys that were given opens the place with this digest. Never a verdict: this device lacks one.
    Key(Digest),
    /// Bytes that are no value in the kernel's canonical encoding.
    Value(&'static str),
    /// The witness would show places of entries that nobody asked for, and the caller did not allow it.
    Neighbour,
    /// There is no room here. Never a verdict: another device may well do it.
    Memory,
}

pub type Result<T> = core::result::Result<T, Error>;

/// Room for `more` in a vector whose size others choose. Doubles it, or takes just enough when that is too much.
pub(crate) fn room<T>(all: &mut alloc::vec::Vec<T>, more: usize) -> Result<()> {
    all.try_reserve(more).or_else(|_| all.try_reserve_exact(more.max(all.len() / 16))).map_err(|_| Error::Memory)
}
pub(crate) fn push<T>(all: &mut alloc::vec::Vec<T>, one: T) -> Result<()> {
    if all.len() == all.capacity() {
        room(all, 1)?;
    }
    all.push(one);
    Ok(())
}

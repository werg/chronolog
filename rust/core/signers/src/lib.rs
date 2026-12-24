//! Who signs for a log (docs/AUTHORITY_MODEL.md §2.11): its lists, whose keys make the next step, and what one step makes of them.
//!
//! packages/authority/src/signers.ts has the same rule for whoever folds a log. This one is for those who only read it: other logs, programs,
//! Postgres. So it leaves out what a step says of votes and of who orders. Both read the same vectors, and `tools/compare-rust.ts` puts
//! random chains to both.
#![no_std]
extern crate alloc;

/// Hashes, and the canonical CBOR under them.
pub mod hash;
mod rule;

pub use hash::{changes_hash, list_hash, now_hash, start_hash, step_hash};
pub use rule::{ask, goes_over, list_of, say, stands_alone, Refused};

use alloc::{collections::BTreeMap, collections::BTreeSet, string::String, vec::Vec};

/// A key's id, a step's hash, the id of an entry.
pub type Id = [u8; 32];

/// The end of a right that has none, in minutes.
pub const NO_END: u64 = u32::MAX as u64;
/// The most keys a list or the devices have.
pub const MAX_SIGNERS: usize = 256;
pub const MAX_CHANGES: usize = 16;
pub const MAX_HELPERS: usize = 16;
/// Who counts the days: so many at most.
pub const MAX_COUNTERS: usize = 8;
/// Above so many signers a log always needs its full number.
pub const MAX_WITHOUT: usize = 16;
/// The most one key of a list counts for: sums of a whole list are exact in every language.
pub const MAX_WEIGHT: u64 = u32::MAX as u64;
/// How many steps without both proofs there are at most while the first of them can be gone back over.
pub const MAX_FORMER: usize = 4;
/// The most steps of any kind that can be gone back over at a time.
pub const MAX_BEFORE: u64 = 64;

/// The end of the time in which a step that a sign-in alone made can be gone back over: there is none.
pub const NEVER: u64 = (1 << 53) - 1;

/// A step by its number and its hash.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Step {
    pub number: u64,
    pub hash: Id,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quorum {
    Majority,
    All,
    Any,
    Weight(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    pub quorum: Quorum,
    /// With how many left nothing final becomes open again; none: the usual.
    pub least: Option<u64>,
    pub liars: u64,
    pub span_ms: Option<u64>,
    /// Whether an entry is in on equal votes.
    pub tie_in: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signer {
    pub weight: u64,
    /// The end of its right in minutes.
    pub until: u64,
    /// The number of the step that let it in.
    pub since: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct List {
    pub rules: String,
    pub settings: Settings,
    pub signers: BTreeMap<Id, Signer>,
    /// What the settings come to for these signers.
    pub need: u64,
    pub least: u64,
    pub liars: u64,
    pub total: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof {
    Passkey,
    Code,
}

/// The owner's keys behind a step: passkey, recovery code, more than half of the devices. In a group only `half`: as many as it needs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Keys {
    pub passkey: bool,
    pub code: bool,
    pub half: bool,
}

/// People who together stand in for the recovery code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Helpers {
    pub weights: BTreeMap<Id, u64>,
    pub threshold: u64,
}

/// Whose keys make the next step. What a step's hash covers beside the lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Now {
    /// With the number of the step that let each in.
    pub devices: BTreeMap<Id, u64>,
    pub proofs: BTreeMap<Id, Proof>,
    pub helpers: Option<Helpers>,
    /// Who counts the days of what waits: at least half of them have to say that they are over. None: nobody does.
    pub by: BTreeSet<Id>,
    pub wait_ms: u64,
    /// So many devices of a group make a step at once; none: one owner.
    pub need: Option<u64>,
    /// Keys that handed on their place, each with the one that stands there now: whoever removes the former removes that one.
    pub handed: BTreeMap<Id, Id>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Former {
    pub number: u64,
    pub until_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signers {
    pub step: Step,
    /// The keys behind the last step, by which it stands against another one after the same list.
    pub keys: Keys,
    /// Steps without both proofs that a stronger one can still take the place of, and until when. `NEVER`: nothing but a sign-in stands behind it (`stands_alone`).
    pub former: Vec<Former>,
    pub now: Now,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Remove(Vec<Id>),
    Admit {
        key: Id,
        lists: BTreeMap<String, u64>,
        until: Option<u64>,
    },
    Proofs {
        proofs: BTreeMap<Id, Proof>,
        helpers: Option<Helpers>,
    },
    Service {
        key: Id,
        with: Option<Id>,
    },
    Days {
        by: BTreeSet<Id>,
        wait_ms: u64,
    },
    Need(Option<u64>),
    List {
        list: String,
        settings: Settings,
    },
    /// Who orders these domains, in canonical bytes written as hex. It only counts for the hash here.
    Orders(BTreeMap<String, String>),
    /// Up to when the votes named decide a domain whose voters are too few by now. The log itself looks after it.
    GoesOn(BTreeMap<String, (u64, Vec<Id>)>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Word {
    Yes,
    No,
    /// Of whoever counts the days: nobody stopped it from then to then.
    Waited {
        from: u64,
        to: u64,
    },
}

/// What the log knows a key as. `Held`: a keyring that the service has too. `Again`: a device of somebody who has one of those asked about beside it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Device,
    Again,
    Keyring,
    Held,
    Orders,
}

/// Something asked for, after the list in force.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ask {
    pub after: u64,
    pub changes: Vec<Change>,
    pub author: Id,
    pub yes: BTreeSet<Id>,
    pub no: BTreeSet<Id>,
    /// Since when one of the owner's keys stands behind it.
    pub since: Option<u64>,
    /// Who of `Now::by` said that the days are over.
    pub over: BTreeSet<Id>,
}

/// What a step changed, as it was before.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Before {
    pub hash: Id,
    /// The fact that asked for the step.
    pub ask: Id,
    pub keys: Keys,
    pub at: u64,
    pub signers: Signers,
    pub lists: BTreeMap<String, List>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub signers: Signers,
    pub lists: BTreeMap<String, List>,
    pub asks: BTreeMap<Id, Ask>,
    /// By the number of each step since the oldest in `former`.
    pub before: BTreeMap<u64, Before>,
}

impl State {
    /// The state a log begins with.
    pub fn first(now: Now, lists: BTreeMap<String, List>) -> State {
        State {
            signers: Signers {
                step: Step::default(),
                keys: Keys::default(),
                former: Vec::new(),
                now,
            },
            lists,
            asks: BTreeMap::new(),
            before: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Waits,
    Stopped,
    /// A late yes, to a step that nothing but a sign-in stood behind.
    Confirmed,
    Step(Step),
}

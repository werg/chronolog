//! The program of the `he` domain (docs/HOMOMORPHIC.md §12), a batch program of Chronolog's (docs/BATCH_PROGRAMS.md).
//!
//! **Nothing is settled by anything but `f + 1` seats that said the same** (§5.5). The program sees no other domain and no clock. What it can see by itself it checks:
//! who signed, whose turn it is, whether a box is what its coins give, whether a budget has room.
//!
//! ```text
//! entry.rs     a payload: [name of the record, the record]
//! fold.rs      run(ctx, state, fact) -> what it changes, or why not. A pure function; it calls the others
//! ceremony.rs  an epoch's seeds (§5.4), without any state or bytes around it
//! tally.rs     who said what on one subject
//! subject.rs   what the program keeps of an epoch, a key, a label and a job
//! state.rs     where that lies, and the changes of one entry, which count together or not at all
//! work.rs      how much fuel a payload may take, from its bytes alone
//! message.rs   what the runner asks and is answered
//! module.rs    the runner's words, and the module's door (wasm32 only)
//! ```
//!
//! # Where things lie
//!
//! The rows that others read are those of §12.3. Beside them, for the program alone, each value a byte string:
//!
//! | Path | What |
//! |---|---|
//! | `of`, eid, kid, lid or jobRef | `Subject` |
//! | `held`, number, `is` | `Epoch` |
//! | `held`, number, `eks`, seat | the seat's ML-KEM key |
//! | `held`, number, `ranks` or `complaints`, piece | the ceremony |
//! | `held`, number, `deals`, seat ‖ deal ‖ piece | a deal's commitments and the hashes of its boxes, until ready |
//! | `held`, number, `lacks`, seat | the ranks that it lacks |
//! | `held`, number, `votes`, ref ‖ kind ‖ part | tallies of 8 ranks each |
//! | `ends`, end of the tail ‖ number | the epochs that are kept |
//! | `sweep`, number, table ‖ key | rows outside `held` that go with the epoch |
//! | `past`, number | it was swept, and never begins again |
pub mod ceremony;
pub mod entry;
pub mod fold;
pub mod message;
#[cfg(target_arch = "wasm32")]
mod module;
pub mod state;
pub mod subject;
pub mod tally;
pub mod work;

/// Why an entry is refused. It then changes nothing and is no post (§5.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct No(pub &'static str);

/// Bytes that are no entry of this program, for good.
pub const MALFORMED: No = No("malformed");
/// Not signed by the seat that it names, or that one is convicted.
pub const AUTHOR: No = No("author");
/// The epoch is not kept here, or not in the state that this needs.
pub const EPOCH: No = No("epoch");
/// A deal that is not the seat's next one, or of a subset whose turn it does not have.
pub const TURN: No = No("turn");
/// A box that there is none of, or not those that are owed.
pub const BOX: No = No("box");
/// A subset that the seat is not in, or that there is none of.
pub const RANK: No = No("rank");
/// Something that it rests on is not settled yet.
pub const EARLY: No = No("early");
/// This seat said so before, or there is nothing in it that still counts.
pub const AGAIN: No = No("again");
/// It was taken in, refused or settled already.
pub const KNOWN: No = No("known");
/// Nobody asked for that, or it is not of this kind.
pub const UNKNOWN: No = No("unknown");
/// A request that stood elsewhere than its scope says.
pub const SCOPE: No = No("scope");
/// The entry does not declare the content that it names.
pub const CONTENT: No = No("content");
/// It differs from what follows from the state: commitments, a header, a count.
pub const DIFFERS: No = No("differs");

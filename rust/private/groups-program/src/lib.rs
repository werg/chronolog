//! The program `groups` (docs/PRIVATE_COMPUTE_PHASE2-4.md §6.6), a batch program (docs/BATCH_PROGRAMS.md): runs whose input is split among seats, so that none of them can read it. So far among **three named seats**, of which one may
//! be dishonest. Any two of them together can read the input, and whoever asks is told so with their names.
//!
//! ```text
//! entry.rs    a payload: [name, …]
//! ask.rs      a request: read from its canonical JSON, and taken in
//! deal.rs     what the owners of the data deal to the seats
//! named.rs    the life of a run among three who were named
//! rules.rs    what becomes of a try by the words of its seats, when there is another, and that keys serve once. Proved in proof/
//! state.rs    a request and its tries as they are kept
//! fold.rs     run(ctx, state, fact) -> what it changes, or why nothing
//! work.rs     how much fuel a payload may take, from its bytes alone
//! message.rs  what the runner asks and is answered
//! ```
//!
//! Canonical CBOR, rows and the module's door are the files of `../tasks-program`, and not copies of them. Who can read under which `runs`, and what a domain asks at least, is the crate `runs`'s.
//!
//! # Entries
//!
//! CBOR lists. An id and a hash are 32 bytes, a time is in ms, `seat` is 0, 1 or 2 in the order of the request. `try` counts from 0.
//!
//! | Entry | By | Does |
//! |---|---|---|
//! | `["serve", key, provider]` | anybody | offers to be a seat. `key`: 1,184 bytes of ML-KEM-768, to which owners seal. `provider`: a hash that names whose machines it runs on, or null. Nobody checks that |
//! | `["leave"]` | a seat | isn't asked any more. What it was asked before goes on |
//! | `["ask", request]` | the asker | `request`: the bytes of the canonical JSON that its id is the hash of (ask.rs). The entry declares the work and the circuit. All three seats serve, and it isn't below the domain's minimum |
//! | `["deal", id, try, [name, name, name], file]` | each owner | declares `file`, a `chronolog-split-dealing/v1` for this try. The names are those of its keys. Also ahead, for tries to come |
//! | `["done", id, try, [hash, hash, hash]]` | a seat | all checks passed, and these are the names, as content, of what the three seats give out |
//! | `["fail", id, try, why]` | a seat | it doesn't go on. `why` is one of `entry::WHY` |
//! | `["gone", id, try, seat]` | another seat | it doesn't go on, since that one is silent |
//! | `["again", id, try]` | asker, owner or seat | the next try, after `try` failed or ran out of time |
//! | `["give", id]` | a seat | declares the file whose hash stands for it in what two agreed on |
//! | `["clear", id]` | the asker; 30 days after its last try ran out of time anybody | takes the request away and makes room. It can't be asked again |
//!
//! # A run
//!
//! ```text
//! ask ─► every owner deals ─► the seats compute and check ─► done, done ─► give, give, give
//!              ▲                          └─► fail, gone, or time runs out ─► again ─┐
//!              └─────────────────────────────────────────────────────────────────────┘ at most `redos` times
//! ```
//!
//! - **Nobody gives out anything before the try is done here, and that is final in the log.** Done are two with the same hash. One of them is honest, and that one's checks passed. After it there is no failing and no other try. So *at
//!   most one try of a request ever opens*. If seats gave out their parts right after their own checks, a dishonest one could say `fail` then, and whoever gets the output would have that of this try and of the next, for which
//!   owners may deal other data. What goes to the asker is sealed to the request's `reply`, and what goes to somebody else to them, so the log shows neither.
//! - **Every try has its own dealing with three new keys.** One seat then has two parts of three of each, and that is nothing. The program refuses a name that this owner used for this request before. A name has the draft and the
//!   number of the part in it: that one key serves as two parts, or in two requests, isn't seen here, and the owner's device has to draw them anew.
//! - **The same three in every try.** No entry has a place for others, and a request with others is another one, for which every owner deals again or doesn't. So a try that went wrong never lets anybody new read.
//! - **One `fail` ends a try.** A dishonest seat can stop any run anyway, by cheating in it. `redos` says how often.
//! - **A seat is named as gone** (`words`) only if both others miss it. Which one cheated in a failed check nobody is told: with three that can't be known.
//! - An owner who is away holds up a try that they haven't dealt for. Whoever wants to be away deals ahead for all tries.
//!
//! **This program moves nothing and gives no right.** What is done with an output is another entry, and for a power that a group's decision has see §5.6 there. Rewards are the contract `group_work`'s.
//!
//! # Rows
//!
//! | Path | What |
//! |---|---|
//! | `run`, id | `Run::to_val` |
//! | `request`, id, piece | the JSON of the request, up to 4,096 bytes each |
//! | `past`, draft id | it was asked once |
//! | `count`, asker, or nothing for all, or the text `seats` | how many there are |
//! | `seat`, id of the seat | `[key, provider]` |
//! | `dealt`, id, try ‖ owner | `[file, [name, name, name]]`, `file` as `cas:sha256-…` |
//! | `words`, id, try | what the seats said, and who is missed by both others (`state::sayings_to_val`) |
//! | `given`, id, seat | the file, as `cas:sha256-…` |
//!
//! A try, an owner (the place in the request's list) and a seat are one byte each, and so is a piece.
//!
//! # Config
//!
//! `[dealMs, runMs, askers, [c, named, providers]]`: how long owners have for a try's dealings, and seats from the last of them to `done`; who may ask; and the domain's minimum: how many have to be withstood, whether seats may be named,
//! and at how many declared providers they are. A seat that declared none counts for none. No `askers`: everybody whose entries get here. That is for a private domain, since the runner asks for no right of the log.
//!
//! # Not here yet
//!
//! Drawn groups (§6): they need a seed that the program can be shown, and are refused with `no_seed`. With them come replaced seats, resharing and the pair in dispute.
pub mod ask;
#[path = "../../tasks-program/src/cbor.rs"]
pub mod cbor;
mod deal;
pub mod entry;
pub mod fold;
pub mod message;
#[cfg(target_arch = "wasm32")]
#[path = "../../tasks-program/src/module.rs"]
mod module;
mod named;
pub mod rules;
pub mod state;
pub mod work;

/// Who signs, a request, a hash: 32 bytes.
pub type Id = [u8; 32];

/// Why an entry is refused. It then changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct No(pub &'static str);

/// Bytes that are no entry of this program, for good.
pub const MALFORMED: No = No("malformed");
/// That isn't for whoever signed it.
pub const AUTHOR: No = No("author");
/// This was asked already. What is to run again is another request, with a `reply` of its own.
pub const KNOWN: No = No("known");
/// The asker has 64 requests, or there are 1,024, or as many seats.
pub const FULL: No = No("full");
/// A request that isn't split.
pub const MODE: No = No("mode");
/// Nobody draws groups here.
pub const NO_SEED: No = No("no_seed");
/// One of the three doesn't serve.
pub const SEAT: No = No("seat");
/// It is below what this domain asks at least.
pub const BELOW: No = No("below");
/// The entry doesn't declare the file that it names.
pub const CONTENT: No = No("content");
/// There is no such request, or the seat didn't serve.
pub const UNKNOWN: No = No("unknown");
/// It isn't this try's turn: it is over, is still to come, or there is none.
pub const ATTEMPT: No = No("try");
/// It was done or said already.
pub const AGAIN: No = No("again");
/// A key of this dealing served before.
pub const REUSED: No = No("reused");
/// Somebody still has to deal.
pub const DEALT: No = No("dealt");
/// Too late.
pub const TIME: No = No("time");
/// The request is done, or this try has failed.
pub const OVER: No = No("over");
/// The try still runs.
pub const RUNNING: No = No("running");
/// There were as many tries as the request allows.
pub const REDOS: No = No("redos");

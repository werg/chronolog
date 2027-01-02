//! The program `match` (docs/HOMOMORPHIC.md §10.5), a batch program (docs/BATCH_PROGRAMS.md): the log's side of matching and scoring under a person's own
//! key between devices of one log. An answerer offers items of a shape; an asker sends a query, sealed to the answerer; the answerer counts its answers here
//! first, and only once that count is final sends them, sealed to the asker. The query and the answers are content that the program never reads.
//!
//! ```text
//! entry.rs    a payload: [name, …]
//! fold.rs     run(ctx, state, fact) -> what it changes, or why nothing
//! state.rs    rows by paths, and the changes of one entry, which count together or not at all
//! cbor.rs     canonical CBOR
//! work.rs     how much fuel a payload may take, from its bytes alone
//! message.rs  what the runner asks and is answered
//! module.rs   the runner's words, and the module's door (wasm32 only)
//! ```
//!
//! # Entries
//!
//! CBOR lists. An id, a nonce and a file are 32 bytes; a file is the root of content that the entry declares (`declared`), and the id of an ask is the file of
//! its query. The answerer of an ask is the device that made the offer it names; `by` are other devices that may count, answer and refuse for it.
//!
//! | Entry | By | Does |
//! |---|---|---|
//! | `["offer", nonce, shape, cap, all, ek, by]` | anybody, for itself | `shape`: the bytes of a `MatchShape` that §10.4 takes; `cap` answers to one asker and `all` to all of them in one period, `1 ≤ cap ≤ all < 2^32`; `ek`: the ML-KEM-768 key that queries are sealed to; `by`: up to 8 other devices. Stands in the place of its own offer before |
//! | `["withdraw"]` | whoever has an offer | takes it away. Nothing that asks it can be counted then |
//! | `["ask", answerer, nonce, file]` | anybody but the answerer | the answerer's offer now has this nonce. At most 1,024 asks to one answerer are open, and 16 of one asker |
//! | `["count", ask, n]` | the answerer or one of `by` | takes `n` answers (1 to 4,096) from the asker's count and from all: `count` holds `n`. Past `cap` or `all` it writes `refused: "budget"`, after the life of the ask `"late"`, and where the offer isn't the one asked any more `"offer"`. Each of those closes the ask, and is no refusal of the entry |
//! | `["answer", ask, file]` | the same | after a count: the answers. Closes the ask |
//! | `["refuse", ask, reason]` | the same | one of `unreadable`, `shape`, `offer`. Closes the ask; a count that was taken stays taken |
//! | `["clear", ask]` | the asker once it is closed, anybody once its life is over | takes its rows away |
//!
//! An ask is open until it is answered or refused. Whoever reads an answer or a refusal reads it from the rows, and there is one of them for each ask.
//!
//! # Why the count comes first
//!
//! Content that an entry declares is with the log's service once the entry is sent, whether the program takes the entry or not. So the answerer sends no
//! answer before a count that covers it is final: what is refused here then is a count, which gives nothing away. Each period has `used ≤ cap` for each
//! asker and `used ≤ all` for all, by `matching::take`, whatever the answerer's devices do at once.
//!
//! **An asker is a signing device.** A person with several devices in the log has a `cap` for each. What `all` bounds is what one offer gives everybody
//! together in a period.
//!
//! # Rows
//!
//! | Path | What |
//! |---|---|
//! | `offer`, answerer | `[nonce, shape, cap, all, ek, by]` |
//! | `ask`, id | `[asker, answerer, nonce, atMs]` |
//! | `open`, answerer, id | `atMs`: the open asks of an answerer |
//! | `many`, answerer | how many are open |
//! | `mine`, answerer, asker | how many of them are this asker's |
//! | `count`, id | the answers counted for it |
//! | `answer`, id | the file of the answers |
//! | `refused`, id | why there are none |
//! | `used`, answerer, asker | `[period, used]` |
//! | `all`, answerer | `[period, used]` |
//!
//! # Config
//!
//! `[periodMs, lifeMs]`: how long a period of counting is (a minute to 366 days), and how long an ask can be counted (a minute to 30 days), both by the
//! time of the entries (`atMs`). The topic is called `match`.
pub mod cbor;
pub mod entry;
pub mod fold;
pub mod message;
#[cfg(target_arch = "wasm32")]
mod module;
pub mod state;
pub mod work;

/// Who signs, an ask, a nonce, a file: 32 bytes.
pub type Id = [u8; 32];

/// Why an entry is refused. It then changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct No(pub &'static str);

/// Bytes that are no entry of this program, or numbers out of their range, for good.
pub const MALFORMED: No = No("malformed");
/// That isn't for whoever signed it.
pub const AUTHOR: No = No("author");
/// There is no such ask or offer.
pub const UNKNOWN: No = No("unknown");
/// It was done already, or the ask is closed.
pub const AGAIN: No = No("again");
/// The entry doesn't declare the file that it names.
pub const CONTENT: No = No("content");
/// The answerer has no offer with this nonce.
pub const OFFER: No = No("offer");
/// A shape that §10.4 refuses.
pub const SHAPE: No = No("shape");
/// Too many asks are open.
pub const FULL: No = No("full");
/// Nothing was counted for this ask yet.
pub const COUNT: No = No("count");
/// The ask is still open, and its life isn't over.
pub const OPEN: No = No("open");

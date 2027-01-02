//! The program `tasks` (docs/PRIVATE_COMPUTE_PHASE2-4.md §4.7), a batch program (docs/BATCH_PROGRAMS.md): standing tasks on one's own server and those of friends, with no money in it.
//! When a slot is due, whose turn it is, whether it may act and what its leaf says is `standing`'s, as in the ledger's contract.
//!
//! ```text
//! entry.rs    a payload: [name, …]
//! task.rs     the record of a task, read from its canonical JSON; what is kept of it
//! rules.rs    which beat a slot belongs to, and until when it can be asked about. Proved in proof/
//! fold.rs     run(ctx, state, fact) -> what it changes, or why nothing
//! state.rs    rows by paths, and the changes of one entry, which count together or not at all
//! shown.rs    rows of other domains that an entry shows
//! cbor.rs     canonical CBOR
//! work.rs     how much fuel a payload may take, from its bytes alone
//! message.rs  what the runner asks and is answered
//! module.rs   the runner's words, and the module's door (wasm32 only)
//! ```
//!
//! # Entries
//!
//! CBOR lists. An id, a hash and a root are 32 bytes, a time is in ms. OPENING is `[salt, fresh, result, units, output]`: a leaf without task, slot and act.
//!
//! | Entry | By | Does |
//! |---|---|---|
//! | `["begin", task]` | owner | `task`: the bytes of the canonical JSON that its id is the hash of. Its slots are those due after this. Who changes a task ends it and begins another in one write |
//! | `["end", id]` | owner | from now on nothing acts, and no slot is due |
//! | `["clear", id]` | owner, or anybody once nothing of it can be asked about | takes an ended task away and makes room. Its id is used up |
//! | `["change", id]` | owner or a seat | the entry shows the task's row in signed states, 16 at most. The first ever shown is what it starts from; each other value after it is a slot |
//! | `["beat", period, count, root, file]` | a seat of any task | the leaves of all slots whose turn came to this seat in `period`. `file`: the SHA-256 of the declared file |
//! | `["question", id, n, seat]` | owner, or another seat | asks for slot `n`. It counts as missed from now on |
//! | `["answer", id, n, OPENING, act, index, proof]` | the seat that was asked | shows the leaf in its beat. It doesn't count as missed then |
//! | `["announce", id, n, what, OPENING]` | the seat whose turn it is | says what it will do, where the task has a `waitMs`. If it doesn't do it, the next seat may say so in its turn |
//! | `["act", id, n, what, OPENING]` | the same seat | does it. `what` is the canonical JSON that the leaf's act is the hash of. This program doesn't read it |
//! | `["stop", id, n]` | owner or a seat | what was announced isn't done |
//!
//! # What an act is here
//!
//! **This program moves nothing and gives no right.** An act uses a power that the seat has in the log (docs/POWERS.md): the command that uses it stands beside `act` in one write, and then both count or neither. So a
//! second one for a slot, one out of turn, one too late or one that was stopped is refused as a whole. What the program can't see is the other command, since a batch program is told of no other. Whoever has the power can use
//! it without an `act` too. So **how much can be done is bounded by the power alone,** and a use of it beside which no `act` stands is a fault that everybody sees.
//!
//! # Beats, questions and what is missed
//!
//! Time goes in periods of `beatMs`, counted from 0. The leaf of slot `n` stands in seat `j`'s beat of the period in which its turn begins, `due + j · graceMs`. That beat is written in the period after it, and never later.
//!
//! - **A question counts as missed at once,** and the answer takes that back. So silence needs nobody who notices it.
//! - A standby can be asked only if no seat before it wrote a beat for the slot. Otherwise it had no reason to run.
//! - 256 beats of an executor are kept. A question comes only as long as all that it goes by is kept until the answer's time is over.
//! - An answer has to show the same leaf that the slot acted by.
//! - Two seats that both ran: `proved` has a row for each, and the one that counts is the lowest seat, in whatever order they came.
//! - That a result is *right* isn't judged here. Whoever can read the input runs it again and compares it with the row in `proved`.
//! - **Changes of a row that nobody shows make no slot.** The program sees only the states that it is shown. Of a map or a list it sees how many entries there are, so a task goes by a plain value.
//! - A slot of a row counts for turns and beats from when the change was shown here, and for `lateMs` from the state that has it. So nobody is late because somebody else was silent, and nobody acts on what is long past.
//!
//! # Rows
//!
//! | Path | What |
//! |---|---|
//! | `task`, id | `Task::to_val` |
//! | `record`, id, piece | the JSON of the task, up to 4,096 bytes each |
//! | `past`, id | it was begun once |
//! | `count`, owner, or nothing for all | how many tasks there are |
//! | `serves`, seat's id | in how many of them |
//! | `beats`, seat's id, period mod 256 | `[period, count, root, file]`, `file` as `cas:sha256-…` |
//! | `slot`, id, n | `[when the state was finished, when it was shown]`, of a task that goes by a row |
//! | `acted`, id, n | `[seat, leaf, at, "announced", "done" or "stopped"]` |
//! | `asked`, id, n ‖ seat | until when the answer may come. Later than that it is missed for good |
//! | `proved`, id, n ‖ seat | `[result, units, output, act]` |
//!
//! `n` is 8 bytes, the highest first, and a seat one.
//!
//! # Config
//!
//! `[beatMs, answerMs, owners]`: one beat for all executors, how long an answer may take, and who may begin tasks. No `owners`: everybody whose entries get here. That is for a private domain, since the runner asks for no right of the
//! log, and in a public one a stranger could take up all the room. `beatMs` stays as it is as long as the topic does: kept beats and questions are counted in it.
pub mod cbor;
pub mod entry;
pub mod fold;
pub mod message;
#[cfg(target_arch = "wasm32")]
mod module;
pub mod rules;
pub mod shown;
pub mod state;
pub mod task;
pub mod work;

/// Who signs, a task, a hash: 32 bytes.
pub type Id = [u8; 32];

/// Why an entry is refused. It then changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct No(pub &'static str);

/// Bytes that are no entry of this program, for good.
pub const MALFORMED: No = No("malformed");
/// That isn't for whoever signed it.
pub const AUTHOR: No = No("author");
/// This task was begun already. What is to begin again is another task.
pub const KNOWN: No = No("known");
/// The owner has 64 tasks, or there are 1,024.
pub const FULL: No = No("full");
/// It ends more than 366 days from now.
pub const UNTIL: No = No("until");
/// The task has ended.
pub const OVER: No = No("over");
/// The task still runs, or can still be asked about.
pub const RUNNING: No = No("running");
/// There is no such task, seat, question or announcement.
pub const UNKNOWN: No = No("unknown");
/// Too early, or too late.
pub const TIME: No = No("time");
/// It was done already.
pub const AGAIN: No = No("again");
/// The entry doesn't declare the file that it names.
pub const CONTENT: No = No("content");
/// The task has no slot with this number, or not for this seat.
pub const SLOT: No = No("slot");
/// It is another seat's turn, or this one had no reason to run.
pub const TURN: No = No("turn");
/// The task may not act, or not with so many bytes.
pub const ACT: No = No("act");
/// It has to be announced first; or there is nothing to wait for.
pub const WAIT: No = No("wait");
/// The act was stopped.
pub const STOPPED: No = No("stopped");
/// It isn't what was announced or done before.
pub const DIFFERS: No = No("differs");
/// That leaf isn't shown to stand in the beat it belongs to.
pub const PROOF: No = No("proof");
/// The entry shows no state of the task's row that is new here.
pub const SHOWN: No = No("shown");

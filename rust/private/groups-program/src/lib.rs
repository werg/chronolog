//! The program `groups` (docs/PRIVATE_COMPUTE_PHASE2-4.md §6.6), a batch program (docs/BATCH_PROGRAMS.md): runs whose input is split among seats, so that none of them can read it. Either among **three named seats**, of which one may
//! be dishonest: any two of them together can read the input, and whoever asks is told so with their names. Or in a **drawn group** of `n`, of which any `k` can.
//!
//! ```text
//! entry.rs    a payload: [name, …]
//! ask.rs      a request: read from its canonical JSON, and taken in
//! deal.rs     what the owners of the data deal to the seats
//! named.rs    the life of a run among three who were named
//! rules.rs    what becomes of a try by the words of its seats, when there is another, and that keys serve once; which seeds count, what a group agreed on, and how many may be replaced, and until when a name without a person holds. Proved in proof/
//! shown.rs    what the log's authority says, as an entry shows it
//! names.rs    a proof that somebody is in the log, without who it is
//! stand.rs    who may be drawn, who is there, and the seeds
//! drawn.rs    a request with a drawn group, until its owners dealt
//! epoch.rs    what a drawn group says of a try that failed and settles, who steps in, and the shares that are dealt anew
//! state.rs    a request and its tries as they are kept
//! fold.rs     run(ctx, state, fact) -> what it changes, or why nothing
//! work.rs     how much fuel a payload may take, from its bytes alone
//! message.rs  what the runner asks and is answered
//! ```
//!
//! Canonical CBOR, rows and the module's door are the files of `../tasks-program`, and not copies of them. Who can read under which `runs`, and what a domain asks at least, is the crate `runs`'s. Who is drawn, who comes
//! next and how likely such a group can read is the crate `chronolog-draw`'s.
//!
//! # Entries
//!
//! CBOR lists. An id and a hash are 32 bytes, a time is in ms, `seat` is 0, 1 or 2 in the order of the request. `try` counts from 0.
//!
//! | Entry | By | Does |
//! |---|---|---|
//! | `["serve", key, provider]` | anybody | offers to be a seat. `key`: 1,184 bytes of ML-KEM-768, to which owners seal. `provider`: a hash that names whose machines it runs on, or null. Nobody checks that |
//! | `["leave"]` | a seat | isn't asked any more. What it was asked before goes on |
//! | `["ask", request]` | the asker | `request`: the bytes of the canonical JSON that its id is the hash of (ask.rs). The entry declares the work and the circuit. All three seats serve, all outputs go to `reply`, and it isn't below the domain's minimum |
//! | `["deal", id, try, [name, name, name], file]` | each owner | declares `file`, a `chronolog-split-dealing/v1` for this try. The names are those of its keys. Also ahead, for tries to come |
//! | `["done", id, try, [hash, hash, hash]]` | a seat | all checks passed, and these are the names, as content, of what the three seats give out |
//! | `["fail", id, try, why]` | a seat | it doesn't go on. `why` is one of `entry::WHY` |
//! | `["gone", id, try, seat]` | another seat | it doesn't go on, since that one is silent |
//! | `["again", id, try]` | asker, owner or seat | the next try, after `try` failed or ran out of time |
//! | `["give", id]` | a seat | declares the file whose hash stands for it in what two agreed on |
//! | `["clear", id]` | the asker; 30 days after its last try ran out of time anybody | takes the request away and makes room. It can't be asked again |
//!
//! For drawn groups, where `epoch` counts from 0 and a seat is its place in the group:
//!
//! | Entry | By | Does |
//! |---|---|---|
//! | `["stand", class, key, provider, number]` | a device of the log | offers to be drawn. `class`: `"short"` or `"steady"`. `number`: the first of its chain (`stand::before`). It shows whose device it is: `m/accounts/<id>` of the authority's registers, not older than a day, and no agent's. With `hidden` it is by any key, and shows a proof of names.rs in place of that row. Each person stands once |
//! | `["prove"]` | whoever stands, with `hidden` | shows a newer proof of the same person, so that the name goes on over the end of its season. That can be done in its last week |
//! | `["there", hour, [[name, number], …]]` | anybody | those who show their number for that hour were there, up to 64 |
//! | `["seed"]` | anybody | it shows `validators.draw` of the authority's registers: `from`, `seed` and `made`. Somebody has to do so each hour |
//! | `["lapsed", name]` | anybody | that one was away for a week, or the entry shows that it is no device of the log any more, or its proof ran out |
//! | `["draw", id]` | anybody | the group, once there is the seed for it |
//! | `["share", id, file]` | each owner | declares the dealing to the group |
//! | `["halt", id, try, rounds]` | a seat that computes | it stopped after so many rounds, or waited in vain in the last of them. Null: others stopped, and it has as many rounds as the first of them |
//! | `["tell", id, try, file]` | a seat | declares what it says of the try: who computes, once all of them halted, and who stands by, once all of those told. The program doesn't read it |
//! | `["word", id, epoch, try, said]` | a seat | `said` as in `entry::heard`. It counts once `k` say the same |
//! | `["renew", id, epoch, file]` | a holder of this epoch | declares its dealing to the seats of the next one |
//! | `["keep", id, untilMs]` | the asker | the group stays for a task, a year at most. Only `steady` |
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
//! - **A seat's key is that of the ask** (`keys`). Owners seal to it and the seats know each other by it, so a seat that leaves or serves with another key since changes nothing for a run that was asked before. It needs the
//!   secret of the old key until then.
//! - **Two of the three outputs are enough** for whoever asked: each has in it by what the third part is known (`output.ts` of `packages/derivations/src/split`). So nobody can keep back what two agreed on.
//! - An owner who is away holds up a try that they haven't dealt for. Whoever wants to be away deals ahead for all tries.
//!
//! # A drawn group
//!
//! ```text
//! ask ─► draw ─► every owner deals ─► the seats compute ─► done, by k ─► give
//!                                           │     ▲
//!       halt, by all who compute ─► tell, by all ─► pair, cheat or gone, by k ─► who stood by steps in
//! ```
//!
//! A group that stays deals its shares anew each day, and once it has no spare left. Then the next of the draw come to the seats that are out: at least `2c + 1` holders deal ─► `took`, by `k` of the next epoch.
//!
//! - **The seed comes after all that it decides.** Who is there for an hour, and for `next` the request with its owners, is dated a margin before anybody can know the seed. The program sees dates and not what is final: `marginMs` has to be longer
//!   than the log takes to close. A seed without numbers of its own hour is known in advance, and is passed over. So nobody is drawn in a log of fewer than 16 who validate.
//! - **A seat's key is that of the draw** (`sealing`), as with named seats. Whoever lies down or stands with another key before they computed changes nothing, and needs the old key's secret until the run is over.
//! - **Nobody chooses who is there.** Anybody may bring the numbers that others left out.
//! - **Another try has the shares of the same dealing.** All `n` have some, the first `2c + 1` that aren't out compute, and the others stand by. So who stands by steps in with what they have, and nobody gets to know more than before.
//! - **A seat is given to another only together with new shares.** To deal them takes `2c + 1` seats, as many as to compute. So a run that lost more seats than it had spares can't be saved by anybody from the queue, and it has failed. That is why
//!   only a group that stays fills its seats, and does so as soon as the last spare computes. Never more than a quarter of the group comes in this way.
//! - **Out is who `k` seats say is out** (`found`), and so at least one honest one. `cheat`: this one lied, and its person stands for no group for a month. `pair`: one of the two did. `gone`: it said nothing in time, or what it has doesn't fit,
//!   which can be the owner's fault. Who is out can still say `word`s: with `k = c + 1` no more than `c` liars settle nothing, and the honest one of a pair is heard.
//! - **All who compute halt before anybody tells,** so that all speak of the same rounds: what a seat says of a try it may say once. A seat that doesn't halt or doesn't tell is called gone by the others.
//! - Every owner deals once. **A failed try that names nobody ends the run with its time.** To ask again is a new request and a new draw, and the risk of both adds up.
//! - How likely the group can read is at most `risk5` if 5% of all who stand lie, for the group as drawn. What newcomers add to a group that stays a device reckons before it seals (`risk_of` with a quarter of the group replaced).
//! - **Whether a dealing is right the program can't see.** The seats find out by the lines of the crate `shares`, and then say `took`, `gone` or nothing.
//!
//! **This program moves nothing and gives no right.** What is done with an output is another entry, and for a power that a group's decision has see §5.6 there. Rewards are the contract `group_work`'s.
//!
//! # Rows
//!
//! | Path | What |
//! |---|---|
//! | `run`, id | `Run::to_val` |
//! | `keys`, id | `[key, key, key]`: those with which the seats served when it was asked. It stays as it is |
//! | `request`, id, piece | the JSON of the request, up to 4,096 bytes each |
//! | `past`, draft id | it was asked once |
//! | `count`, asker, or nothing for all, or the text `seats` | how many there are |
//! | `seat`, id of the seat | `[key, provider]` |
//! | `dealt`, id, try ‖ owner | `[file, [name, name, name]]`, `file` as `cas:sha256-…` |
//! | `words`, id, try | what the seats said, and who is missed by both others (`state::sayings_to_val`) |
//! | `given`, id, seat | the file, as `cas:sha256-…` |
//!
//! Of drawn groups:
//!
//! | Path | What |
//! |---|---|
//! | `stand`, name | `[key, person]` |
//! | `chain`, name | `[steady, provider, number, hour, calls, since, until]`. `until`: when its proof runs out, and null without `hidden` |
//! | `person`, hash of the account, or the mark of a proof | the name that they stand with |
//! | `barred`, the same | until when they can't stand, with any name |
//! | `pass`, day, mark | it served. Days are counted from 1970. Yesterday's are still there |
//! | `call`, hour, class | how many were there, and with a piece after the class 64 of them: name and provider |
//! | `seed`, hour | the seed of it; `last` has `[from, made]` of the newest draw that was shown |
//! | `group`, id | `drawn::Group::to_val` |
//! | `sits`, id, epoch | name and provider of each seat; `queue`, id: of those who come after them |
//! | `sealing`, id, seat | the key with which whoever sits there stood when they got the seat. Nothing if they stood no more, and then the seat is out. It stays as it is until the seat goes to another |
//! | `whose`, id, seat | the person of that name, as in `person`. With the key, and as long |
//! | `shared`, id, owner | the file; `renewed`, id, epoch, seat: the same |
//! | `halts`, id | for each seat null, or `[rounds]` with null for who stopped since others did. Of this try |
//! | `told`, id, seat | the file, as `cas:sha256-…`. Of this try |
//! | `found`, id, try | what a failed try came to, as it was said: `["pair", seat, seat]`, `["cheat", seat]` or `["gone", seat, …]`. Four bytes of the try. It stays |
//! | `word`, id, epoch | a hash for each seat or null; `took`: the same, by the seats of an epoch about what they got |
//! | `basis`, id | from which seats the shares in force were made |
//! | `outputs`, id | the hash of what each seat gives out, or null |
//!
//! An hour is eight bytes, an epoch four. Files of an epoch stay until the one after the next begins. A try, an owner (the place in the request's list) and a seat are one byte each, and so is a piece.
//!
//! # Config
//!
//! `[dealMs, runMs, askers, [c, named, providers, risk5], marginMs, hidden, offers]`: how long owners have for a try's dealings, and seats from the last of them to `done`; who may ask; and the domain's minimum: how many have to be withstood, whether seats may be named,
//! and at how many declared providers they are, and the greatest risk of a drawn group, 16 bytes in parts of 2^95. A seat that declared none counts for none. No `askers`: everybody whose entries get here, as often as they like with keys that they make. That is for a private domain, since the runner asks for no right of the log.
//! Everybody can read it all by `groups/config/1`.
//!
//! `marginMs`: so long after its date an entry is taken to be final, a day at most.
//!
//! `hidden`: people stand without saying who they are, and without `askers` they ask so too, each eight times a day. Whoever reads the log then sees names, and not whose they are. It takes a public domain: in a private one nobody gets in with a key that
//! the log doesn't know. One `groups` stands in a domain, since a mark is for the domain and two of them would show whose names belong together. What it doesn't hide is in the table of §5.7.
//!
//! `offers`: up to four `[c, d, redos]`, and then no other drawn group is taken (`offer`) and nobody names seats. What a request withstands everybody sees, in its text, in who computes and in the size of its dealing, and the seats couldn't compute without
//! knowing it. So it isn't hidden. Instead all who ask have the same, or one of a few, and what one of them wanted isn't in the log at all (docs/PRIVATE_COMPUTE.md §12.8). Empty: everybody asks for what they like.
//!
//! # Not here yet
//!
//! Outputs for the log or for somebody else than who asked, from named seats (§5.6): no seat makes any, so a request for them is refused. A drawn group may be asked for them, and the sessions of `packages/derivations/src/split` refuse that.
//!
//! That somebody without a name pays or is paid: nothing is paid here at all, and what the ledger needs for it is in §5.7.
pub mod ask;
#[path = "../../tasks-program/src/cbor.rs"]
pub mod cbor;
mod deal;
pub mod drawn;
pub mod entry;
mod epoch;
pub mod fold;
pub mod message;
#[cfg(target_arch = "wasm32")]
#[path = "../../tasks-program/src/module.rs"]
mod module;
mod named;
mod names;
pub mod rules;
mod shown;
pub mod stand;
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
/// There is no seed that this could be drawn by: not yet, or the log's members don't draw.
pub const NO_SEED: No = No("no_seed");
/// Something of it is to go to others than who asked, and no seat does that yet.
pub const OPENS: No = No("opens");
/// One of the three doesn't serve.
pub const SEAT: No = No("seat");
/// It is below what this domain asks at least.
pub const BELOW: No = No("below");
/// This domain offers a few tolerances, and it is none of them.
pub const OFFER: No = No("offer");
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
/// Too late, or too early.
pub const TIME: No = No("time");
/// The request is done, or this try has failed.
pub const OVER: No = No("over");
/// The try still runs, or others have to speak first.
pub const RUNNING: No = No("running");
/// There were as many tries as the request allows.
pub const REDOS: No = No("redos");
/// It doesn't show whose device that is, by a state of the last day, or that somebody of the log has this name.
pub const PERSON: No = No("person");
/// Somebody of theirs cheated in a group.
pub const BARRED: No = No("barred");
/// A number isn't the next of its chain.
pub const NUMBER: No = No("number");
/// Something of it goes to others, so the group has to come from a seed after the request.
pub const NOW: No = No("now");
/// Too few seats for that, or not all that it names dealt.
pub const FEW: No = No("few");
/// Only for a group that stays, or only for one that doesn't.
pub const KEPT: No = No("kept");

//! The module as the runner calls it: `alloc` for a message, `call`, and the runner's words for the state (docs/BATCH_PROGRAMS.md, "The words").
//! Every call begins with the memory that the module was compiled with.
use crate::{counts::take, gained::*, index, lines::{Narrowed, Sought}, may::*, rows::*, state::*, voters::Poll};
use alloc::{vec, vec::Vec};
use chronolog_grants::{Count, Limit};
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;

mod raw {
    #[link(wasm_import_module = "state")]
    extern "C" {
        pub fn topic(name: *const u8, size: usize) -> u32;
        pub fn get(topic: u32, path: *const u8, size: usize) -> i32;
        pub fn answer(to: *mut u8);
        pub fn list(topic: u32, path: *const u8, size: usize, most: u32, after: *const u8, after_size: usize) -> i32;
        pub fn set(topic: u32, path: *const u8, size: usize, value: *const u8, value_size: usize);
        pub fn drop(topic: u32, path: *const u8, size: usize);
    }
}

/// Enough for some dozens of facts in one change. A call that needs more lets the memory grow, and then the runner has to make a new one.
const ARENA: usize = 768 << 10;
#[repr(align(16))]
struct Room(UnsafeCell<[u8; ARENA]>, UnsafeCell<(usize, usize)>, UnsafeCell<usize>);
unsafe impl Sync for Room {}
/// Memory is only taken: a call is short, and the next one begins anew.
#[global_allocator]
static ROOM: Room = Room(UnsafeCell::new([0; ARENA]), UnsafeCell::new((0, 0)), UnsafeCell::new(0));
unsafe impl GlobalAlloc for Room {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let (at, end) = &mut *self.1.get();
        if *end == 0 {
            (*at, *end) = (self.0.get() as usize, self.0.get() as usize + ARENA)
        }
        let from = at.next_multiple_of(layout.align());
        if layout.size() <= *end - from.min(*end) {
            *at = from + layout.size();
            *self.2.get() = (*self.2.get()).max(*at);
            return from as *mut u8;
        }
        let pages = layout.size().div_ceil(1 << 16).max(core::arch::wasm32::memory_size(0));
        let old = core::arch::wasm32::memory_grow(0, pages);
        if old == usize::MAX {
            return core::ptr::null_mut();
        }
        (*at, *end) = ((old << 16) + layout.size(), (old + pages) << 16);
        (old << 16) as *mut u8
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        let (at, _) = &mut *self.1.get();
        // What was taken last goes back, as a list does that grows
        if p as usize + layout.size() == *at {
            *at = p as usize
        }
    }
}
/// The part of the room that this call never took, as `from << 32 | to`: it is still as it was compiled, so the runner puts back everything but this.
#[no_mangle]
pub extern "C" fn untouched() -> u64 {
    let (start, taken) = (ROOM.0.get() as usize, unsafe { *ROOM.2.get() });
    ((start.max(taken) as u64) << 32) | (start + ARENA) as u64
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

/// The steps to a row: its table and, in it, what the key is made of. `None` stands for the end of a prefix.
fn path(key: &[u8]) -> Vec<u8> {
    let (table, rest) = (key[0], &key[1..]);
    let mut steps: Vec<(u8, &[u8])> = vec![(1, match table {
        WHO => b"who",
        CONDITION => b"rules",
        VOICES => b"voices",
        HELD => b"held",
        index::IN => b"in",
        index::GIVEN => b"given",
        TOPIC => b"topics",
        POWER => b"powers",
        index::FROM => b"from",
        _ => b"keys",
    })];
    let at = match table {
        WHO => 1,
        index::IN => 4,
        index::KEYS => 32,
        // Whose voice: a set, or a word and a place with its zero (`index.rs`)
        VOICES if rest.first() == Some(&index::IN_SET) => 5,
        VOICES => rest.iter().skip(5).position(|b| *b == 0).map_or(rest.len(), |n| n + 6),
        // What a loan hangs on, and its id
        index::FROM if rest.len() >= 64 => rest.len() - 32,
        // A place has no zero in it, nor has the word beside it
        HELD | index::GIVEN => rest.iter().position(|b| *b == 0).unwrap_or(rest.len()),
        _ => rest.len(),
    }
    .min(rest.len());
    let gap = matches!(table, HELD | index::GIVEN) as usize;
    if at > 0 {
        steps.push((2, &rest[..at]));
        if rest.len() > at + gap {
            steps.push((2, &rest[at + gap..]))
        }
    }
    let mut out = Vec::from((steps.len() as u32).to_le_bytes());
    for (kind, bytes) in steps {
        out.extend_from_slice(&(bytes.len() as u32 + 1).to_le_bytes());
        out.push(kind);
        out.extend(bytes)
    }
    out
}
struct Runner(u32);
fn answer(size: i32) -> Option<Vec<u8>> {
    let mut out = vec![0; usize::try_from(size).ok()?];
    unsafe { raw::answer(out.as_mut_ptr()) };
    Some(out)
}
/// The head of a CBOR value of one kind, and what it says.
fn head(major: u8, n: usize) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..=23 => vec![m | n as u8],
        24..=0xff => vec![m | 24, n as u8],
        0x100..=0xffff => [&[m | 25][..], &(n as u16).to_be_bytes()].concat(),
        _ => [&[m | 26][..], &(n as u32).to_be_bytes()].concat(),
    }
}
fn body(value: &[u8]) -> (usize, &[u8]) {
    let wide = match value[0] & 31 { 24 => 1, 25 => 2, 26 => 4, 27 => 8, _ => 0 };
    let n = if wide == 0 { (value[0] & 31) as usize } else { value[1..1 + wide].iter().fold(0, |n, b| n << 8 | *b as usize) };
    (n, &value[1 + wide..])
}
impl State for Runner {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let p = path(key);
        answer(unsafe { raw::get(self.0, p.as_ptr(), p.len()) }).map(|v| if key[0] == HELD { v } else { body(&v).1.to_vec() })
    }
    fn list(&self, prefix: &[u8]) -> Vec<Vec<u8>> {
        const MOST: u32 = 256;
        let (p, mut all, mut after) = (path(prefix), Vec::new(), Vec::new());
        loop {
            let Some(some) = answer(unsafe { raw::list(self.0, p.as_ptr(), p.len(), MOST, after.as_ptr(), after.len()) }) else { return all };
            let (mut r, mut n) = (&some[..], 0);
            while let Some((size, rest)) = r.split_first_chunk() {
                let (step, rest) = rest.split_at(u32::from_le_bytes(*size) as usize);
                after = step.to_vec();
                // Its kind goes before it, as in a path
                all.push([prefix, &step[1..]].concat());
                r = rest;
                n += 1
            }
            if n < MOST {
                return all;
            }
        }
    }
}

static mut INPUT: Vec<u8> = Vec::new();
static mut OUTPUT: Vec<u8> = Vec::new();
#[no_mangle]
pub extern "C" fn alloc(length: u32) -> *mut u8 {
    unsafe {
        INPUT = vec![0; length as usize];
        (*(&raw mut INPUT)).as_mut_ptr()
    }
}
/// Somebody of the log, or (4) somebody as a row makes them: who they are, and the row.
fn subject(r: &mut Reader) -> Subject {
    if r.0.first() != Some(&4) {
        return Subject::Of(r.who());
    }
    r.u8();
    let who = r.who();
    let n = r.u32() as usize;
    let row = Row::read(r.take(n)).unwrap_or_else(|| core::arch::wasm32::unreachable());
    Subject::As(who, row)
}
/// The same with the powers that they go by, and by no others: how many (u16, none: by any), and their ids (32 each).
fn asker(r: &mut Reader, side: &Side) -> Reach {
    let who = subject(r);
    side.reach_of(&who).limited(&r.ids())
}
/// The kinds of narrowings that whoever asks reads: how many (u16, none: a line with conditions doesn't count), and the name of each (size u16, name).
/// Whoever takes uses names `COUNTED`, which is empty.
fn kinds(r: &mut Reader) -> Vec<Vec<u8>> {
    (0..r.u16()).map_while(|_| r.1.then(|| r.bytes().to_vec())).collect()
}
/// Whose people are asked first: 0, or 1 and the place, as every place its size (u16) and its name.
fn from(r: &mut Reader) -> Option<Vec<u8>> {
    (r.u8() == 1).then(|| r.bytes().to_vec())
}
/// A change, all numbers little-endian:
///
/// ```text
/// author  32
/// by      n u16, then n ids (32 each)    the powers that the author goes by, and no others. None: any
/// at      i64
/// along   n u16, then n keys (32 each)
/// facts   n u16, then n of
///           1  key 32, person 32     a sign-in service says that the key is this person's
///           2  key 32, person 32     it was said before, and the key waits
///           3  who, set u32          they showed what brings them into the set
///           4  agent 32, person 32   the person was asked to answer for the agent, and says yes
/// edits   n u32, then n of: key (size u16, bytes), 0 (the row goes) or 1, size u32, the row
/// met     n u16, then n ids (32 each)    the rules that are met, in any order
/// from    0, or 1 and a place (size u16, name)
/// proposed  u8    1: it is only to be proposed, and a rule that its author meets by using a word is asked too
/// who     1, set u32 | 2, person 32 | 3, key 32
/// ```
fn change(r: &mut Reader) -> Change {
    let (author, by, at, along) = (r.id(), r.ids(), r.i64(), r.ids());
    let facts = (0..r.u16())
        .map(|_| match r.u8() {
            1 => Fact::Vouched { key: r.id(), person: r.id() },
            2 => Fact::Asked { key: r.id(), person: r.id() },
            3 => Fact::Shown { who: r.who(), set: r.u32() },
            4 => Fact::Answers { agent: r.id(), person: r.id() },
            _ => core::arch::wasm32::unreachable(),
        })
        .collect();
    let edits: Vec<_> = (0..r.u32())
        .map(|_| {
            let key = r.bytes().to_vec();
            (key, (r.u8() == 1).then(|| { let n = r.u32() as usize; r.take(n).to_vec() }))
        })
        .collect();
    Change { author, by, at, along, facts, edits: Edits::from(edits), met: r.ids(), from: from(r), proposed: r.u8() == 1 }
}
/// One `agree` of a rule at a time, which need not be in force: its place (size u16, name), `at` i64, which of the rule's ways it is (u8), and the rule as a place
/// would have it alone (size u32, `read_rules`).
fn poll(r: &mut Reader) -> (Vec<u8>, i64, Rule, usize) {
    let (place, at, way) = (r.bytes().to_vec(), r.i64(), r.u8() as usize);
    let n = r.u32() as usize;
    let rule = read_rules(r.take(n)).and_then(|mut rules| rules.pop()).unwrap_or_else(|| core::arch::wasm32::unreachable());
    (place, at, rule, way)
}

/// The first byte says what is asked. Where a rule takes the word of several people, all but 3, 4 and 10 answer as if they had agreed.
///
/// 1: until when somebody may do this there (who, word, place; the end). 2: who may, at a time (word, time, place; each with their end).
/// 3: whether a change of rights is allowed. 4: the same, and if nothing is asked besides it is made.
/// 5: all that somebody may do at a place (each word and its end). 6: by which lines of powers they may do one thing there.
/// 7: the sets that somebody is in, however deep (each with its end). 8: every place from which on they have a word (`given`: the end, the place, and where the line begins). 9: whether the log names them, at a time.
/// 10: until when somebody may do this there by the rules that are met, and which others it takes.
/// 11: everybody who counts where enough have to agree (`poll`, then 0, or 1 and the key that asks for it; each as in 2, without an end). 12: for whom a key speaks
/// there (`poll`, the key, and 1 if what is said only lets a device of its person back in; somebody, or nothing).
/// 13: which rules are asked there, whoever acts. 14: takes one use from the counters of a line, or from none. It looks at no row.
///
/// Whoever is asked about (1, 5 to 10) is followed by the powers that they go by (`asker`). 1, 5, 6 and 8 end with the kinds of conditions that are
/// read (`kinds`). Everywhere else a line with conditions doesn't count.
///
/// ```text
/// 3, 4   asks      the change (`change`)
///        answers   0, n u16, n ids (32 each)     allowed once these rules are met too: none of them, and it is allowed (4: and made)
///                  n u16, n ids (32 each)        the powers by which it is its author's to make, of each the whole line, ascending
///                  why u8 (`Why`), size u8, who (as in a change, or nothing), word u32, the place to the end     refused, whoever agrees
/// 6      asks      who (as in 1), word u32, place (size u16, name), at i64, kinds
///        answers   n u16, then n lines in the order in which they are used: id 32 (what hangs on it: the last power, or the tied loan by which they are in
///                  where everybody has that one), until i64, the place of the first power (size u16, name),
///                  loans u8, tied u8, 0 or 1 and who lent first, n u16 and n ids (all powers, from the first), n u16 and n laws (32 each, ascending),
///                  n u16 and n conditions (as in the row of a power)
/// 10     asks      who (as in 1), word u32, n u8, n acts (u32 each), place (size u16, name), at i64,
///                  met (n u16, n ids), from (0, or 1 and a place), proposed u8 (as in a change),
///                  and nothing more, or n u16 and the n ids of one line (`links` of 6): by that one alone
///        answers   until i64, n u16, n ids (32 each)     with ids `until` is -1. With none it is the end, which may be over, or -1: nobody's agreement helps
/// 13     asks      word u32, n u8, n acts (u32 each), place (size u16, name), the place on the way to it where the power was given (size u16, name)
///        answers   n u16, n ids (32 each)     one without ways among them is a seal: nobody meets it
/// 14     asks      at u64, n u16, n of (n u64 and per u64 as in `COUNTED`, period u64, used u64), to the end: each limit, and what its counter stands at
///        answers   1, n of (period u64, used u64)     taken: what they stand at now
///                  0, again i64                       some are used up: from when on there is room, or -1 if waiting doesn't help
/// ```
///
/// The ids stand by place from `/` down, and then by id. `acts` are names that the word is done under at once (`registry` and `registry:x`, `settings.order`):
/// who has the word may, or whom a rule about one of these acts lets, and the rules about the word and about each act are asked.
#[no_mangle]
pub extern "C" fn call(_: u32, _: u32) -> u64 {
    let input = unsafe { &*(&raw const INPUT) };
    let mut r = Reader::new(input);
    let state = Runner(unsafe { raw::topic(b"/".as_ptr(), 1) });
    let mut out = Vec::new();
    let kind = r.u8();
    match kind {
        1 => {
            let side = Side::new(&state, None);
            let (who, word, place, kinds) = (asker(&mut r, &side), r.u32(), r.bytes(), kinds(&mut r));
            let sought = Sought { only: Narrowed::Read(&kinds), ..Sought::of(word, place) };
            out.extend_from_slice(&side.until_by(&who, &sought, &Counting::Aside).to_le_bytes())
        }
        2 => {
            let (word, at, place) = (r.u32(), r.i64(), r.bytes());
            for (who, until) in index::holders(&Side::new(&state, None), word, place, at) {
                out.extend(&who.key()[1..]);
                out.extend_from_slice(&until.to_le_bytes())
            }
        }
        5 => {
            let side = Side::new(&state, None);
            let (who, place, kinds) = (asker(&mut r, &side), r.bytes(), kinds(&mut r));
            for (word, until) in words(&side, &who, place, Narrowed::Read(&kinds)) {
                out.extend_from_slice(&word.to_le_bytes());
                out.extend_from_slice(&until.to_le_bytes())
            }
        }
        6 => {
            let side = Side::new(&state, None);
            let (who, word, place, at, kinds) = (asker(&mut r, &side), r.u32(), r.bytes(), r.i64(), kinds(&mut r));
            let lines = side.via(&who, word, place, at, Narrowed::Read(&kinds));
            out.extend_from_slice(&(lines.len() as u16).to_le_bytes());
            for c in &lines {
                out.extend_from_slice(&c.tie());
                out.extend_from_slice(&c.line.until.to_le_bytes());
                out.extend_from_slice(&(c.first.len() as u16).to_le_bytes());
                out.extend(&c.first);
                let head = side.head(c, place);
                out.extend_from_slice(&[c.line.loans, c.line.tied as u8, head.is_some() as u8]);
                if let Some(head) = head {
                    out.extend(&head.key()[1..])
                }
                put_ids(&mut out, &c.links);
                put_ids(&mut out, &c.laws);
                put_narrowings(&mut out, &c.only)
            }
        }
        7 => {
            for (set, until) in asker(&mut r, &Side::new(&state, None)).sets {
                out.extend_from_slice(&set.to_le_bytes());
                out.extend_from_slice(&until.to_le_bytes())
            }
        }
        8 => {
            let side = Side::new(&state, None);
            let (who, word, kinds) = (asker(&mut r, &side), r.u32(), kinds(&mut r));
            for (place, until, first) in given(&side, &who, word, Narrowed::Read(&kinds)) {
                out.extend_from_slice(&until.to_le_bytes());
                for name in [place, first] {
                    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
                    out.extend(&name)
                }
            }
        }
        9 => {
            let (who, by, at) = (subject(&mut r), r.ids(), r.i64());
            let side = Side::new(&state, None);
            let mut row = match &who {
                Subject::Of(who) => Row::clone(&side.row(who)),
                Subject::As(_, row) => row.clone(),
            };
            // (by the powers that they name, and by what a set of theirs has only if they name none)
            if !by.is_empty() {
                row.may.retain(|id| by.contains(id));
                row.sets.retain(|(set, _)| side.powers_of(&Who::Set(*set)).iter().any(|(id, _)| by.contains(id)))
            }
            out.push(named(&side, &row, at) as u8)
        }
        10 => {
            let side = Side::new(&state, None);
            let (who, word) = (asker(&mut r, &side), r.u32());
            let acts: Vec<Word> = (0..r.u8()).map(|_| r.u32()).collect();
            let (place, at, met, from, proposed) = (r.bytes(), r.i64(), r.ids(), from(&mut r), r.u8() == 1);
            let line = (!r.done()).then(|| r.ids());
            let by = line.as_ref().map_or(Use::Act, |links| Use::Line(links));
            let (until, asks) = side.may_by(&who, word, &acts, place, &Given { met: &met, from: from.as_deref(), proposed }, at, by);
            out.extend_from_slice(&until.to_le_bytes());
            put_ids(&mut out, &asks)
        }
        11 | 12 => {
            let (place, now, rule, way) = poll(&mut r);
            let Some(Way::Agree(agree)) = rule.ways.get(way) else { core::arch::wasm32::unreachable() };
            let side = Side::new(&state, None);
            let poll = Poll { side: &side, rule: &rule, agree, place: &place, now };
            let some: Vec<Who> = if kind == 11 {
                let author = (r.u8() == 1).then(|| r.id());
                poll.voters(author.as_ref()).into_vec()
            } else {
                let key = r.id();
                poll.speaks(&key, r.u8() == 1).into_iter().collect()
            };
            for who in some {
                out.extend(&who.key()[1..])
            }
        }
        13 => {
            let mut words = vec![r.u32()];
            for _ in 0..r.u8() {
                words.push(r.u32())
            }
            let (place, given) = (r.bytes(), r.bytes());
            put_ids(&mut out, &Side::new(&state, None).asks(&words, place, depth(given)))
        }
        14 => {
            let (at, mut limits, mut counts) = (r.u64(), Vec::new(), Vec::new());
            for _ in 0..r.u16() {
                limits.push(Limit { n: r.u64(), per: r.u64() });
                counts.push(Count { period: r.u64(), used: r.u64() })
            }
            match take(&limits, &mut counts, at) {
                Ok(()) => {
                    out.push(1);
                    for c in counts {
                        out.extend_from_slice(&c.period.to_le_bytes());
                        out.extend_from_slice(&c.used.to_le_bytes())
                    }
                }
                Err(again) => {
                    out.push(0);
                    out.extend_from_slice(&again.to_le_bytes())
                }
            }
        }
        3 | 4 => {
            let c = change(&mut r);
            // Only what somebody says themselves: what follows from it the module writes
            if !c.edits.keys().all(|k| Who::read(k).is_some() || (matches!(k.first(), Some(&CONDITION | &TOPIC | &POWER)) && k.len() > 1)) {
                core::arch::wasm32::unreachable()
            }
            let Verdict { refused, asks, used } = gained(&state, &c);
            match refused {
                None => {
                    out.push(0);
                    put_ids(&mut out, &asks);
                    put_ids(&mut out, &used);
                    if kind == 4 && asks.is_empty() {
                        make(&state, &c.edits)
                    }
                }
                Some(no) => {
                    out.push(no.why as u8);
                    let who = no.who.map(|w| w.key()[1..].to_vec()).unwrap_or_default();
                    out.push(who.len() as u8);
                    out.extend(&who);
                    out.extend_from_slice(&no.word.to_le_bytes());
                    out.extend(&no.place)
                }
            }
        }
        _ => {}
    }
    if !r.done() {
        core::arch::wasm32::unreachable()
    }
    let output = unsafe { &mut *(&raw mut OUTPUT) };
    *output = out;
    (output.as_ptr() as u64) << 32 | output.len() as u64
}
fn make(state: &Runner, edits: &Edits) {
    let (more, counts) = index::follow(state, edits);
    let put = |key: &[u8], value: Option<Vec<u8>>| {
        let p = path(key);
        unsafe {
            match value {
                Some(v) => raw::set(state.0, p.as_ptr(), p.len(), v.as_ptr(), v.len()),
                None => raw::drop(state.0, p.as_ptr(), p.len()),
            }
        }
    };
    for (key, value) in edits.iter().chain(more.iter()) {
        put(key, value.as_ref().map(|v| [&head(2, v.len())[..], v].concat()))
    }
    for (key, by) in counts {
        let n = state.get(&key).map_or(0, |v| body(&v).0 as i64) + by;
        put(&key, (n > 0).then(|| head(0, n as usize)))
    }
}

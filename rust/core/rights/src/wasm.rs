//! The module as the runner calls it: `alloc` for a message, `call`, and the runner's words for the state (docs/BATCH_PROGRAMS.md, "The words").
//! Every call begins with the memory that the module was compiled with.
use crate::{gained::*, index, may::*, rows::*, state::*, voters::Poll};
use alloc::{vec, vec::Vec};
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
        _ => b"keys",
    })];
    let at = match table {
        WHO => 1,
        index::IN => 4,
        index::KEYS => 32,
        // Whose voice: a set, or a word and a place with its zero (`index.rs`)
        VOICES if rest.first() == Some(&index::IN_SET) => 5,
        VOICES => rest.iter().skip(5).position(|b| *b == 0).map_or(rest.len(), |n| n + 6),
        // A place has no zero in it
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
        out.extend((bytes.len() as u32 + 1).to_le_bytes());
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
fn who(r: &mut Reader) -> Who {
    match r.u8() {
        1 => Who::Set(r.u32()),
        2 => Who::Person(r.id()),
        _ => Who::Key(r.id()),
    }
}
/// Somebody of the log, or (4) somebody as a row makes them: who they are, and the row.
fn subject(r: &mut Reader) -> Subject {
    if r.0.first() != Some(&4) {
        return Subject::Of(who(r));
    }
    r.u8();
    let who = who(r);
    let n = r.u32() as usize;
    let row = Row::read(r.take(n)).unwrap_or_else(|| core::arch::wasm32::unreachable());
    Subject::As(who, row)
}
/// Ids of rules: how many (u16), and each (32).
fn ids(r: &mut Reader) -> Vec<Id> {
    (0..r.u16()).map(|_| r.id()).collect()
}
/// Whose people are asked first: 0, or 1 and the place, as every place its size (u16) and its name.
fn from(r: &mut Reader) -> Option<Vec<u8>> {
    (r.u8() == 1).then(|| r.bytes().to_vec())
}
/// A change, all numbers little-endian:
///
/// ```text
/// author  32
/// at      i64
/// along   n u16, then n keys (32 each)
/// facts   n u16, then n of
///           1  key 32, person 32     a sign-in service says that the key is this person's
///           2  key 32, person 32     it was said before, and the key waits
///           3  who, set u32          they showed what brings them into the set
/// edits   n u32, then n of: key (size u16, bytes), 0 (the row goes) or 1, size u32, the row
/// met     n u16, then n ids (32 each)    the rules that are met, in any order
/// from    0, or 1 and a place (size u16, name)
/// proposed  u8    1: it is only to be proposed, and a rule that its author meets by using a word is asked too
/// who     1, set u32 | 2, person 32 | 3, key 32
/// ```
fn change(r: &mut Reader) -> Change {
    let (author, at) = (r.id(), r.i64());
    let along = ids(r);
    let facts = (0..r.u16())
        .map(|_| match r.u8() {
            1 => Fact::Vouched { key: r.id(), person: r.id() },
            2 => Fact::Asked { key: r.id(), person: r.id() },
            3 => Fact::Shown { who: who(r), set: r.u32() },
            _ => core::arch::wasm32::unreachable(),
        })
        .collect();
    let edits = (0..r.u32())
        .map(|_| {
            let key = r.bytes().to_vec();
            (key, (r.u8() == 1).then(|| { let n = r.u32() as usize; r.take(n).to_vec() }))
        })
        .collect();
    Change { author, at, along, facts, edits, met: ids(r), from: from(r), proposed: r.u8() == 1 }
}
/// One `agree` of a rule at a time, which need not be in force: its place (size u16, name), `at` i64, which of the rule's ways it is (u8), and the rule as a place
/// would have it alone (size u32, `read_rules`).
fn poll(r: &mut Reader) -> (Vec<u8>, i64, Rule, usize) {
    let (place, at, way) = (r.bytes().to_vec(), r.i64(), r.u8() as usize);
    let n = r.u32() as usize;
    let rule = read_rules(r.take(n)).and_then(|mut rules| rules.pop()).unwrap_or_else(|| core::arch::wasm32::unreachable());
    (place, at, rule, way)
}
fn put_ids(out: &mut Vec<u8>, ids: &[Id]) {
    out.extend((ids.len() as u16).to_le_bytes());
    for id in ids {
        out.extend(id)
    }
}

/// The first byte says what is asked. Where a rule takes the word of several people, all but 3, 4 and 10 answer as if they had agreed.
///
/// 1: until when somebody may do this there (who, word, place; the end). 2: who may, at a time (word, time, place; each with their end).
/// 3: whether a change of rights is allowed. 4: the same, and if nothing is asked besides it is made.
/// 5: all that somebody may do at a place (each word and its end). 6: by which rows they may do one thing there (the set or 0, the end, where it was given).
/// 7: the sets that somebody is in, however deep (each with its end). 8: every place where they were given a word, as 6. 9: whether the log names them, at a time.
/// 10: until when somebody may do this there by the rules that are met, and which others it takes.
/// 11: everybody who counts where enough have to agree (`poll`, then 0, or 1 and the key that asks for it; each as in 2, without an end). 12: for whom a key speaks
/// there (`poll`, the key, and 1 if what is said only lets a device of its person back in; somebody, or nothing).
/// 13: which rules are asked there, whoever acts.
///
/// ```text
/// 3, 4   asks      the change (`change`)
///        answers   0, n u16, n ids (32 each)     allowed once these rules are met too: none of them, and it is allowed (4: and made)
///                  why u8 (`Why`), size u8, who (as in a change, or nothing), word u32, the place to the end     refused, whoever agrees
/// 10     asks      who (as in 1), word u32, n u8, n acts (u32 each), place (size u16, name), at i64,
///                  met (n u16, n ids), from (0, or 1 and a place), proposed u8 (as in a change)
///        answers   until i64, n u16, n ids (32 each)     with ids `until` is -1. With none it is the end, which may be over, or -1: nobody's agreement helps
/// 13     asks      word u32, n u8, n acts (u32 each), place (size u16, name), the place on the way to it where the power was given (size u16, name)
///        answers   n u16, n ids (32 each)     one without ways among them is a seal: nobody meets it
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
            let (who, word, place) = (subject(&mut r), r.u32(), r.bytes());
            let side = Side::new(&state, None);
            out.extend(side.until(&side.reach_of(&who), word, place, &Counting::Aside).to_le_bytes())
        }
        2 => {
            let (word, at, place) = (r.u32(), r.i64(), r.bytes());
            for (who, until) in index::holders(&Side::new(&state, None), word, place, at) {
                out.extend(&who.key()[1..]);
                out.extend(until.to_le_bytes())
            }
        }
        5 => {
            let (who, place) = (subject(&mut r), r.bytes());
            let side = Side::new(&state, None);
            for (word, until) in words(&side, &side.reach_of(&who), place) {
                out.extend(word.to_le_bytes());
                out.extend(until.to_le_bytes())
            }
        }
        6 | 8 => {
            let (who, word) = (subject(&mut r), r.u32());
            let side = Side::new(&state, None);
            let reach = side.reach_of(&who);
            for (set, at, until) in if kind == 6 { by_what(&side, &reach, word, r.bytes()) } else { given(&side, &reach, word) } {
                out.extend(set.to_le_bytes());
                out.extend(until.to_le_bytes());
                out.extend((at.len() as u16).to_le_bytes());
                out.extend(at)
            }
        }
        7 => {
            for (set, until) in Side::new(&state, None).reach_of(&subject(&mut r)).sets {
                out.extend(set.to_le_bytes());
                out.extend(until.to_le_bytes())
            }
        }
        9 => {
            let (who, at) = (subject(&mut r), r.i64());
            let side = Side::new(&state, None);
            let row = match &who {
                Subject::Of(who) => side.row(who),
                Subject::As(_, row) => alloc::rc::Rc::new(row.clone()),
            };
            out.push(named(&side, &row, at) as u8)
        }
        10 => {
            let (who, word) = (subject(&mut r), r.u32());
            let acts: Vec<Word> = (0..r.u8()).map(|_| r.u32()).collect();
            let (place, at, met, from, proposed) = (r.bytes(), r.i64(), ids(&mut r), from(&mut r), r.u8() == 1);
            let side = Side::new(&state, None);
            let (until, asks) = side.may_act(&side.reach_of(&who), word, &acts, place, &Given { met: &met, from: from.as_deref(), proposed }, at);
            out.extend(until.to_le_bytes());
            put_ids(&mut out, &asks)
        }
        11 | 12 => {
            let (place, now, rule, way) = poll(&mut r);
            let Some(Way::Agree(agree)) = rule.ways.get(way) else { core::arch::wasm32::unreachable() };
            let side = Side::new(&state, None);
            let poll = Poll { side: &side, rule: &rule, agree, place: &place, now };
            let some: Vec<Who> = if kind == 11 {
                let author = (r.u8() == 1).then(|| r.id());
                poll.voters(author.as_ref()).into_iter().collect()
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
        3 | 4 => {
            let c = change(&mut r);
            // Only what somebody says themselves: what follows from it the module writes
            if !c.edits.keys().all(|k| Who::read(k).is_some() || (matches!(k.first(), Some(&CONDITION | &TOPIC)) && k.len() > 1)) {
                core::arch::wasm32::unreachable()
            }
            let Verdict { refused, asks } = gained(&state, &c);
            match refused {
                None => {
                    out.push(0);
                    put_ids(&mut out, &asks);
                    if kind == 4 && asks.is_empty() {
                        make(&state, &c.edits)
                    }
                }
                Some(no) => {
                    out.push(no.why as u8);
                    let who = no.who.map(|w| w.key()[1..].to_vec()).unwrap_or_default();
                    out.push(who.len() as u8);
                    out.extend(who);
                    out.extend(no.word.to_le_bytes());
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
    for (key, value) in edits.iter().chain(&more) {
        put(key, value.as_ref().map(|v| [&head(2, v.len())[..], v].concat()))
    }
    for (key, by) in counts {
        let n = state.get(&key).map_or(0, |v| body(&v).0 as i64) + by;
        put(&key, (n > 0).then(|| head(0, n as usize)))
    }
}

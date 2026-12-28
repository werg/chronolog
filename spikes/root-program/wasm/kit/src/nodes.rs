//! The state tree `chronolog/state-tree/v1` (docs/STATE_TREE.md §1) read node by node: a map of rows under a table's byte and their key.
//! Each node is checked against its digest once, when it comes in, and then kept for as long as the instance lives.
//!
//! In memory a node is: digest (8 words), tag, length of its content, the places of its two children once known, its content, zeros up to four bytes.
use crate::hash::{self, Hasher, Words};
use crate::{host, mode, COUNTS, HOST_NODES, MEMO, UNCHECKED};
use core::arch::wasm32::{memory_grow, memory_size};

pub const INNER: u32 = 1;
pub const LEAF: u32 = 2;
pub const TOP: u32 = 3;
pub const VALUE: u32 = 4;
pub const RECORD: u32 = 5;

const HEAD: u32 = 48;
/// No row is longer: one chunk of BLAKE3.
const MOST: u32 = 1024;
const SLOTS: usize = 1 << 18;
/// So much memory at most (pages). A step that begins with less than a quarter of it left begins with none of the old nodes.
const PAGES: usize = 640;

static mut SLOT: [u32; SLOTS] = [0; SLOTS];
static mut HELD: u32 = 0;
static mut END: u32 = 0;
static mut SEEN: u32 = 0;
extern "C" {
    static __heap_base: u8;
}

/// A node by where it lies.
pub type At = u32;
#[inline(always)]
fn word(at: At, i: u32) -> &'static mut u32 {
    unsafe { &mut *((at + 4 * i) as *mut u32) }
}
#[inline(always)]
pub fn digest(at: At) -> &'static Words {
    unsafe { &*(at as *const Words) }
}
#[inline(always)]
fn tag(at: At) -> u32 {
    *word(at, 8)
}
#[inline(always)]
pub fn content(at: At) -> &'static [u8] {
    unsafe { core::slice::from_raw_parts((at + HEAD) as *const u8, *word(at, 9) as usize) }
}
#[inline(always)]
fn block(at: At) -> &'static [u32; 16] {
    unsafe { &*((at + HEAD) as *const [u32; 16]) }
}
#[inline(always)]
fn half(at: At, right: usize) -> &'static Words {
    unsafe { &*((at + HEAD + 32 * right as u32) as *const Words) }
}

pub enum Stop {
    /// What this call can't go on without is in `LACKS`.
    Lack,
    /// It asked for more than its fuel pays.
    Fuel,
}
pub type Got<T> = Result<T, Stop>;

/// What is missing: the node, the way on from it, and how far down it stands. So the host can bring that node, or all to the end of the way.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Lack {
    digest: Words,
    place: Words,
    depth: u32,
}
const LACKS_MOST: usize = 64;
pub static mut LACKS: [Lack; LACKS_MOST] = [Lack { digest: [0; 8], place: [0; 8], depth: 0 }; LACKS_MOST];
pub static mut LACKING: u32 = 0;

/// Fuel goes by what a program asked for, and never by how the answer was found: a device that has a row at hand charges what one pays that fetches
/// and checks every node on the way to it. The numbers are about what a cold device needs, in ns.
pub mod price {
    /// One program called.
    pub const CALL: u64 = 2000;
    /// 64 bytes hashed.
    pub const BLOCK: u64 = 100;
    /// One row looked up; for each node on the way to it, whether there is one or not; for each byte of it.
    pub const ROW: u64 = 300;
    pub const STEP: u64 = 400;
    pub const BYTE: u64 = 4;
    /// A row written, for each node on its way. How many other rows are put in at the same time doesn't matter to it.
    pub const WRITE: u64 = 500;
}
static mut USED: u64 = 0;
static mut LEFT: u64 = 0;
pub fn charge(n: u64) {
    unsafe { USED = USED.saturating_add(n) }
}
/// What this call used, at most what it had.
pub fn used() -> u64 {
    unsafe { USED.min(LEFT) }
}
pub fn left() -> u64 {
    unsafe { LEFT.saturating_sub(USED) }
}
pub fn over() -> bool {
    unsafe { USED > LEFT }
}
/// Why a lookup stopped.
pub fn stopped() -> Stop {
    if lacking() { Stop::Lack } else { Stop::Fuel }
}
pub fn lacking() -> bool {
    unsafe { LACKING > 0 }
}

fn start() -> u32 {
    unsafe { (&__heap_base as *const u8 as u32 + 15) & !15 }
}
fn room(more: u32) {
    let end = unsafe { END } + more;
    let have = memory_size(0) * 65536;
    if end as usize > have {
        let pages = ((end as usize - have) >> 16) + 1;
        if memory_grow(0, pages.max(16)) == usize::MAX {
            core::arch::wasm32::unreachable()
        }
    }
}
pub fn forget() {
    unsafe {
        SLOT = [0; SLOTS];
        KEPT = [NONE; KEEP];
        HELD = 0;
        END = start();
        SEEN = END;
        LOOKED = 0;
    }
}
/// Before each step, with so much fuel.
pub fn begin(fuel: u64) {
    unsafe {
        (USED, LEFT) = (0, fuel);
        if END == 0 || END as usize > PAGES * 65536 * 3 / 4 || HELD as usize > SLOTS * 3 / 4 {
            forget()
        }
        LACKING = 0;
        LOOKED = 0;
    }
}

/// Where the node with this digest lies, or the empty slot for it.
#[inline]
fn find(d: &Words) -> Result<At, usize> {
    let mut slot = d[0] as usize & (SLOTS - 1);
    loop {
        let at = unsafe { *SLOT.get_unchecked(slot) };
        if at == 0 {
            return Err(slot);
        }
        if digest(at) == d {
            return Ok(at);
        }
        slot = (slot + 1) & (SLOTS - 1);
    }
}

/// Content that lies at the end of the memory already, as the node it is. `want`: what its digest has to be.
fn settle(tag_: u32, len: u32, want: Option<&Words>) -> At {
    let at = unsafe { END };
    if len > MOST || (tag_ != VALUE && len != 64) {
        core::arch::wasm32::unreachable()
    }
    *word(at, 9) = len;
    let d = match want {
        Some(d) if mode(UNCHECKED) => *d,
        _ => match tag_ {
            INNER => hash::node(&hash::MAP_INNER, block(at)),
            LEAF => hash::node(&hash::MAP_LEAF, block(at)),
            TOP => hash::node(&hash::TOP, block(at)),
            RECORD => hash::node(&hash::RECORD, block(at)),
            VALUE => Hasher::keyed(&hash::VALUE).put(content(at)).done(),
            _ => core::arch::wasm32::unreachable(),
        },
    };
    if want.is_some_and(|w| *w != d) {
        core::arch::wasm32::unreachable()
    }
    match find(&d) {
        Ok(there) => there,
        Err(slot) => {
            for i in 0..8 {
                *word(at, i) = d[i as usize];
            }
            *word(at, 8) = tag_;
            *word(at, 10) = 0;
            *word(at, 11) = 0;
            unsafe {
                SLOT[slot] = at;
                HELD += 1;
                END = at + HEAD + ((len + 3) & !3);
                COUNTS.nodes += 1;
            }
            at
        }
    }
}
pub fn make(tag: u32, bytes: &[u8]) -> At {
    room(HEAD + bytes.len() as u32 + 8);
    unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), (END + HEAD) as *mut u8, bytes.len()) };
    settle(tag, bytes.len() as u32, None)
}
/// A node of two halves.
pub fn pair(tag: u32, left: &Words, right: &Words) -> At {
    room(HEAD + 72);
    let at = unsafe { END };
    for i in 0..8 {
        *word(at, 12 + i) = left[i as usize];
        *word(at, 20 + i) = right[i as usize];
    }
    settle(tag, 64, None)
}
pub fn take(mut bytes: &[u8]) {
    unsafe {
        if END == 0 {
            forget()
        }
    }
    while !bytes.is_empty() {
        let at = |i: usize| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap());
        let (tag, len) = (at(0), at(4) as usize);
        make(tag, &bytes[8..8 + len]);
        bytes = &bytes[8 + (len + 3 & !3)..];
    }
}
pub fn fresh() -> u64 {
    unsafe {
        let from = SEEN;
        SEEN = END;
        (from as u64) << 32 | (END - from) as u64
    }
}

/// The node with this digest, out of memory or from the host.
#[inline]
pub fn need(d: &Words, place: &Words, depth: u32) -> Got<At> {
    match find(d) {
        Ok(at) => Ok(at),
        Err(_) => fetch(d, place, depth),
    }
}
#[inline(never)]
fn fetch(d: &Words, place: &Words, depth: u32) -> Got<At> {
    if mode(HOST_NODES) {
        room(HEAD + MOST + 8);
        // The tag comes in the word before the content, which is one of the two for the children
        let len = unsafe { host::node(d.as_ptr(), (END + HEAD - 4) as *mut u8) } as u32;
        if len > 4 {
            let tag = *word(unsafe { END }, 11);
            return Ok(settle(tag, len - 4, Some(d)));
        }
    }
    unsafe {
        if (LACKING as usize) < LACKS_MOST {
            LACKS[LACKING as usize] = Lack { digest: *d, place: *place, depth };
            LACKING += 1;
        }
    }
    Err(Stop::Lack)
}

const EMPTY: Words = [0; 8];
const KEEP: usize = 1024;
const KEY_MOST: usize = 52;
#[derive(Clone, Copy)]
#[repr(C)]
struct Kept {
    /// The map's top node. The same place is the same state.
    top: At,
    /// Where the row lies; 1: there is none.
    row: At,
    /// Nodes on the way to it: they are charged each time.
    steps: u32,
    len: u32,
    key: [u8; KEY_MOST],
}
const NONE: Kept = Kept { top: 0, row: 0, steps: 0, len: 0, key: [0; KEY_MOST] };
static mut KEPT: [Kept; KEEP] = [NONE; KEEP];

/// The rows the last call looked up, for measuring.
static mut LOOKED: u32 = 0;
static mut LOOKS: [(At, u8, u32, [u8; 64]); 64] = [(0, 0, 0, [0; 64]); 64];

pub fn again() -> u32 {
    let mut n = 0;
    unsafe {
        let looked = LOOKED;
        for i in 0..looked as usize {
            let (top, table, len, key) = &LOOKS[i];
            n += row_at(*top, *table, &key[..*len as usize]).is_ok_and(|r| r.0.is_some()) as u32;
        }
        LOOKED = looked;
    }
    n
}

pub fn place_of(table: u8, key: &[u8]) -> Words {
    Hasher::keyed(&hash::KEY).put(&[2, table]).put(key).done()
}
#[inline(always)]
fn turn(place: &Words, depth: u32) -> usize {
    let byte = place[(depth >> 5) as usize] >> (depth >> 3 & 3) * 8;
    (byte >> (7 - (depth & 7)) & 1) as usize
}

/// The row under this key in the map that `top` closes: the bytes of its value, without the head of the CBOR byte string that it is in the tree.
pub fn row(top: At, table: u8, key: &[u8]) -> Got<Option<&'static [u8]>> {
    Ok(row_and_steps(top, table, key)?.0)
}
/// And how many nodes lie on the way to it, which is what writing it costs.
pub fn row_and_steps(top: At, table: u8, key: &[u8]) -> Got<(Option<&'static [u8]>, u32)> {
    unsafe {
        if (LOOKED as usize) < 64 && key.len() <= 64 {
            let l = &mut LOOKS[LOOKED as usize];
            (l.0, l.1, l.2) = (top, table, key.len() as u32);
            l.3[..key.len()].copy_from_slice(key);
            LOOKED += 1;
        }
    }
    if over() {
        return Err(Stop::Fuel);
    }
    let (row, steps) = row_at(top, table, key)?;
    charge(price::ROW + price::STEP * steps as u64 + price::BYTE * row.map_or(0, |r| r.len()) as u64);
    Ok((row, steps))
}
pub fn wrote(steps: u32, bytes: usize) {
    charge(price::WRITE * (steps as u64 + 2) + price::BYTE * bytes as u64)
}
fn row_at(top: At, table: u8, key: &[u8]) -> Got<(Option<&'static [u8]>, u32)> {
    unsafe { COUNTS.rows += 1 };
    let keep = mode(MEMO) && key.len() < KEY_MOST;
    let mut slot = 0;
    if keep {
        let mut h = 0x811c9dc5 ^ table as u32 ^ top;
        for four in key.chunks(4) {
            let mut w = [0; 4];
            w[..four.len()].copy_from_slice(four);
            h = (h ^ u32::from_le_bytes(w)).wrapping_mul(0x9e3779b1);
            h ^= h >> 15;
        }
        slot = h as usize & (KEEP - 1);
        let k = unsafe { &KEPT[slot] };
        if k.top == top && k.len as usize == key.len() + 1 && k.key[0] == table && k.key[1..k.len as usize] == *key {
            unsafe { COUNTS.kept += 1 };
            return Ok(((k.row != 1).then(|| text(content(k.row))), k.steps));
        }
    }
    let place = place_of(table, key);
    let (found, steps) = walk(top, &place)?;
    if keep {
        let k = unsafe { &mut KEPT[slot] };
        (k.top, k.row, k.steps, k.len) = (top, found.unwrap_or(1), steps, key.len() as u32 + 1);
        k.key[0] = table;
        k.key[1..1 + key.len()].copy_from_slice(key);
    }
    Ok((found.map(|v| text(content(v))), steps))
}
/// The content of a CBOR byte string.
fn text(b: &[u8]) -> &[u8] {
    match b[0] {
        0x40..=0x57 => &b[1..],
        0x58 => &b[2..],
        0x59 => &b[3..],
        _ => core::arch::wasm32::unreachable(),
    }
}

/// What stands on one side below a node, `depth` turns from the top; none if that side is empty.
#[inline(always)]
fn child(above: At, side: usize, place: &Words, depth: u32) -> Got<Option<At>> {
    let mut at = *word(above, 10 + side as u32);
    if at == 0 {
        let d = half(above, side);
        if *d == EMPTY {
            return Ok(None);
        }
        at = need(d, place, depth)?;
        *word(above, 10 + side as u32) = at;
    }
    Ok(Some(at))
}

/// Down to the row at `place`: its value, and how many nodes were on the way.
#[inline]
fn walk(top: At, place: &Words) -> Got<(Option<At>, u32)> {
    let (mut above, mut side, mut depth) = (top, 0, 0);
    loop {
        let Some(at) = child(above, side, place, depth)? else { return Ok((None, depth)) };
        unsafe { COUNTS.steps += 1 };
        match tag(at) {
            INNER => {
                side = turn(place, depth);
                depth += 1;
                above = at;
            }
            LEAF => {
                if half(at, 0) != place {
                    return Ok((None, depth + 1));
                }
                let mut value = *word(at, 11);
                if value == 0 {
                    value = need(half(at, 1), place, depth)?;
                    if tag(value) != VALUE {
                        core::arch::wasm32::unreachable()
                    }
                    *word(at, 11) = value;
                }
                return Ok((Some(value), depth + 2));
            }
            _ => core::arch::wasm32::unreachable(),
        }
    }
}

/// The top of a map, by its digest.
pub fn top(d: &Words) -> Got<At> {
    let at = need(d, &EMPTY, u32::MAX)?;
    if tag(at) != TOP {
        core::arch::wasm32::unreachable()
    }
    Ok(at)
}
/// The two halves of a record, by its digest.
pub fn record(d: &Words) -> Got<(&'static Words, &'static Words)> {
    let at = need(d, &EMPTY, u32::MAX)?;
    if tag(at) != RECORD {
        core::arch::wasm32::unreachable()
    }
    Ok((half(at, 0), half(at, 1)))
}

/// Another value for a row that stands.
#[derive(Clone, Copy)]
pub struct Change<'a> {
    pub place: Words,
    /// None only in memory that waits for changes: so that it is zeros, and no part of the module.
    pub value: Option<&'a [u8]>,
}
/// Put these values where others stand, and give the map's new top; none if one of the keys isn't there. New keys aren't needed here, so there are none.
/// A node above several of them is made once.
pub fn replace(top: At, changes: &mut [Change]) -> Got<Option<At>> {
    // The order of the leaves
    changes.sort_unstable_by(|a, b| a.place.iter().map(|w| w.swap_bytes()).cmp(b.place.iter().map(|w| w.swap_bytes())));
    let Some(first) = child(top, 0, &changes[0].place, 0)? else { return Ok(None) };
    let Some(at) = below(first, 0, changes)? else { return Ok(None) };
    let new = pair(TOP, digest(at), half(top, 1));
    *word(new, 10) = at;
    Ok(Some(new))
}
fn below(at: At, depth: u32, changes: &[Change]) -> Got<Option<At>> {
    if tag(at) == LEAF {
        if changes.len() != 1 || *half(at, 0) != changes[0].place {
            return Ok(None);
        }
        let value = changes[0].value.unwrap_or(&[]);
        let mut bytes = [0u8; 260];
        let mut head = 1;
        bytes[0] = 0x40 + value.len() as u8;
        if value.len() > 23 {
            (bytes[0], bytes[1]) = (0x58, value.len() as u8);
            head = 2;
        }
        bytes[head..head + value.len()].copy_from_slice(value);
        let v = make(VALUE, &bytes[..head + value.len()]);
        let new = pair(LEAF, &changes[0].place, digest(v));
        *word(new, 11) = v;
        return Ok(Some(new));
    }
    let (left, right) = changes.split_at(changes.partition_point(|c| turn(&c.place, depth) == 0));
    // A side without a change stays as it is, known or not
    let mut to = [*word(at, 10), *word(at, 11)];
    let mut d = [*half(at, 0), *half(at, 1)];
    for (side, part) in [left, right].into_iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        let Some(next) = child(at, side, &part[0].place, depth + 1)? else { return Ok(None) };
        let Some(new) = below(next, depth + 1, part)? else { return Ok(None) };
        (to[side], d[side]) = (new, *digest(new));
    }
    let new = pair(INNER, &d[0], &d[1]);
    (*word(new, 10), *word(new, 11)) = (to[0], to[1]);
    Ok(Some(new))
}

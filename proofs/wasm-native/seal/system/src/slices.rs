//! One slice of a job (docs/WASM_NATIVE_JOBS.md): from the state that is named to the next one, or to the job's end. The program itself says where a slice may end and writes its frames
//! (`lower/src/slices.rs`). Here its calls are walked, its memory is put in place and named, and the whole becomes the name of a state.
//!
//! What is brought along of the state before is believed only for the name that it hashes to. Of its memory only those pages are brought that the slice uses. For all others the machine shows that nobody opens them
//! (`runtime::rest`), and so they keep the hash that they have in the tree.

use alloc::vec;
use alloc::vec::Vec;

use chronolog_wasi_proof_core::host::Process;
use chronolog_wasi_proof_core::slices::{conclude, is_plain, Asked, How, NOTHING};
use chronolog_wasi_proof_core::statement::sha256;
use chronolog_wasm_lower::program::{GUEST_LINES, NOWHERE};
use chronolog_wasm_lower::slices::{at_border, sites, FULL};
use runtime::{refuse, rest, Message};
use state::{follow, is_zero, put_page, Children, Digest, Nodes, Page, Pages, State, HOLE, PAGE, PAGE_AT, PAGE_END, PAGE_HEAD, PAGE_WORDS};

use super::*;

/// As much as the frame of one function can take. Room for what isn't used costs nothing.
const MOST_FRAME: usize = 1 << 17;

fn border(word: u32) -> u64 {
    number(Space::Border, 8 * word)
}
fn site(word: u32) -> u64 {
    number(Space::Sites, 8 * word)
}
fn low(word: u64) -> u32 {
    word as u32
}
fn high(word: u64) -> u32 {
    (word >> 32) as u32
}

/// What the prover brings, after the invocation.
struct Brought(u32);
impl Brought {
    fn word(&mut self) -> u64 {
        self.0 += 8;
        number(Space::Request, self.0 - 8)
    }
    fn bytes(&mut self, n: u64) -> Vec<u8> {
        let out = bytes(Space::Request, self.0, n);
        self.0 += (n as u32).next_multiple_of(8);
        out
    }
    fn digest(&mut self) -> Digest {
        self.bytes(32).try_into().unwrap_or_else(|_| no())
    }
}

/// Nodes of the tree before, in the order in which they are asked for.
impl Nodes for Brought {
    fn children(&mut self, _: &Digest) -> Children {
        let all = self.bytes(size_of::<Children>() as u64);
        *all.as_chunks::<32>().0.first_chunk().unwrap_or_else(|| no())
    }
}

/// The pages of 4 KiB that this slice looks at, in rising order: what the state before has there, and its hash. A page that isn't brought has zeros.
struct Looked {
    all: Vec<(u32, Option<usize>, Digest)>,
    /// Those that are brought, one after the other.
    bytes: Vec<u8>,
    message: Message,
}
impl Looked {
    /// `most`: how many pages the state before has.
    fn read(from: &mut Brought, most: u32) -> Self {
        let n = from.word();
        let numbers: Vec<u64> = (0..n).map(|_| from.word()).collect();
        // Number and whether it is brought
        let brought = numbers.iter().filter(|n| **n & 1 == 1).count();
        let bytes = from.bytes((brought * PAGE) as u64);
        let mut message = Message::of(&[PAGE_HEAD, &[0; PAGE], &PAGE_END]);
        let mut at = 0;
        let mut all: Vec<(u32, Option<usize>, Digest)> = Vec::with_capacity(numbers.len());
        for word in numbers {
            must(word >> 33 == 0);
            let number = (word >> 1) as u32;
            must(all.last().is_none_or(|(last, ..)| *last < number));
            if word & 1 == 0 {
                all.push((number, None, HOLE));
                continue;
            }
            must(number < most);
            all.push((number, Some(at), hash_of(&mut message, page_at(&bytes, at))));
            at += PAGE;
        }
        Self { all, bytes, message }
    }
    /// Puts them where they belong. Everything else there is zero, but for what the program itself begins with.
    fn put(&self, memory: &mut [u8]) {
        let data = data();
        for (number, at, _) in &self.all {
            let to = |memory: &mut [u8]| -> *mut [u8] { &mut memory[*number as usize * PAGE..][..PAGE] };
            match at {
                // SAFETY: it's the part of `memory` that was just looked up
                Some(at) => unsafe { &mut *to(memory) }.copy_from_slice(page_at(&self.bytes, *at)),
                // A page that the program added later has no place yet
                None if data.contains(number) => {
                    // SAFETY: the same
                    let to = unsafe { &mut *to(memory) };
                    if !is_zero(to) {
                        to.fill(0);
                    }
                }
                None => {}
            }
        }
    }
    /// The hashes before and now, of a memory that is this one now or that nobody asks for any more.
    fn changes(&mut self, memory: Option<&[u8]>) -> Vec<Page> {
        let (bytes, message) = (&self.bytes, &mut self.message);
        let one = |(number, at, was): &(u32, Option<usize>, Digest)| {
            let is = memory.map_or(*was, |memory| {
                let now = page_at(memory, *number as usize * PAGE);
                match at {
                    Some(at) if same(now, page_at(bytes, *at)) => *was,
                    _ if is_zero(now) => HOLE,
                    _ => hash_of(message, now),
                }
            });
            Page { number: *number, was: *was, is }
        };
        self.all.iter().map(one).collect()
    }
    /// Shows that no other page of a memory with so many is opened by anybody in the whole run. `first`: how many pages it began with. Those that were added later are in a chain of their own.
    fn nothing_else(&self, first: u32, pages: u32) {
        let first = first.min(pages);
        let mut from = 0;
        for to in self.all.iter().map(|(number, ..)| *number).chain([pages]) {
            must(from <= to && to <= pages);
            for (part, added) in [(from.min(first)..to.min(first), false), (from.max(first)..to.max(first), true)] {
                if !part.is_empty() {
                    rest(FIRST, part, added);
                }
            }
            from = to + (to < pages) as u32;
        }
    }
}
/// The pages of 4 KiB from the first to the last one with something that the program itself begins with.
fn data() -> core::ops::Range<u32> {
    let data = site(sites::DATA);
    low(data)..high(data)
}
/// The memory of a program that runs alone.
const FIRST: u32 = 1;
fn page_at(bytes: &[u8], at: usize) -> &[u8; PAGE] {
    bytes[at..][..PAGE].try_into().unwrap_or_else(|_| no())
}
fn hash_of(message: &mut Message, page: &[u8; PAGE]) -> Digest {
    let to = &mut message.words()[PAGE_AT..][..PAGE_WORDS];
    put_page(to.try_into().unwrap_or_else(|_| no()), page);
    message.hash()
}
/// 64 bytes at a time, like [`is_zero`].
fn same(a: &[u8; PAGE], b: &[u8; PAGE]) -> bool {
    let [a, b] = [a, b].map(|v| v.as_chunks::<8>().0.as_chunks::<8>().0);
    let differs = |(a, b): (&[[u8; 8]; 8], &[[u8; 8]; 8])| {
        let words = a.iter().zip(b).map(|(a, b)| u64::from_le_bytes(*a) ^ u64::from_le_bytes(*b));
        words.fold(0, |all, w| all | w) != 0
    };
    !a.iter().zip(b).any(differs)
}

/// A program between its slices.
struct Stopped {
    live: LiveInstance,
    first_frame: u64,
}
impl Stopped {
    /// The lines from `line` on in `frame`, until they come back. They cost nothing. `at` is for those that read or write something.
    fn go(&mut self, line: u32, frame: u64, at: u64) {
        must(line != 0 && line < NOWHERE);
        // SAFETY: there is one thread
        let used = unsafe { USED };
        give(Border::Line, &[GUEST_LINES | line as u64, frame]);
        give(Border::Allowed, &[used, u64::MAX]);
        put_border(at_border::TO, at);
        put_border(at_border::FROM, at);
        enter();
        must(border(Border::Time as u32) >> FUEL_BIT == used);
    }

    fn globals(&mut self) -> Vec<u8> {
        let n = fit(site(sites::GLOBALS));
        let mut out = vec![0u8; n];
        if n > 0 {
            self.go(site(sites::SAVE_GLOBALS) as u32, self.first_frame, out.as_mut_ptr() as u64);
        }
        out
    }

    /// The frames of all calls under way, innermost first. The program wrote the first of them itself, to `out`.
    fn frames(&mut self, mut out: Vec<u8>, mut frame: u64) -> Vec<u8> {
        loop {
            let [size, step, back] = [at_border::SIZE, at_border::STEP, at_border::BACK].map(border);
            let size = fit(size);
            must(size <= out.capacity() - out.len());
            // SAFETY: the program's lines wrote so many bytes there
            unsafe { out.set_len(out.len() + size) };
            frame -= step;
            // A line of the program, as its calls leave it
            let back = back ^ GUEST_LINES;
            must(back < NOWHERE as u64);
            match site(sites::BACK + back as u32) {
                sites::FIRST => break,
                // No call goes back there
                0 => no(),
                save => {
                    out.reserve(MOST_FRAME);
                    let to = out.as_ptr() as u64 + out.len() as u64;
                    self.go(save as u32, frame, to);
                }
            }
        }
        must(frame == self.first_frame);
        out
    }

    /// Puts the frames in their places. Then the program goes on in the innermost one.
    fn put_frames(&mut self, frames: &[u8]) {
        let begin = site(sites::BEGIN) as u32;
        self.go(begin, self.first_frame, 0);
        let (mut frame, mut end) = (self.first_frame, frames.len());
        // The first function has no caller, and begins like one that is known to its caller
        let mut callee = low(site(sites::START)) + 1;
        let mut seen = 0;
        loop {
            must(end >= 8);
            let at = |i: usize| u32::from_le_bytes(frames[i..i + 4].try_into().unwrap_or_else(|_| no()));
            let (number, function) = (at(end - 8), at(end - 4));
            must((function as u64) < site(sites::FUNCTIONS) && (callee == 0 || callee == function + 1));
            let [depth, of] = [0, 1].map(|i| site(sites::EACH + 2 * function + i));
            must(number < high(of));
            let [load, about, further] = [0, 1, 2].map(|i| site(low(of) + sites::SITE * number + i));
            let step = low(depth) as u64;
            if callee == 0 && step != seen {
                // It was called through a table whose functions have frames of other sizes
                self.go(high(depth), frame, 0);
            }
            frame += step;
            let size = high(load) as usize;
            must(low(load) != 0 && size <= end);
            end -= size;
            let from = frames.as_ptr() as u64 + end as u64;
            if end == 0 {
                // Only a program that stands between two instructions goes on by itself
                must(high(about) as u64 == sites::BETWEEN);
                put_border(at_border::FROM, from);
                self.live.thread.at = Some([GUEST_LINES | low(load) as u64, frame]);
                return;
            }
            must(high(about) as u64 == sites::CALL);
            self.go(low(load), frame, from);
            (callee, seen) = (low(about), further);
        }
    }
}
fn put_border(word: u32, v: u64) {
    runtime::give_at(word, &[v]);
}

/// The state that a job goes on from, as it was brought.
struct Before {
    salt: Digest,
    memory: Pages,
    frames: Vec<u8>,
    globals: Vec<u8>,
    slices: u64,
    fuel: u64,
    written: [u64; 2],
}
impl Before {
    fn read(from: &mut Brought) -> Self {
        let salt = from.digest();
        let [slices, fuel, out, err] = [(); 4].map(|()| from.word());
        let n = from.word();
        let frames = from.bytes(n);
        let n = from.word();
        let globals = from.bytes(n);
        let bytes = from.word();
        let memory = Pages { bytes, root: from.digest() };
        Self { salt, memory, frames, globals, slices, fuel, written: [out, err] }
    }
}

pub fn main() {
    // Of one program for now
    must(number(Space::Facts, 0) == 1);
    let ctx = Rc::new(CoreCtx { known: Default::default(), programs: Default::default(), counters: Default::default() });
    let size = number(Space::Request, 8);
    let (inv, module) = Invocation::decode(&bytes(Space::Request, 16, size)).unwrap_or_else(|| no());
    let mut brought = Brought(16 + (size as u32).next_multiple_of(8));
    let quantum = brought.word();
    must(quantum > 0 && quantum <= FULL);
    let next_salt = brought.digest();
    let begins = brought.word() == 0;
    // Nothing that a slice of such a job doesn't have
    must(inv.program_limits.max_fuel.is_none() && inv.processes.is_none());

    let root = |hash: &[u8]| Digest::try_from(hash).unwrap_or_else(|_| no());
    let id = ModuleIdentity { module: root(&module) };
    let most_memory = inv.program_memory();
    let mut asked = Asked { from: NOTHING, quantum, arrived: vec![] };
    if begins {
        asked.arrived = inv.stdin.clone();
    }
    let (header, mut sh, launch, stdin) = setup_by(inv, &root).unwrap_or_else(|why| refuse(&why));
    let program = ctx.compile(&module, most_memory, false).unwrap_or_else(|_| no());
    let mut process: Process = root_process(&mut sh, launch, stdin);
    let sink = process.sink;
    let Ok(live) = LiveInstance::instantiate(program) else { no() };
    let Some([_, first_frame]) = live.thread.at else { no() };
    let mut it = Stopped { live, first_frame };

    let mut before = (0, 0);
    let mut memory = Pages { bytes: 0, root: HOLE };
    if !begins {
        let was = Before::read(&mut brought);
        must(sh.went_before(was.fuel).is_ok());
        sh.wrote_before(sink, was.written);
        memory = was.memory;
        must(memory.bytes.is_multiple_of(PAGE_SIZE));
        it.go(site(sites::GROW) as u32, first_frame, memory.bytes / PAGE_SIZE);
        it.live.measure();
        must(it.live.len as u64 == memory.bytes);
        must(was.globals.len() as u64 == site(sites::GLOBALS));
        if !was.globals.is_empty() {
            it.go(site(sites::LOAD_GLOBALS) as u32, first_frame, was.globals.as_ptr() as u64);
        }
        it.put_frames(&was.frames);
        // From here on it is what it hashes to, whoever brought it
        asked.from = State {
            salt: was.salt,
            memory: memory.name(sha256).unwrap_or_else(|_| no()),
            frames: &was.frames,
            globals: &was.globals,
            slices: was.slices,
            fuel: was.fuel,
            host: process.kept(&sh),
        }
        .name(sha256);
        must(asked.from != NOTHING && was.slices > 0);
        before = (was.slices, was.fuel);
        // The frames are read when the program goes on
        core::mem::forget(was.frames);
    }

    let mut looked = Looked::read(&mut brought, (memory.bytes / PAGE as u64) as u32);
    if !begins {
        looked.put(it.live.memory());
    }

    sh.sync_to(&mut it.live);
    // What is left of the time until it is full is this slice's
    pay(FULL - quantum);
    let mut frames: Vec<u8> = Vec::with_capacity(MOST_FRAME);
    put_border(at_border::TO, frames.as_mut_ptr() as u64);
    let how = loop {
        let end = match it.live.go() {
            _ if it.live.fuel < 0 => End::Trap { depth: 0, grow_refused: false },
            Why::Returned => End::Returned,
            Why::Saved => {
                must(sh.sync_from(&mut it.live).is_ok());
                let Some([_, frame]) = it.live.thread.at else { no() };
                let frames = it.frames(core::mem::take(&mut frames), frame);
                let globals = it.globals();
                let [out, err] = sh.written(sink);
                let [frames_at, globals_at] = [&frames, &globals].map(|v| [v.as_ptr() as u64, v.len() as u64]);
                let left = process.unread(&sh).len() as u64;
                let words: [u64; at_border::LEFT_WORDS] = [frames_at[0], frames_at[1], globals_at[0], globals_at[1], left, out, err, sh.used()];
                runtime::give_at(at_border::LEFT, &words);
                it.live.measure();
                let pages = looked.changes(Some(it.live.memory()));
                let is = follow(sha256, &memory, it.live.len as u64, &pages, &mut brought);
                let next = State {
                    salt: next_salt,
                    memory: is.and_then(|is| is.name(sha256)).unwrap_or_else(|_| no()),
                    frames: &frames,
                    globals: &globals,
                    slices: before.0 + 1,
                    fuel: sh.used(),
                    host: process.kept(&sh),
                };
                let name = next.name(sha256);
                // The prover still reads them
                core::mem::forget((frames, globals));
                break How::Suspended(name);
            }
            Why::Call(import, args) => {
                let had = it.live.fuel;
                let imports = it.live.module.clone();
                let Import { module, field, .. } = &imports.imports[import];
                must(is_plain(module, field));
                // Only plain calls come here, and those of the linker are none
                let mut host = CoreHost { sh: &mut sh, proc: &mut process, ctx: ctx.clone(), linker: (None, &mut false) };
                match host.call(&mut it.live, module, field, &args) {
                    Ok(value) => {
                        it.live.thread.answer = value;
                        // It counts for the slice like what the program itself does
                        pay((had - it.live.fuel) as u64);
                        continue;
                    }
                    // It would have to wait
                    Err(Stop::Turn(_)) => no(),
                    Err(stop) => End::Stopped(stop),
                }
            }
            Why::Ended(Ended::Trapped) => End::Trap { depth: 0, grow_refused: false },
            Why::Ended(Ended::TooDeep) => End::Trap { depth: WASM_MAX_CALL_DEPTH + 1, grow_refused: false },
            // It runs alone, and so its lines ask for nobody
            Why::Asked | Why::Ended(Ended::Stopped) | Why::Link(..) | Why::Done(_) => no(),
        };
        break How::Ended(classify(&mut sh, &mut it.live, end));
    };
    if let (How::Ended(_), false) = (&how, begins) {
        // What it went on from was the state before, though nothing is left of it
        it.live.measure();
        must(follow(sha256, &memory, it.live.len as u64, &looked.changes(None), &mut brought).is_ok());
    }
    if begins && matches!(how, How::Suspended(_)) {
        // To say of one of these that it is untouched would say that it's empty
        let data = data();
        must(looked.all.iter().filter(|(number, ..)| data.contains(number)).count() == data.len());
    }
    if !begins || matches!(how, How::Suspended(_)) {
        let first = it.live.module.first_pages * (PAGE_SIZE / PAGE as u64);
        looked.nothing_else(fit(first) as u32, (it.live.len / PAGE) as u32);
    }
    let (stated, came) = conclude(&header, &id, &mut sh, sink, &asked, before.1, how).unwrap_or_else(|why| refuse(&why));
    let mut outcome = [0; 8];
    outcome[..6].copy_from_slice(&came.outcome);
    let [out, err] = [&came.stdout, &came.stderr].map(|v| [v.as_ptr() as u64, v.len() as u64]);
    let words: [u64; at_border::CAME_WORDS] = [u64::from_le_bytes(outcome), came.fuel, came.instructions, out[0], out[1], err[0], err[1]];
    runtime::give_at(at_border::CAME, &words);
    close(stated.names.run);
}

fn pay(fuel: u64) {
    runtime::pay(fuel);
    // SAFETY: there is one thread
    unsafe { USED += fuel };
}

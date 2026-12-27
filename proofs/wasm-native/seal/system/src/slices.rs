//! One slice of a job (docs/WASM_NATIVE_JOBS.md): from the state that is named to the next one, or to the job's end. The program itself says where a slice may end and writes its frames
//! (`lower/src/slices.rs`). Here its calls are walked, its memory is put in place and named, and the whole becomes the name of a state.
//!
//! What is brought along of the state before is believed only for the name that it hashes to. For now every page of it is brought and named again, so this takes as long as the memory is large.

use alloc::vec;
use alloc::vec::Vec;

use chronolog_wasi_proof_core::host::Process;
use chronolog_wasi_proof_core::slices::{conclude, is_plain, Asked, How, NOTHING};
use chronolog_wasi_proof_core::statement::sha256;
use chronolog_wasm_lower::program::{GUEST_LINES, NOWHERE};
use chronolog_wasm_lower::slices::{at_border, sites, FULL};
use runtime::{refuse, Message};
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

/// Nothing is asked of a tree that is made from its pages.
struct Whole;
impl Nodes for Whole {
    fn children(&mut self, _: &Digest) -> Children {
        no()
    }
}

/// The name of a memory that has these pages, and zeros everywhere else.
fn named<'a>(bytes: u64, all: impl Iterator<Item = (u32, &'a [u8])>) -> Digest {
    let mut pages = vec![];
    let mut message = Message::of(&[PAGE_HEAD, &[0; PAGE], &PAGE_END]);
    for (number, of) in all {
        if is_zero(of) {
            continue;
        }
        let to = &mut message.words()[PAGE_AT..][..PAGE_WORDS];
        put_page(to.try_into().unwrap_or_else(|_| no()), of.try_into().unwrap_or_else(|_| no()));
        pages.push(Page { number, was: HOLE, is: message.hash() });
    }
    let nothing = Pages { bytes: 0, root: HOLE };
    let all = follow(sha256, &nothing, bytes, &pages, &mut Whole);
    let named = all.and_then(|all| all.name(sha256));
    named.unwrap_or_else(|_| no())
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

    /// Its memory as it is now.
    fn memory(&mut self) -> Digest {
        let bytes = self.live.len as u64;
        named(bytes, (0..).zip(self.live.memory().chunks_exact(PAGE)))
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
    memory: Vec<u8>,
    numbers: Vec<u32>,
    pages: u32,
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
        let pages = from.word() as u32;
        let n = from.word();
        let numbers = (0..n).map(|_| from.word() as u32).collect();
        let memory = from.bytes(n * PAGE as u64);
        Self { salt, memory, numbers, pages, frames, globals, slices, fuel, written: [out, err] }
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
    if !begins {
        let was = Before::read(&mut brought);
        must(sh.went_before(was.fuel).is_ok());
        sh.wrote_before(sink, was.written);
        it.go(site(sites::GROW) as u32, first_frame, was.pages as u64);
        it.live.measure();
        must(it.live.len as u64 == was.pages as u64 * PAGE_SIZE);
        put_pages(it.live.memory(), &was);
        must(was.globals.len() as u64 == site(sites::GLOBALS));
        if !was.globals.is_empty() {
            it.go(site(sites::LOAD_GLOBALS) as u32, first_frame, was.globals.as_ptr() as u64);
        }
        it.put_frames(&was.frames);
        // From here on it is what it hashes to, whoever brought it
        asked.from = State {
            salt: was.salt,
            // They are what its memory has now
            memory: named(it.live.len as u64, was.numbers.iter().copied().zip(was.memory.chunks_exact(PAGE))),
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
                let next = State {
                    salt: next_salt,
                    memory: it.memory(),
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
    let (stated, came) = conclude(&header, &id, &mut sh, sink, &asked, before.1, how).unwrap_or_else(|why| refuse(&why));
    let mut outcome = [0; 8];
    outcome[..6].copy_from_slice(&came.outcome);
    let [out, err] = [&came.stdout, &came.stderr].map(|v| [v.as_ptr() as u64, v.len() as u64]);
    let words: [u64; at_border::CAME_WORDS] = [u64::from_le_bytes(outcome), came.fuel, came.instructions, out[0], out[1], err[0], err[1]];
    runtime::give_at(at_border::CAME, &words);
    close(stated.names.run);
}

/// The pages that were brought, and zeros everywhere else: only what the program itself begins with is there yet.
fn put_pages(memory: &mut [u8], was: &Before) {
    let data = site(sites::DATA);
    for number in low(data)..high(data) {
        let to = &mut memory[number as usize * PAGE..][..PAGE];
        if was.numbers.binary_search(&number).is_err() && !is_zero(to) {
            to.fill(0);
        }
    }
    // Each has one place, and the search finds it
    must(was.numbers.is_sorted_by(|a, b| a < b));
    for (number, page) in was.numbers.iter().zip(was.memory.chunks_exact(PAGE)) {
        memory[*number as usize * PAGE..][..PAGE].copy_from_slice(page);
    }
}
fn pay(fuel: u64) {
    runtime::pay(fuel);
    // SAFETY: there is one thread
    unsafe { USED += fuel };
}

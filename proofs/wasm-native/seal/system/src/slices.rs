//! One slice of a job (docs/WASM_NATIVE_JOBS.md): from the state that is named to the next one, or to the job's end. The program itself says where a slice may end and writes its frames
//! (`lower/src/slices.rs`). Here its calls are walked, its memory and full host state (files, `/tmp`, `/mnt`, libraries, signals, locks, mappings) are put in place and named, and the whole becomes the name of a state.
//!
//! What is brought along of the state before is believed only for the name that it hashes to. Of its memory only those pages are brought that the slice uses. For all others the machine shows that nobody opens them
//! (`runtime::rest`), and so they keep the hash that they have in the tree.

use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use chronolog_wasi_proof_core::host::{HostRestoreData, Process};
use chronolog_wasi_proof_core::slices::{common, conclude, shows, Asked, At, How, NOTHING};
use chronolog_wasi_proof_core::state_format::{HostProcessState, ProcessState};
use chronolog_wasi_proof_core::statement::sha256;
use chronolog_wasm_lower::program::NOWHERE;
use chronolog_wasm_lower::slices::{at_border, sites, FULL};
use chronolog_wasi_proof_core::job::HostDispatch;
use runtime::{refuse, rest, Message};
use state::{follow, is_zero, put_page, Children, Digest, Nodes, Page, Pages, HOLE, PAGE, PAGE_AT, PAGE_END, PAGE_HEAD, PAGE_WORDS};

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
    fn sized(&mut self) -> Vec<u8> {
        let n = self.word();
        self.bytes(n)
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
    fn nothing_else(&self, owner: u32, first: u32, pages: u32) {
        let first = first.min(pages);
        let mut from = 0;
        for to in self.all.iter().map(|(number, ..)| *number).chain([pages]) {
            must(from <= to && to <= pages);
            for (part, added) in [(from.min(first)..to.min(first), false), (from.max(first)..to.max(first), true)] {
                if !part.is_empty() {
                    rest(owner, part, added);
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
    main_lines: u64,
}
impl Stopped {
    /// The lines from `line` on in `frame`, until they come back. They cost nothing. `at` is for those that read or write something.
    fn go(&mut self, line: u32, frame: u64, at: u64) {
        must(line != 0 && line < NOWHERE);
        // SAFETY: there is one thread
        let used = unsafe { USED };
        give(Border::Line, &[self.main_lines | line as u64, frame]);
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
            let back = back ^ self.main_lines;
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
                self.live.thread.at = Some([self.main_lines | low(load) as u64, frame]);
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
    host_state: HostProcessState,
    host_restore: HostRestoreData,
}
impl Before {
    fn read(from: &mut Brought) -> Self {
        let salt = from.digest();
        let [slices, fuel] = [(); 2].map(|()| from.word());
        let frames = from.sized();
        let globals = from.sized();
        let bytes = from.word();
        let memory = Pages { bytes, root: from.digest() };
        let host_bytes = from.sized();
        let host_state = HostProcessState::decode(&host_bytes).unwrap_or_else(|why| refuse(why));
        let restore_bytes = from.sized();
        let host_restore = HostRestoreData::decode(&restore_bytes).unwrap_or_else(|why| refuse(why));
        Self { salt, memory, frames, globals, slices, fuel, host_state, host_restore }
    }
}

/// Says what a proof of the slice shows (`core::slices::shows`): its run name, the states before and after it, the job, and what it was given and gave.
fn close_slice(shown: &[u8]) {
    let [a, b] = LAST_NUMBERS;
    bear(a as u32, b as u32, None);
    say(shown.to_vec());
}

pub fn main() {
    let last = number(Space::Facts, 0);
    if last == 0 || last >= MODULES {
        refuse(&format!("a module in too high a place: a run can have modules in places 1 to {}", MODULES - 1));
    }
    // SAFETY: there is one thread
    unsafe { LAST = last as u32 };
    let ctx = Rc::new(CoreCtx { known: Default::default(), programs: Default::default() });
    let size = number(Space::Request, 8);
    let (mut inv, module) = Invocation::decode(&bytes(Space::Request, 16, size)).unwrap_or_else(|| no());
    let mut brought = Brought(16 + (size as u32).next_multiple_of(8));
    let quantum = brought.word();
    must(quantum > 0 && quantum <= FULL);
    let next_salt = brought.digest();
    let at = At { time_ms: brought.word(), elapsed_ms: brought.word(), intent_id: String::from_utf8(brought.sized()).unwrap_or_else(|_| no()) };
    must(at.time_ms <= i64::MAX as u64 && !at.intent_id.contains('\0'));
    let begins = brought.word() == 0;
    // The first slice sees what the job begins with. A later one says what it's told, and only slices that say the same are of one job
    let (arrived, began) = if begins { (inv.stdin.clone(), sha256(&[&inv.stdin])) } else { (brought.sized(), brought.digest()) };

    let root = |hash: &[u8]| Digest::try_from(hash).unwrap_or_else(|_| no());
    let id = ModuleIdentity { module: root(&module) };
    let most_memory = inv.program_memory();
    let mut asked = Asked { from: NOTHING, quantum, at: at.clone(), arrived, began };
    common(&mut inv);
    let (header, mut sh, mut launch, stdin) = setup_by(inv, &root).unwrap_or_else(|why| refuse(&why));
    sh.step_at(&at);
    // With POSIX processes a program's signals arrive between instructions, which no slice does. Without them nothing
    // queues one, so what the runtime runs to raise them does nothing
    if sh.posix_processes {
        refuse("a slice of a job with POSIX processes is not proved yet");
    }
    if !launch.env.iter().any(|(k, _)| k == "HOME") {
        launch.env.push((String::from("HOME"), String::from("/tmp")));
    }
    sh.vfs.tmp_next_ino = Some(1 << 30);
    let program = ctx.compile(&module, most_memory, false).unwrap_or_else(|_| no());
    let mut process: Process = root_process(&mut sh, launch, stdin);
    process.runs_in_slices(&mut sh);
    let sink = process.sink;
    let Ok(live) = LiveInstance::instantiate(program) else { no() };
    let Some([_, first_frame]) = live.thread.at else { no() };
    let main_place = live.number;
    let main_lines = (main_place as u64) << LINE_BITS;
    put_border(at_border::MAIN_LINES, main_lines);
    let mut it = Stopped { live, first_frame, main_lines };

    let mut before = (0, 0);
    let mut memory = Pages { bytes: 0, root: HOLE };
    if !begins {
        let was = Before::read(&mut brought);
        must(sh.went_before(was.fuel).is_ok());
        process.restore_host_state(&mut sh, &was.host_state, &was.host_restore).unwrap_or_else(|why| refuse(why));
        if let Some(ref link_state) = was.host_state.link {
            sh.sync_to(&mut it.live);
            let mut host = CoreHost { sh: &mut sh, proc: &mut process, ctx: ctx.clone(), linker: (None, &mut false) };
            it.live.restore_link_state(&mut host, first_frame, link_state);
        }
        process.append_stdin(&mut sh, &asked.arrived);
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
        let mem_name = memory.name(sha256).unwrap_or_else(|_| no());
        let host_digest = was.host_state.digest();
        asked.from = ProcessState::name_parts(
            &was.salt,
            &mem_name,
            &was.frames,
            &was.globals,
            was.slices,
            was.fuel,
            &host_digest,
        );
        must(asked.from != NOTHING && was.slices > 0);
        before = (was.slices, was.fuel);
        // The frames are read when the program goes on
        core::mem::forget(was.frames);
    }

    let mut looked = Looked::read(&mut brought, (memory.bytes / PAGE as u64) as u32);
    if !begins {
        looked.put(it.live.memory());
    }

    // The step is over once so much more is used, and the program's turns go on across steps: as on a device (`Shared::turn_over`)
    sh.quantum_floor = Some(sh.remaining().saturating_sub(quantum) as i64);
    sh.sync_to(&mut it.live);
    sh.begin_turn(&mut it.live);
    let mut frames: Vec<u8> = Vec::with_capacity(MOST_FRAME);
    put_border(at_border::TO, frames.as_mut_ptr() as u64);
    let how = loop {
        let end = match it.live.go() {
            _ if it.live.fuel < 0 => End::Trap { depth: 0, grow_refused: false },
            Why::Returned => End::Returned,
            // At a place where it can stop: the answer says whether to write its frame down there
            Why::Asked => {
                let mut host = CoreHost { sh: &mut sh, proc: &mut process, ctx: ctx.clone(), linker: (None, &mut false) };
                it.live.thread.answer = u32::from(host.turn_over(&mut it.live));
                continue;
            }
            Why::Saved => {
                must(sh.sync_from(&mut it.live).is_ok());
                let Some([_, frame]) = it.live.thread.at else { no() };
                let frames = it.frames(core::mem::take(&mut frames), frame);
                let globals = it.globals();
                let [out, err] = sh.written(sink);
                let link_state = it.live.snapshot_link_state(it.first_frame);
                let host_state = process.snapshot_host_state(&sh, link_state).unwrap_or_else(|why| refuse(why));
                let host_restore = process.snapshot_restore_data(&sh);
                process.hold_unwritten(&mut sh);
                let host_state_bytes = host_state.encode();
                let host_restore_bytes = host_restore.encode();
                let [frames_at, globals_at, host_at, restore_at] = [&frames, &globals, &host_state_bytes, &host_restore_bytes]
                    .map(|v| [v.as_ptr() as u64, v.len() as u64]);
                let left = process.unread(&sh).len() as u64;
                let words: [u64; at_border::LEFT_WORDS] = [
                    frames_at[0], frames_at[1],
                    globals_at[0], globals_at[1],
                    left, out, err, sh.used(),
                    host_at[0], host_at[1],
                    restore_at[0], restore_at[1],
                ];
                runtime::give_at(at_border::LEFT, &words);
                it.live.measure();
                let pages = looked.changes(Some(it.live.memory()));
                let is = follow(sha256, &memory, it.live.len as u64, &pages, &mut brought);
                let mem_name = is.and_then(|is| is.name(sha256)).unwrap_or_else(|_| no());
                let host_digest = host_state.digest();
                let name = ProcessState::name_parts(
                    &next_salt,
                    &mem_name,
                    &frames,
                    &globals,
                    before.0 + 1,
                    sh.used(),
                    &host_digest,
                );
                // The prover still reads them
                core::mem::forget((frames, globals, host_state_bytes, host_restore_bytes));
                break How::Suspended(name);
            }
            Why::Call(import, args) => {
                let imports = it.live.module.clone();
                let Import { module, field, .. } = &imports.imports[import];
                let mut host = CoreHost { sh: &mut sh, proc: &mut process, ctx: ctx.clone(), linker: (None, &mut false) };
                match host.call(&mut it.live, module, field, &args) {
                    Ok(value) => {
                        it.live.thread.answer = value;
                        continue;
                    }
                    Err(Stop::Turn(_)) => refuse("a slice of one process cannot wait for another process or thread"),
                    Err(stop) => End::Stopped(stop),
                }
            }
            Why::Link(which, args) => {
                let mut host = CoreHost { sh: &mut sh, proc: &mut process, ctx: ctx.clone(), linker: (None, &mut false) };
                match it.live.link(&mut host, which, &args) {
                    Ok(value) => {
                        it.live.thread.answer = value;
                        continue;
                    }
                    Err(end) => end,
                }
            }
            Why::Ended(Ended::Trapped) => End::Trap { depth: 0, grow_refused: false },
            Why::Ended(Ended::TooDeep) => End::Trap { depth: WASM_MAX_CALL_DEPTH + 1, grow_refused: false },
            Why::Ended(Ended::Stopped) | Why::Done(_) => no(),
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
        looked.nothing_else(main_place, fit(first) as u32, (it.live.len / PAGE) as u32);
    }
    let to_suspended = match &how {
        How::Suspended(s) => Some(*s),
        How::Ended(_) => None,
    };
    let (stated, came) = conclude(&header, &id, &mut sh, sink, &asked, before.1, how).unwrap_or_else(|why| refuse(&why));
    let mut outcome = [0; 8];
    outcome[..6].copy_from_slice(&came.outcome);
    let reads_bytes = came.reads.unwrap_or_default();
    let effects_bytes = came.effects.unwrap_or_default();
    let [out, err, rds, eff] = [&came.stdout, &came.stderr, &reads_bytes, &effects_bytes]
        .map(|v| [v.as_ptr() as u64, v.len() as u64]);
    let words: [u64; at_border::CAME_WORDS] = [
        u64::from_le_bytes(outcome),
        came.fuel,
        came.instructions,
        out[0], out[1],
        err[0], err[1],
        rds[0], rds[1],
        eff[0], eff[1],
    ];
    runtime::give_at(at_border::CAME, &words);
    core::mem::forget((came.stdout, came.stderr, reads_bytes, effects_bytes));
    close_slice(&shows(&stated, &asked, to_suspended.as_ref()));
}

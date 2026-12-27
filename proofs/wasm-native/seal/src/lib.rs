//! Closes a run that is proved as WebAssembly: this module begins where the program ended, in a memory of its own, and says the sealed journal that the reference guest would.
//!
//! What it finds is what the machine kept of the run: arguments, input, both outputs, exit code, fuel and pages. What the prover adds (salt, purpose, limits, context) only goes into the journal. Where
//! the reference would have done anything else than what the machine did, this traps, and then there is no proof.

use std::alloc::{GlobalAlloc, Layout};

use chronolog_wasi_proof_core::{
    json::decode_utf8,
    statement::{self, Invocation, ModuleIdentity, Outcome, RunResult},
};

// The compiler takes in only modules whose calls are among Chronolog's, so these go by the names of others
#[link(wasm_import_module = "chronolog_proc")]
unsafe extern "C" {
    #[link_name = "cas_get"]
    fn take(space: u32, from: u32, to: *mut u8, n: u32) -> i32;
    #[link_name = "read_last_out"]
    fn finish(at: *const u8, n: u32) -> i32;
}

const STDOUT: u32 = 2;
const STDERR: u32 = 3;
const STDIN: u32 = 4;
const ARGS: u32 = 5;
const REQUEST: u32 = 6;
const FACTS: u32 = 11;

fn no() -> ! {
    core::arch::wasm32::unreachable()
}

/// All memory is there from the start, and none is given back.
struct Once;
static mut NEXT: usize = 0;
unsafe extern "C" {
    static __heap_base: u8;
}
unsafe impl GlobalAlloc for Once {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe {
            if NEXT == 0 {
                NEXT = &raw const __heap_base as usize;
            }
            let at = NEXT.next_multiple_of(layout.align());
            match at.checked_add(layout.size()) {
                Some(to) if to <= core::arch::wasm32::memory_size(0) * 65536 => NEXT = to,
                _ => no(),
            }
            at as *mut u8
        }
    }
    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // Nothing was there before
        unsafe { self.alloc(layout) }
    }
}
#[global_allocator]
static MEMORY: Once = Once;

fn bytes(space: u32, from: u32, n: u64) -> Vec<u8> {
    let n = u32::try_from(n).unwrap_or_else(|_| no());
    let mut out = vec![0; n as usize];
    unsafe { take(space, from, out.as_mut_ptr(), n) };
    out
}
fn number(space: u32, from: u32) -> u64 {
    let mut out = [0; 8];
    unsafe { take(space, from, out.as_mut_ptr(), 8) };
    u64::from_le_bytes(out)
}
fn text(bytes: &[u8]) -> String {
    String::from(decode_utf8(bytes).unwrap_or_else(|| no()))
}
fn must(holds: bool) {
    if !holds {
        no()
    }
}

/// The arguments as the program could read them: how many, how many bytes, where each begins, and all of them with a zero after each.
fn args() -> Vec<String> {
    let (count, all) = (number(ARGS, 0) as u32, number(ARGS, 8) as u32);
    let list = bytes(ARGS, 16, count as u64 * 4);
    let whole = bytes(ARGS, 16 + 4 * count, all as u64);
    let mut at = 0;
    let out = list.chunks(4).map(|begin| {
        must(begin == (at as u32).to_le_bytes());
        let n = whole[at..]
            .iter()
            .position(|b| *b == 0)
            .unwrap_or_else(|| no());
        at += n + 1;
        text(&whole[at - n - 1..at - 1])
    });
    let out = out.collect();
    must(at == whole.len());
    out
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() {
    let [fuel, code, stdout, stderr, pages] = core::array::from_fn(|i| number(FACTS, 8 * i as u32));
    let module: [u8; 32] = bytes(FACTS, 64, 32).try_into().unwrap_or_else(|_| no());
    let request = bytes(REQUEST, 8, number(REQUEST, 0));
    let (mut inv, _) = Invocation::decode(&request).unwrap_or_else(|| no());
    // They come from where the program had them
    must(inv.args.is_empty() && inv.stdin.is_empty() && inv.salt != [0; 32]);
    inv.args = args();
    inv.stdin = bytes(STDIN, 8, number(STDIN, 0));
    // Other rules for processes, and programs that could be started, have no proof here. An executable's module is given by its hash
    must(inv.processes.is_none() && inv.executables.iter().all(|e| e.module == module));
    must(fuel <= inv.max_fuel && inv.program_limits.max_fuel.is_none_or(|most| fuel <= most));
    // The machine's memory ends where the module says. If it stayed within the limit, then the limit refused nothing
    must(pages * 65536 <= inv.program_memory());
    let header = inv.header_by(&|module| module.try_into().unwrap_or_else(|_| no()));
    let run = RunResult {
        outcome: Outcome::Exit(code as u32 as i32),
        signal: None,
        stdout: text(&bytes(STDOUT, 0, stdout)),
        stderr: text(&bytes(STDERR, 0, stderr)),
        cwd: None,
        commands: vec![],
        writes: vec![],
        wasm_ops: 0,
        fuel_used: fuel,
        reads: statement::reads_json(
            &Default::default(),
            &Default::default(),
            &[],
            &Default::default(),
        ),
    };
    let output = statement::output_json(&run).unwrap_or_else(|| no());
    let mut journal = statement::journal(&header, &ModuleIdentity { module }, &run, &output);
    let n = journal.len();
    journal.resize(n.next_multiple_of(8), 0);
    unsafe { finish(journal.as_ptr(), n as u32) };
}

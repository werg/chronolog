//! Closes a run that is proved as WebAssembly: this module begins where the program ended, in a memory of its own, and says the sealed journal that the reference guest would.
//!
//! What it finds is what the machine kept of the run: arguments, input, both outputs, exit code, fuel and pages. What the prover adds (salt, purpose, limits, context) only goes into the journal. Where
//! the reference would have done anything else than what the machine did, this traps, and then there is no proof.

use chronolog_wasi_proof_core::{
    json::decode_utf8,
    statement::{self, Invocation, ModuleIdentity, Outcome, RunResult},
};
use chronolog_wasm_lower::program::{GUEST_LINES, HEADER, LINE, Space};
use runtime::{Hash, bytes, commitment, must, no, number, say};

fn text(bytes: &[u8]) -> String {
    String::from(decode_utf8(bytes).unwrap_or_else(|| no()))
}
/// The arguments as the program could read them: how many, how many bytes, where each begins, and all of them with a zero after each.
fn args() -> Vec<String> {
    let (count, all) = (number(Space::Args, 0) as u32, number(Space::Args, 8) as u32);
    let list = bytes(Space::Args, 16, count as u64 * 4);
    let whole = bytes(Space::Args, 16 + 4 * count, all as u64);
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
    let [fuel, code, stdout, stderr, pages, end] =
        core::array::from_fn(|i| number(Space::Facts, 8 * i as u32));
    let mut request = bytes(Space::Request, 8, number(Space::Request, 0));
    // A hidden program: its salt and its module's hash come from the prover, and what is shown ties them down
    let hidden = number(Space::Facts, 96) == 1;
    let salt: [u8; 32];
    let module: [u8; 32];
    if hidden {
        must(request.len() >= 64);
        let rest = request.split_off(64);
        salt = request[..32].try_into().unwrap_or_else(|_| no());
        module = request[32..].try_into().unwrap_or_else(|_| no());
        request = rest;
    } else {
        salt = [0; 32];
        module = bytes(Space::Facts, 64, 32)
            .try_into()
            .unwrap_or_else(|_| no());
    }
    let (mut inv, _) = Invocation::decode(&request).unwrap_or_else(|| no());
    // They come from where the program had them
    must(inv.args.is_empty() && inv.stdin.is_empty() && inv.salt != [0; 32]);
    inv.args = args();
    inv.stdin = bytes(Space::Stdin, 8, number(Space::Stdin, 0));
    // Other rules for processes, and programs that could be started, have no proof here. An executable's module is given by its hash
    must(inv.processes.is_none() && inv.executables.iter().all(|e| e.module == module));
    must(fuel <= inv.max_fuel && inv.program_limits.max_fuel.is_none_or(|most| fuel <= most));
    // The machine's memory ends where the module says. If it stayed within the limit, then the limit refused nothing
    must(pages * 65536 <= inv.program_memory());
    let header = inv.header_by(&|module| module.try_into().unwrap_or_else(|_| no()));
    let run = RunResult {
        outcome: Outcome::Exit(code as u32 as i32),
        signal: None,
        stdout: text(&bytes(Space::Stdout, 0, stdout)),
        stderr: text(&bytes(Space::Stderr, 0, stderr)),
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
    if hidden {
        journal.extend(commitment(&salt, &module, &file(end)));
    }
    say(journal);
}

/// The hash of the hidden program's file, of which every line is one that the run had. Words that aren't in the header or in a row for a line or a cell are zero, since no other place has a value for them.
fn file(end: u64) -> [u8; 32] {
    let [lines, cells] = [0, 8].map(|at| number(Space::Lines, at));
    must(end.checked_sub(GUEST_LINES as u64) == Some(lines));
    let mut hash = Hash::new();
    hash.blocks(
        Space::Lines,
        0,
        (HEADER as u64 + LINE as u64 * lines).div_ceil(8) as u32,
    );
    hash.blocks(Space::Image, 0, (2 * cells).div_ceil(8) as u32);
    hash.end()
}

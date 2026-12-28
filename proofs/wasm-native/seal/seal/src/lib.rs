//! Closes a run that is proved as WebAssembly: this module begins where the program ended, in a memory of its own, and says the run's name (docs/RUN_STATEMENT.md).
//!
//! What it finds is what the machine kept of the run: arguments, input, both outputs, exit code, fuel, pages, and how it ended. What the prover adds (salt, limits, environment, place) only goes into the name: the
//! program can't have seen it. A run with grants, commands, writes or anything read besides its input has no proof here, so those fields are empty.

use chronolog_run_statement::{End, FIELDS, Field, PROCESS_RULES, fuel, head, key, names, outcome};
use chronolog_wasm_lower::program::{Ended, HEADER, LINE, OPEN, Space};
use runtime::{Message, blake3_of, bytes, commitment, must, number, say};

type Digest = [u8; 32];

fn hash(parts: &[&[u8]]) -> Digest {
    Message::of(parts).hash()
}
/// A field, put where it is hashed. Nothing holds all of a long input twice.
fn leaf(salt: &Digest, field: Field, len: u32, put: impl FnOnce(&mut Message)) -> Digest {
    let mut all = Message::new(64 + len as usize);
    all.at(0, 64)
        .copy_from_slice(&head(&key(hash, salt, field), field, len as usize));
    put(&mut all);
    all.hash()
}
fn short(n: u64) -> u32 {
    must(n < 1 << 28);
    n as u32
}

/// The arguments as the program could read them: how many, how many bytes, where each begins, and all of them with a zero after each. There is nothing else that they could be.
fn args(salt: &Digest) -> Digest {
    let (count, len) = (short(number(Space::Args, 0)), short(number(Space::Args, 8)));
    leaf(salt, Field::Args, len, |to| {
        to.take(64, Space::Args, 16 + 4 * count, len);
        let begins = bytes(Space::Args, 16, count as u64 * 4);
        let mut begins = begins.chunks_exact(4);
        let mut begin = 0u32;
        for (i, b) in to.at(64, len as usize).iter().enumerate() {
            if *b == 0 {
                must(begins.next().is_some_and(|b| b == begin.to_le_bytes()));
                begin = i as u32 + 1;
            }
        }
        must(begin == len && begins.next().is_none());
    })
}

/// The run's effects: which of its streams the output names by reference, and it has no others here. As the runtime does it (`executeWasiProcV3`): what is no text, and of an output whose canonical JSON is past
/// 64 KiB, first standard output and then the error output.
fn by_reference(stdout: u64, stderr: u64, code: i32, instructions: u64) -> &'static [u8] {
    let streams = [(Space::Stdout, stdout), (Space::Stderr, stderr)].map(|(space, n)| if n == 0 { Vec::new() } else { bytes(space, 0, n) });
    let text = streams.each_ref().map(|s| core::str::from_utf8(s).ok());
    let mut named = [false; 2];
    let fits = |named: [bool; 2]| {
        let long: usize = (0..2).filter(|&i| !named[i]).map(|i| streams[i].len()).sum();
        // A byte takes at most six in JSON, and the rest of the output far less than 1,024: so most need not be counted
        if long <= (65_536 - 1024) / 6 {
            return true;
        }
        // Nor do those whose text alone is past the limit have to be
        if (0..2).filter(|&i| !named[i] && text[i].is_some()).map(|i| streams[i].len()).sum::<usize>() > 65_536 {
            return false;
        }
        const REST: &str = r#"{"commands":[],"exitCode":,"stderr":"","stdout":"","usage":{"bytesHashed":0,"casBytes":0,"jsTicks":0,"pageReads":0,"pageWrites":0,"sigVerifies":0,"sqlSteps":0,"wasmOps":},"writes":{}}"#;
        // Of a stream by reference: a second field with the blob's name
        const NAMED: usize = r#","stdoutRef":"cas:sha256-""#.len() + 64;
        let digits = |n: u64| n.checked_ilog10().map_or(1, |d| d as usize + 1);
        let mut length = REST.len() + usize::from(code < 0) + digits(code.unsigned_abs().into()) + digits(instructions);
        for i in 0..2 {
            length += if named[i] { NAMED } else { text[i].map_or(0, json_length) };
        }
        length <= 65_536
    };
    for i in 0..2 {
        named[i] = !streams[i].is_empty() && (text[i].is_none() || !fits(named));
    }
    match named {
        [false, false] => b"",
        [true, false] => br#"{"byReference":["stdout"]}"#,
        [false, true] => br#"{"byReference":["stderr"]}"#,
        [true, true] => br#"{"byReference":["stdout","stderr"]}"#,
    }
}
/// The bytes of a text within a string of canonical JSON.
fn json_length(text: &str) -> usize {
    text.bytes()
        .map(|b| match b {
            b'"' | b'\\' | 8 | b'\t' | b'\n' | 12 | b'\r' => 2,
            0..0x20 => 6,
            _ => 1,
        })
        .sum()
}

#[unsafe(no_mangle)]
pub extern "C" fn _start() {
    let [instructions, code, stdout, stderr, pages, calls, ended] =
        core::array::from_fn(|i| number(Space::Facts, 8 * i as u32));
    // What the prover adds: the run's salt, a hidden program's salt and its module's hash, and the rest of the question
    let from_prover = |at: u32| -> Digest {
        let mut out = [0; 32];
        out.copy_from_slice(&bytes(Space::Request, 8 + at, 32));
        out
    };
    let [most_fuel, most_memory, environment, place] =
        core::array::from_fn(|i| number(Space::Request, 104 + 8 * i as u32));
    let (environment, place) = (short(environment), short(place));
    must(number(Space::Request, 0) == 128 + environment as u64 + place as u64);
    let salt = from_prover(0);
    let hidden = number(Space::Facts, 96) == 1;
    let module = if hidden {
        // Who can try a program can see whether it is this one, unless nobody hides it
        must(salt != [0; 32] || from_prover(32) == *OPEN);
        from_prover(64)
    } else {
        let mut out = [0; 32];
        out.copy_from_slice(&bytes(Space::Facts, 64, 32));
        out
    };
    // Neither comes near to 64 bits in a run that has a proof
    let took = instructions + calls;
    // A run that didn't exit says nothing but how it ended, and all that it took. It had no fuel left if it cost as much as it may, wherever it then came to
    let exited = ended == 0;
    let how = if exited {
        must(took <= most_fuel);
        End::Exit
    } else if ended == Ended::Stopped as u64 {
        must(took > most_fuel);
        End::FuelExhausted
    } else if took >= most_fuel {
        End::FuelExhausted
    } else if ended == Ended::TooDeep as u64 {
        End::StackExhausted
    } else {
        must(ended == Ended::Trapped as u64);
        End::Trapped
    };
    let took = took.min(most_fuel);
    let [instructions, code, stdout, stderr] =
        [instructions, code, stdout, stderr].map(|n| if exited { n } else { 0 });
    // The machine's memory ends where the module says. If it stayed within the limit, then the limit refused nothing
    must(pages * 65536 <= most_memory);
    let from = |field, space, at, n| leaf(&salt, field, n, |to| to.take(64, space, at, n));
    let own = |field, bytes: &[u8]| {
        leaf(&salt, field, bytes.len() as u32, |to| {
            to.at(64, bytes.len()).copy_from_slice(bytes)
        })
    };
    let leaves = FIELDS.map(|field| match field {
        Field::Program => own(field, &module),
        Field::Rules => own(field, PROCESS_RULES.as_bytes()),
        Field::Args => args(&salt),
        Field::Input => from(field, Space::Stdin, 8, short(number(Space::Stdin, 0))),
        Field::Environment => from(field, Space::Request, 136, environment),
        Field::Limits => from(field, Space::Request, 104, 16),
        Field::Place => from(field, Space::Request, 136 + environment, place),
        Field::Outcome => own(field, &outcome(how, code as u32 as i32, 0)),
        Field::Stdout => from(field, Space::Stdout, 0, short(stdout)),
        Field::Stderr => from(field, Space::Stderr, 0, short(stderr)),
        Field::Fuel => own(field, &fuel(took, instructions)),
        Field::Effects => own(field, by_reference(stdout, stderr, code as u32 as i32, instructions)),
        Field::Grants | Field::Reads | Field::State | Field::Given => {
            own(field, &[])
        }
    });
    let mut shown = names(hash, &leaves).run.to_vec();
    if hidden {
        shown.extend(commitment(&from_prover(32), &module, &file()));
    }
    say(shown);
}

/// The hash of the hidden program's file, which has every line and every first value that the run had: the machine's rows see to that by the numbers in the file's header. Words that aren't there or in a row
/// for a line or a cell are zero, since no other place has a value for them.
fn file() -> Digest {
    let [lines, cells] = [0, 8].map(|at| number(Space::Lines, at));
    let blocks = |words: u64| (words.div_ceil(8)) as u32;
    blake3_of(&[
        (Space::Lines, 0, blocks(HEADER as u64 + LINE as u64 * lines)),
        (Space::Image, 0, blocks(2 * cells)),
    ])
}

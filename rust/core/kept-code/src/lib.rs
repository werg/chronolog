//! That a hidden program was proved to keep a law, whatever it is asked (docs/HIDDEN_CODE.md).
//!
//! A law is public: a checker of proofs, what it is asked of a program, and the shell that stands around every program. The checker looked at the hidden program and its proof
//! in a sealed run of its own. `kept-code` checks the proof of that run, sees that it was the law's checker, asked about just this program, and that it passed, and says by which commitments
//! logs and other proofs know the module that this program and the shell make.
#![no_std]
extern crate alloc;
use alloc::{format, string::String, vec::Vec};
use chronolog_run_axioms::{json::{parse, Json}, run::{sha256, SealedRun}};
use chronolog_run_statement::{environment, leaf, Field};
use chronolog_sealed_guest::state::{commit, from_hex, hex, Hash, Reader};

// How a log names a module by its bytes
#[path = "../../../../proofs/system/core/src/cas.rs"]
#[allow(dead_code)]
pub mod cas;
pub mod link;

pub const FORMAT: &str = "chronolog-kept-code/v1";
const GAP: &str = "{file}";
/// Whether a run was given nothing but its arguments and its input: no variables, no programs or files, nothing that it read, and no other proofs. The checker's word is worth something only
/// then: a variable of its environment could change it. When it ran is its own affair.
fn bare(run: &SealedRun) -> bool {
    let nothing = environment(0, "", "/mnt", &[("PWD", "/mnt")]).unwrap_or_default();
    // The time and the id come first, and the id ends with the first zero after the time
    let given = run.field(Field::Environment).and_then(|e| e.get(8..)).and_then(|e| e.get(e.iter().position(|b| *b == 0)?..));
    run.alone() && given == nothing.get(8..) && [Field::Grants, Field::Reads].iter().all(|f| run.field(*f) == Some(&[]))
}

/// The bytes as a number, little-endian, in decimal.
fn decimal(bytes: &[u8]) -> String {
    let mut limbs: Vec<u32> = bytes.chunks(4).map(|c| c.iter().rev().fold(0, |n, b| n << 8 | u32::from(*b))).collect();
    let mut parts = Vec::new();
    while let Some(last) = limbs.last() {
        if *last == 0 {
            limbs.pop();
            continue;
        }
        let mut rest = 0u64;
        for limb in limbs.iter_mut().rev() {
            let n = rest << 32 | u64::from(*limb);
            *limb = (n / 1_000_000_000) as u32;
            rest = n % 1_000_000_000;
        }
        parts.push(rest);
    }
    let mut out = parts.pop().map_or_else(|| "0".into(), |n| format!("{n}"));
    for part in parts.iter().rev() {
        out += &format!("{part:09}");
    }
    out
}

/// The bytes as the term of a `Wasm.File.File`: `fileTerm` of `@chronolog/proof-checker`.
pub fn file_term(bytes: &[u8]) -> String {
    let mut out = String::new();
    let pieces = bytes.chunks(256);
    let close = ")".repeat(pieces.len().saturating_sub(1));
    for (k, piece) in pieces.enumerate() {
        out += if k == 0 { "" } else { "(" };
        out += &format!("\"std.List.Defs.◌∷◌\" (record {{0 = \\nat {}; 1 = \\nat {}}}) ", piece.len(), decimal(piece));
    }
    out + "\"std.List.Defs.[]\"" + &close
}

struct Law {
    checker: String,
    statement: (String, String),
    shell: Option<String>,
    /// Of the checker's translation, if its runs are proved with that. Whoever writes the law says that it is one.
    image: Option<Hash>,
}
fn law_of(text: &[u8]) -> Option<Law> {
    let law = parse(core::str::from_utf8(text).ok()?).ok()?;
    // Whoever reads the answer compares these bytes with the law's, so there is one way to write it
    let Json::Object(names) = &law else { return None };
    let image = law.get("image");
    if names.len() != 3 + usize::from(image.is_some()) || law.canonical_string().as_bytes() != text {
        return None;
    }
    let string = |name| match law.get(name) {
        Some(Json::Str(s)) => Some(s.clone()),
        _ => None,
    };
    let statement = string("statement")?;
    let (before, after) = statement.split_once(GAP).filter(|(_, after)| !after.contains(GAP))?;
    let shell = match law.get("shell")? {
        Json::Null => None,
        _ => Some(string("shell")?),
    };
    let image = match image {
        Some(Json::Str(hex)) => Some(from_hex(hex)?),
        Some(_) => return None,
        None => None,
    };
    Some(Law { image, checker: string("checker")?, statement: (before.into(), after.into()), shell })
}

fn named(bytes: &[u8]) -> String {
    cas::cas_ref(&cas::blob_dag_hash(bytes))
}

/// `args`: `kept-code <law>`. Input, all of it hidden: the checker's sealed run, the program, the shell if the law has one, how many commitments to its module there are, each the key
/// of `program` in a hidden run, and how many hidden programs of logs, each a key and the seven values of `privateCode`.
pub fn kept_code(args: &[Vec<u8>], input: &[u8]) -> Result<Vec<u8>, &'static str> {
    let bad = "kept-code:input";
    let law = match args {
        [name, law] if name == b"kept-code" => law_of(law),
        _ => None,
    }
    .ok_or("kept-code:law")?;
    let mut r = Reader(input);
    let run = SealedRun::read(&mut r).ok_or("kept-code:run")?;
    if !run.proven(law.image.as_ref()) {
        return Err("kept-code:proof");
    }
    let program = r.value().ok_or(bad)?;
    if run.program() != Some(law.checker) || !bare(&run) {
        return Err("kept-code:checker");
    }
    let asked = law.statement.0 + &file_term(program) + &law.statement.1;
    if !run.was_asked(&[b"antt-core", b"--proves", asked.as_bytes(), b"submission.a"]) {
        return Err("kept-code:asked");
    }
    if !run.exited() {
        return Err("kept-code:refused");
    }
    let shell = law.shell.map(|name| r.value().filter(|bytes| named(bytes) == name).ok_or("kept-code:shell")).transpose()?;
    let module = cas::blob_dag_hash(&link::link(program, shell).map_err(|_| "kept-code:link")?);

    let mut said = [Vec::new(), Vec::new()];
    for _ in 0..r.number().ok_or(bad)? {
        said[0].push(leaf(sha256, &r.hash().ok_or(bad)?, Field::Program, &module));
    }
    for _ in 0..r.number().ok_or(bad)? {
        let key: Hash = r.hash().ok_or(bad)?;
        let from = r.0;
        for at in 0..7 {
            let value = r.value().ok_or(bad)?;
            // The program is the first of them (`SealedRun::code`)
            if at == 0 && value != module {
                return Err("kept-code:module");
            }
        }
        said[1].push(commit(&key, &from[..from.len() - r.0.len()]));
    }
    // An answer that names nothing would be about nobody's program
    if !r.0.is_empty() || said.iter().all(Vec::is_empty) {
        return Err(bad);
    }
    let list = |all: &[Hash]| all.iter().map(|h| format!("\"{}\"", hex(h))).collect::<Vec<_>>().join(",");
    Ok(format!("{{\"format\":\"{FORMAT}\",\"programs\":[{}],\"codes\":[{}]}}\n", list(&said[0]), list(&said[1])).into_bytes())
}

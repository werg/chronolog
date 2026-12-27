//! One statement about a run (docs/RUN_STATEMENT.md): 16 fields of bytes, a leaf for each, and a name over the leaves. `packages/canonical/src/run-statement.ts` has the same.
//!
//! It brings no SHA-256 of its own: a proved program has a faster one than a crate could give it. `hash` takes the parts of one message.
#![no_std]
extern crate alloc;

use alloc::vec::Vec;

pub type Digest = [u8; 32];
pub const FORM: [u8; 16] = *b"chronolog/run/v1";
/// The `rules` of a process.
pub const PROCESS_RULES: &str = "wasi-proc-v3 chronolog-wasm-rules/v3";

/// The first eight are the question, the others the answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Field {
    Program,
    Rules,
    Args,
    Input,
    Environment,
    Grants,
    Limits,
    Place,
    Outcome,
    Stdout,
    Stderr,
    Effects,
    Reads,
    State,
    Fuel,
    Given,
}
pub const FIELDS: [Field; 16] = {
    use Field::*;
    [
        Program,
        Rules,
        Args,
        Input,
        Environment,
        Grants,
        Limits,
        Place,
        Outcome,
        Stdout,
        Stderr,
        Effects,
        Reads,
        State,
        Fuel,
        Given,
    ]
};

/// What opens one field, and says nothing of the others. The salt of a public run is zero.
pub fn key(hash: impl Fn(&[&[u8]]) -> Digest, salt: &Digest, field: Field) -> Digest {
    hash(&[salt, &(field as u64).to_le_bytes()])
}
/// The block before the bytes of a field.
pub fn head(key: &Digest, field: Field, len: usize) -> [u8; 64] {
    let mut out = [0; 64];
    out[..32].copy_from_slice(key);
    out[32..48].copy_from_slice(&FORM);
    out[48..56].copy_from_slice(&(field as u64).to_le_bytes());
    out[56..].copy_from_slice(&(len as u64).to_le_bytes());
    out
}
pub fn leaf(hash: impl Fn(&[&[u8]]) -> Digest, key: &Digest, field: Field, bytes: &[u8]) -> Digest {
    hash(&[&head(key, field, bytes.len()), bytes])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Names {
    pub question: Digest,
    pub answer: Digest,
    pub run: Digest,
}
pub fn names(hash: impl Fn(&[&[u8]]) -> Digest, leaves: &[Digest; 16]) -> Names {
    let half = |of: &[Digest]| hash(&core::array::from_fn::<&[u8], 8, _>(|i| &of[i]));
    let (question, answer) = (half(&leaves[..8]), half(&leaves[8..]));
    Names {
        question,
        answer,
        run: hash(&[&question, &answer]),
    }
}
/// All leaves of a run whose fields are at hand.
pub fn leaves<'a>(
    hash: impl Fn(&[&[u8]]) -> Digest,
    salt: &Digest,
    bytes: impl Fn(Field) -> &'a [u8],
) -> [Digest; 16] {
    FIELDS.map(|f| leaf(&hash, &key(&hash, salt, f), f, bytes(f)))
}

/// `args`, as a program gets them. None: one has a zero in it, so nobody can give it.
pub fn args<'a>(all: impl IntoIterator<Item = &'a [u8]>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for a in all {
        text(&mut out, a)?;
    }
    Some(out)
}
fn text(out: &mut Vec<u8>, bytes: &[u8]) -> Option<()> {
    if bytes.contains(&0) {
        return None;
    }
    out.extend_from_slice(bytes);
    out.push(0);
    Some(())
}
/// `environment`: the time, then the id that random numbers come from, the folder, and each variable, all with a zero after them. The names are in the order of their bytes, each once.
pub fn environment(
    time_ms: u64,
    id: &str,
    folder: &str,
    variables: &[(&str, &str)],
) -> Option<Vec<u8>> {
    let mut out = time_ms.to_le_bytes().to_vec();
    text(&mut out, id.as_bytes())?;
    text(&mut out, folder.as_bytes())?;
    let mut sorted = variables.to_vec();
    sorted.sort_unstable();
    if sorted.windows(2).any(|w| w[0].0 == w[1].0) || sorted.iter().any(|v| v.0.contains('=')) {
        return None;
    }
    for (name, value) in sorted {
        text(
            &mut out,
            &[name.as_bytes(), b"=", value.as_bytes()].concat(),
        )?;
    }
    Some(out)
}
pub fn limits(fuel: u64, memory: u64) -> [u8; 16] {
    let mut out = [0; 16];
    out[..8].copy_from_slice(&fuel.to_le_bytes());
    out[8..].copy_from_slice(&memory.to_le_bytes());
    out
}

/// How a run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum End {
    Exit,
    Signal,
    Trapped,
    FuelExhausted,
    StackExhausted,
    ModuleRejected,
    Deadlock,
}
/// `outcome`. Code and signal are zero where a run had none.
pub fn outcome(end: End, code: i32, signal: u8) -> [u8; 6] {
    let c = code.to_le_bytes();
    [end as u8, c[0], c[1], c[2], c[3], signal]
}

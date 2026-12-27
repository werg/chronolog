//! One statement about a run (docs/RUN_STATEMENT.md): 16 fields of bytes, a leaf for each, and a name over the leaves. `packages/canonical/src/run-statement.ts` has the same.
//!
//! It brings no SHA-256 of its own: a proved program has a faster one than a crate could give it. `hash` takes the parts of one message.
#![no_std]
extern crate alloc;

use alloc::vec::Vec;

pub type Digest = [u8; 32];
pub const FORM: [u8; 16] = *b"chronolog/run/v1";
/// The `rules` of a process. Whoever changes what a run does gives them another name, and proofs under the old one count no more.
pub const PROCESS_RULES: &str = "wasi-proc-v3.1 chronolog-wasm-rules/v3";
/// Of one slice of a job (docs/WASM_NATIVE_JOBS.md). It changes with the one above.
pub const SLICE_RULES: &str = "wasi-proc-v3.1 quantum chronolog-wasm-rules/v3";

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

impl Field {
    pub fn name(self) -> &'static str {
        [
            "program",
            "rules",
            "args",
            "input",
            "environment",
            "grants",
            "limits",
            "place",
            "outcome",
            "stdout",
            "stderr",
            "effects",
            "reads",
            "state",
            "fuel",
            "given",
        ][self as usize]
    }
}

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

/// `fuel`: all that a run took, and how much of that was for its instructions. The latter is zero for a run that did not exit.
pub fn fuel(all: u64, instructions: u64) -> [u8; 16] {
    limits(all, instructions)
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

/// Added to the number of an end if the run is a slice of a longer one (docs/WASM_NATIVE_JOBS.md). Everybody can prove the last slice of a job from a state of their own making, and it exits like any
/// program. So no slice has an outcome that a whole run can have, and who compares with `Exit` refuses it.
pub const SLICE: u8 = 0x80;
/// How a slice ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SliceEnd {
    /// The job ended in it, like this.
    Ended(End),
    /// The job goes on from the slice's `state`.
    Suspended,
}
/// `outcome` of a slice. If it is suspended, the code says what the job waits for.
pub fn slice_outcome(end: SliceEnd, code: i32, signal: u8) -> [u8; 6] {
    let mut out = outcome(End::Exit, code, signal);
    out[0] = SLICE
        | match end {
            SliceEnd::Ended(end) => end as u8,
            SliceEnd::Suspended => 7,
        };
    out
}

/// What a proof of a run shows: its name. If the run could take other proofs for shown, then the image by which it did follows, since no program knows its own.
pub fn journal(run: &Digest, by: &Digest) -> Vec<u8> {
    let mut out = run.to_vec();
    if *by != [0; 32] {
        out.extend_from_slice(by);
    }
    out
}
/// Whether a journal is one of a run that took other proofs by no other image than `by`. All who check a proof ask this, also a run that takes one.
pub fn stands_by(journal: &[u8], by: &Digest) -> bool {
    journal.len() == 32 || *by != [0; 32] && journal.len() == 64 && journal[32..] == by[..]
}

/// A run as one hands it to another: all leaves, and the fields that are open. How many these are, then for each its number, key, length and bytes, in the order of the
/// numbers. Numbers have 4 bytes, lowest first.
pub struct OpenRun<'a> {
    pub names: Names,
    pub leaves: [Digest; 16],
    open: [Option<&'a [u8]>; 16],
}
impl<'a> OpenRun<'a> {
    /// None: it has another form, or something in it isn't of this run.
    pub fn read(hash: impl Fn(&[&[u8]]) -> Digest, mut bytes: &'a [u8]) -> Option<Self> {
        let mut take = |n: usize| {
            let (now, rest) = (bytes.get(..n)?, bytes.get(n..)?);
            bytes = rest;
            Some(now)
        };
        let number = |b: &[u8]| Some(u32::from_le_bytes(b.try_into().ok()?) as usize);
        let mut leaves = [[0; 32]; 16];
        for l in &mut leaves {
            l.copy_from_slice(take(32)?);
        }
        let mut open = [None; 16];
        let mut from = 0;
        for _ in 0..number(take(4)?)? {
            let at = number(take(4)?)?;
            let field = *FIELDS.get(at).filter(|_| at >= from)?;
            let key: Digest = take(32)?.try_into().ok()?;
            let len = number(take(4)?)?;
            let value = take(len)?;
            if leaf(&hash, &key, field, value) != leaves[at] {
                return None;
            }
            open[at] = Some(value);
            from = at + 1;
        }
        bytes.is_empty().then(|| OpenRun {
            names: names(hash, &leaves),
            leaves,
            open,
        })
    }
    /// None: it isn't open.
    pub fn field(&self, field: Field) -> Option<&'a [u8]> {
        self.open[field as usize]
    }
}
/// What `OpenRun::read` reads. `bytes`: of each field, or None to keep it closed.
pub fn hand_over<'a>(
    hash: impl Fn(&[&[u8]]) -> Digest,
    salt: &Digest,
    leaves: &[Digest; 16],
    bytes: impl Fn(Field) -> Option<&'a [u8]>,
) -> Vec<u8> {
    let mut out = leaves.concat();
    let open: Vec<_> = FIELDS
        .iter()
        .filter_map(|f| Some((*f, bytes(*f)?)))
        .collect();
    out.extend_from_slice(&(open.len() as u32).to_le_bytes());
    for (field, bytes) in open {
        out.extend_from_slice(&(field as u32).to_le_bytes());
        out.extend_from_slice(&key(&hash, salt, field));
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(bytes);
    }
    out
}

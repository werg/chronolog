//! Jobs and their evaluation (docs/HOMOMORPHIC.md §10). What `he-eval` runs, and every keyholder before it gives a share.

use crate::bgv::{
    self, add_assign, check_places, decryption_level, mod_switch, nu_fresh, nu_max, residues_at, top_level, Ciphertext, KeyShape, Nu, Plaintext, PublicKey,
    RelinKey,
};
use crate::codec::Record;
use crate::hash::h;
use crate::params::{params, Set};
use crate::pred::Predicate;
use crate::records::Contribution;
use crate::ring::Poly;
use crate::seal::statement;
use crate::HeError;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

type Result<T> = core::result::Result<T, HeError>;

/// The most inputs of a job, and the most coefficients that it may ask for.
pub const MOST_INPUTS: u32 = 1 << 14;
pub const MOST_COEFFICIENTS: u32 = 1 << 14;

/// How the step after a prefix begins. Not empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Begins {
    Bytes(Vec<u8>),
    Text(String),
}
/// Where a job's contributions are. A path is as in `records::job_ref`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Inputs {
    /// The rows of the scope's topic below this path (`records::path_below`), in the order of their paths' bytes.
    Prefix { prefix: Vec<u8>, begins: Option<Begins> },
    /// The rows with these paths, in this order.
    List(Vec<Vec<u8>>),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    Inline(Plaintext),
    /// The name of content that is the record of a plaintext. `Job::resolve` puts it in.
    Content(String),
}
/// An operation over numbered registers. Writing to one that is in use replaces what it held.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// All inputs that were not left out. Refused if there is none.
    Sum { dst: u16 },
    /// The input with this place among all of the job's. One that was left out counts as zero, as it does in a sum: otherwise one bad
    /// contribution would stop a job that names each, such as the fills of an auction.
    Input { dst: u16, index: u32 },
    Add { dst: u16, a: u16, b: u16 },
    Sub { dst: u16, a: u16, b: u16 },
    Scale { dst: u16, a: u16, k: i32 },
    Pmul { dst: u16, a: u16, plain: Operand },
    Mul { dst: u16, a: u16, b: u16 },
    Drop { dst: u16, a: u16, count: u8 },
}
/// Whose coefficients an output has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// What the register holds in the end.
    Register(u16),
    /// Every input in turn, each taken down to the level of decryption first.
    Each,
}
/// What to decrypt: these coefficients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobOutput {
    pub of: Source,
    /// Strictly rising, one at least.
    pub j: Vec<u16>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    pub kid: [u8; 32],
    pub inputs: Inputs,
    pub circuit: Vec<Op>,
    pub outputs: Vec<JobOutput>,
}
impl Job {
    /// Puts in the plaintexts that the circuit names as content, and says whether that was all. `fetch` gives the bytes of content by name, and has
    /// checked them against it, or None for what is not there yet. **False is no fault of the job:** a seat waits for the rest and tries again.
    pub fn resolve(&mut self, mut fetch: impl FnMut(&str) -> Option<Vec<u8>>) -> Result<bool> {
        let mut all = true;
        for op in &mut self.circuit {
            if let Op::Pmul { plain, .. } = op {
                if let Operand::Content(name) = plain {
                    match fetch(name.as_str()) {
                        Some(bytes) => *plain = Operand::Inline(Plaintext::decode(&bytes)?),
                        None => all = false,
                    }
                }
            }
        }
        Ok(all)
    }
}

/// What is known of the true whole numbers that a register's coefficients stand for modulo `t` (§8.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Message {
    /// No coefficient is larger in absolute value. 2^128 − 1 may stand for more.
    pub most: u128,
    /// Whether one may be below zero.
    pub signed: bool,
    /// Coefficients from here on are zero.
    pub len: usize,
}
impl Message {
    /// Of an input that was left out, and of a sum that nothing was added to yet.
    const ZERO: Message = Message { most: 0, signed: false, len: 0 };

    /// Of an input, by its own predicate. Refuses one that names coefficients that there are none of.
    fn of(p: &Predicate, n: usize) -> Result<Self> {
        let (most, signed) = p.bound();
        if p.names() <= n { Ok(Message { most, signed, len: p.names() }) } else { Err(HeError::Predicate) }
    }
    fn plus(self, b: Message) -> Self {
        Message { most: self.most.saturating_add(b.most), signed: self.signed || b.signed, len: self.len.max(b.len) }
    }
    /// A product whose coefficients are at most `most`. X^N is −1, so **two numbers that are not below zero may have a product that is**:
    /// X^(N−1)·X = −1. Only where the degrees stay below `N` does nothing come back with a minus sign.
    fn times(self, b: Message, most: u128, n: usize) -> Self {
        let len = if self.len == 0 || b.len == 0 { 0 } else { (self.len + b.len - 1).min(n) };
        Message { most, signed: self.signed || b.signed || self.len + b.len > n + 1, len }
    }
    /// Whether residues modulo `t`, which is 2^16 for every threshold key, say the true numbers: in [0, t), or in [−t/2, t/2) if signed.
    fn fits(&self) -> bool {
        let end = if self.signed { bgv::T16 / 2 } else { bgv::T16 };
        self.most < end as u128
    }
}
impl Job {
    /// What is known of each output's numbers, `Source::Each` being one output for each input. `inputs` are all of the job's, in order: the predicate of
    /// each that counts, and None for one that was left out.
    ///
    /// Refuses a job whose numbers may go around modulo `t`: a sum too large would come out as another number, and nothing would show it. Registers in
    /// between may, as arithmetic modulo `t` is a ring.
    pub fn messages(&self, set: Set, inputs: &[Option<Predicate>]) -> Result<Vec<Message>> {
        let n = params(set).n;
        let inputs = inputs.iter().map(|p| p.as_ref().map(|p| Message::of(p, n)).transpose()).collect::<Result<Vec<_>>>()?;
        let input = |i: usize| inputs.get(i).map(|m| m.unwrap_or(Message::ZERO)).ok_or(HeError::Job);
        let mut registers: BTreeMap<u16, Message> = BTreeMap::new();
        for op in &self.circuit {
            let of = |r: &u16| registers.get(r).copied().ok_or(HeError::Job);
            let (dst, m) = match op {
                Op::Sum { dst } => (dst, inputs.iter().flatten().copied().reduce(Message::plus).ok_or(HeError::Job)?),
                Op::Input { dst, index } => (dst, input(*index as usize)?),
                Op::Add { dst, a, b } => (dst, of(a)?.plus(of(b)?)),
                Op::Sub { dst, a, b } => (dst, Message { signed: true, ..of(a)?.plus(of(b)?) }),
                Op::Scale { dst, a, k } => {
                    let a = of(a)?;
                    (dst, Message { most: a.most.saturating_mul(k.unsigned_abs() as u128), signed: a.signed || *k < 0, len: a.len })
                }
                Op::Pmul { dst, a, plain: Operand::Inline(p) } => {
                    let (a, c) = (of(a)?, p.coeffs());
                    let len = c.iter().rposition(|c| *c != 0).map_or(0, |last| last + 1);
                    let plain = Message { most: 0, signed: c.iter().any(|c| *c < 0), len };
                    (dst, a.times(plain, a.most.saturating_mul(p.norm1()), n))
                }
                Op::Pmul { plain: Operand::Content(_), .. } => return Err(HeError::Job),
                Op::Mul { dst, a, b } => {
                    let (a, b) = (of(a)?, of(b)?);
                    // Each coefficient is a signed sum of at most so many products
                    (dst, a.times(b, (a.len.min(b.len) as u128).saturating_mul(a.most).saturating_mul(b.most), n))
                }
                Op::Drop { dst, a, .. } => (dst, of(a)?),
            };
            registers.insert(*dst, m);
        }
        let mut out = Vec::new();
        for o in &self.outputs {
            match o.of {
                Source::Register(r) => out.push(registers.get(&r).copied().ok_or(HeError::Job)?),
                Source::Each => out.extend(inputs.iter().map(|m| m.unwrap_or(Message::ZERO))),
            }
        }
        if out.iter().all(Message::fits) { Ok(out) } else { Err(HeError::Bound) }
    }
}

/// A contribution as the job's rows and content have it.
pub struct Input<'a> {
    /// None for a path without a row, and for a row that is no canonical `Contribution`. Such an input is left out like one whose proof fails.
    pub row: Option<&'a Contribution>,
    /// What lies in content under `row.cas`. Empty without a row.
    pub content: &'a [u8],
    /// The 128 bytes of output that the contributor's proof opens, **if the proof checker accepted it** for the pinned module `he-seal`. None
    /// if there is no proof or it was refused. This crate cannot check proofs, so whoever calls `eval` answers for this field.
    pub proved: Option<[u8; 128]>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputHeader {
    pub ctid: [u8; 32],
    pub nu: Nu,
    pub level: u8,
    /// Whether the values are read as [−t/2, t/2), and not as [0, t).
    pub signed: bool,
    pub j: Vec<u16>,
    /// The residues of `INTT(ĉ0)` at `j`, for the first prime, then the second, and so on.
    pub c0: Vec<u32>,
}
impl OutputHeader {
    /// The values, from the shares of all subsets. Needs neither the ciphertext nor the job.
    pub fn combine(&self, shape: &KeyShape, shares: &[&[u32]]) -> Result<Vec<i32>> {
        let values = bgv::combine_residues(shape.set, self.level, shape.s, &self.c0, shares)?;
        // A representative in [−2^15, 2^15 − 1]
        Ok(values.into_iter().map(|v| if self.signed { v } else { v & 0xffff }).collect())
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobHeader {
    pub job: [u8; 32],
    pub kid: [u8; 32],
    /// How many there were, and how many of them counted.
    pub inputs: u32,
    pub included: u32,
    /// Over the `ctid`s of all inputs, in order; 32 zero bytes for one without a `Contribution`.
    pub inputs_digest: [u8; 32],
    /// For each input whether it counted: bit `i mod 8` of byte `⌊i/8⌋`.
    pub bits: Vec<u8>,
    pub outputs: Vec<OutputHeader>,
}

/// The ciphertext of a contribution, if it may take part: the proof says that this very ciphertext was made by `encrypt` under this key, from a
/// plaintext that satisfies the predicate of its row, for this contributor. Without that, (0, 1) would put the key itself into the result (§2.3).
fn accept(input: &Input, pk: &PublicKey, pkid: &[u8; 32]) -> Option<Ciphertext> {
    let row = input.row?;
    if input.proved? != statement(pkid, &row.ctid, &row.pred.id(), &row.ctx) || h("ct", input.content) != row.ctid {
        return None;
    }
    // A true proof says the rest as well. It costs nothing to look
    if row.pred.names() > params(pk.set()).n {
        return None;
    }
    read(input.content, pk)
}
fn read(content: &[u8], pk: &PublicKey) -> Option<Ciphertext> {
    let ct = Ciphertext::decode(content).ok()?;
    (ct.is_of(pk) && ct.level == top_level(pk.set()) && ct.nu == nu_fresh(pk.set(), pk.s())).then_some(ct)
}
/// What stands for an input that was left out. 0 + 0·s = 0, without noise.
fn zero(pk: &PublicKey) -> Ciphertext {
    let (set, t, s) = (pk.set(), pk.t(), pk.s());
    let level = top_level(set);
    let none = Poly::zero(set, level, true);
    Ciphertext { set, t, s, kid: *pk.kid(), level, nu: Nu(0), c0: none.clone(), c1: none }
}

/// Runs the job and says what is to be decrypted. `job_ref` is the job's name (`records::job_ref`), and `inputs` are all contributions in the job's
/// order, with those that are bad. Refuses the whole job if a step breaks its bound, if an output may not be decrypted, or if its numbers may
/// go around modulo `t`.
///
/// Whatever error comes back, a seat posts the same `HeRefuse`. So it calls this only once it has all content: the plaintexts that the circuit names
/// (`Job::resolve`) and the ciphertext and proof of every input. What it lacks it waits for.
///
/// `shape` follows from the key's `KeyRequest` and its epoch: the public key does not say `κ`, without which nobody knows `ν_max`. That the inputs are
/// those which the job names by their paths is for the caller.
pub fn eval(
    job_ref: &[u8; 32],
    job: &Job,
    shape: &KeyShape,
    pk: &PublicKey,
    rlk: Option<&RelinKey>,
    inputs: &[Input],
) -> Result<(JobHeader, Vec<Ciphertext>)> {
    shape.check()?;
    // Shares are for the keys of committees. A person evaluates with the operations themselves, and decrypts alone
    if job.kid != *pk.kid() || shape.is_single() || (shape.set, shape.t, shape.s) != (pk.set(), pk.t(), pk.s()) {
        return Err(HeError::Set);
    }
    let listed = match &job.inputs {
        Inputs::List(list) => list.len() == inputs.len(),
        Inputs::Prefix { .. } => true,
    };
    let coefficients = job.outputs.iter().map(|o| o.j.len() as u64 * if o.of == Source::Each { inputs.len() as u64 } else { 1 });
    if !listed || job.outputs.is_empty() || !(1..=MOST_INPUTS as usize).contains(&inputs.len()) || coefficients.sum::<u64>() > MOST_COEFFICIENTS as u64 {
        return Err(HeError::Job);
    }
    for o in &job.outputs {
        check_places(shape.set, &o.j)?;
    }

    let pkid = pk.id();
    // Only whether: thousands of ciphertexts, unpacked, would fill the memory
    let counts: Vec<bool> = inputs.iter().map(|i| accept(i, pk, &pkid).is_some()).collect();
    let included = counts.iter().filter(|c| **c).count() as u32;
    // None for one that was left out
    let input = |i: usize| -> Result<Option<Ciphertext>> {
        if *counts.get(i).ok_or(HeError::Job)? { read(inputs[i].content, pk).map(Some).ok_or(HeError::Job) } else { Ok(None) }
    };

    let mut registers: BTreeMap<u16, Ciphertext> = BTreeMap::new();
    for op in &job.circuit {
        let of = |r: &u16| registers.get(r).ok_or(HeError::Job);
        let (dst, value) = match op {
            Op::Sum { dst } => {
                let mut sum: Option<Ciphertext> = None;
                for i in 0..inputs.len() {
                    let Some(ct) = input(i)? else { continue };
                    match &mut sum {
                        Some(sum) => add_assign(sum, &ct)?,
                        None => sum = Some(ct),
                    }
                }
                (dst, sum.ok_or(HeError::Job)?)
            }
            Op::Input { dst, index } => (dst, input(*index as usize)?.unwrap_or_else(|| zero(pk))),
            Op::Add { dst, a, b } => (dst, bgv::add(of(a)?, of(b)?)?),
            Op::Sub { dst, a, b } => (dst, bgv::sub(of(a)?, of(b)?)?),
            Op::Scale { dst, a, k } => (dst, bgv::mul_scalar(of(a)?, *k)?),
            Op::Pmul { dst, a, plain: Operand::Inline(p) } => (dst, bgv::mul_plain(of(a)?, p)?),
            Op::Pmul { plain: Operand::Content(_), .. } => return Err(HeError::Job),
            Op::Mul { dst, a, b } => (dst, bgv::mul(of(a)?, of(b)?, rlk.ok_or(HeError::Set)?)?),
            Op::Drop { dst, a, count } => (dst, mod_switch(of(a)?, *count)?),
        };
        registers.insert(*dst, value);
    }

    let preds: Vec<Option<Predicate>> = inputs.iter().zip(&counts).map(|(i, c)| i.row.filter(|_| *c).map(|row| row.pred)).collect();
    let mut messages = job.messages(shape.set, &preds)?.into_iter();
    let (most, low) = (nu_max(shape), decryption_level(shape.set));
    let (mut headers, mut outputs) = (Vec::new(), Vec::new());
    let mut put = |ct: Ciphertext, j: &[u16]| -> Result<()> {
        if ct.level != low {
            return Err(HeError::Level);
        }
        if most == Nu(0) || ct.nu > most {
            return Err(HeError::Bound);
        }
        // There is one for each output, in this order
        let message = messages.next().ok_or(HeError::Job)?;
        headers.push(OutputHeader { ctid: ct.id(), nu: ct.nu, level: ct.level, signed: message.signed, j: j.to_vec(), c0: residues_at(&ct, j)? });
        outputs.push(ct);
        Ok(())
    };
    for o in &job.outputs {
        match o.of {
            Source::Register(r) => put(registers.get(&r).ok_or(HeError::Job)?.clone(), &o.j)?,
            Source::Each => {
                for i in 0..inputs.len() {
                    let ct = input(i)?.unwrap_or_else(|| zero(pk));
                    put(if ct.level > low { mod_switch(&ct, ct.level - low)? } else { ct }, &o.j)?;
                }
            }
        }
    }
    let mut bits = alloc::vec![0; inputs.len().div_ceil(8)];
    counts.iter().enumerate().for_each(|(i, c)| bits[i / 8] |= u8::from(*c) << (i % 8));
    let header = JobHeader {
        job: *job_ref,
        kid: job.kid,
        inputs: inputs.len() as u32,
        included,
        inputs_digest: h("inputs", inputs.iter().map(|i| i.row.map_or([0; 32], |row| row.ctid)).collect::<Vec<_>>().as_flattened()),
        bits,
        outputs: headers,
    };
    Ok((header, outputs))
}

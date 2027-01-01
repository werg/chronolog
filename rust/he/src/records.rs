//! The records of docs/HOMOMORPHIC.md §11.1 about computation keys, contributions and jobs. How records are written and read is `codec.rs`'s.
//!
//! A `JobHeader` doesn't name its set, but the level of an output does: 4 is B12's and 3 is B13's.

use crate::bgv::{decryption_level, top_level, Ciphertext, KeyShape, Nu, Plaintext, PublicKey, RelinKey, SecretKey, MAX_SCALAR};
use crate::circuit::{Begins, Inputs, Job, JobHeader, JobOutput, Op, Operand, OutputHeader, Source, MOST_COEFFICIENTS, MOST_INPUTS};
use crate::codec::{self, ascending, content_name, map, ranked, read_ranked, seat, Fields, Record, Scope, Val};
use crate::hash::h;
use crate::params::{params, Set};
use crate::pred::Predicate;
use crate::ring::{pack, pack_words, packed_len, unpack, unpack_words};
use crate::HeError;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

type Result<T> = core::result::Result<T, HeError>;
const BAD: HeError = HeError::NotCanonical;

fn computing(v: Val) -> Result<Set> {
    match Set::from_name(&v.text()?) {
        Ok(Set::L10) | Err(_) => Err(BAD),
        Ok(set) => Ok(set),
    }
}
fn nu(v: Val) -> Result<Nu> {
    Ok(Nu(u128::from_be_bytes(v.fixed()?)))
}
fn list<'a, T: Copy + Into<Val<'a>>>(x: &[T]) -> Val<'a> {
    Val::Array(x.iter().map(|x| (*x).into()).collect())
}
/// `J`: rising coefficients below `n`, one at least.
fn places(v: Val, n: usize) -> Result<Vec<u16>> {
    let j = v.array()?.into_iter().map(Val::u16).collect::<Result<Vec<_>>>()?;
    ascending(&j)?;
    if j.last().is_some_and(|j| (*j as usize) < n) { Ok(j) } else { Err(BAD) }
}
/// Whether this is one bit for each of `inputs`, of which a job has one at least and not too many, in whole bytes that are filled up with zeros, and just `included` of them are 1.
fn bits_fit(bits: &[u8], inputs: u32, included: u32) -> bool {
    let beyond = match (bits.last(), inputs % 8) {
        (Some(last), spare @ 1..) => last >> spare,
        _ => 0,
    };
    (1..=MOST_INPUTS).contains(&inputs) && bits.len() == inputs.div_ceil(8) as usize && beyond == 0 && bits.iter().map(|b| b.count_ones()).sum::<u32>() == included
}
/// Residues of one output as they lie in content and headers: for the first prime, then the second, and so on, as one run of bits that is filled up
/// to whole bytes (§11.2).
pub fn pack_residues(set: Set, r: &[u32]) -> Vec<u8> {
    // All primes of Q have one length, and the first is the largest
    pack_words(params(set).q[0], r)
}
/// `count` residues for each of the first `level` primes.
pub fn unpack_residues(set: Set, level: u8, count: usize, b: &[u8]) -> Result<Vec<u32>> {
    let q = params(set).q.get(..level as usize).ok_or(BAD)?;
    let r = unpack_words(q[0], count * q.len(), b)?;
    let below = q.iter().zip(r.chunks(count.max(1))).all(|(q, r)| r.iter().all(|r| r < q));
    if below { Ok(r) } else { Err(BAD) }
}

/// How a scoped program asks for a computation key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRequest {
    /// The epoch whose seats are to make the key.
    pub eid: [u8; 32],
    pub set: Set,
    pub scope: Scope,
    pub nonce: [u8; 32],
    /// The most coefficients that are ever decrypted under the key, up to `MAX_DMAX`.
    pub dmax: u32,
    pub jobs: u32,
    /// Milliseconds, at most 30 days.
    pub life: u64,
    /// 1 at least.
    pub min_contributions: u32,
}
impl KeyRequest {
    pub const MAX_LIFE: u64 = 30 * 86_400_000;
    pub const MAX_DMAX: u32 = 1 << 24;

    /// Names the key: all that it was asked for with is in it.
    pub fn kid(&self) -> [u8; 32] {
        h("kid", &self.encode())
    }

    /// What the key's bounds are with this many subsets.
    pub fn shape(&self, subsets: u32) -> Result<KeyShape> {
        KeyShape::threshold(self.set, subsets, self.dmax)
    }
}
impl Record for KeyRequest {
    fn to_val(&self) -> Val<'_> {
        map(vec![
            ("v", 1u8.into()),
            ("eid", (&self.eid).into()),
            ("set", self.set.name().into()),
            ("scope", self.scope.to_val()),
            ("nonce", (&self.nonce).into()),
            ("dmax", self.dmax.into()),
            ("jobs", self.jobs.into()),
            ("life", self.life.into()),
            ("minContributions", self.min_contributions.into()),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let r = KeyRequest {
            eid: f.take("eid")?.fixed()?,
            set: computing(f.take("set")?)?,
            scope: Scope::from_val(f.take("scope")?)?,
            nonce: f.take("nonce")?.fixed()?,
            dmax: f.take("dmax")?.u32()?,
            jobs: f.take("jobs")?.u32()?,
            life: f.take("life")?.uint()?,
            min_contributions: f.take("minContributions")?.u32()?,
        };
        f.done()?;
        let good = (1..=Self::MAX_DMAX).contains(&r.dmax) && r.jobs >= 1 && (1..=Self::MAX_LIFE).contains(&r.life) && r.min_contributions >= 1;
        if good { Ok(r) } else { Err(BAD) }
    }
}

impl Record for PublicKey {
    fn to_val(&self) -> Val<'_> {
        map(vec![
            ("v", 1u8.into()),
            ("set", self.set().name().into()),
            ("t", self.t().into()),
            ("s", self.s().into()),
            ("kid", self.kid().into()),
            ("b", pack(self.b()).into()),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let (set, t, s, kid) = (computing(f.take("set")?)?, f.take("t")?.uint()?, f.take("s")?.u32()?, f.take("kid")?.fixed()?);
        let b = unpack(set, top_level(set), true, &f.take("b")?.bytes()?)?;
        f.done()?;
        PublicKey::new(set, t, s, kid, b).map_err(|_| BAD)
    }
}
impl PublicKey {
    /// `pkid`.
    pub fn id(&self) -> [u8; 32] {
        h("pk", &self.encode())
    }
}

/// A person's own secret key as it lies in the device's key store. No other party ever sees this record.
impl Record for SecretKey {
    fn to_val(&self) -> Val<'_> {
        map(vec![("v", 1u8.into()), ("set", self.shape().set.name().into()), ("t", self.shape().t.into()), ("seed", self.seed().into())])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let (set, t, seed) = (computing(f.take("set")?)?, f.take("t")?.uint()?, f.take("seed")?.fixed()?);
        f.done()?;
        SecretKey::from_seed(set, t, &seed).map_err(|_| BAD)
    }
}

impl Record for Ciphertext {
    fn to_val(&self) -> Val<'_> {
        let mut c = pack(&self.c0);
        c.extend(pack(&self.c1));
        map(vec![
            ("v", 1u8.into()),
            ("set", self.set.name().into()),
            ("t", self.t.into()),
            ("s", self.s.into()),
            ("kid", (&self.kid).into()),
            ("level", self.level.into()),
            ("nu", self.nu.0.to_be_bytes().to_vec().into()),
            ("c", c.into()),
        ])
    }
    /// Refuses a bound that allows no decryption: no operation gives such a ciphertext.
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let (set, level) = (computing(f.take("set")?)?, f.take("level")?.u8()?);
        if !(1..=top_level(set)).contains(&level) {
            return Err(BAD);
        }
        let c = f.take("c")?.bytes()?;
        let one = packed_len(set, level);
        if c.len() != 2 * one {
            return Err(BAD);
        }
        let ct = Ciphertext {
            set,
            t: f.take("t")?.uint()?,
            s: f.take("s")?.u32()?,
            kid: f.take("kid")?.fixed()?,
            level,
            nu: nu(f.take("nu")?)?,
            c0: unpack(set, level, true, &c[..one])?,
            c1: unpack(set, level, true, &c[one..])?,
        };
        f.done()?;
        ct.check().map_err(|_| BAD)?;
        Ok(ct)
    }
}
impl Ciphertext {
    /// `ctid`.
    pub fn id(&self) -> [u8; 32] {
        h("ct", &self.encode())
    }
}

impl Record for Plaintext {
    fn to_val(&self) -> Val<'_> {
        let coeffs: Vec<u8> = self.coeffs().iter().flat_map(|c| c.to_le_bytes()).collect();
        map(vec![("v", 1u8.into()), ("set", self.set().name().into()), ("t", self.t().into()), ("coeffs", coeffs.into())])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let (set, t) = (computing(f.take("set")?)?, f.take("t")?.uint()?);
        let coeffs = f.take("coeffs")?.bytes()?;
        f.done()?;
        let (words, rest) = coeffs.as_chunks::<4>();
        if !rest.is_empty() || words.len() != params(set).n {
            return Err(BAD);
        }
        let coeffs: Vec<i32> = words.iter().map(|w| i32::from_le_bytes(*w)).collect();
        Plaintext::new(set, t, &coeffs).map_err(|_| BAD)
    }
}

impl Record for RelinKey {
    fn to_val(&self) -> Val<'_> {
        map(vec![("v", 1u8.into()), ("kid", (&self.kid).into()), ("r", crate::rkg::pack_pairs(&self.r).into())])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let key = RelinKey { kid: f.take("kid")?.fixed()?, r: crate::rkg::unpack_pairs(&f.take("r")?.bytes()?)? };
        f.done()?;
        Ok(key)
    }
}
impl RelinKey {
    /// What a seat confirms of it.
    pub fn id(&self) -> [u8; 32] {
        h("rlk", &self.encode())
    }
}

impl Record for Predicate {
    fn to_val(&self) -> Val<'_> {
        let mut fields: Vec<(&str, Val)> = match *self {
            Predicate::Range { lo, hi, count } => vec![("kind", "range".into()), ("lo", lo.into()), ("hi", hi.into()), ("count", count.into())],
            Predicate::Choose { k, w, least, most } => {
                vec![("kind", "choose".into()), ("k", k.into()), ("w", w.into()), ("least", least.into()), ("most", most.into())]
            }
            Predicate::Monotone { levels, limbs, bits, most, first, step, scale, budget } => vec![
                ("kind", "monotone".into()),
                ("levels", levels.into()),
                ("limbs", limbs.into()),
                ("bits", bits.into()),
                ("most", most.into()),
                ("first", first.into()),
                ("step", step.into()),
                ("scale", scale.into()),
                ("budget", budget.into()),
            ],
            Predicate::Square { bits, limbs } => vec![("kind", "square".into()), ("bits", bits.into()), ("limbs", limbs.into())],
        };
        fields.push(("v", 1u8.into()));
        map(fields)
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let coeff = |v: Val| v.int().and_then(|x| i32::try_from(x).map_err(|_| BAD));
        let p = match f.take("kind")?.text()?.as_str() {
            "range" => Predicate::Range { lo: coeff(f.take("lo")?)?, hi: coeff(f.take("hi")?)?, count: f.take("count")?.u16()? },
            "choose" => {
                Predicate::Choose { k: f.take("k")?.u16()?, w: f.take("w")?.u16()?, least: f.take("least")?.u16()?, most: f.take("most")?.u16()? }
            }
            "monotone" => Predicate::Monotone {
                levels: f.take("levels")?.u16()?,
                limbs: f.take("limbs")?.u8()?,
                bits: f.take("bits")?.u8()?,
                most: f.take("most")?.u32()?,
                first: f.take("first")?.uint()?,
                step: f.take("step")?.uint()?,
                scale: f.take("scale")?.uint()?,
                budget: f.take("budget")?.uint()?,
            },
            "square" => Predicate::Square { bits: f.take("bits")?.u8()?, limbs: f.take("limbs")?.u8()? },
            _ => return Err(BAD),
        };
        f.done()?;
        p.check()?;
        Ok(p)
    }
}
impl Predicate {
    /// `predid`.
    pub fn id(&self) -> [u8; 32] {
        h("pred", &self.encode())
    }
}

/// A row of the scoped program's state for what somebody contributed (§10.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contribution {
    /// The program worked it out itself, so it is the contributor's (§9.2).
    pub ctx: [u8; 32],
    pub ctid: [u8; 32],
    /// The one that the program demands of this contributor.
    pub pred: Predicate,
    /// The name of the ciphertext's bytes.
    pub cas: String,
    /// The name of the proof.
    pub proof: String,
}
impl Record for Contribution {
    fn to_val(&self) -> Val<'_> {
        map(vec![
            ("v", 1u8.into()),
            ("ctx", (&self.ctx).into()),
            ("ctid", (&self.ctid).into()),
            ("pred", self.pred.encode().into()),
            ("cas", self.cas.as_str().into()),
            ("proof", self.proof.as_str().into()),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let row = Contribution {
            ctx: f.take("ctx")?.fixed()?,
            ctid: f.take("ctid")?.fixed()?,
            pred: Predicate::decode(&f.take("pred")?.bytes()?)?,
            cas: content_name(f.take("cas")?)?,
            proof: content_name(f.take("proof")?)?,
        };
        f.done()?;
        Ok(row)
    }
}

/// What `he-seal` reads (§9.1). `pk`, `m` and `pred` are the bytes of those records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealInput {
    pub pk: Vec<u8>,
    pub m: Vec<u8>,
    pub seed: [u8; 32],
    pub pred: Vec<u8>,
    pub ctx: [u8; 32],
}
impl Record for SealInput {
    fn to_val(&self) -> Val<'_> {
        map(vec![
            ("v", 1u8.into()),
            ("pk", self.pk.as_slice().into()),
            ("m", self.m.as_slice().into()),
            ("seed", (&self.seed).into()),
            ("pred", self.pred.as_slice().into()),
            ("ctx", (&self.ctx).into()),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let input = SealInput {
            pk: f.take("pk")?.bytes()?.into_owned(),
            m: f.take("m")?.bytes()?.into_owned(),
            seed: f.take("seed")?.fixed()?,
            pred: f.take("pred")?.bytes()?.into_owned(),
            ctx: f.take("ctx")?.fixed()?,
        };
        f.done()?;
        Ok(input)
    }
}

fn op_val(op: &Op) -> Val<'_> {
    Val::Array(match op {
        Op::Sum { dst } => vec!["sum".into(), (*dst).into()],
        Op::Input { dst, index } => vec!["input".into(), (*dst).into(), (*index).into()],
        Op::Add { dst, a, b } => vec!["add".into(), (*dst).into(), (*a).into(), (*b).into()],
        Op::Sub { dst, a, b } => vec!["sub".into(), (*dst).into(), (*a).into(), (*b).into()],
        Op::Scale { dst, a, k } => vec!["scale".into(), (*dst).into(), (*a).into(), (*k).into()],
        Op::Pmul { dst, a, plain } => {
            let plain: Val = match plain {
                Operand::Inline(p) => p.encode().into(),
                Operand::Content(name) => name.as_str().into(),
            };
            vec!["pmul".into(), (*dst).into(), (*a).into(), plain]
        }
        Op::Mul { dst, a, b } => vec!["mul".into(), (*dst).into(), (*a).into(), (*b).into()],
        Op::Drop { dst, a, count } => vec!["drop".into(), (*dst).into(), (*a).into(), (*count).into()],
    })
}
/// |k| ≤ 2^15.
fn scalar(v: Val) -> Result<i32> {
    let k = i32::try_from(v.int()?).map_err(|_| BAD)?;
    if k.unsigned_abs() <= MAX_SCALAR { Ok(k) } else { Err(BAD) }
}
fn read_op(v: Val) -> Result<Op> {
    let mut args = v.array()?.into_iter();
    let name = args.next().ok_or(BAD)?.text()?;
    let mut next = || args.next().ok_or(BAD);
    let dst = next()?.u16()?;
    let op = match name.as_str() {
        "sum" => Op::Sum { dst },
        "input" => Op::Input { dst, index: next()?.u32()? },
        "add" => Op::Add { dst, a: next()?.u16()?, b: next()?.u16()? },
        "sub" => Op::Sub { dst, a: next()?.u16()?, b: next()?.u16()? },
        "scale" => Op::Scale { dst, a: next()?.u16()?, k: scalar(next()?)? },
        "pmul" => Op::Pmul {
            dst,
            a: next()?.u16()?,
            plain: match next()? {
                Val::Bytes(b) => Operand::Inline(Plaintext::decode(&b)?),
                name => Operand::Content(content_name(name)?),
            },
        },
        "mul" => Op::Mul { dst, a: next()?.u16()?, b: next()?.u16()? },
        "drop" => Op::Drop { dst, a: next()?.u16()?, count: next()?.u8()? },
        _ => return Err(BAD),
    };
    if args.next().is_none() { Ok(op) } else { Err(BAD) }
}

fn read_begins(v: Val) -> Result<Begins> {
    match v {
        Val::Bytes(b) if !b.is_empty() => Ok(Begins::Bytes(b.into_owned())),
        Val::Text(t) if !t.is_empty() => Ok(Begins::Text(t.into_owned())),
        _ => Err(BAD),
    }
}
impl Record for Job {
    fn to_val(&self) -> Val<'_> {
        let inputs = match &self.inputs {
            Inputs::Prefix { prefix, begins } => {
                let mut of = vec![("prefix", prefix.as_slice().into())];
                match begins {
                    Some(Begins::Bytes(b)) => of.push(("begins", b.as_slice().into())),
                    Some(Begins::Text(t)) => of.push(("begins", t.as_str().into())),
                    None => {}
                }
                map(of)
            }
            Inputs::List(l) => map(vec![("list", Val::Array(l.iter().map(|p| p.as_slice().into()).collect()))]),
        };
        let outputs = self.outputs.iter().map(|o| {
            let of: Val = match o.of {
                Source::Register(r) => r.into(),
                Source::Each => "each".into(),
            };
            Val::Array(vec![of, list(&o.j)])
        });
        map(vec![
            ("v", 1u8.into()),
            ("kid", (&self.kid).into()),
            ("inputs", inputs),
            ("circuit", Val::Array(self.circuit.iter().map(op_val).collect())),
            ("outputs", Val::Array(outputs.collect())),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let mut i = Fields::of(f.take("inputs")?)?;
        let inputs = match i.maybe("prefix") {
            Some(p) => Inputs::Prefix { prefix: p.bytes()?.into_owned(), begins: i.maybe("begins").map(read_begins).transpose()? },
            None => Inputs::List(i.take("list")?.array()?.into_iter().map(|p| Ok(p.bytes()?.into_owned())).collect::<Result<_>>()?),
        };
        i.done()?;
        let outputs = f.take("outputs")?.array()?.into_iter().map(|o| {
            let (of, j) = o.pair()?;
            let of = match of {
                Val::Text(each) if each == "each" => Source::Each,
                register => Source::Register(register.u16()?),
            };
            // Which set it is only the key says, so here the largest counts
            Ok(JobOutput { of, j: places(j, params(Set::B13).n)? })
        });
        let job = Job {
            kid: f.take("kid")?.fixed()?,
            inputs,
            circuit: f.take("circuit")?.array()?.into_iter().map(read_op).collect::<Result<_>>()?,
            outputs: outputs.collect::<Result<_>>()?,
        };
        f.done()?;
        if job.outputs.is_empty() { Err(BAD) } else { Ok(job) }
    }
}

/// The set whose ciphertexts are decrypted at this level.
fn set_of(level: u8) -> Option<Set> {
    [Set::B12, Set::B13].into_iter().find(|s| decryption_level(*s) == level)
}
impl Record for JobHeader {
    fn to_val(&self) -> Val<'_> {
        let outputs = self.outputs.iter().map(|o| {
            map(vec![
                ("ctid", (&o.ctid).into()),
                ("nu", o.nu.0.to_be_bytes().to_vec().into()),
                ("level", o.level.into()),
                ("signed", u8::from(o.signed).into()),
                ("J", list(&o.j)),
                // Any level that is none gives bytes that no one reads
                ("c0", pack_residues(set_of(o.level).unwrap_or(Set::B12), &o.c0).into()),
            ])
        });
        map(vec![
            ("v", 1u8.into()),
            ("job", (&self.job).into()),
            ("kid", (&self.kid).into()),
            ("inputs", self.inputs.into()),
            ("included", self.included.into()),
            ("inputsDigest", (&self.inputs_digest).into()),
            ("bits", self.bits.as_slice().into()),
            ("outputs", Val::Array(outputs.collect())),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let outputs = f.take("outputs")?.array()?.into_iter().map(|o| {
            let mut f = Fields::of(o)?;
            let level = f.take("level")?.u8()?;
            let set = set_of(level).ok_or(BAD)?;
            let j = places(f.take("J")?, params(set).n)?;
            let c0 = unpack_residues(set, level, j.len(), &f.take("c0")?.bytes()?)?;
            let signed = match f.take("signed")?.uint()? {
                0 => false,
                1 => true,
                _ => return Err(BAD),
            };
            let o = OutputHeader { ctid: f.take("ctid")?.fixed()?, nu: nu(f.take("nu")?)?, level, signed, j, c0 };
            f.done()?;
            Ok(o)
        });
        let header = JobHeader {
            outputs: outputs.collect::<Result<_>>()?,
            job: f.take("job")?.fixed()?,
            kid: f.take("kid")?.fixed()?,
            inputs: f.take("inputs")?.u32()?,
            included: f.take("included")?.u32()?,
            inputs_digest: f.take("inputsDigest")?.fixed()?,
            bits: f.take("bits")?.bytes()?.into_owned(),
        };
        f.done()?;
        if !header.outputs.is_empty() && bits_fit(&header.bits, header.inputs, header.included) { Ok(header) } else { Err(BAD) }
    }
}
impl JobHeader {
    /// What `HeHeader`, `HeShare` and `HeResult` name.
    pub fn digest(&self) -> [u8; 32] {
        h("header", &self.encode())
    }
}

/// What a seat's run of `he-eval` gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeHeader {
    pub job: [u8; 32],
    pub seat: u8,
    /// `JobHeader::digest`.
    pub header: [u8; 32],
    /// Where the `JobHeader` lies.
    pub content: String,
    /// As in the `JobHeader`.
    pub inputs: u32,
    pub included: u32,
    pub bits: Vec<u8>,
    /// How many the job decrypts: what it takes off `dmax`.
    pub coefficients: u32,
}
impl HeHeader {
    /// What a seat posts for the header that its own run gave, once that lies in content.
    pub fn of(header: &JobHeader, seat: u8, content: String) -> Self {
        let coefficients = header.outputs.iter().map(|o| o.j.len() as u32).sum();
        let JobHeader { job, inputs, included, ref bits, .. } = *header;
        HeHeader { job, seat, header: header.digest(), content, inputs, included, bits: bits.clone(), coefficients }
    }
}
impl Record for HeHeader {
    fn to_val(&self) -> Val<'_> {
        map(vec![
            ("v", 1u8.into()),
            ("job", (&self.job).into()),
            ("seat", self.seat.into()),
            ("header", (&self.header).into()),
            ("content", self.content.as_str().into()),
            ("inputs", self.inputs.into()),
            ("included", self.included.into()),
            ("bits", self.bits.as_slice().into()),
            ("coefficients", self.coefficients.into()),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let post = HeHeader {
            job: f.take("job")?.fixed()?,
            seat: seat(f.take("seat")?)?,
            header: f.take("header")?.fixed()?,
            content: content_name(f.take("content")?)?,
            inputs: f.take("inputs")?.u32()?,
            included: f.take("included")?.u32()?,
            bits: f.take("bits")?.bytes()?.into_owned(),
            coefficients: f.take("coefficients")?.u32()?,
        };
        f.done()?;
        let good = (1..=MOST_COEFFICIENTS).contains(&post.coefficients) && bits_fit(&post.bits, post.inputs, post.included);
        if good { Ok(post) } else { Err(BAD) }
    }
}

/// That a seat's run of `he-eval` refused a job. Without a reason: a job can have several faults, and seats that met another one first would never
/// settle on one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeRefuse {
    pub job: [u8; 32],
    pub seat: u8,
}
impl Record for HeRefuse {
    fn to_val(&self) -> Val<'_> {
        map(vec![("v", 1u8.into()), ("job", (&self.job).into()), ("seat", self.seat.into())])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let refuse = HeRefuse { job: f.take("job")?.fixed()?, seat: seat(f.take("seat")?)? };
        f.done()?;
        Ok(refuse)
    }
}

/// A seat's shares for a job: one digest for each of its subsets, and where the residues lie.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeShare {
    pub job: [u8; 32],
    pub seat: u8,
    pub header: [u8; 32],
    pub items: Vec<(u32, [u8; 32])>,
    pub content: String,
}
impl Record for HeShare {
    fn to_val(&self) -> Val<'_> {
        map(vec![
            ("v", 1u8.into()),
            ("job", (&self.job).into()),
            ("seat", self.seat.into()),
            ("header", (&self.header).into()),
            ("items", ranked(&self.items)),
            ("content", self.content.as_str().into()),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let share = HeShare {
            job: f.take("job")?.fixed()?,
            seat: seat(f.take("seat")?)?,
            header: f.take("header")?.fixed()?,
            items: read_ranked(f.take("items")?)?,
            content: content_name(f.take("content")?)?,
        };
        f.done()?;
        Ok(share)
    }
}
/// The digest of one subset's residues for all outputs of a job, in the order of the outputs, each packed by itself.
pub fn share_digest(set: Set, rank: u32, outputs: &[Vec<u32>]) -> [u8; 32] {
    let mut x = (rank as u16).to_le_bytes().to_vec();
    outputs.iter().for_each(|r| x.extend(pack_residues(set, r)));
    h("share", &x)
}

/// The decrypted numbers of a job, one list for each output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeResult {
    pub job: [u8; 32],
    pub seat: u8,
    pub header: [u8; 32],
    pub values: Vec<Vec<i32>>,
}
impl Record for HeResult {
    fn to_val(&self) -> Val<'_> {
        map(vec![
            ("v", 1u8.into()),
            ("job", (&self.job).into()),
            ("seat", self.seat.into()),
            ("header", (&self.header).into()),
            ("values", Val::Array(self.values.iter().map(|v| list(v)).collect())),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        // Values of a threshold key: t = 2^16, read as [0, t) or as [−t/2, t/2)
        let value = |v: Val| v.int().and_then(|x| if (-(1 << 15)..1 << 16).contains(&x) { Ok(x as i32) } else { Err(BAD) });
        let values = f.take("values")?.array()?.into_iter().map(|v| -> Result<Vec<i32>> { v.array()?.into_iter().map(value).collect() });
        let result = HeResult {
            values: values.collect::<Result<_>>()?,
            job: f.take("job")?.fixed()?,
            seat: seat(f.take("seat")?)?,
            header: f.take("header")?.fixed()?,
        };
        f.done()?;
        Ok(result)
    }
}

/// The digest of a row's value, as a label's condition has it too.
pub fn row_digest(value: &[u8]) -> [u8; 32] {
    h("row", value)
}
/// Names a job by where its row stands and what it says (§10.1). `topic` is the topic's whole name, `path` the canonical CBOR of the list of the row's
/// steps below it.
pub fn job_ref(topic: &str, path: &[u8], row_value: &[u8]) -> [u8; 32] {
    let len = |n: usize| (n as u32).to_le_bytes();
    h("job", &[&len(topic.len())[..], topic.as_bytes(), &len(path.len()), path, &row_digest(row_value)].concat())
}

/// Whether a path begins with the steps of `prefix` and has more. Steps are compared and not bytes: a path's CBOR begins with its length, so none
/// begins with the bytes of a shorter one. With `begins`, the step after them has to be of its kind and begin with its bytes. Refuses what is not the
/// canonical CBOR of a list.
pub fn path_below(prefix: &[u8], begins: Option<&Begins>, path: &[u8]) -> Result<bool> {
    let (prefix, path) = (codec::decode(prefix)?.array()?, codec::decode(path)?.array()?);
    let Some(next) = path.get(prefix.len()) else { return Ok(false) };
    let good = match (begins, next) {
        (None, _) => true,
        (Some(Begins::Bytes(b)), Val::Bytes(next)) => next.starts_with(b),
        (Some(Begins::Text(t)), Val::Text(next)) => next.starts_with(t.as_str()),
        _ => false,
    };
    Ok(good && path.starts_with(&prefix))
}

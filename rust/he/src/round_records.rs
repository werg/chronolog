//! The records of rounds (docs/HOMOMORPHIC.md §8.1, §8.4, §9) and the digests over them. They stand apart from `records.rs`, which has those of jobs under
//! the same names.

use crate::ceremony::DAY_MS;
use crate::circuit::{Begins, Inputs};
use crate::codec::{self, content_name, map, seat, Fields, Record, Scope, Val};
use crate::hash::h;
use crate::kind::{Kind, MOST_NUMBERS};
use crate::records::row_digest;
use crate::HeError;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

type Result<T> = core::result::Result<T, HeError>;
const BAD: HeError = HeError::NotCanonical;

/// The most inputs of a round. With more, or none, none counts.
pub const MOST_INPUTS: u32 = 1 << 14;

/// 0 or 1.
fn flag(v: Val) -> Result<bool> {
    match v.uint()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(BAD),
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// What programs ask

impl Record for Kind {
    fn to_val(&self) -> Val<'_> {
        map(match *self {
            Kind::Choose { k, most } => vec![("kind", "choose".into()), ("k", k.into()), ("most", most.into())],
            Kind::Numbers { len, most } => vec![("kind", "numbers".into()), ("len", len.into()), ("most", most.into())],
            Kind::Spread { bits } => vec![("kind", "spread".into()), ("bits", bits.into())],
            Kind::Order { levels, first, step, scale, most } => vec![
                ("kind", "order".into()),
                ("levels", levels.into()),
                ("first", first.into()),
                ("step", step.into()),
                ("scale", scale.into()),
                ("most", most.into()),
            ],
        })
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        let kind = match f.take("kind")?.text()?.as_str() {
            "choose" => Kind::Choose { k: f.take("k")?.u32()?, most: f.take("most")?.u32()? },
            "numbers" => Kind::Numbers { len: f.take("len")?.u32()?, most: f.take("most")?.uint()? },
            "spread" => Kind::Spread { bits: f.take("bits")?.u8()? },
            "order" => Kind::Order {
                levels: f.take("levels")?.u32()?,
                first: f.take("first")?.uint()?,
                step: f.take("step")?.uint()?,
                scale: f.take("scale")?.uint()?,
                most: f.take("most")?.u32()?,
            },
            _ => return Err(BAD),
        };
        f.done()?;
        kind.check()?;
        Ok(kind)
    }
}

/// How a scoped program asks for a round (§8.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Round {
    /// The epoch whose seats are to do it.
    pub eid: [u8; 32],
    pub scope: Scope,
    pub nonce: [u8; 32],
    pub kind: Kind,
    /// Whether single contributions may be opened, or sums alone.
    pub each: bool,
    /// How many numbers may ever come out, 1 to `MAX_NUMBERS`.
    pub numbers: u32,
    /// For how long openings may be asked for, in milliseconds: 1 to 30 days.
    pub life: u64,
    /// With fewer that count nothing comes out. 1 at least.
    pub min_contributions: u32,
}
impl Round {
    pub const MAX_LIFE: u64 = 30 * DAY_MS;
    pub const MAX_NUMBERS: u32 = 1 << 24;

    /// Names the round: all that it was asked for with is in it.
    pub fn rid(&self) -> [u8; 32] {
        h("rid", &self.encode())
    }
}
impl Record for Round {
    fn to_val(&self) -> Val<'_> {
        map(vec![
            ("v", 1u8.into()),
            ("eid", (&self.eid).into()),
            ("scope", self.scope.to_val()),
            ("nonce", (&self.nonce).into()),
            ("kind", self.kind.to_val()),
            ("each", u8::from(self.each).into()),
            ("numbers", self.numbers.into()),
            ("life", self.life.into()),
            ("minContributions", self.min_contributions.into()),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let r = Round {
            eid: f.take("eid")?.fixed()?,
            scope: Scope::from_val(f.take("scope")?)?,
            nonce: f.take("nonce")?.fixed()?,
            kind: Kind::from_val(f.take("kind")?)?,
            each: flag(f.take("each")?)?,
            numbers: f.take("numbers")?.u32()?,
            life: f.take("life")?.uint()?,
            min_contributions: f.take("minContributions")?.u32()?,
        };
        f.done()?;
        let good = (1..=Self::MAX_NUMBERS).contains(&r.numbers) && (DAY_MS..=Self::MAX_LIFE).contains(&r.life) && r.min_contributions >= 1;
        if good { Ok(r) } else { Err(BAD) }
    }
}

/// What lies in the scoped program's state for each contributor (§8.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Contribution {
    /// `rid`.
    pub round: [u8; 32],
    pub nonce: [u8; 16],
    /// How often it counts in a sum, as the program says. Not 0.
    pub weight: u32,
    /// With `order` and no other kind, which only the round shows.
    pub budget: Option<u64>,
    /// Names of content: the ciphertexts of the contributor's intake secrets, and what everybody may read of the contribution.
    pub keys: String,
    pub share: String,
}
impl Record for Contribution {
    fn to_val(&self) -> Val<'_> {
        let mut of = vec![
            ("v", 1u8.into()),
            ("round", (&self.round).into()),
            ("nonce", (&self.nonce).into()),
            ("weight", self.weight.into()),
            ("keys", self.keys.as_str().into()),
            ("share", self.share.as_str().into()),
        ];
        of.extend(self.budget.map(|b| ("budget", b.into())));
        map(of)
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let c = Contribution {
            round: f.take("round")?.fixed()?,
            nonce: f.take("nonce")?.fixed()?,
            weight: f.take("weight")?.u32()?,
            budget: f.maybe("budget").map(Val::uint).transpose()?,
            keys: content_name(f.take("keys")?)?,
            share: content_name(f.take("share")?)?,
        };
        f.done()?;
        if c.weight >= 1 { Ok(c) } else { Err(BAD) }
    }
}

/// The canonical CBOR of a list of steps.
fn read_path(v: Val) -> Result<Vec<u8>> {
    let path = v.bytes()?.into_owned();
    codec::decode(&path)?.array()?;
    Ok(path)
}
fn read_begins(v: Val) -> Result<Begins> {
    match v {
        Val::Bytes(b) if !b.is_empty() => Ok(Begins::Bytes(b.into_owned())),
        Val::Text(t) if !t.is_empty() => Ok(Begins::Text(t.into_owned())),
        _ => Err(BAD),
    }
}

/// What is to come out of a round (§9.1, §9.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    /// `rid`.
    pub round: [u8; 32],
    pub inputs: Inputs,
    /// The numbers of each input, or of all together by their weights.
    pub each: bool,
    /// Places `lo..=hi` of the output, which are added up. One at least. Whether there are such places the round's kind says.
    pub ranges: Vec<(u32, u32)>,
}
impl Record for Opening {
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
        let ranges = self.ranges.iter().map(|(lo, hi)| Val::Array(vec![(*lo).into(), (*hi).into()]));
        map(vec![
            ("v", 1u8.into()),
            ("round", (&self.round).into()),
            ("inputs", inputs),
            ("each", u8::from(self.each).into()),
            ("ranges", Val::Array(ranges.collect())),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let mut i = Fields::of(f.take("inputs")?)?;
        let inputs = match i.maybe("prefix") {
            Some(p) => Inputs::Prefix { prefix: read_path(p)?, begins: i.maybe("begins").map(read_begins).transpose()? },
            None => Inputs::List(i.take("list")?.array()?.into_iter().map(read_path).collect::<Result<_>>()?),
        };
        i.done()?;
        let ranges = f.take("ranges")?.array()?.into_iter().map(|r| {
            let (lo, hi) = r.pair()?;
            let (lo, hi) = (lo.u32()?, hi.u32()?);
            if lo <= hi { Ok((lo, hi)) } else { Err(BAD) }
        });
        let opening = Opening { round: f.take("round")?.fixed()?, inputs, each: flag(f.take("each")?)?, ranges: ranges.collect::<Result<_>>()? };
        f.done()?;
        if opening.ranges.is_empty() { Err(BAD) } else { Ok(opening) }
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// What seats post

/// Who counted in a round (§9.2). Everything in it but the seat follows from public content and settled posts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeHeader {
    /// `rid`.
    pub round: [u8; 32],
    pub seat: u8,
    pub inputs: u32,
    /// How many counted, and the sum of their weights.
    pub included: u32,
    pub weight: u64,
    /// Bit `i mod 8` of byte `⌊i/8⌋`: whether input `i` counted.
    pub bits: Vec<u8>,
    /// `inputs_digest`.
    pub digest: [u8; 32],
}
impl HeHeader {
    /// From the bytes of every input's row, None where there is none, and what `round::counted` says of each. With no inputs or more than `MOST_INPUTS`
    /// nothing is checked, so `counted` is not looked at.
    pub fn of(round: [u8; 32], seat: u8, rows: &[Option<&[u8]>], counted: &[bool]) -> Result<Self> {
        let inputs = u32::try_from(rows.len()).map_err(|_| BAD)?;
        let mut header = HeHeader { round, seat, inputs, included: 0, weight: 0, bits: vec![], digest: [0; 32] };
        if !(1..=MOST_INPUTS).contains(&inputs) {
            return Ok(header);
        }
        if counted.len() != rows.len() {
            return Err(BAD);
        }
        header.bits = vec![0; rows.len().div_ceil(8)];
        header.digest = inputs_digest(rows.iter().copied());
        for (i, (row, _)) in rows.iter().zip(counted).enumerate().filter(|(_, (_, counted))| **counted) {
            header.bits[i / 8] |= 1 << (i % 8);
            header.included += 1;
            header.weight += Contribution::decode(row.ok_or(BAD)?)?.weight as u64;
        }
        Ok(header)
    }
    pub fn counted(&self, input: u32) -> bool {
        self.bits.get(input as usize / 8).is_some_and(|b| b >> (input % 8) & 1 == 1)
    }
    fn fits(&self) -> bool {
        if !(1..=MOST_INPUTS).contains(&self.inputs) {
            return self.included == 0 && self.weight == 0 && self.bits.is_empty() && self.digest == [0; 32];
        }
        let beyond = match (self.bits.last(), self.inputs % 8) {
            (Some(last), spare @ 1..) => last >> spare,
            _ => 0,
        };
        let weights = self.included as u64..=self.included as u64 * u32::MAX as u64;
        self.bits.len() == self.inputs.div_ceil(8) as usize
            && beyond == 0
            && self.bits.iter().map(|b| b.count_ones()).sum::<u32>() == self.included
            && weights.contains(&self.weight)
    }
}
impl Record for HeHeader {
    fn to_val(&self) -> Val<'_> {
        map(vec![
            ("v", 1u8.into()),
            ("round", (&self.round).into()),
            ("seat", self.seat.into()),
            ("inputs", self.inputs.into()),
            ("included", self.included.into()),
            ("weight", self.weight.into()),
            ("bits", self.bits.as_slice().into()),
            ("digest", (&self.digest).into()),
        ])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let header = HeHeader {
            round: f.take("round")?.fixed()?,
            seat: seat(f.take("seat")?)?,
            inputs: f.take("inputs")?.u32()?,
            included: f.take("included")?.u32()?,
            weight: f.take("weight")?.uint()?,
            bits: f.take("bits")?.bytes()?.into_owned(),
            digest: f.take("digest")?.fixed()?,
        };
        f.done()?;
        if header.fits() { Ok(header) } else { Err(BAD) }
    }
}

/// What came out of an opening (§9.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeResult {
    /// `openRef`.
    pub opening: [u8; 32],
    pub seat: u8,
    /// One to 4,096, in the order of §9.3.
    pub values: Vec<u64>,
}
impl Record for HeResult {
    fn to_val(&self) -> Val<'_> {
        let values = self.values.iter().map(|v| (*v).into()).collect();
        map(vec![("v", 1u8.into()), ("opening", (&self.opening).into()), ("seat", self.seat.into()), ("values", Val::Array(values))])
    }
    fn from_val(v: Val<'_>) -> Result<Self> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let result = HeResult {
            opening: f.take("opening")?.fixed()?,
            seat: seat(f.take("seat")?)?,
            values: f.take("values")?.array()?.into_iter().map(Val::uint).collect::<Result<_>>()?,
        };
        f.done()?;
        if (1..=MOST_NUMBERS).contains(&(result.values.len() as u64)) { Ok(result) } else { Err(BAD) }
    }
}

// ---------------------------------------------------------------------------------------------------------------------------------------
// Names and digests

/// Of the rows of all inputs, in their order; 32 zero bytes stand for one that there is none of.
pub fn inputs_digest<'a>(rows: impl IntoIterator<Item = Option<&'a [u8]>>) -> [u8; 32] {
    let digests: Vec<[u8; 32]> = rows.into_iter().map(|r| r.map_or([0; 32], row_digest)).collect();
    h("inputs", digests.as_flattened())
}
/// `openRef`: names an opening by where its row stands and what it says (§9.3). `topic` is the topic's whole name, `path` the canonical CBOR of the list
/// of the row's steps below it.
pub fn open_ref(topic: &str, path: &[u8], row_value: &[u8]) -> [u8; 32] {
    let len = |n: usize| (n as u32).to_le_bytes();
    h("opening", &[&len(topic.len())[..], topic.as_bytes(), &len(path.len()), path, &row_digest(row_value)].concat())
}
/// Of a post that is settled as a whole: `name` is the record's, and `record` its bytes **with seat 0**, so seats that say the same give the same.
pub fn post_digest(name: &str, record: &[u8]) -> [u8; 32] {
    h("post", &[name.as_bytes(), &[0], record].concat())
}

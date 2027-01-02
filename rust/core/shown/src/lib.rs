//! What an entry shows of another log (docs/SHOWN.md): whose word a root is, what a domain keeps of a log it goes by, and what stands at the rows.
//!
//! packages/state-tree/src/shown.ts has the same for whoever runs a log in JavaScript. This one is for programs, ledgers and Postgres. Both read the same vectors,
//! and `tools/compare-rust.ts` puts random parts, whole and bent, to both. It checks no signature by itself: `verify` does, by whatever means the program has.
#![no_std]
extern crate alloc;

mod entry;
mod source;
pub mod value;
mod who;
mod word;

pub use source::{End, Record, Root, Rule, MAX_HELD_ROOTS, MAX_HELD_STEPS};
pub use word::{Made, Seen, Word};

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};
use chronolog_signers::{hash::*, Id};
use chronolog_tree::{hash as tree_hash, keys as tree_keys, layout, Answer, Kind, Limits, Store};
use sha2::{Digest, Sha256};
use value::{Item, Value};

/// The context of every signature in this format.
pub const SIGNATURE_CONTEXT: &[u8] = b"chronolog/ML-DSA-65/v1";
/// ML-DSA-65 with `SIGNATURE_CONTEXT`: the key, the message, the signature.
pub type Verify<'v> = &'v dyn Fn(&[u8], &[u8], &[u8]) -> bool;
/// Pinned ZK verifier callback `(verifier, statement, stark)`: returns `Ok(true)` if valid, `Ok(false)` if proof fails, or `Err(Refused::Kind)` if unlisted.
pub type VerifyZk<'z> = &'z dyn Fn(&str, &[u8], &[u8]) -> Result<bool, Refused>;
pub(crate) type Keys<'a> = BTreeMap<Id, &'a [u8]>;

/// Same-log signer context for sibling-domain `shown` (`of: ['self', domain]`).
pub struct SelfContext<'s> {
    pub log: Id,
    pub state: &'s chronolog_signers::State,
    pub allowed_domains: Option<&'s [String]>,
}

const MAX_AHEAD_MS: u64 = 5 * 60_000;
/// How long before the entry a statement about a time may have been so.
const MAX_ZK_LAG_MS: u64 = 10 * 60_000;
const ZK_STATEMENT_BYTES: usize = 179;

pub const MAX_ROWS: usize = 64;
const KEY: usize = 1952;

/// Why an entry that shows this is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Form,
    Kind,
    Word,
    Proof,
    Source,
    Path,
    Step,
    Few,
    Early,
    Old,
    Ended,
    Root,
}
impl Refused {
    pub fn code(self) -> &'static str {
        match self {
            Refused::Form => "shown:form",
            Refused::Kind => "shown:kind",
            Refused::Word => "shown:word",
            Refused::Proof => "shown:proof",
            Refused::Source => "shown:source",
            Refused::Path => "shown:path",
            Refused::Step => "shown:step",
            Refused::Few => "shown:few",
            Refused::Early => "shown:early",
            Refused::Old => "shown:old",
            Refused::Ended => "shown:ended",
            Refused::Root => "shown:root",
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// A verdict: every reader refuses it.
    Refused(Refused),
    /// There is no room here. Never a verdict.
    Memory,
}
impl From<Refused> for Error {
    fn from(why: Refused) -> Self {
        Error::Refused(why)
    }
}

/// Another log's domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Of {
    pub log: Id,
    pub domain: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Named(String),
    Log(Of),
    /// A sibling domain of the same log (`of: ['self', domain]`, docs/CROSS_DOMAIN.md §2.1).
    SelfDomain(String),
    /// The root is nobody's word, and whoever reads it compares it.
    Nobody,
}
/// Verified zero-knowledge statement summary (`proof: ['zk', ...]`, docs/CROSS_DOMAIN.md §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GivenZk {
    pub verifier: String,
    pub shape: u8,
    pub depth: u8,
    pub anchor_path: Vec<u8>,
    pub list_root: Id,
    pub mark: Id,
    pub scope: Id,
    pub cohorts_mask: u64,
    pub forbidden_cohorts_mask: u64,
    /// When what it says was so, in minutes since 1970.
    pub valid_at_minute: u32,
    /// Of a seat: its secret counts since before this minute. `u32::MAX` where that was not asked, and 0 in all other shapes.
    pub secret_before_minute: u32,
    /// Of a seat: its member has been one since this minute or longer, with the same two values for nothing.
    pub member_since_max_minute: u32,
    pub least: u128,
    pub msg_kind: u32,
    pub to: u32,
    pub purpose: Id,
    pub taken: Option<Vec<u8>>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Found {
    Nothing,
    /// A plain value in canonical CBOR.
    Value(Vec<u8>),
    Record([u8; 64]),
    /// A map, a list or a long text or byte string, with its count.
    Container(Kind, u64),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    /// CBOR, as the entry has it.
    pub path: Vec<u8>,
    pub found: Found,
    /// Who takes the row with this entry, a path in CBOR.
    pub taken: Option<Vec<u8>>,
}
/// A row that is taken with an entry. Whether somebody took one before, the reader's own state says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Take {
    pub of: Of,
    pub mark: Id,
    /// Up to when it can be taken: the mark may go after that.
    pub ends: Option<u64>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Taken {
    pub of: Source,
    pub root: Id,
    pub by: Option<Root>,
    pub rows: Vec<Row>,
    /// What the source's record is after it. If it `ended` by this, it is to be kept, and nothing else goes by the entry.
    pub record: Option<Record>,
    pub takes: Vec<Take>,
    /// Present when this `shown` part carried a verified zero-knowledge STARK proof (`proof: ['zk', ...]`).
    pub zk: Option<GivenZk>,
}

struct ZkPart<'i, 'a> {
    verifier: &'a str,
    statement: &'a [u8],
    stark: &'a [u8],
    anchor_path: Vec<Vec<u8>>,
    anchor_item: &'i Item<'a>,
    anchor_witness: &'a [u8],
    anchor_salt: Option<Id>,
}

enum ProofPart<'i, 'a> {
    Open(&'a [u8]),
    Zk(ZkPart<'i, 'a>),
}

struct Asked<'i, 'a> {
    path: Vec<Vec<u8>>,
    item: &'i Item<'a>,
    taker: Option<&'i Item<'a>>,
}

/// Checks `bytes`, CBOR `[part, keys]`, against the record of the source that the part names. `at`: the entry's date, or none to leave out what goes by it.
pub fn take(
    bytes: &[u8],
    record: Option<&Record>,
    at: Option<u64>,
    verify: Verify,
) -> Result<Taken, Error> {
    take_with(bytes, record, at, verify, None, None)
}

/// Extended `take` supporting sibling-domain `of: ['self', domain]` (`self_ctx`) and zero-knowledge `proof: ['zk', ...]` (`verify_zk`).
pub fn take_with(
    bytes: &[u8],
    record: Option<&Record>,
    at: Option<u64>,
    verify: Verify,
    self_ctx: Option<SelfContext<'_>>,
    verify_zk: Option<VerifyZk<'_>>,
) -> Result<Taken, Error> {
    let whole = value::read(bytes).ok_or(Refused::Form)?;
    let [part, keys] = whole.items().ok_or(Refused::Form)?;
    let keys = keys_of(keys.list().ok_or(Refused::Form)?);
    let (of, root, word, rows, proof) = form(part).ok_or(Refused::Form)?;
    let paths = || rows.iter().map(|r| &r.path);
    let (from, by, record) = match &of {
        // Without a source nobody could tell whether it was taken before
        Source::Nobody if matches!(proof, ProofPart::Open(_)) && rows.iter().any(|r| r.taker.is_some()) => {
            return Err(Refused::Source.into())
        }
        Source::Nobody => (None, None, None),
        Source::SelfDomain(domain) => {
            let ctx = self_ctx.ok_or(Refused::Source)?;
            if let Some(allowed) = ctx.allowed_domains {
                if !allowed.iter().any(|d| d == domain) {
                    return Err(Refused::Source.into());
                }
            }
            let target = Of {
                log: ctx.log,
                domain: domain.clone(),
            };
            let w = word::read_self(&target, &root, ctx.state, word, &keys, verify)?;
            if let Some(at_ms) = at {
                if w.through_ms > at_ms.saturating_add(MAX_AHEAD_MS) {
                    return Err(Refused::Early.into());
                }
            }
            let step = w.through[w.through.len() - 1].step;
            (
                Some(target),
                Some(Root {
                    root,
                    through_ms: w.through_ms,
                    authority_ms: w.authority_ms,
                    step,
                    weight: w.weight,
                }),
                None,
            )
        }
        Source::Log(log) => {
            let word = word::read(log, &root, word, &keys, verify)?;
            // Nobody here knows any later step
            if word.through[0].step.number != 0 {
                return Err(Refused::Step.into());
            }
            let step = word.through[word.through.len() - 1].step;
            (
                Some(log.clone()),
                Some(Root {
                    root,
                    through_ms: word.through_ms,
                    authority_ms: word.authority_ms,
                    step,
                    weight: word.weight,
                }),
                None,
            )
        }
        Source::Named(_) => {
            let mut record = record.ok_or(Refused::Source)?.clone();
            let by = if word.is_null() {
                record.held(&root)?
            } else {
                let word = word::read(&record.rule.of, &root, word, &keys, verify)?;
                record.take(root, &word, at)?
            };
            if record.ended.is_none() {
                match &proof {
                    ProofPart::Open(_) => record.fits(paths(), at)?,
                    ProofPart::Zk(zk) => record.fits(core::iter::once(&zk.anchor_path), at)?,
                }
            }
            (Some(record.rule.of.clone()), Some(by), Some(record))
        }
    };
    let ended = record.as_ref().is_some_and(|r| r.ended.is_some());
    match proof {
        ProofPart::Open(open_bytes) => {
            let under = under_the_root(&rows, open_bytes);
            let (rows, ends) = read_rows(&root, &rows, open_bytes)?;
            let takes = from
                .filter(|_| !ended)
                .map_or(Ok(Vec::new()), |from| takes(&from, &rows, ends, at, under))?;
            Ok(Taken {
                of,
                root,
                by,
                rows,
                record,
                takes,
                zk: None,
            })
        }
        ProofPart::Zk(zk) => {
            let (given_zk, zk_takes) = read_zk(&root, &rows, &zk, from.as_ref(), ended, at, verify_zk)?;
            Ok(Taken {
                of,
                root,
                by,
                rows: Vec::new(),
                record,
                takes: zk_takes,
                zk: Some(given_zk),
            })
        }
    }
}

/// The rows of a part that names no source, under the root that it names. For a program that is given the root by whoever has its signers' word: nothing here reads one.
pub fn under_root(part: &Item) -> Result<(Id, Vec<Row>), Error> {
    match form(part).ok_or(Refused::Form)? {
        (Source::Nobody, root, _, rows, ProofPart::Open(proof)) if rows.iter().all(|r| r.taker.is_none()) => Ok((root, read_rows(&root, &rows, proof)?.0)),
        _ => Err(Refused::Source.into()),
    }
}

fn read_zk(
    root: &Id,
    asked: &[Asked],
    zk: &ZkPart,
    from: Option<&Of>,
    ended: bool,
    at: Option<u64>,
    verify_zk: Option<VerifyZk<'_>>,
) -> Result<(GivenZk, Vec<Take>), Error> {
    if asked.len() > 1 {
        return Err(Refused::Form.into());
    }
    let taker = asked.first().and_then(|r| r.taker);
    if taker.is_some() && from.is_none() {
        return Err(Refused::Source.into());
    }
    if zk.statement.len() != ZK_STATEMENT_BYTES {
        return Err(Refused::Form.into());
    }
    let shape = zk.statement[0];
    let depth = zk.statement[1];
    let priv_flag = zk.statement[2];
    let (max_depth, is_map) = match shape {
        0 | 3 => (32, false),
        1 | 2 => (48, false),
        4 => (52, true),
        5 => (55, true),
        _ => return Err(Refused::Form.into()),
    };
    if depth < 1 || depth > max_depth || priv_flag > 1 || (is_map && priv_flag != 1) {
        return Err(Refused::Form.into());
    }
    let list_root: Id = zk.statement[3..35].try_into().map_err(|_| Refused::Form)?;
    let mark: Id = zk.statement[35..67].try_into().map_err(|_| Refused::Form)?;
    let scope: Id = zk.statement[67..99].try_into().map_err(|_| Refused::Form)?;

    let number = |at: usize, len: usize| {
        zk.statement[at..at + len].iter().rev().fold(0u128, |n, b| n << 8 | u128::from(*b))
    };
    // Only what has a mark can be taken: without one nobody could tell that it was before
    if taker.is_some() && (matches!(shape, 2 | 5) || mark == [0; 32]) {
        return Err(Refused::Form.into());
    }
    let valid_at_minute = number(115, 4) as u32;
    let old = |at| u64::from(valid_at_minute) * 60_000 + MAX_ZK_LAG_MS < at;
    if !matches!(shape, 2 | 5) && at.is_some_and(old) {
        return Err(Refused::Old.into());
    }

    // Open anchor witness under `root` and bind container digest to `list_root`
    let fail = |error| {
        if error == chronolog_tree::Error::Memory {
            Error::Memory
        } else {
            Refused::Proof.into()
        }
    };
    let mut store = Store::default();
    let tree = store
        .open_witness(root, zk.anchor_witness, limits(core::iter::once(&zk.anchor_path)))
        .map_err(fail)?;
    let answer = store.get(tree, &zk.anchor_path).map_err(fail)?;
    let expected_kind = if is_map { Kind::Map } else { Kind::List };
    let (container_digest, count) = match answer {
        Answer::Container(digest, kind, count) if kind == expected_kind && count >= 1 => {
            (digest, count)
        }
        _ => return Err(Refused::Proof.into()),
    };
    let bound = if !is_map && count == 1 && depth == 1 {
        // A list's one item is its root, and a proof has it as half of a pair
        let item = [&zk.anchor_path[..], &[layout::number(0)]].concat();
        let mut store = Store::default();
        let tree = store
            .open_witness(root, zk.anchor_witness, limits(core::iter::once(&item)))
            .map_err(fail)?;
        match store.get(tree, &item).map_err(fail)? {
            Answer::Nothing => false,
            Answer::Value(digest, _) | Answer::Record(digest, _) | Answer::Container(digest, _, _) => {
                list_root == tree_hash::pair(&tree_keys::LIST_INNER, &digest, &[0; 32])
            }
        }
    } else {
        let raw_top = layout::top(&list_root, expected_kind, count);
        container_digest
            == match zk.anchor_salt {
                Some(salt) => layout::blind(&salt, &raw_top),
                None => raw_top,
            }
    };
    if !bound {
        return Err(Refused::Proof.into());
    }
    // Dual-blind nullifier unity for `Shape::MapMessage` over `out/<receiver>`:
    // `scope` must bind to `(taker, [log, domain], anchor_path)`.
    if shape == 4 {
        if let (Some(taker_item), Some(of)) = (taker, from) {
            if zk.anchor_path.first().map(|s| s.as_slice()) == Some(layout::text("out").as_slice())
            {
                let expected_ctx = outbox_context(taker_item.raw, of, zk.anchor_item.raw);
                if scope != expected_ctx {
                    return Err(Refused::Proof.into());
                }
            }
        }
    }

    let checker = verify_zk.ok_or(Refused::Kind)?;
    match checker(zk.verifier, zk.statement, zk.stark) {
        Ok(true) => {}
        Ok(false) => return Err(Refused::Proof.into()),
        Err(code) => return Err(code.into()),
    }

    let mut zk_takes = Vec::new();
    if let (Some(_taker_item), Some(of)) = (taker, from) {
        if !ended {
            zk_takes.push(Take {
                of: of.clone(),
                mark,
                ends: None,
            });
        }
    }
    Ok((
        GivenZk {
            verifier: zk.verifier.into(),
            shape,
            depth,
            anchor_path: zk.anchor_item.raw.into(),
            list_root,
            mark,
            scope,
            cohorts_mask: number(99, 8) as u64,
            forbidden_cohorts_mask: number(107, 8) as u64,
            valid_at_minute,
            secret_before_minute: number(119, 4) as u32,
            member_since_max_minute: number(123, 4) as u32,
            least: number(127, 12),
            msg_kind: number(139, 4) as u32,
            to: number(143, 4) as u32,
            purpose: zk.statement[147..179].try_into().map_err(|_| Refused::Form)?,
            taken: taker.map(|t| t.raw.into()),
        },
        zk_takes,
    ))
}

/// The whole keys that came with it, by their ids.
fn keys_of<'a>(sent: &[Item<'a>]) -> Keys<'a> {
    let id = |item: &Item<'a>| {
        let [scheme, key] = item.items()?;
        let key = key
            .bytes()
            .filter(|key| scheme.text() == Some("ml-dsa-65") && key.len() == KEY)?;
        Some((
            Sha256::new()
                .chain_update("chronolog/principal/v2")
                .chain_update(item.raw)
                .finalize()
                .into(),
            key,
        ))
    };
    sent.iter().filter_map(id).collect()
}

type Form<'i, 'a> = (Source, Id, &'i Item<'a>, Vec<Asked<'i, 'a>>, ProofPart<'i, 'a>);
fn form<'i, 'a>(part: &'i Item<'a>) -> Option<Form<'i, 'a>> {
    let [_name, of, root, word, rows, proof] = part.items()?;
    let of = match &of.value {
        Value::Null => Source::Nobody,
        Value::Text(name) if !name.is_empty() => Source::Named((*name).into()),
        _ => {
            let [first, domain] = of.items()?;
            let domain: String = domain.text().filter(|d| !d.is_empty())?.into();
            if first.text() == Some("self") {
                Source::SelfDomain(domain)
            } else {
                Source::Log(Of {
                    log: first.digest()?,
                    domain,
                })
            }
        }
    };
    // Without a record there is nothing that could hold the root, and nobody's word needs none
    let fits = match of {
        Source::Nobody => word.is_null(),
        Source::Log(_) | Source::SelfDomain(_) => word.list().is_some(),
        Source::Named(_) => word.is_null() || word.list().is_some(),
    };
    let rows = rows.list().filter(|rows| fits && rows.len() <= MAX_ROWS)?;
    let asked = |row: &'i Item<'a>| {
        let [path, taker] = row.items()?;
        taker.or_null(Item::path)?;
        Some(Asked {
            path: path.path()?,
            item: path,
            taker: Some(taker).filter(|t| !t.is_null()),
        })
    };
    let rows: Vec<Asked> = rows.iter().map(asked).collect::<Option<_>>()?;
    // A row named twice would be handed over twice, and the program be given more than the entry has bytes for
    let twice = |(i, row): (usize, &Asked)| rows[..i].iter().any(|r| r.item.raw == row.item.raw);
    if rows.iter().enumerate().any(twice) {
        return None;
    }
    let proof_part = if let Some(b) = proof.bytes() {
        ProofPart::Open(b)
    } else {
        let [kind, verifier, statement, stark, anchor_item, anchor_witness, anchor_salt] =
            proof.items()?;
        if kind.text() != Some("zk") {
            return None;
        }
        let verifier = verifier
            .text()
            .filter(|v| !v.is_empty() && v.len() <= 128)?;
        let statement = statement
            .bytes()
            .filter(|s| s.len() == ZK_STATEMENT_BYTES)?;
        let stark = stark.bytes().filter(|s| !s.is_empty())?;
        let anchor_path = anchor_item.path()?;
        let anchor_witness = anchor_witness.bytes().filter(|w| !w.is_empty())?;
        let anchor_salt = anchor_salt.or_null(Item::digest)?;
        ProofPart::Zk(ZkPart {
            verifier,
            statement,
            stark,
            anchor_path,
            anchor_item,
            anchor_witness,
            anchor_salt,
        })
    };
    Some((of, root.digest()?, word, rows, proof_part))
}

/// The most that an honest proof of these paths takes, as `pathLimits` in packages/state-tree has it.
fn limits<'p>(paths: impl Iterator<Item = &'p Vec<Vec<u8>>>) -> Limits {
    paths.fold(Limits { bytes: 0, nodes: 0 }, |all, path| {
        let steps = path.len().min(256);
        Limits {
            bytes: all.bytes + 1 + steps * (41 + 256 * 34 + 66) + 97 + 4099,
            nodes: all.nodes + 516 * steps + 2,
        }
    })
}

/// What stands at `paths` under `root`.
fn open(root: &Id, paths: &[Vec<Vec<u8>>], proof: &[u8]) -> Result<Vec<Found>, Error> {
    let fail = |error| {
        if error == chronolog_tree::Error::Memory {
            Error::Memory
        } else {
            Refused::Proof.into()
        }
    };
    let mut store = Store::default();
    let tree = store
        .open_witness(root, proof, limits(paths.iter()))
        .map_err(fail)?;
    let mut answers = Vec::new();
    for path in paths {
        answers.push(match store.get(tree, path).map_err(fail)? {
            Answer::Nothing => Found::Nothing,
            Answer::Value(_, bytes) => Found::Value(bytes.into()),
            Answer::Record(_, bytes) => Found::Record(*bytes),
            Answer::Container(_, kind, count) => Found::Container(kind, count),
        });
    }
    Ok(answers)
}

/// The same with paths into the history. What came of every entry stands in a list of its own, and each of its items is a state of its own
/// (docs/STATE_TREE.md §1). So such a path leads through the roots of both, and nowhere else does a value count as one. `proof` is then a CBOR list: the proof under
/// `root`, the one of the list, and one for each item that is looked into.
fn open_through(root: &Id, paths: &[Vec<Vec<u8>>], proof: &[u8]) -> Result<Vec<Found>, Error> {
    let history = [layout::text("history"), layout::text("list")];
    let is_in = |path: &Vec<Vec<u8>>| path.len() > 2 && path[..2] == history;
    if !paths.iter().any(is_in) {
        return open(root, paths, proof);
    }
    let read = value::read(proof).ok_or(Refused::Proof)?;
    let proofs = read.list().ok_or(Refused::Proof)?;
    let mut proofs = proofs.iter().map(Item::bytes);
    let mut next = || proofs.next().flatten().ok_or(Error::from(Refused::Proof));
    let root_at = |found: &Found| match found {
        Found::Value(bytes) => value::read(bytes)
            .and_then(|v| v.digest())
            .ok_or(Error::from(Refused::Proof)),
        _ => Err(Refused::Proof.into()),
    };
    let outer: Vec<_> = paths
        .iter()
        .map(|path| {
            if is_in(path) {
                history.to_vec()
            } else {
                path.clone()
            }
        })
        .collect();
    let mut answers = open(root, &outer, next()?)?;
    let into: Vec<usize> = (0..paths.len()).filter(|i| is_in(&paths[*i])).collect();
    if answers[into[0]] != Found::Nothing {
        let numbers: Vec<_> = into.iter().map(|i| paths[*i][2..3].to_vec()).collect();
        let items = open(&root_at(&answers[into[0]])?, &numbers, next()?)?;
        let mut deeper: Vec<Vec<usize>> = Vec::new();
        for (i, item) in into.into_iter().zip(items) {
            if item != Found::Nothing && paths[i].len() > 3 {
                match deeper
                    .iter_mut()
                    .find(|rows| paths[rows[0]][2] == paths[i][2])
                {
                    Some(rows) => rows.push(i),
                    None => deeper.push(alloc::vec![i]),
                }
            }
            answers[i] = item;
        }
        for rows in deeper {
            let inside: Vec<_> = rows.iter().map(|i| paths[*i][3..].to_vec()).collect();
            let found = open(&root_at(&answers[rows[0]])?, &inside, next()?)?;
            for (i, found) in rows.into_iter().zip(found) {
                answers[i] = found;
            }
        }
    }
    if proofs.next().is_some() {
        return Err(Refused::Proof.into());
    }
    Ok(answers)
}

/// The witness under the root itself. With a path into the history a proof is a list, and this is the first of it (`open_through`): so what a proof is of, its first byte
/// doesn't say. The `ends` of a row that is taken is such a path too.
fn under_the_root<'p>(asked: &[Asked], proof: &'p [u8]) -> &'p [u8] {
    let history = [layout::text("history"), layout::text("list")];
    let is_in = |a: &Asked| a.path.len() + usize::from(a.taker.is_some()) > 2 && a.path.starts_with(&history);
    if !asked.iter().any(is_in) {
        return proof;
    }
    value::read(proof)
        .and_then(|all| all.list()?.first()?.bytes())
        .unwrap_or_default()
}

/// What stands at the rows under `root`. Of those that are taken also what stands at their member `ends`.
fn read_rows(root: &Id, asked: &[Asked], proof: &[u8]) -> Result<(Vec<Row>, Vec<Found>), Error> {
    if asked.is_empty() {
        return if proof.is_empty() {
            Ok((Vec::new(), Vec::new()))
        } else {
            Err(Refused::Form.into())
        };
    }
    let ends_of = |path: &Vec<Vec<u8>>| [&path[..], &[layout::text("ends")]].concat();
    let paths: Vec<Vec<Vec<u8>>> = asked
        .iter()
        .flat_map(|a| core::iter::once(a.path.clone()).chain(a.taker.map(|_| ends_of(&a.path))))
        .collect();
    let answers = open_through(root, &paths, proof)?;
    let (mut answers, mut rows, mut ends) = (answers.into_iter(), Vec::new(), Vec::new());
    for ask in asked {
        let found = answers.next().unwrap_or(Found::Nothing);
        if ask.taker.is_some() {
            if found == Found::Nothing {
                return Err(Refused::Path.into());
            }
            ends.extend(answers.next());
        }
        rows.push(Row {
            path: ask.item.raw.into(),
            found,
            taken: ask.taker.map(|t| t.raw.into()),
        });
    }
    Ok((rows, ends))
}

fn takes(
    of: &Of,
    rows: &[Row],
    ends: Vec<Found>,
    at: Option<u64>,
    under: &[u8],
) -> Result<Vec<Take>, Error> {
    // Every way to show one row has to give one mark. So this goes by the witness under the root, whatever else the part shows
    let is_private_witness = under.first() == Some(&1);
    let taken = rows
        .iter()
        .filter_map(|r| Some((&r.path, r.taken.as_ref()?)));
    let mut out = Vec::new();
    for ((path, taker), ends) in taken.zip(ends) {
        let ends = match ends {
            Found::Nothing => None,
            Found::Value(bytes) => value::read(&bytes)
                .and_then(|v| v.or_null(Item::count))
                .ok_or(Refused::Path)?,
            _ => return Err(Refused::Path.into()),
        };
        if ends.zip(at).is_some_and(|(ends, at)| at > ends) {
            return Err(Refused::Old.into());
        }
        // Dual-blind nullifier unity for private `out/<receiver>/<id>` rows (`PROOFS_BY_DESIGN.md §3.3`)
        if is_private_witness {
            if let Some(parsed_path) = value::read(path).and_then(|p| p.path()) {
                if parsed_path.len() == 3 && parsed_path[0] == layout::text("out") {
                    let row_salt = extract_private_path_salt(under, &parsed_path)
                        .ok_or(Refused::Proof)?;
                    let path_item = value::read(path).ok_or(Refused::Form)?;
                    let map_cbor = path_item
                        .list()
                        .map(|items| list(items[..2].iter().map(|s| s.raw.into()).collect()))
                        .ok_or(Refused::Form)?;
                    let ctx = outbox_context(taker, of, &map_cbor);
                    let mark = tree_hash::pair(&tree_keys::TAG, &row_salt, &ctx);
                    out.push(Take {
                        of: of.clone(),
                        mark,
                        ends: None,
                    });
                    continue;
                }
            }
        }
        out.push(Take {
            of: of.clone(),
            mark: once_mark(taker, of, path).ok_or(Refused::Form)?,
            ends,
        });
    }
    Ok(out)
}

fn outbox_context(taker: &[u8], of: &Of, map_cbor: &[u8]) -> Id {
    let source = list(alloc::vec![bytes(&of.log), text(&of.domain)]);
    let what = list(alloc::vec![taker.into(), source, map_cbor.into()]);
    entry::plain(&what)
}

/// Extract the 32-byte blind salt of the node at `path` from a private state-tree witness (`witness[0] == 1`).
fn extract_private_path_salt(witness: &[u8], path: &[Vec<u8>]) -> Option<Id> {
    if witness.first() != Some(&1) {
        return None;
    }
    let mut at = 1usize;
    fn take<'a>(buf: &'a [u8], at: &mut usize, n: usize) -> Option<&'a [u8]> {
        let end = at.checked_add(n)?;
        let slice = buf.get(*at..end)?;
        *at = end;
        Some(slice)
    }
    fn walk_place(buf: &[u8], at: &mut usize, path: &[Vec<u8>]) -> Option<Option<Id>> {
        let tag = take(buf, at, 1)?[0];
        if tag == 0 {
            take(buf, at, 32)?;
            return Some(None);
        }
        let salt: Id = take(buf, at, 32)?.try_into().ok()?;
        let found_here = if path.is_empty() { Some(salt) } else { None };
        let deeper = match tag {
            1 => {
                let len = u32::from_le_bytes(take(buf, at, 4)?.try_into().ok()?) as usize;
                take(buf, at, len)?;
                None
            }
            2 => {
                take(buf, at, 64)?;
                None
            }
            3 => {
                let _count = u64::from_le_bytes(take(buf, at, 8)?.try_into().ok()?);
                let target_place = path.first().map(|s| layout::place(s));
                let rest = if path.is_empty() { path } else { &path[1..] };
                walk_map(buf, at, target_place.as_ref(), rest)?
            }
            4 => {
                let count = u64::from_le_bytes(take(buf, at, 8)?.try_into().ok()?);
                if count == 0 {
                    None
                } else {
                    let levels = layout::depth(count);
                    let target_idx = path.first().and_then(|s| layout::index(s, count));
                    let rest = if path.is_empty() { path } else { &path[1..] };
                    walk_list(buf, at, levels, 0, count, target_idx, rest)?
                }
            }
            5 | 6 => {
                take(buf, at, 8 + 32)?;
                None
            }
            _ => return None,
        };
        Some(found_here.or(deeper))
    }
    fn walk_map(
        buf: &[u8],
        at: &mut usize,
        target: Option<&Id>,
        rest: &[Vec<u8>],
    ) -> Option<Option<Id>> {
        let tag = take(buf, at, 1)?[0];
        match tag {
            0 => {
                take(buf, at, 32)?;
                Some(None)
            }
            7 => Some(None),
            8 => {
                let place: Id = take(buf, at, 32)?.try_into().ok()?;
                let match_leaf = target.is_some_and(|t| *t == place);
                if match_leaf {
                    walk_place(buf, at, rest)
                } else {
                    // Skip subtree cleanly
                    walk_place(buf, at, &[alloc::vec![0xff]])?;
                    Some(None)
                }
            }
            9 => {
                let left = walk_map(buf, at, target, rest)?;
                let right = walk_map(buf, at, target, rest)?;
                Some(left.or(right))
            }
            _ => None,
        }
    }
    fn walk_list(
        buf: &[u8],
        at: &mut usize,
        level: u32,
        start: u64,
        count: u64,
        target: Option<u64>,
        rest: &[Vec<u8>],
    ) -> Option<Option<Id>> {
        if level == 0 {
            return if target == Some(start) {
                walk_place(buf, at, rest)
            } else {
                walk_place(buf, at, &[alloc::vec![0xff]])?;
                Some(None)
            };
        }
        let tag = take(buf, at, 1)?[0];
        match tag {
            0 => {
                take(buf, at, 32)?;
                Some(None)
            }
            9 => {
                let half = 1u64 << (level - 1);
                let left = walk_list(buf, at, level - 1, start, count, target, rest)?;
                let right = if start + half < count {
                    walk_list(buf, at, level - 1, start + half, count, target, rest)?
                } else {
                    None
                };
                Some(left.or(right))
            }
            _ => None,
        }
    }
    let res = walk_place(witness, &mut at, path)?;
    if at != witness.len() {
        return None;
    }
    res
}

/// What a domain keeps of a row it took once (docs/ENTRY_FORMAT.md §3). `taker` and `path` in CBOR.
fn once_mark(taker: &[u8], of: &Of, path: &[u8]) -> Option<Id> {
    let path = value::read(path)?;
    let (key, map) = path.list()?.split_last()?;
    let source = list(alloc::vec![bytes(&of.log), text(&of.domain)]);
    let what = list(alloc::vec![
        taker.into(),
        source,
        list(map.iter().map(|step| step.raw.into()).collect())
    ]);
    Some(entry::pair(
        "once",
        &entry::plain(&what),
        &layout::place(&key.step()?),
    ))
}

fn bytes(b: &[u8]) -> Vec<u8> {
    [&head(2, b.len() as u64)[..], b].concat()
}

impl Taken {
    /// `{ given, record, takes }` in the same bytes as in JavaScript, which is how a program that isn't in Rust gets it.
    pub fn write(&self) -> Vec<u8> {
        let of = match &self.of {
            Source::Named(name) => text(name),
            Source::Log(of) => list(alloc::vec![bytes(&of.log), text(&of.domain)]),
            Source::SelfDomain(domain) => list(alloc::vec![text("self"), text(domain)]),
            Source::Nobody => alloc::vec![NULL],
        };
        let by = or_null(&self.by, |r| {
            let step = fields([
                ("number", number(r.step.number)),
                ("hash", hex(&r.step.hash)),
            ]);
            fields([
                ("throughMs", number(r.through_ms)),
                ("authorityMs", number(r.authority_ms)),
                ("step", step),
                ("weight", number(r.weight)),
            ])
        });
        let row = |r: &Row| {
            let (found, value) = match &r.found {
                Found::Nothing => (alloc::vec![0xf4], alloc::vec![NULL]),
                Found::Value(value) => (text("value"), value.clone()),
                Found::Record(record) => (text("record"), bytes(record)),
                Found::Container(kind, count) => {
                    let name = match kind {
                        Kind::Map => "map",
                        Kind::List => "list",
                        Kind::Text => "text",
                        Kind::Bytes => "bytes",
                    };
                    (text(name), number(*count))
                }
            };
            fields([
                ("path", r.path.clone()),
                ("found", found),
                ("value", value),
                ("taken", or_null(&r.taken, Vec::clone)),
            ])
        };
        let take = |t: &Take| {
            let log: String = t.of.log.iter().map(|b| format!("{b:02x}")).collect();
            fields([
                ("place", text(&format!("{log}/{}", t.of.domain))),
                ("mark", bytes(&t.mark)),
                ("ends", or_null(&t.ends, |n| number(*n))),
            ])
        };
        let given = fields([
            ("of", of),
            ("root", bytes(&self.root)),
            ("by", by),
            ("rows", list(self.rows.iter().map(row).collect())),
        ]);
        fields([
            ("given", given),
            ("record", or_null(&self.record, Record::write)),
            ("takes", list(self.takes.iter().map(take).collect())),
        ])
    }
}

#[cfg(test)]
mod cross_domain_tests {
    use super::*;
    use chronolog_tree::{Edit, What};

    #[test]
    fn zk_proof_binds_container_root_and_rejects_tampering() {
        let mut store = Store::default();
        let rec0 = [0x11u8; 64];
        let rec1 = [0x22u8; 64];
        let initial_cbor = fields([("seats", list(Vec::new()))]);
        let base = store.build(&initial_cbor, None).unwrap();
        let p0 = alloc::vec![
            layout::text("seats"),
            chronolog_tree::cbor::key_step(&number(0)).unwrap(),
        ];
        let p1 = alloc::vec![
            layout::text("seats"),
            chronolog_tree::cbor::key_step(&number(1)).unwrap(),
        ];
        let root = store
            .edit(
                base,
                &[
                    Edit {
                        path: &p0,
                        what: What::Record(&rec0),
                    },
                    Edit {
                        path: &p1,
                        what: What::Record(&rec1),
                    },
                ],
                None,
            )
            .unwrap();
        let root_digest = store.digest(root);
        let anchor_path = alloc::vec![layout::text("seats")];
        let anchor_witness = store.prove(root, &anchor_path, false).unwrap();

        // Compute bare 2-element list root matching `K_list_inner(K_record(rec0), K_record(rec1))`
        let d0 = layout::record(&rec0);
        let d1 = layout::record(&rec1);
        let list_root = chronolog_tree::hash::pair(&chronolog_tree::keys::LIST_INNER, &d0, &d1);
        let mark = [0xabu8; 32];
        let scope = [0xcdu8; 32];

        let mut stmt = alloc::vec![0u8; ZK_STATEMENT_BYTES];
        stmt[0] = 0; // Seat
        stmt[1] = 1; // depth = 1
        stmt[2] = 0; // public
        stmt[3..35].copy_from_slice(&list_root);
        stmt[35..67].copy_from_slice(&mark);
        stmt[67..99].copy_from_slice(&scope);

        let anchor_cbor = list(alloc::vec![text("seats")]);
        let zk_proof = list(alloc::vec![
            text("zk"),
            text("zk-shown"),
            bytes(&stmt),
            bytes(&[0x99u8; 8]),
            anchor_cbor.clone(),
            bytes(&anchor_witness),
            alloc::vec![NULL],
        ]);
        let part = list(alloc::vec![
            text("shown/0"),
            alloc::vec![NULL],
            bytes(&root_digest),
            alloc::vec![NULL],
            list(alloc::vec![list(alloc::vec![anchor_cbor, alloc::vec![NULL]])]),
            zk_proof,
        ]);
        let packet = list(alloc::vec![part, list(Vec::new())]);
        let always_no: Verify = &|_, _, _| false;
        let ok_zk: VerifyZk = &|v, _, _| {
            if v == "zk-shown" {
                Ok(true)
            } else {
                Err(Refused::Kind)
            }
        };

        let taken = take_with(&packet, None, None, always_no, None, Some(ok_zk)).unwrap();
        let zk = taken.zk.expect("zk summary present");
        assert_eq!(zk.verifier, "zk-shown");
        assert_eq!(zk.list_root, list_root);
        assert_eq!(zk.mark, mark);

        // Unlisted verifier returns Refused::Kind
        let unlisted: VerifyZk = &|_, _, _| Err(Refused::Kind);
        assert_eq!(
            take_with(&packet, None, None, always_no, None, Some(unlisted)).unwrap_err(),
            Error::Refused(Refused::Kind)
        );

        // Tampered list_root inside statement fails anchor container binding with Refused::Proof
        let mut bad_stmt = stmt.clone();
        bad_stmt[3] ^= 0xff;
        let bad_zk = list(alloc::vec![
            text("zk"),
            text("zk-shown"),
            bytes(&bad_stmt),
            bytes(&[0x99u8; 8]),
            list(alloc::vec![text("seats")]),
            bytes(&anchor_witness),
            alloc::vec![NULL],
        ]);
        let bad_part = list(alloc::vec![
            text("shown/0"),
            alloc::vec![NULL],
            bytes(&root_digest),
            alloc::vec![NULL],
            list(alloc::vec![list(alloc::vec![
                list(alloc::vec![text("seats")]),
                alloc::vec![NULL]
            ])]),
            bad_zk,
        ]);
        let bad_packet = list(alloc::vec![bad_part, list(Vec::new())]);
        assert_eq!(
            take_with(&bad_packet, None, None, always_no, None, Some(ok_zk)).unwrap_err(),
            Error::Refused(Refused::Proof)
        );
    }

    #[test]
    fn padded_map_zk_and_private_outbox_salt_extraction_match() {
        use chronolog_tree::Key;

        let mut store = Store::default();
        let root_key = Key::root(&[7u8; 32]);

        // Private tree with `out/recv/row1 = { ends: null }`
        // Canonical CBOR map: { "out": { "recv": { "row1": { "ends": null } } } }
        let tree_cbor = [
            &[0xa1][..],
            &text("out"),
            &[0xa1],
            &text("recv"),
            &[0xa1],
            &text("row1"),
            &[0xa1],
            &text("ends"),
            &[0xf6],
        ]
        .concat();
        let tree = store.build(&tree_cbor, Some(&root_key)).unwrap();
        let root_digest = store.digest(tree);

        // Prove `out/recv/row1` privately and verify `extract_private_path_salt` finds the exact row salt!
        let p_row = [layout::text("out"), layout::text("recv"), layout::text("row1")];
        let row_witness = store.prove(tree, &p_row, false).unwrap();
        let row_salt = extract_private_path_salt(&row_witness, &p_row).expect("row salt found");
        assert_ne!(row_salt, [0u8; 32]);

        // Prove `out/recv` anchor for Shape::MapMessage (`shape=4, priv=1`) and Shape::Balance (`shape=5, priv=1`)
        let p_map = [layout::text("out"), layout::text("recv")];
        let anchor_witness = store.prove(tree, &p_map, false).unwrap();
        let anchor_salt = extract_private_path_salt(&anchor_witness, &p_map).expect("map salt");
        // Compute bare inner root of `out/recv` (1 leaf: `row1`)
        let Answer::Container(row_digest, Kind::Map, 1) = store.get(tree, &p_row).unwrap() else {
            panic!("expected row map");
        };
        let map_root = tree_hash::pair(&tree_keys::MAP_LEAF, &layout::place(&layout::text("row1")), &row_digest);

        let mut stmt = alloc::vec![0u8; ZK_STATEMENT_BYTES];
        stmt[0] = 5; // Balance
        stmt[1] = 8; // depth = 8
        stmt[2] = 1; // private
        stmt[3..35].copy_from_slice(&map_root);
        stmt[127] = 1; // least = 1

        let anchor_cbor = list(alloc::vec![text("out"), text("recv")]);
        let zk_proof = list(alloc::vec![
            text("zk"),
            text("zk-shown"),
            bytes(&stmt),
            bytes(&[0x55u8; 8]),
            anchor_cbor.clone(),
            bytes(&anchor_witness),
            bytes(&anchor_salt),
        ]);
        let part = list(alloc::vec![
            text("shown/0"),
            alloc::vec![NULL],
            bytes(&root_digest),
            alloc::vec![NULL],
            list(alloc::vec![list(alloc::vec![anchor_cbor, alloc::vec![NULL]])]),
            zk_proof,
        ]);
        let packet = list(alloc::vec![part, list(Vec::new())]);
        let always_no: Verify = &|_, _, _| false;
        let ok_zk: VerifyZk = &|v, _, _| if v == "zk-shown" { Ok(true) } else { Err(Refused::Kind) };

        let taken = take_with(&packet, None, None, always_no, None, Some(ok_zk)).unwrap();
        let zk = taken.zk.expect("map zk summary");
        assert_eq!(zk.shape, 5);
        assert_eq!(zk.list_root, map_root);

        // Wrong anchor salt MUST fail with Refused::Proof
        let mut bad_salt = anchor_salt;
        bad_salt[0] ^= 0xff;
        let bad_zk = list(alloc::vec![
            text("zk"),
            text("zk-shown"),
            bytes(&stmt),
            bytes(&[0x55u8; 8]),
            list(alloc::vec![text("out"), text("recv")]),
            bytes(&anchor_witness),
            bytes(&bad_salt),
        ]);
        let bad_part = list(alloc::vec![
            text("shown/0"),
            alloc::vec![NULL],
            bytes(&root_digest),
            alloc::vec![NULL],
            list(alloc::vec![list(alloc::vec![
                list(alloc::vec![text("out"), text("recv")]),
                alloc::vec![NULL]
            ])]),
            bad_zk,
        ]);
        let bad_packet = list(alloc::vec![bad_part, list(Vec::new())]);
        assert_eq!(
            take_with(&bad_packet, None, None, always_no, None, Some(ok_zk)).unwrap_err(),
            Error::Refused(Refused::Proof)
        );
    }
}

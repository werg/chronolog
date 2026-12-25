//! What an entry shows of another log (docs/SHOWN.md): whose word a root is, what a domain keeps of a log it goes by, and what stands at the rows.
//!
//! packages/state-tree/src/shown.ts has the same for whoever runs a log in JavaScript. This one is for programs, ledgers and Postgres. Both read the same vectors,
//! and `tools/compare-rust.ts` puts random parts, whole and bent, to both. It checks no signature by itself: `verify` does, by whatever means the program has.
#![no_std]
extern crate alloc;

mod entry;
mod source;
mod value;
mod who;
mod word;

pub use source::{End, Record, Root, Rule, MAX_HELD_ROOTS, MAX_HELD_STEPS};
pub use word::{Made, Seen, Word};

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};
use chronolog_signers::{hash::*, Id};
use chronolog_tree::{layout, Answer, Kind, Limits, Store};
use sha2::{Digest, Sha256};
use value::{Item, Value};

/// The context of every signature in this format.
pub const SIGNATURE_CONTEXT: &[u8] = b"chronolog/ML-DSA-65/v1";
/// ML-DSA-65 with `SIGNATURE_CONTEXT`: the key, the message, the signature.
pub type Verify<'v> = &'v dyn Fn(&[u8], &[u8], &[u8]) -> bool;
pub(crate) type Keys<'a> = BTreeMap<Id, &'a [u8]>;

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
    /// The root is nobody's word, and whoever reads it compares it.
    Nobody,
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
    let whole = value::read(bytes).ok_or(Refused::Form)?;
    let [part, keys] = whole.items().ok_or(Refused::Form)?;
    let keys = keys_of(keys.list().ok_or(Refused::Form)?);
    let (of, root, word, rows, proof) = form(part).ok_or(Refused::Form)?;
    let paths = || rows.iter().map(|r| &r.path);
    let (from, by, record) = match &of {
        // Without a source nobody could tell whether it was taken before
        Source::Nobody if rows.iter().any(|r| r.taker.is_some()) => {
            return Err(Refused::Source.into())
        }
        Source::Nobody => (None, None, None),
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
                record.fits(paths(), at)?;
            }
            (Some(record.rule.of.clone()), Some(by), Some(record))
        }
    };
    let (rows, ends) = read_rows(&root, &rows, proof)?;
    let ended = record.as_ref().is_some_and(|r| r.ended.is_some());
    let takes = from
        .filter(|_| !ended)
        .map_or(Ok(Vec::new()), |from| takes(&from, &rows, ends, at))?;
    Ok(Taken {
        of,
        root,
        by,
        rows,
        record,
        takes,
    })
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

type Form<'i, 'a> = (Source, Id, &'i Item<'a>, Vec<Asked<'i, 'a>>, &'a [u8]);
fn form<'i, 'a>(part: &'i Item<'a>) -> Option<Form<'i, 'a>> {
    let [_name, of, root, word, rows, proof] = part.items()?;
    let of = match &of.value {
        Value::Null => Source::Nobody,
        Value::Text(name) if !name.is_empty() => Source::Named((*name).into()),
        _ => {
            let [log, domain] = of.items()?;
            Source::Log(Of {
                log: log.digest()?,
                domain: domain.text().filter(|d| !d.is_empty())?.into(),
            })
        }
    };
    // Without a record there is nothing that could hold the root, and nobody's word needs none
    let fits = match of {
        Source::Nobody => word.is_null(),
        Source::Log(_) => word.list().is_some(),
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
    Some((of, root.digest()?, word, rows, proof.bytes()?))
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

fn takes(of: &Of, rows: &[Row], ends: Vec<Found>, at: Option<u64>) -> Result<Vec<Take>, Error> {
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
        out.push(Take {
            of: of.clone(),
            mark: once_mark(taker, of, path).ok_or(Refused::Form)?,
            ends,
        });
    }
    Ok(out)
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

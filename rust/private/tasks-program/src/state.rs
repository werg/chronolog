//! Rows by paths, and what one entry changes of them.
use crate::cbor::{decode, encode, Val};
use crate::Id;
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    Text(&'static str),
    Bytes(Vec<u8>),
}
pub type Path = Vec<Step>;
/// Row `key` of a table.
pub fn at(table: &'static str, key: &[u8]) -> Path {
    vec![Step::Text(table), Step::Bytes(key.into())]
}
/// Row `key` of what a table has for somebody or for a task.
pub fn within(table: &'static str, of: &Id, key: &[u8]) -> Path {
    vec![Step::Text(table), Step::Bytes(of.to_vec()), Step::Bytes(key.into())]
}

/// The state of the topic, as the runner's words give it or a test.
pub trait State {
    fn get(&self, at: &[Step]) -> Option<Vec<u8>>;
    /// The byte strings among the keys of a map, `most` at the highest.
    fn keys(&self, at: &[Step], most: u32) -> Vec<Vec<u8>>;
    /// Whether this entry declares the content with this SHA-256.
    fn declared(&self, hash: &Id) -> bool;
    fn set(&mut self, at: &[Step], value: &[u8]);
    /// Takes away a row, or all below a path. Nothing if there is none.
    fn cut(&mut self, at: &[Step]);
}

/// What an entry changes. One that is refused changes nothing, so this is written only at its end.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Writes {
    /// What goes with all below it, before any row is written.
    pub cuts: Vec<Path>,
    /// None: the row goes.
    pub rows: BTreeMap<Path, Option<Vec<u8>>>,
}
impl Writes {
    pub fn apply(&self, state: &mut dyn State) {
        self.cuts.iter().for_each(|at| state.cut(at));
        for (at, value) in &self.rows {
            match value {
                Some(value) => state.set(at, value),
                None => state.cut(at),
            }
        }
    }
}

/// The state as the entry has left it so far.
pub struct Draft<'a> {
    state: &'a dyn State,
    pub writes: Writes,
}
impl<'a> Draft<'a> {
    pub fn new(state: &'a dyn State) -> Self {
        Draft { state, writes: Writes::default() }
    }
    pub fn declared(&self, hash: &Id) -> bool {
        self.state.declared(hash)
    }
    pub fn get(&self, at: &[Step]) -> Option<Val> {
        let value = match self.writes.rows.get(at) {
            Some(written) => written.clone(),
            None if self.writes.cuts.iter().any(|cut| at.starts_with(cut)) => None,
            None => self.state.get(at),
        };
        value.map(|value| decode(&value).expect("a row of this program"))
    }
    pub fn has(&self, at: &[Step]) -> bool {
        self.get(at).is_some()
    }
    /// A number that is 0 where there is no row.
    pub fn count(&self, at: &[Step]) -> u64 {
        self.get(at).map_or(0, |n| n.uint().expect("a count"))
    }
    pub fn set(&mut self, at: Path, value: impl Into<Val>) {
        self.writes.rows.insert(at, Some(encode(&value.into())));
    }
    pub fn set_count(&mut self, at: Path, n: u64) {
        if n == 0 { self.drop_row(at) } else { self.set(at, n) }
    }
    pub fn drop_row(&mut self, at: Path) {
        self.writes.rows.insert(at, None);
    }
    pub fn cut(&mut self, at: Path) {
        self.writes.rows.retain(|row, _| !row.starts_with(&at));
        self.writes.cuts.push(at);
    }
}

//! Rows by paths, and what one entry changes of them.
use chronolog_he::codec::{decode, encode, Val};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Step {
    Text(&'static str),
    Bytes(Vec<u8>),
}
pub type Path = Vec<Step>;

pub fn text(name: &'static str) -> Step {
    Step::Text(name)
}
pub fn bytes(key: impl Into<Vec<u8>>) -> Step {
    Step::Bytes(key.into())
}
/// Row `key` of a table.
pub fn at(table: &'static str, key: impl Into<Vec<u8>>) -> Path {
    vec![text(table), bytes(key)]
}

/// The state of the topic, as the runner's words give it or a test.
pub trait State {
    fn get(&self, at: &[Step]) -> Option<Vec<u8>>;
    /// The byte strings among the keys of a map, `most` at the highest. In which order only the tree knows.
    fn keys(&self, at: &[Step], most: u32) -> Vec<Vec<u8>>;
    /// Whether this entry declares the content with this SHA-256.
    fn declared(&self, hash: &[u8; 32]) -> bool;
    fn set(&mut self, at: &[Step], value: &[u8]);
    /// Takes away a row or all below a path. Nothing if there is none.
    fn cut(&mut self, at: &[Step]);
}

/// What an entry changes. An entry that is refused changes nothing, so this is written only at its end.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Writes {
    /// Whole tables that go, before any row is written.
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

/// The bytes of one piece. A tree keeps byte strings of up to 4,096 as they are, and no row is longer (§12.3).
pub const PIECE: usize = 2_048;

/// The state as the entry has left it so far.
pub struct Draft<'a> {
    state: &'a dyn State,
    pub writes: Writes,
}
impl<'a> Draft<'a> {
    pub fn new(state: &'a dyn State) -> Self {
        Draft { state, writes: Writes::default() }
    }
    pub fn declared(&self, hash: &[u8; 32]) -> bool {
        self.state.declared(hash)
    }
    /// Keys as they stood before the entry.
    pub fn keys_before(&self, at: &[Step], most: u32) -> Vec<Vec<u8>> {
        self.state.keys(at, most)
    }
    pub fn get(&self, at: &[Step]) -> Option<Vec<u8>> {
        if let Some(written) = self.writes.rows.get(at) {
            return written.clone();
        }
        if self.writes.cuts.iter().any(|cut| at.starts_with(cut)) {
            return None;
        }
        self.state.get(at)
    }
    pub fn has(&self, at: &[Step]) -> bool {
        self.get(at).is_some()
    }
    pub fn set(&mut self, at: Path, value: &Val) {
        self.writes.rows.insert(at, Some(encode(value)));
    }
    pub fn drop_row(&mut self, at: Path) {
        self.writes.rows.insert(at, None);
    }
    /// All below `at`, also what this entry wrote there.
    pub fn cut(&mut self, at: Path) {
        self.writes.rows.retain(|row, _| !row.starts_with(&at));
        self.writes.cuts.push(at);
    }

    // The program's own rows are byte strings: a map would cost evidence for each of its items

    pub fn own(&self, at: &[Step]) -> Option<Vec<u8>> {
        let value = self.get(at)?;
        Some(decode(&value).and_then(Val::bytes).expect("a row of the program's own").into_owned())
    }
    pub fn set_own(&mut self, at: Path, value: &[u8]) {
        self.set(at, &value.into());
    }
    /// What may be longer than a row lies in pieces, whose number goes behind `key`. The first begins with the length.
    pub fn long(&self, table: &[Step], key: &[u8]) -> Option<Vec<u8>> {
        let mut all = self.own(&piece(table, key, 0))?;
        let size = 4 + u32::from_le_bytes(all[..4].try_into().expect("a length")) as usize;
        for i in 1..size.div_ceil(PIECE) {
            all.extend(self.own(&piece(table, key, i)).expect("a piece"));
        }
        assert_eq!(all.len(), size, "pieces that do not fit together");
        Some(all.split_off(4))
    }
    /// Writes only the pieces that differ. `was`: what `long` gave.
    pub fn set_long(&mut self, table: &[Step], key: &[u8], was: Option<&[u8]>, now: &[u8]) {
        let framed = |x: &[u8]| [&(x.len() as u32).to_le_bytes()[..], x].concat();
        let (was, now) = (was.map_or(Vec::new(), framed), framed(now));
        let (mut old, mut new) = (was.chunks(PIECE), now.chunks(PIECE));
        for i in 0.. {
            match (old.next(), new.next()) {
                (None, None) => break,
                (Some(a), Some(b)) if a == b => {}
                (_, Some(b)) => self.set_own(piece(table, key, i), b),
                (Some(_), None) => self.drop_row(piece(table, key, i)),
            }
        }
    }
}
fn piece(table: &[Step], key: &[u8], i: usize) -> Path {
    [table, &[bytes([key, &(i as u16).to_be_bytes()].concat())]].concat()
}

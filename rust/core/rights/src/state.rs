//! What the module asks of its runner, and the state as a change would leave it.
use crate::rows::{self, Row, Rule, Who};
use alloc::{collections::{BTreeMap, BTreeSet}, rc::Rc, vec::Vec};
use core::cell::RefCell;

/// The rows that the runner keeps. It charges for what is read here, whatever the module works out of it.
pub trait State {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>>;
    /// The keys of a table, or of a group in it (`IN` and a set, `HELD` and a place with its 0, `WHO` and a kind): `prefix`, and all that stands there. In no order.
    fn list(&self, prefix: &[u8]) -> Vec<Vec<u8>>;
}

/// New rows by key; `None` takes one out.
pub type Edits = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

/// One side of a change: the state, with the new rows over it or without them. What was read once is kept.
pub struct Side<'a> {
    state: &'a dyn State,
    over: Option<&'a Edits>,
    rows: RefCell<BTreeMap<Who, Rc<Row>>>,
    rules: RefCell<BTreeMap<Vec<u8>, Rc<Vec<Rule>>>>,
}
impl<'a> Side<'a> {
    pub fn new(state: &'a dyn State, over: Option<&'a Edits>) -> Self {
        Side { state, over, rows: Default::default(), rules: Default::default() }
    }
    pub fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        match self.over.and_then(|e| e.get(key)) {
            Some(v) => v.clone(),
            None => self.state.get(key),
        }
    }
    pub fn list(&self, prefix: &[u8]) -> Vec<Vec<u8>> {
        let mut keys: BTreeSet<Vec<u8>> = self.state.list(prefix).into_iter().collect();
        for (k, v) in self.over.into_iter().flatten().filter(|(k, _)| k.starts_with(prefix)) {
            if v.is_some() { keys.insert(k.clone()) } else { keys.remove(k) };
        }
        keys.into_iter().collect()
    }
    /// A row that can't be read is one that this module never wrote: nothing may be concluded from it.
    pub fn row(&self, who: &Who) -> Rc<Row> {
        if let Some(r) = self.rows.borrow().get(who) {
            return r.clone();
        }
        let row = Rc::new(self.get(&who.key()).map(|b| Row::read(&b).expect("a row of rights")).unwrap_or_default());
        self.rows.borrow_mut().insert(who.clone(), row.clone());
        row
    }
    pub fn rules(&self, place: &[u8]) -> Rc<Vec<Rule>> {
        if let Some(r) = self.rules.borrow().get(place) {
            return r.clone();
        }
        let rules = Rc::new(self.get(&[&[rows::CONDITION], place].concat()).map(|b| rows::read_rules(&b).expect("rules of rights")).unwrap_or_default());
        self.rules.borrow_mut().insert(place.to_vec(), rules.clone());
        rules
    }
    /// The places below `at` that have rules, and itself.
    pub fn ruled(&self, at: &[u8]) -> Vec<Vec<u8>> {
        self.below(rows::CONDITION, at)
    }
    /// Those of them that somebody who governs doesn't pass either (`Rule::firm`).
    pub fn firm(&self, at: &[u8]) -> Vec<Vec<u8>> {
        self.below(rows::VOICES, at)
    }
    fn below(&self, table: u8, at: &[u8]) -> Vec<Vec<u8>> {
        let from = if at == rows::ROOT || at == rows::TOPICS { &[][..] } else { at.strip_suffix(b"*").unwrap_or(at) };
        self.list(&[&[table], from].concat()).into_iter().map(|k| k[1..].to_vec()).filter(|p| rows::above(at, p)).collect()
    }
}

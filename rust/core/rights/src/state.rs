//! What the module asks of its runner, and the state as a change would leave it.
use crate::may::Reach;
use crate::rows::{self, Id, Power, Row, Rule, Topic, Who, Word, FIRST_APP, NOT_HELD};
use crate::small::{Map, Set};
use alloc::{rc::Rc, vec::Vec};
use chronolog_grants::Lend;
use core::cell::RefCell;

/// The rows that the runner keeps. It charges for what is read here, whatever the module works out of it.
pub trait State {
    fn get(&self, key: &[u8]) -> Option<Vec<u8>>;
    /// The keys of a table, or of a group in it (`IN` and a set, `HELD` and a place with its 0, `WHO` and a kind): `prefix`, and all that stands there. In no order.
    fn list(&self, prefix: &[u8]) -> Vec<Vec<u8>>;
}

/// New rows by key; `None` takes one out.
pub type Edits = Map<Vec<u8>, Option<Vec<u8>>>;

/// A tied loan, and a place where somebody was let in by it.
type Tie = (Id, Vec<u8>);
/// What is worked out on the way to the end of an admission.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Work {
    Tie(Tie),
    Reach(Who),
}
/// Until when each admission lasts that hangs on a tied loan. One can hang on another: then all of them are worked out together, in rounds from nothing. So two that hold up only
/// each other come to nothing. Each round works out those that are new, and those that went by one that got longer in the last round, and no others: a thousand that hang on each
/// other in a row cost a thousand steps or so, and not a thousand times a thousand.
#[derive(Default)]
struct Ties {
    sure: Map<Tie, i64>,
    open: Map<Tie, i64>,
    /// Those of the next round.
    next: Set<Tie>,
    /// What is being worked out, the innermost last. None: no round is on.
    on: Vec<Work>,
    /// What went by this one.
    used_by: Map<Work, Set<Work>>,
}
impl Ties {
    /// Note that what is being worked out goes by this.
    fn used(&mut self, what: impl FnOnce() -> Work) {
        if let Some(by) = self.on.last() {
            self.used_by.or_default(what()).insert(by.clone());
        }
    }
}

/// What is read once. In the module nobody gives it back: the memory goes as a whole when the call is over (`wasm.rs`), and what would free it is code.
#[cfg(target_arch = "wasm32")]
type Kept<T> = core::mem::ManuallyDrop<RefCell<T>>;
#[cfg(not(target_arch = "wasm32"))]
type Kept<T> = RefCell<T>;

/// One side of a change: the state, with the new rows over it or without them. What was read once is kept.
pub struct Side<'a> {
    state: &'a dyn State,
    over: Option<&'a Edits>,
    rows: Kept<Map<Who, Rc<Row>>>,
    rules: Kept<Map<Vec<u8>, Rc<Vec<Rule>>>>,
    powers: Kept<Map<Id, Option<Rc<Power>>>>,
    topics: Kept<Map<Vec<u8>, Option<Rc<Topic>>>>,
    reaches: Kept<Map<Who, Rc<Reach>>>,
    ties: Kept<Ties>,
}
impl<'a> Side<'a> {
    /// `over`: the new rows with all that follows from them (`index::follow`).
    pub fn new(state: &'a dyn State, over: Option<&'a Edits>) -> Self {
        Side { state, over, rows: Default::default(), rules: Default::default(), powers: Default::default(), topics: Default::default(), reaches: Default::default(), ties: Default::default() }
    }
    pub fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        match self.over.and_then(|e| e.get(key)) {
            Some(v) => v.clone(),
            None => self.state.get(key),
        }
    }
    pub fn list(&self, prefix: &[u8]) -> Vec<Vec<u8>> {
        let mut keys = Set::from(self.state.list(prefix));
        for (k, v) in self.over.into_iter().flat_map(|over| over.iter()).filter(|(k, _)| k.starts_with(prefix)) {
            if v.is_some() { keys.insert(k.clone()) } else { keys.remove(k) };
        }
        keys.into_vec()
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
    /// A power by its id. One that ended has no row.
    pub fn power(&self, id: &Id) -> Option<Rc<Power>> {
        if let Some(p) = self.powers.borrow().get(id) {
            return p.clone();
        }
        let power = self.get(&Power::key(id)).map(|b| Rc::new(Power::read(&b).expect("a power")));
        self.powers.borrow_mut().insert(*id, power.clone());
        power
    }
    /// The powers that name somebody or a set themselves, each with its id. A power is theirs only if both rows say so.
    pub fn powers_of(&self, who: &Who) -> Vec<(Id, Rc<Power>)> {
        self.row(who).may.iter().filter_map(|id| Some((*id, self.power(id).filter(|p| p.who == *who)?))).collect()
    }
    pub fn topic(&self, name: &[u8]) -> Option<Rc<Topic>> {
        if let Some(t) = self.topics.borrow().get(name) {
            return t.clone();
        }
        let topic = self.get(&[&[rows::TOPIC], name].concat()).map(|b| Rc::new(Topic::read(&b).expect("a topic")));
        self.topics.borrow_mut().insert(name.to_vec(), topic.clone());
        topic
    }
    /// Whose a place is: as the nearest topic at it or above it says that is somebody's.
    pub fn owner(&self, at: &[u8]) -> Option<Who> {
        rows::way(at).iter().rev().find_map(|p| self.topic(p)?.owner.clone())
    }
    /// How far a word may be lent there: as the nearest topic at the place or above it says whose program declares it.
    pub fn lend(&self, w: Word, at: &[u8]) -> Lend {
        if w < FIRST_APP {
            return Lend::Any;
        }
        rows::way(at).iter().rev().find_map(|p| self.topic(p)?.words.iter().find(|d| d.0 == w).map(|d| d.1)).unwrap_or(Lend::Any)
    }
    pub fn rules(&self, place: &[u8]) -> Rc<Vec<Rule>> {
        if let Some(r) = self.rules.borrow().get(place) {
            return r.clone();
        }
        let rules = Rc::new(self.get(&[&[rows::CONDITION], place].concat()).map(|b| rows::read_rules(&b).expect("rules of rights")).unwrap_or_default());
        self.rules.borrow_mut().insert(place.to_vec(), rules.clone());
        rules
    }
    /// The places below `at` that have rules, and itself, in order.
    pub fn ruled(&self, at: &[u8]) -> Vec<Vec<u8>> {
        let from = if at == rows::ROOT || at == rows::TOPICS { &[][..] } else { at.strip_suffix(b"*").unwrap_or(at) };
        self.list(&[&[rows::CONDITION], from].concat()).into_iter().map(|k| k[1..].to_vec()).filter(|p| rows::above(at, p)).collect()
    }
    /// All that somebody has.
    pub fn reach(&self, who: &Who) -> Rc<Reach> {
        self.ties.borrow_mut().used(|| Work::Reach(who.clone()));
        if let Some(r) = self.reaches.borrow().get(who) {
            return r.clone();
        }
        let busy = !self.ties.borrow().on.is_empty();
        if busy {
            self.ties.borrow_mut().on.push(Work::Reach(who.clone()))
        }
        let reach = Rc::new(self.reached(who, None));
        if busy {
            self.ties.borrow_mut().on.pop();
        }
        self.reaches.borrow_mut().insert(who.clone(), reach.clone());
        reach
    }
    /// Until when somebody is in at a place by an admission that hangs on this loan: as long as it has a line with `admit` there.
    pub(crate) fn tied_until(&self, loan: &Id, place: &[u8]) -> i64 {
        let key = (*loan, place.to_vec());
        {
            let mut ties = self.ties.borrow_mut();
            if let Some(until) = ties.sure.get(&key) {
                return *until;
            }
            ties.used(|| Work::Tie(key.clone()));
            let until = ties.open.get(&key).copied();
            if until.is_none() {
                ties.open.insert(key.clone(), NOT_HELD);
                ties.next.insert(key.clone());
            }
            if !ties.on.is_empty() {
                return until.unwrap_or(NOT_HELD);
            }
        }
        loop {
            let round = core::mem::take(&mut self.ties.borrow_mut().next);
            if round.is_empty() {
                break;
            }
            let mut longer = Vec::new();
            for tie in round {
                self.ties.borrow_mut().on.push(Work::Tie(tie.clone()));
                let until = self.lets_in(&tie.0, &tie.1);
                let mut ties = self.ties.borrow_mut();
                ties.on.pop();
                if ties.open.get(&tie).is_some_and(|before| until > *before) {
                    ties.open.insert(tie.clone(), until);
                    longer.push(Work::Tie(tie))
                }
            }
            // What went by one that lasts longer now is worked out anew. All else stays as it is, and is right at the end
            let (mut ties, mut reaches) = (self.ties.borrow_mut(), self.reaches.borrow_mut());
            while let Some(what) = longer.pop() {
                for by in ties.used_by.remove(&what).unwrap_or_default() {
                    match by {
                        Work::Tie(tie) => {
                            ties.next.insert(tie);
                        }
                        Work::Reach(who) => {
                            reaches.remove(&who);
                            longer.push(Work::Reach(who))
                        }
                    }
                }
            }
        }
        let mut ties = self.ties.borrow_mut();
        let ties = &mut *ties;
        ties.used_by = Map::new();
        ties.sure.extend(core::mem::take(&mut ties.open));
        ties.sure.get(&key).copied().unwrap_or(NOT_HELD)
    }
}

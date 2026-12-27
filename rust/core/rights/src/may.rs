//! What somebody may do: their rows and those of all sets they are in, however deep, under the rules on the way to a place.
use crate::rows::*;
use crate::state::Side;
use alloc::{boxed::Box, collections::BTreeMap, rc::Rc, vec::Vec};

/// A power that somebody has, and by which row: `via` (a set, or 0 for a row of their own) and its place there.
#[derive(Clone, Debug)]
pub struct Has {
    pub power: Power,
    pub via: u32,
    /// The power itself never ends, as far as the row says: `power.until` counts the way to it too.
    pub row_until: i64,
}

/// All that somebody has.
#[derive(Clone, Debug, Default)]
pub struct Reach {
    pub flags: u16,
    pub gone: bool,
    /// Who they are: a person, or a key that acts for nobody.
    pub person: Option<Who>,
    /// Words that this key lacks whatever its person has.
    pub lacks: u32,
    pub sets: Vec<(u32, i64)>,
    pub has: Vec<Has>,
    /// For whom it works: it has nothing that they don't.
    pub lent: Option<Box<Reach>>,
}

/// How a rule counts that takes the word of several people.
pub enum Counting<'a> {
    /// It holds for whoever has the power, before and after: left out when two of them are compared.
    Aside,
    /// Whether enough have agreed to this entry.
    Agreed(&'a dyn Fn(&[u8], &Way) -> bool),
}

/// Whom a question is about: somebody of the log, or somebody as a row would make them that is not there. So whoever is about to come in is judged by the
/// same rules, and so is all that one role gives, whoever has it.
pub enum Subject {
    Of(Who),
    /// A person's row, or that of a key that acts for nobody. Of a set: only what the row gives, and nothing for being anybody.
    As(Who, Row),
}

impl Side<'_> {
    pub fn reach_of(&self, subject: &Subject) -> Reach {
        match subject {
            Subject::Of(who) => self.reach(who),
            Subject::As(who, row) => self.reached(who, Some(Rc::new(row.clone()))),
        }
    }
    pub fn reach(&self, who: &Who) -> Reach {
        self.reached(who, None)
    }
    fn reached(&self, who: &Who, given: Option<Rc<Row>>) -> Reach {
        let row_of = |who: &Who| given.clone().unwrap_or_else(|| self.row(who));
        let mut r = Reach::default();
        match who {
            Who::Set(n) => match given {
                // What a row of this kind gives, whoever has it
                Some(row) => {
                    r.sets.extend(row.sets.iter());
                    r.has.extend(row.may.iter().map(|p| Has { power: p.clone(), via: 0, row_until: p.until }))
                }
                None => r.sets.push((*n, NEVER)),
            },
            Who::Key(_) => {
                let row = row_of(who);
                r.flags = row.flags;
                if row.flags & (GONE | BANNED) != 0 {
                    r.gone = true;
                    return r;
                }
                if row.flags & ACTS != 0 {
                    let mut p = self.reach(&Who::Person(row.whose.unwrap_or_default()));
                    p.flags |= row.flags;
                    p.lacks = if row.flags & UNCONFIRMED != 0 { UNCONFIRMED_LACKS } else { 0 };
                    return p;
                }
                r.lacks = if row.flags & KEPT != 0 { KEPT_LACKS } else { 0 };
                self.own(&mut r, who, &row)
            }
            Who::Person(_) => {
                let row = row_of(who);
                r.flags = row.flags;
                if row.flags & (GONE | BANNED) != 0 {
                    r.gone = true;
                    return r;
                }
                self.own(&mut r, who, &row)
            }
        }
        // Everything these sets are in. A set found again with a later end is gone through again
        let mut i = 0;
        while i < r.sets.len() {
            let (set, until) = r.sets[i];
            i += 1;
            let row = self.row(&Who::Set(set));
            for (above, end) in row.sets.iter() {
                put_in(&mut r.sets, &mut i, *above, until.min(*end))
            }
        }
        for (set, until) in &r.sets {
            for p in &self.row(&Who::Set(*set)).may {
                r.has.push(Has { row_until: p.until, via: *set, power: Power { until: p.until.min(*until), ..p.clone() } })
            }
        }
        r
    }
    fn own(&self, r: &mut Reach, who: &Who, row: &Row) {
        r.person = Some(who.clone());
        r.sets.push((ANYONE, NEVER));
        r.sets.extend(row.sets.iter().filter(|s| s.0 != ANYONE));
        r.has.extend(row.may.iter().map(|p| Has { power: p.clone(), via: 0, row_until: p.until }));
        if row.flags & LENT != 0 {
            r.lent = Some(Box::new(match row.whose {
                Some(p) => self.reach(&Who::Person(p)),
                None => Reach { gone: true, ..Reach::default() },
            }));
        } else if matches!(who, Who::Person(_)) {
            // Signed in, whether or not any row says so
            r.sets.push((SIGNED_IN, NEVER));
            // In force or over: whoever was let in until Friday is no visitor from Saturday on
            if !row.may.iter().any(|p| p.place == ROOT) {
                r.sets.push((VISITORS, NEVER))
            }
        }
    }

    /// The rules on the way to `at` that are about `w`, each with its place.
    pub fn asked(&self, w: Word, at: &[u8]) -> Vec<(Vec<u8>, Rule)> {
        way(at).into_iter().flat_map(|p| self.rules(&p).iter().filter(|r| r.about(w)).map(|r| (p.clone(), r.clone())).collect::<Vec<_>>()).collect()
    }

    /// Until when `r` has `w` at this place without a limit, or `NOT_HELD`.
    pub fn until(&self, r: &Reach, w: Word, at: &[u8], counting: &Counting) -> i64 {
        self.under(r, w, at, &self.asked(w, at), counting)
    }
    pub fn under(&self, r: &Reach, w: Word, at: &[u8], asked: &[(Vec<u8>, Rule)], counting: &Counting) -> i64 {
        r.has.iter().filter(|h| h.power.limit == Limit::None).map(|h| self.by(r, h, w, at, asked, counting)).max().unwrap_or(NOT_HELD)
    }
    /// The same by this one row, whatever its limit.
    pub fn by(&self, r: &Reach, h: &Has, w: Word, at: &[u8], asked: &[(Vec<u8>, Rule)], counting: &Counting) -> i64 {
        if r.gone || !h.power.gives(w) || !above(&h.power.place, at) || (w < 32 && r.lacks >> w & 1 == 1) {
            return NOT_HELD;
        }
        let mut until = h.power.until;
        if let Some(boss) = &r.lent {
            if w < 32 && OWN >> w & 1 == 1 {
                return NOT_HELD;
            }
            until = until.min(self.under(boss, w, at, asked, counting))
        }
        for (place, rule) in asked {
            let meets = |way: &Way| match way {
                Way::Here if depth(&h.power.place) >= depth(place) => NEVER,
                Way::Page if h.power.place == ROOT => NEVER,
                Way::Beside if h.power.place == beside(place) => NEVER,
                // (also of a key that is not confirmed yet: it doesn't govern, but is on the same side of a cut as its person)
                Way::Governs => past_cuts(r, h),
                Way::Agree { .. } | Way::Holders { .. } => match counting {
                    Counting::Aside => NEVER,
                    Counting::Agreed(f) if f(place, way) => NEVER,
                    _ => NOT_HELD,
                },
                _ => NOT_HELD,
            };
            until = until.min(rule.ways.iter().map(meets).max().unwrap_or(NOT_HELD))
        }
        until
    }
}
/// Until when a row reaches below the cuts of topics: it gives `govern` on the page too, or the set that it is of does.
pub fn past_cuts(r: &Reach, h: &Has) -> i64 {
    if h.power.place == ROOT && h.power.gives(GOVERN) {
        NEVER
    } else if h.via != 0 {
        r.has.iter().filter(|o| o.via == h.via && governs_page(&o.power)).map(|o| o.power.until).max().unwrap_or(NOT_HELD)
    } else {
        NOT_HELD
    }
}
/// Whether the log names somebody with this row: they were given `read` somewhere, themselves or in a set that doesn't take in everybody.
pub fn named(side: &Side, row: &Row, at: i64) -> bool {
    row.may.iter().any(|p| p.gives(READ) && p.until >= at) || row.sets.iter().any(|(s, u)| *u >= at && *s > INVITED && reads(side, *s, at))
}
/// Whether a set was given `read` somewhere, and not by a set that takes in everybody.
pub fn reads(side: &Side, set: u32, at: i64) -> bool {
    side.reach(&Who::Set(set)).has.iter().any(|h| h.power.gives(READ) && h.power.until >= at && !matches!(h.via, ANYONE | SIGNED_IN | VISITORS))
}
/// Every place where somebody was given a word, by which set (0: themselves), and until when they have it there.
pub fn given<'a>(side: &Side, r: &'a Reach, w: Word) -> Vec<(u32, &'a [u8], i64)> {
    let mut all: Vec<(u32, &[u8], i64)> = Vec::new();
    for h in r.has.iter().filter(|h| h.power.limit == Limit::None && h.power.gives(w)) {
        let until = side.by(r, h, w, &h.power.place, &side.asked(w, &h.power.place), &Counting::Aside);
        if until != NOT_HELD {
            all.push((h.via, &h.power.place, until))
        }
    }
    all
}
/// Each word that somebody has at a place without a limit, and until when.
pub fn words(side: &Side, r: &Reach, at: &[u8]) -> Vec<(Word, i64)> {
    let mut all: BTreeMap<Word, i64> = BTreeMap::new();
    for h in r.has.iter().filter(|h| h.power.limit == Limit::None && above(&h.power.place, at)) {
        for w in h.power.each() {
            all.entry(w).or_insert(NOT_HELD);
        }
    }
    all.keys().map(|w| (*w, side.until(r, *w, at, &Counting::Aside))).filter(|(_, until)| *until != NOT_HELD).collect()
}
/// By which rows somebody has a word at a place: the set that has it (0: they themselves), where it was given, and until when it holds.
pub fn by_what<'a>(side: &Side, r: &'a Reach, w: Word, at: &[u8]) -> Vec<(u32, &'a [u8], i64)> {
    let asked = side.asked(w, at);
    let found = r.has.iter().filter(|h| h.power.limit == Limit::None).map(|h| (h.via, &h.power.place[..], side.by(r, h, w, at, &asked, &Counting::Aside)));
    found.filter(|f| f.2 != NOT_HELD).collect()
}
pub fn governs_page(p: &Power) -> bool {
    p.place == ROOT && p.gives(GOVERN) && p.limit == Limit::None
}
/// Until when somebody governs the page.
pub fn governs(r: &Reach) -> i64 {
    if r.gone || r.lent.is_some() || r.lacks >> GOVERN & 1 == 1 {
        return NOT_HELD;
    }
    r.has.iter().filter(|h| governs_page(&h.power)).map(|h| h.power.until).max().unwrap_or(NOT_HELD)
}
/// Until when somebody is in a set.
pub fn within(r: &Reach, set: u32) -> i64 {
    if r.gone { NOT_HELD } else { r.sets.iter().find(|s| s.0 == set).map_or(NOT_HELD, |s| s.1) }
}
fn put_in(sets: &mut Vec<(u32, i64)>, i: &mut usize, set: u32, until: i64) {
    match sets.iter().position(|s| s.0 == set) {
        Some(j) if sets[j].1 >= until => {}
        Some(j) => {
            sets[j].1 = until;
            // Go through it again, and all that came after it
            *i = (*i).min(j)
        }
        None => sets.push((set, until)),
    }
}

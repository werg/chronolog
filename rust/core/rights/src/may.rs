//! What somebody may do: their rows and those of all sets they are in, however deep, under the rules on the way to a place.
use crate::rows::*;
use crate::state::Side;
use alloc::{boxed::Box, vec::Vec};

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

impl Side<'_> {
    pub fn reach(&self, who: &Who) -> Reach {
        let mut r = Reach::default();
        match who {
            Who::Set(n) => {
                r.person = None;
                r.sets.push((*n, NEVER));
            }
            Who::Key(_) => {
                let row = self.row(who);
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
                let row = self.row(who);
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
                Way::Governs if h.power.place == ROOT && h.power.gives(GOVERN) => NEVER,
                Way::Governs if h.via != 0 => r.has.iter().filter(|o| o.via == h.via && governs_page(&o.power)).map(|o| o.power.until).max().unwrap_or(NOT_HELD),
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

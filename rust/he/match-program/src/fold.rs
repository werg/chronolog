//! What one entry does, in the order in which the log has them. It changes the state wholly or not at all.
use crate::cbor::{decode, Val};
use crate::entry::Entry;
use crate::state::{at, within, Draft, State, Writes};
use crate::{Id, No, AGAIN, AUTHOR, CONTENT, COUNT, FULL, MALFORMED, OFFER, OPEN, SHAPE, UNKNOWN};
use chronolog_he::codec::Record;
use chronolog_he::matching::{take, MatchShape, MatchTally};

pub const DAY_MS: u64 = 86_400_000;
/// Open asks of one answerer, and of one asker among them.
pub const MOST_OPEN: u64 = 1_024;
pub const MOST_OPEN_OF_ONE: u64 = 16;
/// Answers in one count: as many as a shape can have items.
pub const MOST_COUNT: u64 = 4_096;
/// An ML-KEM-768 encapsulation key.
pub const KEM_BYTES: usize = 1_184;
/// More than any shape's bytes.
pub const MOST_SHAPE: usize = 96;

/// What is the same for every entry.
pub struct Ctx {
    pub period: u64,
    pub life: u64,
}
impl Ctx {
    /// None: that is no config.
    pub fn new(config: &[u8]) -> Option<Self> {
        let [period, life] = decode(config)?.of()?;
        let (period, life) = (period.uint()?, life.uint()?);
        let fits = (60_000..=366 * DAY_MS).contains(&period) && (60_000..=30 * DAY_MS).contains(&life);
        fits.then_some(Ctx { period, life })
    }
}
pub struct Fact<'a> {
    pub author: Option<Id>,
    pub at_ms: u64,
    pub payload: &'a [u8],
}

pub fn run(ctx: &Ctx, state: &dyn State, fact: &Fact) -> Result<Writes, No> {
    let entry = Entry::decode(fact.payload).ok_or(MALFORMED)?;
    let mut fold = Fold { ctx, now: fact.at_ms, who: fact.author.ok_or(AUTHOR)?, rows: Draft::new(state) };
    match entry {
        Entry::Offer { nonce, shape, cap, all, ek, by } => fold.offer(&nonce, &shape, cap, all, &ek, &by)?,
        Entry::Withdraw => fold.withdraw()?,
        Entry::Ask { answerer, nonce, file } => fold.ask(&answerer, &nonce, &file)?,
        Entry::Count { ask, n } => fold.count(&ask, n)?,
        Entry::Answer { ask, file } => fold.answer(&ask, &file)?,
        Entry::Refuse { ask, reason } => fold.refuse(&ask, reason)?,
        Entry::Clear { ask } => fold.clear(&ask)?,
    }
    Ok(fold.rows.writes)
}

/// An ask as its row keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    pub asker: Id,
    pub answerer: Id,
    pub nonce: Id,
    pub at: u64,
}
impl Asked {
    pub fn to_val(&self) -> Val {
        Val::Array(vec![(&self.asker).into(), (&self.answerer).into(), (&self.nonce).into(), self.at.into()])
    }
    pub fn from_val(value: Val) -> Option<Self> {
        let [asker, answerer, nonce, at] = value.of()?;
        Some(Asked { asker: asker.id()?, answerer: answerer.id()?, nonce: nonce.id()?, at: at.uint()? })
    }
}

/// What the program keeps of an offer to judge by.
struct Offered {
    nonce: Id,
    cap: u32,
    all: u32,
    by: Vec<Id>,
}
impl Offered {
    fn from_val(value: Val) -> Option<Self> {
        let [nonce, _, cap, all, _, by] = value.of()?;
        let by = by.array()?.into_iter().map(Val::id).collect::<Option<_>>()?;
        Some(Offered { nonce: nonce.id()?, cap: u32::try_from(cap.uint()?).ok()?, all: u32::try_from(all.uint()?).ok()?, by })
    }
}

fn tally(row: Option<Val>) -> Option<MatchTally> {
    let [period, used] = row?.of()?;
    Some(MatchTally { period: period.uint()?, used: u32::try_from(used.uint()?).ok()? })
}
fn tally_val(tally: MatchTally) -> Val {
    Val::Array(vec![tally.period.into(), u64::from(tally.used).into()])
}

struct Fold<'a> {
    ctx: &'a Ctx,
    now: u64,
    who: Id,
    rows: Draft<'a>,
}
impl Fold<'_> {
    fn asked(&self, id: &Id) -> Result<Asked, No> {
        let row = self.rows.get(&at("ask", id)).ok_or(UNKNOWN)?;
        Ok(Asked::from_val(row).expect("an ask as it was written"))
    }
    fn offered(&self, answerer: &Id) -> Option<Offered> {
        Some(Offered::from_val(self.rows.get(&at("offer", answerer))?).expect("an offer as it was written"))
    }
    fn closed(&self, id: &Id) -> bool {
        self.rows.has(&at("answer", id)) || self.rows.has(&at("refused", id))
    }
    /// Its life is over.
    fn lapsed(&self, asked: &Asked) -> bool {
        asked.at.checked_add(self.ctx.life).is_none_or(|end| self.now > end)
    }

    fn offer(&mut self, nonce: &Id, shape: &[u8], cap: u64, all: u64, ek: &[u8], by: &[Id]) -> Result<(), No> {
        if shape.len() > MOST_SHAPE || MatchShape::decode(shape).is_err() {
            return Err(SHAPE);
        }
        let others = by.iter().enumerate().all(|(i, one)| *one != self.who && !by[..i].contains(one));
        if ek.len() != KEM_BYTES || cap == 0 || cap > all || all > u64::from(u32::MAX) || !others {
            return Err(MALFORMED);
        }
        let row = Val::Array(vec![nonce.into(), shape.into(), cap.into(), all.into(), ek.into(), Val::Array(by.iter().map(Val::from).collect())]);
        self.rows.set(at("offer", &self.who), row);
        Ok(())
    }

    fn withdraw(&mut self) -> Result<(), No> {
        if !self.rows.has(&at("offer", &self.who)) {
            return Err(UNKNOWN);
        }
        self.rows.drop_row(at("offer", &self.who));
        Ok(())
    }

    fn ask(&mut self, answerer: &Id, nonce: &Id, file: &Id) -> Result<(), No> {
        if *answerer == self.who {
            return Err(AUTHOR);
        }
        if self.offered(answerer).map(|o| o.nonce) != Some(*nonce) {
            return Err(OFFER);
        }
        if !self.rows.declared(file) {
            return Err(CONTENT);
        }
        if self.rows.has(&at("ask", file)) {
            return Err(AGAIN);
        }
        let (many, mine) = (self.rows.count(&at("many", answerer)), self.rows.count(&within("mine", answerer, &self.who)));
        if many >= MOST_OPEN || mine >= MOST_OPEN_OF_ONE {
            return Err(FULL);
        }
        self.rows.set(at("ask", file), Asked { asker: self.who, answerer: *answerer, nonce: *nonce, at: self.now }.to_val());
        self.rows.set(within("open", answerer, file), self.now);
        self.rows.set_count(at("many", answerer), many + 1);
        self.rows.set_count(within("mine", answerer, &self.who), mine + 1);
        Ok(())
    }

    /// The ask is no longer open.
    fn shut(&mut self, id: &Id, asked: &Asked) {
        if !self.rows.has(&within("open", &asked.answerer, id)) {
            return;
        }
        self.rows.drop_row(within("open", &asked.answerer, id));
        let many = self.rows.count(&at("many", &asked.answerer));
        self.rows.set_count(at("many", &asked.answerer), many - 1);
        let mine = self.rows.count(&within("mine", &asked.answerer, &asked.asker));
        self.rows.set_count(within("mine", &asked.answerer, &asked.asker), mine - 1);
    }
    fn close(&mut self, id: &Id, asked: &Asked, reason: &'static str) {
        self.rows.set(at("refused", id), reason);
        self.shut(id, asked);
    }
    /// An open ask that whoever signed may count, answer or refuse.
    fn answering(&self, id: &Id) -> Result<Asked, No> {
        let asked = self.asked(id)?;
        let by = self.offered(&asked.answerer).map(|o| o.by).unwrap_or_default();
        if asked.answerer != self.who && !by.contains(&self.who) {
            return Err(AUTHOR);
        }
        if self.closed(id) {
            return Err(AGAIN);
        }
        Ok(asked)
    }

    fn count(&mut self, id: &Id, n: u64) -> Result<(), No> {
        let asked = self.answering(id)?;
        if self.rows.has(&at("count", id)) {
            return Err(AGAIN);
        }
        let n = match u32::try_from(n) {
            Ok(n) if n >= 1 && u64::from(n) <= MOST_COUNT => n,
            _ => return Err(MALFORMED),
        };
        if self.lapsed(&asked) {
            self.close(id, &asked, "late");
            return Ok(());
        }
        let offer = match self.offered(&asked.answerer) {
            Some(offer) if offer.nonce == asked.nonce => offer,
            _ => {
                self.close(id, &asked, "offer");
                return Ok(());
            }
        };
        let period = self.now / self.ctx.period;
        let (one, every) = (within("used", &asked.answerer, &asked.asker), at("all", &asked.answerer));
        match (take(tally(self.rows.get(&one)), period, offer.cap, n), take(tally(self.rows.get(&every)), period, offer.all, n)) {
            (Ok(mine), Ok(all)) => {
                self.rows.set(one, tally_val(mine));
                self.rows.set(every, tally_val(all));
                self.rows.set(at("count", id), u64::from(n));
            }
            _ => self.close(id, &asked, "budget"),
        }
        Ok(())
    }

    fn answer(&mut self, id: &Id, file: &Id) -> Result<(), No> {
        let asked = self.answering(id)?;
        if !self.rows.has(&at("count", id)) {
            return Err(COUNT);
        }
        if !self.rows.declared(file) {
            return Err(CONTENT);
        }
        self.rows.set(at("answer", id), file);
        self.shut(id, &asked);
        Ok(())
    }

    fn refuse(&mut self, id: &Id, reason: &'static str) -> Result<(), No> {
        let asked = self.answering(id)?;
        self.close(id, &asked, reason);
        Ok(())
    }

    fn clear(&mut self, id: &Id) -> Result<(), No> {
        let asked = self.asked(id)?;
        if !(self.lapsed(&asked) || self.who == asked.asker && self.closed(id)) {
            return Err(OPEN);
        }
        self.shut(id, &asked);
        for table in ["ask", "count", "answer", "refused"] {
            self.rows.drop_row(at(table, id));
        }
        Ok(())
    }
}

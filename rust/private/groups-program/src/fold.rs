//! What one entry does, in the order in which the log has them. It changes the state wholly or not at all.
use crate::cbor::{decode, Val};
use crate::entry::Entry;
use crate::shown::{authority, Shown};
use crate::state::{at, sayings_from_val, within, Draft, Run, Sayings, State, Writes};
pub use crate::rules::DAY;
use crate::{Id, No, AUTHOR, MALFORMED, UNKNOWN};
use runs::readers::{meets, Minimum, Seen};
use runs::shape::{self, Offer, Withstand, MOST_OFFERS};
use runs::{Class, Runs, When};
use sha2::{Digest, Sha256};

/// Requests of one asker, and of all.
pub const MOST_OF_ONE: u64 = 64;
pub const MOST_OF_ALL: u64 = 1_024;
/// Those who offer to be seats.
pub const MOST_SEATS: u64 = 1_024;
/// After so long anybody may clear a request whose last try ran out of time. And so long somebody who cheated in a drawn group stands for none.
pub const KEPT_MS: u64 = 30 * DAY;
/// Bytes of a request's JSON in one row.
pub const PIECE: usize = 4_096;
/// Rows of `count`: of all askers together, and of the seats.
pub(crate) const ALL: [u8; 0] = [];
pub(crate) const SEATS: &[u8] = b"seats";

/// What is the same for every entry.
pub struct Ctx {
    pub(crate) deal: u64,
    pub(crate) run: u64,
    pub(crate) askers: Vec<Id>,
    pub(crate) minimum: Minimum,
    /// So long after an entry's date it is taken to be final.
    pub(crate) margin: u64,
    /// People stand and ask without saying who they are (names.rs).
    pub(crate) hidden: bool,
    /// The tolerances that may be asked for, the first that is enough for somebody being theirs. None: whatever isn't below the minimum, and then each request shows what its asker wanted.
    pub(crate) offers: Vec<Offer>,
    pub(crate) log: Id,
    pub(crate) domain: String,
}
impl Ctx {
    /// None: that is no config. `log` and `domain`: where the program runs.
    pub fn new(config: &[u8], log: Id, domain: String) -> Option<Self> {
        let [deal, run, askers, minimum, margin, hidden, offers] = decode(config)?.of()?;
        let Val::Bool(hidden) = hidden else { return None };
        let (deal, run, margin) = (deal.uint()?, run.uint()?, margin.uint()?);
        let fits = |ms: &u64| (60_000..=30 * 86_400_000).contains(ms);
        let [c, named, providers, risk5] = minimum.of()?;
        let Val::Bool(named) = named else { return None };
        // Only split requests come here
        let minimum = Minimum { trusted: false, split: true, keyed: false, strict: false, c: c.uint()?.try_into().ok()?, risk5: u128::from_be_bytes(risk5.bytes()?.try_into().ok()?), named, providers: providers.uint()?.try_into().ok()? };
        let small = |n: Val| u32::try_from(n.uint()?).ok();
        let offer = |one: Val| {
            let [colluders, dropouts, redos] = one.of()?;
            Some(Offer { colluders: small(colluders)?, dropouts: small(dropouts)?, redos: small(redos)? })
        };
        let offers = offers.array()?.into_iter().map(offer).collect::<Option<Vec<_>>>()?;
        // Each has to be one that can be asked for. And whoever names three seats shows that one liar is enough for them, so no offer stands beside that
        let can_be = |o: &Offer| {
            let s = shape::shape(Withstand { colluders: o.colluders, dropouts: o.dropouts })?;
            Some(meets(&minimum, &Runs::Drawn { shape: s, class: Class::Short, when: When::Now, redos: o.redos }, &Seen { risk5: 0, providers: shape::providers(s)? }))
        };
        if offers.len() > MOST_OFFERS || named && !offers.is_empty() || !offers.iter().all(|o| can_be(o) == Some(true)) {
            return None;
        }
        (fits(&deal) && fits(&run) && margin <= DAY).then_some(Ctx { deal, run, askers: askers.array()?.into_iter().map(Val::id).collect::<Option<_>>()?, minimum, margin, hidden, offers, log, domain })
    }
}
pub struct Fact<'a> {
    pub author: Option<Id>,
    pub at_ms: u64,
    pub payload: &'a [u8],
    /// Rows of other domains that the entry shows, as the runner tells them. Empty: none.
    pub shown: &'a [u8],
}

pub fn run(ctx: &Ctx, state: &dyn State, fact: &Fact) -> Result<Writes, No> {
    let entry = Entry::decode(fact.payload).ok_or(MALFORMED)?;
    let mut fold = Fold { ctx, now: fact.at_ms, who: fact.author.ok_or(AUTHOR)?, state, rows: Draft::new(state), shown: authority(fact.shown), payload: fact.payload };
    match entry {
        Entry::Serve { key, provider } => fold.serve(&key, provider.as_ref())?,
        Entry::Leave => fold.leave()?,
        Entry::Ask { json } => fold.ask(&json)?,
        Entry::Deal { request, attempt, names, file } => fold.deal(&request, attempt, &names, &file)?,
        Entry::Say { request, attempt, said } => fold.say(&request, attempt, said)?,
        Entry::Again { request, attempt } => fold.again(&request, attempt)?,
        Entry::Give { request } if fold.is_drawn(&request) => fold.give_drawn(&request)?,
        Entry::Give { request } => fold.give(&request)?,
        Entry::Clear { request } if fold.is_drawn(&request) => fold.clear_drawn(&request)?,
        Entry::Clear { request } => fold.clear(&request)?,
        Entry::Stand { steady, key, provider, number } => fold.stand(steady, &key, provider.as_ref(), &number)?,
        Entry::Prove => fold.prove()?,
        Entry::Lapsed { name } => fold.lapsed(&name)?,
        Entry::There { hour, numbers } => fold.there(hour, &numbers)?,
        Entry::Seed => fold.seed()?,
        Entry::Draw { request } => fold.draw(&request)?,
        Entry::Share { request, file } => fold.share(&request, &file)?,
        Entry::Halt { request, attempt, rounds } => fold.halt(&request, attempt, rounds)?,
        Entry::Tell { request, attempt, file } => fold.tell(&request, attempt, &file)?,
        Entry::Word { request, epoch, attempt, heard, what } => fold.word(&request, (epoch, attempt), &heard, &what)?,
        Entry::Renew { request, epoch, file } => fold.renew(&request, epoch, &file)?,
        Entry::Keep { request, until } => fold.keep_until(&request, until)?,
    }
    Ok(fold.rows.writes)
}

pub(crate) struct Fold<'a> {
    pub(crate) ctx: &'a Ctx,
    pub(crate) now: u64,
    pub(crate) who: Id,
    /// As it was before this entry. Only for the names of a table.
    pub(crate) state: &'a dyn State,
    pub(crate) rows: Draft<'a>,
    /// What the entry shows of the log's authority.
    pub(crate) shown: Vec<Shown<'a>>,
    pub(crate) payload: &'a [u8],
}
impl Fold<'_> {
    fn is_drawn(&self, id: &Id) -> bool {
        self.rows.has(&at("group", id))
    }
    pub(crate) fn run(&self, id: &Id) -> Result<Run, No> {
        let row = self.rows.get(&at("run", id)).ok_or(UNKNOWN)?;
        Ok(Run::from_val(row).expect("a request as it was written"))
    }
    pub(crate) fn keep(&mut self, id: &Id, run: &Run) {
        self.rows.set(at("run", id), run.to_val());
    }
    pub(crate) fn sayings(&self, id: &Id, attempt: u32) -> Sayings {
        self.rows.get(&within("words", id, &[attempt as u8])).map_or([None, None, None], |row| sayings_from_val(row).expect("words as they were written"))
    }
    /// Until when the try may go on as it stands: with the dealings that are missing, or with the run.
    pub(crate) fn last(&self, run: &Run) -> u64 {
        match run.dealt {
            None => run.began + self.ctx.deal,
            Some(dealt) => dealt + self.ctx.run,
        }
    }
    pub(crate) fn add(&mut self, table: &'static str, key: &[u8], up: bool) -> u64 {
        let n = self.rows.count(&at(table, key));
        let n = if up { n + 1 } else { n - 1 };
        self.rows.set_count(at(table, key), n);
        n
    }
}
pub(crate) fn content_hash(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}
/// As a name of the content, so that the runner keeps the file as long as the row stands.
pub(crate) fn content(file: &Id) -> Val {
    let name: String = file.iter().map(|b| format!("{b:02x}")).collect();
    format!("cas:sha256-{name}")[..].into()
}

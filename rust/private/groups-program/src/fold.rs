//! What one entry does, in the order in which the log has them. It changes the state wholly or not at all.
use crate::cbor::{decode, Val};
use crate::entry::Entry;
use crate::state::{at, sayings_from_val, within, Draft, Run, Sayings, State, Writes};
use crate::{Id, No, AUTHOR, MALFORMED, UNKNOWN};
use runs::readers::Minimum;

/// Requests of one asker, and of all.
pub const MOST_OF_ONE: u64 = 64;
pub const MOST_OF_ALL: u64 = 1_024;
/// Those who offer to be seats.
pub const MOST_SEATS: u64 = 1_024;
/// After so long anybody may clear a request whose last try ran out of time.
pub const KEPT_MS: u64 = 30 * 24 * 3_600_000;
/// Bytes of a request's JSON in one row.
pub const PIECE: usize = 4_096;
/// Rows of `count`: of all askers together, and of the seats.
pub(crate) const ALL: [u8; 0] = [];
pub(crate) const SEATS: &[u8] = b"seats";

/// What is the same for every entry.
pub struct Ctx { pub(crate) deal: u64, pub(crate) run: u64, pub(crate) askers: Vec<Id>, pub(crate) minimum: Minimum }
impl Ctx {
    /// None: that is no config.
    pub fn new(config: &[u8]) -> Option<Self> {
        let [deal, run, askers, minimum] = decode(config)?.of()?;
        let (deal, run) = (deal.uint()?, run.uint()?);
        let fits = |ms: &u64| (60_000..=30 * 86_400_000).contains(ms);
        let [c, named, providers] = minimum.of()?;
        let Val::Bool(named) = named else { return None };
        // Only split requests come here, and no drawn ones yet. So no risk of a draw is allowed
        let minimum = Minimum { trusted: false, split: true, keyed: false, strict: false, c: c.uint()?.try_into().ok()?, risk5: 0, named, providers: providers.uint()?.try_into().ok()? };
        (fits(&deal) && fits(&run)).then_some(Ctx { deal, run, askers: askers.array()?.into_iter().map(Val::id).collect::<Option<_>>()?, minimum })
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
        Entry::Serve { key, provider } => fold.serve(&key, provider.as_ref())?,
        Entry::Leave => fold.leave()?,
        Entry::Ask { json } => fold.ask(&json)?,
        Entry::Deal { request, attempt, names, file } => fold.deal(&request, attempt, &names, &file)?,
        Entry::Say { request, attempt, said } => fold.say(&request, attempt, said)?,
        Entry::Again { request, attempt } => fold.again(&request, attempt)?,
        Entry::Give { request } => fold.give(&request)?,
        Entry::Clear { request } => fold.clear(&request)?,
    }
    Ok(fold.rows.writes)
}

pub(crate) struct Fold<'a> { pub(crate) ctx: &'a Ctx, pub(crate) now: u64, pub(crate) who: Id, pub(crate) rows: Draft<'a> }
impl Fold<'_> {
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
/// As a name of the content, so that the runner keeps the file as long as the row stands.
pub(crate) fn content(file: &Id) -> Val {
    let name: String = file.iter().map(|b| format!("{b:02x}")).collect();
    format!("cas:sha256-{name}")[..].into()
}

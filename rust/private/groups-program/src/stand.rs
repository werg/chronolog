//! Who may be drawn (§6.3): who stands, who is there for a period, and the seeds of the log's members.
//!
//! **Who is there is settled before the seed that puts them in order is opened,** so nobody gets nearer to a seat by coming or staying away. Everybody has a chain of numbers, each the hash of the next, and whoever shows the next one is there,
//! without a signature. One entry brings the numbers of many, and anybody may bring what others left out.
use crate::cbor::Val;
use crate::fold::{content_hash, Fold, DAY, KEPT_MS};
use crate::names::person_scope;
use crate::rules::{news, season_end, seed_after, Draw, News, HOUR, WEEK};
use crate::shown::Shown;
use crate::state::{at, Path, Step};
use crate::{Id, No, AGAIN, BARRED, FULL, NO_SEED, NUMBER, PERSON, TIME, UNKNOWN};
use sha2::{Digest, Sha256};

/// Of each class.
pub const MOST_STANDS: u64 = 1_024;
/// So many periods after a name stood it can be there for the first time. Nobody knew the seed of any of them when it was chosen.
pub const AGED: u64 = 3;
/// After so many periods away a chain doesn't go on, and its place goes to others.
pub const AWAY: u64 = 168;
/// Seeds and calls are kept so long.
pub const SEEDS_MS: u64 = 2 * DAY;
/// More than are ever kept: each hour brings one of each at most, and takes away the old ones.
pub const MOST_HOURS: u32 = 64;
/// People in one row of a call, each with their name and provider.
pub const IN_ROW: u64 = 64;
/// Who declared no provider has this one, all the same.
const NOBODYS: Id = [0; 32];

/// The number before this one.
pub fn before(number: &Id) -> Id {
    Sha256::new().chain_update(b"chronolog/groups/chain\0").chain_update(number).finalize().into()
}
pub(crate) fn class_of(steady: bool) -> &'static str {
    if steady { "steady" } else { "short" }
}
fn call(hour: u64, key: &[u8]) -> Path {
    vec![Step::Text("call"), Step::Bytes(hour.to_be_bytes().into()), Step::Bytes(key.into())]
}
fn hex(id: &Id) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// `[steady, provider, number, hour, calls, since, until]`: `number` is that for `hour`, the latest that was shown. `calls` has a bit for each of the last ten, the lowest for `hour`. `until`: when the proof that they are in the log
/// ends, and null for whoever showed their account.
struct Chain { steady: bool, provider: Id, number: Id, hour: u64, calls: u64, since: u64, until: Option<u64> }
impl Chain {
    fn to_val(&self) -> Val {
        Val::Array(vec![Val::Bool(self.steady), (&self.provider).into(), (&self.number).into(), self.hour.into(), self.calls.into(), self.since.into(), self.until.into()])
    }
    fn from_val(value: Val) -> Option<Self> {
        let [steady, provider, number, hour, calls, since, until] = value.of()?;
        Some(Chain { steady: steady == Val::Bool(true), provider: provider.id()?, number: number.id()?, hour: hour.uint()?, calls: calls.uint()?, since: since.uint()?, until: until.maybe().and_then(Val::uint) })
    }
}

impl Fold<'_> {
    fn chain(&self, name: &Id) -> Option<Chain> {
        self.rows.get(&at("chain", name)).map(|row| Chain::from_val(row).expect("a chain"))
    }
    /// Whose device this name is, by the newest state that says it.
    fn account(&self, name: &Id) -> Option<(&Shown<'_>, Val)> {
        let row = format!("m/accounts/{}", hex(name));
        self.shown.iter().filter_map(|shown| Some((shown, shown.value(&["registers", row.as_str()])?))).max_by_key(|(shown, _)| shown.at)
    }

    /// Whose name that of the author is, and until when that is known. Either it is a device of the log and the entry shows its account, or the entry has a proof of somebody who doesn't say who. A domain takes one of the two: with
    /// both each person could stand twice.
    fn person(&self) -> Result<(Id, Option<u64>), No> {
        if self.ctx.hidden {
            let until = season_end(self.now);
            return Ok((self.mark(person_scope(self.ctx), until).ok_or(PERSON)?, Some(until)));
        }
        let (shown, account) = self.account(&self.who).ok_or(PERSON)?;
        if shown.at + DAY < self.now {
            return Err(PERSON);
        }
        let account = account.text().ok_or(PERSON)?;
        // An agent has an account of its own, and one person may have many of them
        if account.starts_with("agent:") || account.starts_with("mcp:") {
            return Err(PERSON);
        }
        Ok((content_hash(account.as_bytes()), None))
    }
    /// Whether whoever stands so may be drawn: as this domain has it now, and as long as the proof holds.
    fn holds(&self, chain: &Chain) -> bool {
        match chain.until {
            None => !self.ctx.hidden,
            Some(until) => self.ctx.hidden && self.now < until,
        }
    }

    /// Each person stands once, with the last name.
    pub(crate) fn stand(&mut self, steady: bool, key: &[u8], provider: Option<&Id>, number: &Id) -> Result<(), No> {
        let (person, until) = self.person()?;
        if self.rows.count(&at("barred", &person)) > self.now {
            return Err(BARRED);
        }
        if let Some(other) = self.rows.get(&at("person", &person)) {
            self.lay_down(&other.id().expect("a name"));
        }
        // It may have been somebody else's device
        let who = self.who;
        self.lay_down(&who);
        if self.add("count", class_of(steady).as_bytes(), true) > MOST_STANDS {
            return Err(FULL);
        }
        let hour = seed_after(self.now, self.ctx.margin) + (AGED - 1) * HOUR;
        self.rows.set(at("stand", &who), Val::Array(vec![key.into(), (&person).into()]));
        self.rows.set(at("person", &person), Val::from(&who));
        self.rows.set(at("chain", &who), Chain { steady, provider: *provider.unwrap_or(&NOBODYS), number: *number, hour, calls: 0, since: self.now, until }.to_val());
        Ok(())
    }
    /// The same person is still in the log. So a name goes on over the end of its season, with its hours and its chain.
    pub(crate) fn prove(&mut self) -> Result<(), No> {
        let who = self.who;
        let mut chain = self.chain(&who).ok_or(UNKNOWN)?;
        let (person, until) = self.person()?;
        // Of somebody else, or from before the domain had names without a person, or since it has none any more
        if until.is_none() || self.person_of(&who) != Some(person) {
            return Err(PERSON);
        }
        if chain.until >= until {
            return Err(AGAIN);
        }
        chain.until = until;
        self.rows.set(at("chain", &who), chain.to_val());
        Ok(())
    }
    /// It stands no more. Nothing if it didn't.
    pub(crate) fn lay_down(&mut self, name: &Id) {
        let Some(chain) = self.chain(name) else { return };
        let person = self.person_of(name).expect("who stands is somebody");
        self.rows.drop_row(at("stand", name));
        self.rows.drop_row(at("person", &person));
        self.rows.drop_row(at("chain", name));
        self.add("count", class_of(chain.steady).as_bytes(), false);
    }
    pub(crate) fn person_of(&self, name: &Id) -> Option<Id> {
        let [_, person] = self.rows.get(&at("stand", name))?.of().expect("who stands");
        person.id()
    }
    /// Makes room: of somebody who was away for a week, whose device is none of the log's any more, or whose proof ran out.
    pub(crate) fn lapsed(&mut self, name: &Id) -> Result<(), No> {
        let chain = self.chain(name).ok_or(UNKNOWN)?;
        let away = self.now > chain.hour + AWAY * HOUR;
        // An older state can be from before they came. Of a name without a person the log has no device, and that says nothing
        let removed = chain.until.is_none() && self.account(name).is_some_and(|(shown, account)| shown.at > chain.since && account == Val::Null);
        if !away && !removed && self.holds(&chain) {
            return Err(TIME);
        }
        self.lay_down(name);
        Ok(())
    }

    /// Those who show their numbers for this hour. Whoever was counted already is passed over, so two who bring some of the same don't stand in each other's way. One number that isn't right spoils the entry.
    pub(crate) fn there(&mut self, hour: u64, all: &[(Id, Id)]) -> Result<(), No> {
        if hour != seed_after(self.now, self.ctx.margin) {
            return Err(TIME);
        }
        let mut new = [Vec::new(), Vec::new()];
        let mut counted = false;
        for (name, number) in all {
            let mut chain = self.chain(name).filter(|chain| self.holds(chain)).ok_or(UNKNOWN)?;
            if chain.hour == hour {
                continue;
            }
            if chain.hour > hour {
                return Err(TIME);
            }
            let steps = (hour - chain.hour) / HOUR;
            if steps > AWAY {
                return Err(UNKNOWN);
            }
            if (0..steps).fold(*number, |number, _| before(&number)) != chain.number {
                return Err(NUMBER);
            }
            chain.calls = (chain.calls << steps.min(10) | 1) & 0x3ff;
            (chain.number, chain.hour) = (*number, hour);
            self.rows.set(at("chain", name), chain.to_val());
            counted = true;
            // `steady` is whoever was there in 9 of the last 10 calls, and stands for a week
            if !chain.steady || chain.calls.count_ones() >= 9 && self.now - chain.since >= WEEK {
                new[usize::from(chain.steady)].extend([*name, chain.provider].concat());
            }
        }
        if !counted {
            return Err(AGAIN);
        }
        for (class, new) in new.iter().enumerate() {
            self.call(hour, class as u8, new);
        }
        self.tidy(hour);
        Ok(())
    }
    fn call(&mut self, hour: u64, class: u8, new: &[u8]) {
        if new.is_empty() {
            return;
        }
        let mut n = self.rows.count(&call(hour, &[class]));
        for one in new.chunks(64) {
            let row = call(hour, &[class, (n / IN_ROW) as u8]);
            let mut people = self.rows.get(&row).map_or(Vec::new(), |row| row.bytes().expect("people"));
            people.extend(one);
            self.rows.set(row, &people[..]);
            n += 1;
        }
        self.rows.set_count(call(hour, &[class]), n);
    }
    /// Names and providers of who was there, in no order.
    pub(crate) fn called(&self, hour: u64, steady: bool) -> Vec<u8> {
        let class = u8::from(steady);
        let n = self.rows.count(&call(hour, &[class]));
        (0..n.div_ceil(IN_ROW)).flat_map(|piece| self.rows.get(&call(hour, &[class, piece as u8])).and_then(Val::bytes).expect("people")).collect()
    }

    /// What the log's members drew last. It counts if it is the next after the last one that was shown here, and has numbers of its own hour. So somebody has to show each of them.
    pub(crate) fn seed(&mut self) -> Result<(), No> {
        let (now, seed) = self.shown.iter().filter_map(drawn_in).max_by_key(|(draw, _)| draw.from).ok_or(NO_SEED)?;
        let last = self.rows.get(&at("last", &[])).map(|row| {
            let [from, made] = row.of().expect("a draw");
            Draw { from: from.uint().expect("a time"), made: made.uint().expect("a count") }
        });
        match news(&last, &now) {
            News::Old => return Err(AGAIN),
            News::Later => {}
            News::Opened => self.rows.set(at("seed", &now.from.to_be_bytes()), &seed[..]),
        }
        self.rows.set(at("last", &[]), Val::Array(vec![now.from.into(), now.made.into()]));
        self.tidy(now.from);
        Ok(())
    }
    /// The hours for which a table has something, or the days.
    pub(crate) fn hours(&self, table: &'static str) -> Vec<u64> {
        self.state.keys(&[Step::Text(table)], MOST_HOURS).into_iter().map(|key| u64::from_be_bytes(key.try_into().expect("an hour"))).collect()
    }
    pub(crate) fn seed_of(&self, hour: u64) -> Id {
        self.rows.get(&at("seed", &hour.to_be_bytes())).and_then(Val::id).expect("a seed")
    }
    /// Each hour brings one of each at most.
    fn tidy(&mut self, now: u64) {
        for table in ["seed", "call"] {
            for hour in self.hours(table).into_iter().filter(|hour| hour + SEEDS_MS < now) {
                self.rows.cut(at(table, &hour.to_be_bytes()));
            }
        }
    }

    /// This person stands for no group for a month, also if they lay down meanwhile or took another name.
    pub(crate) fn bar(&mut self, person: &Id) {
        self.rows.set(at("barred", person), self.now + KEPT_MS);
        if let Some(name) = self.rows.get(&at("person", person)) {
            self.lay_down(&name.id().expect("a name"));
        }
    }
}

/// `validators.draw` of the log's authority. Null in a log whose members don't draw, and until they did for the first time.
fn drawn_in(shown: &Shown) -> Option<(Draw, Id)> {
    let part = |name| shown.value(&["registers", "v/validators", "draw", name]);
    let seed = part("seed")?.text()?;
    let mut bytes = [0; 32];
    if seed.len() != 64 || !seed.is_ascii() {
        return None;
    }
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&seed[2 * i..2 * i + 2], 16).ok()?;
    }
    Some((Draw { from: part("from")?.uint()?, made: part("made")?.uint()? }, bytes))
}

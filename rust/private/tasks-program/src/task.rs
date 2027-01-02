//! The record `chronolog-task/v1` (§4.1), read from the canonical JSON that its id is the hash of: fields in order, no spaces, each value written the one way there is. `readTask` of packages/derivations/src/standing takes the same, but that here a
//! text has no half of a surrogate pair in it, and the domain and the path of the row that a task goes by have at most `MOST_PATH` bytes each.
use crate::cbor::{encode, Val};
use crate::Id;

pub const MOST_JSON: usize = 65_536;
pub const MOST_PATH: usize = 1_024;
const MINUTE: u64 = 60_000;
/// What JavaScript counts exactly.
const MOST: u64 = (1 << 53) - 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum When {
    Every { first: u64, every: u64 },
    /// `path` is the row's path in canonical CBOR, and `domain` goes without the `/` before it.
    Row { at_most: u64, per: u64, log: Id, domain: String, path: Vec<u8> },
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acts { pub most: u64, pub wait: u64, pub late: u64 }
/// What the program needs of the record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record { pub seats: Vec<Id>, pub when: When, pub until: u64, pub grace: u64, pub act: Option<Acts> }

/// A task as it is kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Task {
    pub owner: Id,
    pub record: Record,
    pub began: u64,
    pub ended: Option<u64>,
    /// For each seat, how often it was asked for a slot and hasn't shown it.
    pub missed: Vec<u64>,
    /// Of a task that goes by a row: `standing::Slots`, then the time of the newest state that was shown and the hash of its value.
    pub next: u64,
    pub last: u64,
    pub here: u64,
    pub seen: u64,
    pub value: Option<Id>,
}
impl Task {
    pub fn seat_of(&self, who: &Id) -> Option<usize> {
        self.record.seats.iter().position(|seat| seat == who)
    }
    /// From when on no slot of it is due.
    pub fn over_ms(&self) -> u64 {
        self.ended.unwrap_or(self.record.until).min(self.record.until)
    }
    /// `[owner, [seat, …], when, until, grace, null or [most, wait, late], began, ended or null, [missed, …], next, last, here, seen, value or null]`, `when` being `[first, every]` or `[atMost, per, log, domain, path]`
    pub fn to_val(&self) -> Val {
        let Record { seats, when, until, grace, act } = &self.record;
        let when = match when {
            When::Every { first, every } => vec![(*first).into(), (*every).into()],
            When::Row { at_most, per, log, domain, path } => vec![(*at_most).into(), (*per).into(), log.into(), domain[..].into(), path[..].into()],
        };
        let act = act.as_ref().map(|a| Val::Array(vec![a.most.into(), a.wait.into(), a.late.into()]));
        Val::Array(vec![
            (&self.owner).into(), Val::Array(seats.iter().map(Val::from).collect()), when.into(), (*until).into(), (*grace).into(), act.into(), self.began.into(), self.ended.into(),
            Val::Array(self.missed.iter().map(|n| (*n).into()).collect()), self.next.into(), self.last.into(), self.here.into(), self.seen.into(), self.value.as_ref().into(),
        ])
    }
    pub fn from_val(value: Val) -> Option<Task> {
        let [owner, seats, when, until, grace, act, began, ended, missed, next, last, here, seen, value] = value.of()?;
        let when = match when.array()? {
            when if when.len() == 2 => {
                let [first, every] = Val::Array(when).of()?;
                When::Every { first: first.uint()?, every: every.uint()? }
            }
            when => {
                let [at_most, per, log, domain, path] = Val::Array(when).of()?;
                When::Row { at_most: at_most.uint()?, per: per.uint()?, log: log.id()?, domain: domain.text()?, path: path.bytes()? }
            }
        };
        let act = match act.maybe() {
            None => None,
            Some(act) => {
                let [most, wait, late] = act.of()?;
                Some(Acts { most: most.uint()?, wait: wait.uint()?, late: late.uint()? })
            }
        };
        let seats = seats.array()?.into_iter().map(Val::id).collect::<Option<_>>()?;
        Some(Task {
            owner: owner.id()?,
            record: Record { seats, when, until: until.uint()?, grace: grace.uint()?, act },
            began: began.uint()?,
            ended: ended.maybe().map(|t| t.uint().expect("a time")),
            missed: missed.array()?.into_iter().map(Val::uint).collect::<Option<_>>()?,
            next: next.uint()?,
            last: last.uint()?,
            here: here.uint()?,
            seen: seen.uint()?,
            value: value.maybe().map(|v| v.id().expect("a hash")),
        })
    }
}

/// The task that `json` is, without its `format`. None: it isn't in this form.
pub fn read(json: &[u8]) -> Option<Record> {
    if json.len() > MOST_JSON {
        return None;
    }
    let mut j = Json { text: core::str::from_utf8(json).ok()?, at: 0 };
    j.word("{\"act\":")?;
    let act = if j.takes("null") { None } else {
        j.word("{\"lateMs\":")?;
        let late = j.number(1, MOST)?;
        j.word(",\"most\":")?;
        let most = j.number(0, 65_536)?;
        j.word(",\"waitMs\":")?;
        let wait = j.number(0, MOST)?;
        j.word("}")?;
        Some(Acts { most, wait, late })
    };
    j.word(",\"base\":")?;
    j.id()?;
    j.word(",\"carry\":")?;
    j.yes_or_no()?;
    j.word(",\"fetch\":")?;
    let fetch = j.list(16, Json::string)?;
    if fetch.iter().enumerate().any(|(i, name)| name.is_empty() || fetch[..i].contains(name)) {
        return None;
    }
    j.word(",\"graceMs\":")?;
    let grace = j.number(MINUTE, MOST)?;
    j.word(",\"maxFuel\":")?;
    j.number(1, MOST)?;
    j.word(",\"reads\":")?;
    j.list(16, Json::row)?;
    j.word(",\"runs\":{\"executor\":")?;
    let mut seats = vec![j.id()?];
    j.word(",\"mode\":\"trusted\",\"standby\":")?;
    seats.extend(j.list(3, Json::id)?);
    // One who stood there twice would have two turns
    if seats.iter().enumerate().any(|(i, seat)| seats[..i].contains(seat)) {
        return None;
    }
    j.word("},\"sealed\":")?;
    j.yes_or_no()?;
    j.word(",\"untilMs\":")?;
    let until = j.number(1, MOST)?;
    j.word(",\"when\":")?;
    let when = if j.takes("{\"every\":") {
        let every = j.number(MINUTE, MOST)?;
        j.word(",\"first\":")?;
        When::Every { first: j.number(0, until)?, every }
    } else {
        j.word("{\"atMost\":")?;
        let at_most = j.number(1, MOST)?;
        j.word(",\"per\":")?;
        let per = j.number(1, MOST)?;
        j.word(",\"row\":")?;
        let (log, domain, path) = j.row()?;
        if path.len().max(domain.len()) > MOST_PATH {
            return None;
        }
        When::Row { at_most, per, log, domain, path }
    };
    j.word("},\"work\":\"cas:sha256-")?;
    j.hex()?;
    j.word("\"}")?;
    (j.at == json.len()).then_some(Record { seats, when, until, grace, act })
}

/// A place in a text of which every byte is expected.
struct Json<'a> { text: &'a str, at: usize }
impl Json<'_> {
    fn rest(&self) -> &[u8] {
        &self.text.as_bytes()[self.at..]
    }
    fn takes(&mut self, word: &str) -> bool {
        let here = self.rest().starts_with(word.as_bytes());
        if here {
            self.at += word.len();
        }
        here
    }
    fn word(&mut self, word: &str) -> Option<()> {
        self.takes(word).then_some(())
    }
    fn number(&mut self, least: u64, most: u64) -> Option<u64> {
        let digits = self.rest().iter().take(17).take_while(|b| b.is_ascii_digit()).count();
        let text = &self.text[self.at..self.at + digits];
        if digits > 1 && text.starts_with('0') {
            return None;
        }
        self.at += digits;
        text.parse().ok().filter(|n| (least..=most).contains(n))
    }
    fn yes_or_no(&mut self) -> Option<()> {
        (self.takes("true") || self.takes("false")).then_some(())
    }
    fn hex(&mut self) -> Option<Id> {
        let mut id = [0; 32];
        for byte in &mut id {
            for _ in 0..2 {
                let digit = match *self.rest().first()? {
                    b @ b'0'..=b'9' => b - b'0',
                    b @ b'a'..=b'f' => b - b'a' + 10,
                    _ => return None,
                };
                *byte = *byte << 4 | digit;
                self.at += 1;
            }
        }
        Some(id)
    }
    fn id(&mut self) -> Option<Id> {
        self.word("\"")?;
        let id = self.hex()?;
        self.word("\"")?;
        Some(id)
    }
    fn list<T>(&mut self, most: usize, one: impl Fn(&mut Self) -> Option<T>) -> Option<Vec<T>> {
        self.word("[")?;
        let mut all = Vec::new();
        if self.takes("]") {
            return Some(all);
        }
        loop {
            if all.len() == most {
                return None;
            }
            all.push(one(self)?);
            if self.takes("]") {
                return Some(all);
            }
            self.word(",")?;
        }
    }
    /// As `JSON.stringify` writes it: nothing is escaped that needn't be, and each in its shortest way.
    fn string(&mut self) -> Option<String> {
        self.word("\"")?;
        let mut out = String::new();
        loop {
            let c = self.text[self.at..].chars().next()?;
            self.at += c.len_utf8();
            match c {
                '"' => return Some(out),
                '\\' => out.push(self.escaped()?),
                c if c < ' ' => return None,
                c => out.push(c),
            }
        }
    }
    fn escaped(&mut self) -> Option<char> {
        let c = *self.rest().first()?;
        self.at += 1;
        Some(match c {
            b'"' => '"',
            b'\\' => '\\',
            b'b' => '\u{8}',
            b't' => '\t',
            b'n' => '\n',
            b'f' => '\u{c}',
            b'r' => '\r',
            b'u' => {
                self.word("00")?;
                let digits = self.rest().get(..2)?;
                if !digits.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
                    return None;
                }
                let n = u8::from_str_radix(core::str::from_utf8(digits).ok()?, 16).ok()?;
                self.at += 2;
                if n >= 32 || matches!(n, 8 | 9 | 10 | 12 | 13) {
                    return None;
                }
                n.into()
            }
            _ => return None,
        })
    }
    fn plain_step(&mut self) -> Option<Val> {
        if self.rest().first() == Some(&b'"') {
            return Some(Val::Text(self.string()?));
        }
        let below = self.takes("-");
        let n = self.number(u64::from(below), MOST)? as i64;
        Some(Val::Int(if below { -n } else { n }))
    }
    /// A key, or that of an amount (4) or of a table of them (5).
    fn step(&mut self) -> Option<(u8, Val)> {
        let kind = if self.takes("[4,") { 4 } else if self.takes("[5,") { 5 } else { return Some((0, self.plain_step()?)) };
        let key = self.plain_step()?;
        self.word("]")?;
        Some((kind, Val::Array(vec![u64::from(kind).into(), key])))
    }
    /// `{"domain":…,"log":…,"path":[…]}`, the path in CBOR.
    fn row(&mut self) -> Option<(Id, String, Vec<u8>)> {
        self.word("{\"domain\":")?;
        let domain = self.string()?;
        let domain = domain.strip_prefix('/')?.into();
        self.word(",\"log\":")?;
        let log = self.id()?;
        self.word(",\"path\":")?;
        let steps = self.list(256, Self::step)?;
        // An amount is the last step, and below a table of them there is nothing else
        let fits = |(i, (kind, _)): (usize, &(u8, Val))| match if i == 0 { 0 } else { steps[i - 1].0 } {
            5 => *kind >= 4,
            4 => false,
            _ => true,
        };
        if steps.is_empty() || !steps.iter().enumerate().all(fits) {
            return None;
        }
        self.word("}")?;
        Some((log, domain, encode(&Val::Array(steps.into_iter().map(|(_, step)| step).collect()))))
    }
}

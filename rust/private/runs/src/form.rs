//! The canonical JSON of `runs`, as it stands in what people sign (docs/PRIVATE_COMPUTE_PHASE2-4.md §4.1, §5.1): keys in order, no spaces, exactly these fields. So
//! each value has one spelling, and reading is comparing.
//!
//! ```text
//! {"executor":ID,"mode":"trusted"}                                     in a request
//! {"executor":ID,"mode":"trusted","standby":[ID, …at most 3]}          in a task
//! {"group":GROUP,"mode":"split","opens":[{"name":NAME,"to":TO}, …],"owners":[ID, …],"redos":0..7,"scheme":SCHEME}
//!     GROUP   {"named":[ID,ID,ID]}, with SCHEME "rep3-v1"
//!             {"drawn":{"c":…,"class":"short" or "steady","d":…,"n":…,"when":"now" or "next"}}, with SCHEME "gr32-v1"
//!     TO      "reply", "log" or ID
//! {"key":"own","mode":"keyed","scheme":"bgv-b12"}
//! {"key":{"task":{"epoch":ID,"f":1..4}},"mode":"keyed","scheme":"bgv-b12"}
//! {"epoch":ID,"f":1..4,"mode":"strict"}
//! ```
//!
//! ID is 64 small hex digits, NAME 1 to 64 letters, digits, `.`, `_` and `-`. P1's reader (`packages/derivations/src/runs.ts`) takes just the first line.
use crate::shape::{shape, Shape, Withstand};
use crate::{same, valid, Class, Few, Id, Keepers, Runs, When, MOST_F, MOST_REDOS};
use alloc::string::String;
use alloc::vec::Vec;

/// Most owners of one run's data, and most of its outputs.
pub const MOST_LISTED: usize = 16;
pub const MOST_NAME: usize = 64;

/// Where it stands. Only a task names who stands by.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Place { Request, Task }
/// Who gets an output.
#[derive(Clone, Copy)]
pub enum To { Reply, Log, One(Id) }
pub struct Open { pub name: String, pub to: To }
/// What was read. `owners` and `opens` are empty but for a split one: there the data of several may meet, and it says what comes out.
pub struct Read { pub runs: Runs, pub owners: Vec<Id>, pub opens: Vec<Open> }

/// A place in a text of which every byte is expected.
pub struct Cursor<'a> { text: &'a [u8], at: usize }
impl<'a> Cursor<'a> {
    pub fn new(text: &'a [u8]) -> Self { Cursor { text, at: 0 } }
    /// Another at the same place.
    pub fn again(&self) -> Self { Cursor { text: self.text, at: self.at } }
    /// Goes past `word`, if it stands here.
    pub fn takes(&mut self, word: &str) -> bool {
        let here = self.text[self.at..].starts_with(word.as_bytes());
        if here { self.at += word.len() }
        here
    }
    pub fn word(&mut self, word: &str) -> Option<()> { self.takes(word).then_some(()) }
    /// Nothing is left.
    pub fn end(&self) -> Option<()> { (self.at == self.text.len()).then_some(()) }
    fn run(&mut self, of: fn(u8) -> bool, most: usize) -> &'a [u8] {
        let rest = &self.text[self.at..];
        let n = rest.iter().take(most).take_while(|b| of(**b)).count();
        self.at += n;
        &rest[..n]
    }
    /// A whole number without a sign or a zero before it.
    pub fn number(&mut self, most: u128) -> Option<u128> {
        let digits = self.run(|b| b.is_ascii_digit(), 39);
        if digits.is_empty() || (digits.len() > 1 && digits[0] == b'0') { return None }
        let n: u128 = core::str::from_utf8(digits).ok()?.parse().ok()?;
        (n <= most).then_some(n)
    }
    pub fn small(&mut self, most: u32) -> Option<u32> { Some(self.number(most.into())? as u32) }
    pub fn yes_or_no(&mut self) -> Option<bool> {
        if self.takes("true") { return Some(true) }
        self.word("false")?;
        Some(false)
    }
    pub fn id(&mut self) -> Option<Id> {
        self.word("\"")?;
        let hex = self.run(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b), 64);
        if hex.len() != 64 { return None }
        let half = |part: &[u8]| u128::from_str_radix(core::str::from_utf8(part).ok()?, 16).ok();
        let id = Id { high: half(&hex[..32])?, low: half(&hex[32..])? };
        self.word("\"")?;
        Some(id)
    }
    /// What stands between `[` and `]`, at most so many.
    pub fn list<T>(&mut self, most: usize, one: impl Fn(&mut Self) -> Option<T>) -> Option<Vec<T>> {
        self.word("[")?;
        let mut all = Vec::new();
        if self.takes("]") { return Some(all) }
        loop {
            if all.len() == most { return None }
            all.push(one(self)?);
            if self.takes("]") { return Some(all) }
            self.word(",")?;
        }
    }
    fn open(&mut self) -> Option<Open> {
        self.word("{\"name\":\"")?;
        let name = self.run(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-', MOST_NAME);
        if name.is_empty() { return None }
        let name = String::from(core::str::from_utf8(name).ok()?);
        self.word("\",\"to\":")?;
        let to = if self.takes("\"reply\"") { To::Reply } else if self.takes("\"log\"") { To::Log } else { To::One(self.id()?) };
        self.word("}")?;
        Some(Open { name, to })
    }
    fn keepers_f(&mut self) -> Option<u8> { Some(self.small(MOST_F.into())? as u8) }

    /// One `runs`. What it gives is valid.
    pub fn runs(&mut self, place: Place) -> Option<Read> {
        let (mut owners, mut opens) = (Vec::new(), Vec::new());
        let runs = if self.takes("{\"executor\":") {
            let mut seats = Vec::from([self.id()?]);
            self.word(",\"mode\":\"trusted\"")?;
            if place == Place::Task {
                self.word(",\"standby\":")?;
                seats.extend(self.list(3, Self::id)?);
            }
            self.word("}")?;
            Runs::Trusted { seats: few(&seats)? }
        } else if self.takes("{\"group\":") {
            let named = self.takes("{\"named\":");
            let mut runs = if named {
                let seats = few(&self.list(3, Self::id)?)?;
                self.word("}")?;
                Runs::Named { seats, redos: 0 }
            } else {
                self.word("{\"drawn\":{\"c\":")?;
                let c = self.small(u32::MAX)?;
                self.word(",\"class\":")?;
                let class = if self.takes("\"short\"") { Class::Short } else { self.word("\"steady\"")?; Class::Steady };
                self.word(",\"d\":")?;
                let d = self.small(u32::MAX)?;
                self.word(",\"n\":")?;
                let n = self.small(u32::MAX)?;
                self.word(",\"when\":")?;
                let when = if self.takes("\"now\"") { When::Now } else { self.word("\"next\"")?; When::Next };
                self.word("}}")?;
                let shape: Shape = shape(Withstand { colluders: c, dropouts: d })?;
                if shape.n != n { return None }
                Runs::Drawn { shape, class, when, redos: 0 }
            };
            self.word(",\"mode\":\"split\",\"opens\":")?;
            opens = self.list(MOST_LISTED, Self::open)?;
            self.word(",\"owners\":")?;
            owners = self.list(MOST_LISTED, Self::id)?;
            self.word(",\"redos\":")?;
            let tries = self.small(MOST_REDOS)?;
            if let Runs::Named { redos, .. } | Runs::Drawn { redos, .. } = &mut runs { *redos = tries }
            self.word(",\"scheme\":")?;
            self.word(if named { "\"rep3-v1\"}" } else { "\"gr32-v1\"}" })?;
            if opens.is_empty() || owners.is_empty() { return None }
            if (1..owners.len()).any(|i| owners[..i].iter().any(|o| same(o, &owners[i]))) { return None }
            if (1..opens.len()).any(|i| opens[..i].iter().any(|o| o.name == opens[i].name && goes_to_the_same(&o.to, &opens[i].to))) { return None }
            // Whoever asks could pick a group of friends. That is theirs to do with their own data alone. Whether an output goes to somebody else's row the program sees
            if owners.len() > 1 && matches!(runs, Runs::Drawn { when: When::Now, .. }) { return None }
            runs
        } else if self.takes("{\"key\":") {
            let runs = if self.takes("\"own\"") { Runs::Own } else {
                self.word("{\"task\":{\"epoch\":")?;
                let epoch = self.id()?;
                self.word(",\"f\":")?;
                let f = self.keepers_f()?;
                self.word("}}")?;
                Runs::Task { keepers: Keepers { epoch, f } }
            };
            self.word(",\"mode\":\"keyed\",\"scheme\":\"bgv-b12\"}")?;
            runs
        } else {
            self.word("{\"epoch\":")?;
            let epoch = self.id()?;
            self.word(",\"f\":")?;
            let f = self.keepers_f()?;
            self.word(",\"mode\":\"strict\"}")?;
            Runs::Strict { keepers: Keepers { epoch, f } }
        };
        valid(&runs).then_some(Read { runs, owners, opens })
    }
}

fn goes_to_the_same(a: &To, b: &To) -> bool {
    match (a, b) {
        (To::Reply, To::Reply) | (To::Log, To::Log) => true,
        (To::One(a), To::One(b)) => same(a, b),
        _ => false,
    }
}
fn few(all: &[Id]) -> Option<Few> {
    let mut ids = [Id { high: 0, low: 0 }; 4];
    ids.get_mut(..all.len())?.copy_from_slice(all);
    Some(Few { ids, len: all.len() })
}

/// The `runs` that `text` is, and nothing else. None: it isn't in this form, or can't be.
pub fn read(text: &[u8], place: Place) -> Option<Read> {
    let mut at = Cursor::new(text);
    let read = at.runs(place)?;
    at.end()?;
    Some(read)
}

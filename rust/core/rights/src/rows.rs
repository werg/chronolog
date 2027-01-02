//! The rows of rights, and how they are written. All numbers are little-endian.
//!
//! | Table | Key | Value |
//! |---|---|---|
//! | `WHO` | a kind (1) and a set's number (4), or the 32 bytes of a person or a key | [`Row`]: what they are, the sets they are in, what they were given themselves |
//! | `CONDITION` | a place | [`Rule`]s: for these words, one of these ways has to be met (docs/POWERS.md §2.3) |
//! | `VOICES` | whose voice, and the place of the rule that counts it (`index.rs`) | nothing |
//! | `TOPIC` | a topic's name | [`Topic`]: that it began, and the program that runs it and all below it |
//! | `HELD` | a place, 0, a word (4) | how many rows give this word there |
//!
//! What a place is says `chronolog_places`.
use alloc::vec::Vec;
use chronolog_grants as grants;
pub use chronolog_grants::{Depth, Id};
pub use chronolog_places::{above, depth, way, ROOT, TOPICS};

pub const WHO: u8 = 1;
pub const CONDITION: u8 = 2;
pub const VOICES: u8 = 3;
pub const HELD: u8 = 4;
/// (5 to 7 are the module's own lists, `index.rs`.)
pub const TOPIC: u8 = 8;

/// No end.
pub const NEVER: i64 = 9_007_199_254_740_991;
/// The end of what nobody holds.
pub const NOT_HELD: i64 = -1;

/// Sets that every log has.
pub const ANYONE: u32 = 1;
pub const SIGNED_IN: u32 = 2;
/// Whoever is signed in and was given nothing on the page (`/`) themselves, now or before.
pub const VISITORS: u32 = 3;
/// Every organization, and whoever takes an invitation: only conditions name them.
pub const ORGS: u32 = 4;
pub const INVITED: u32 = 5;
/// Who signs for the log, by their keys. A rule that names them names whoever is here of them, and nobody one by one.
pub const SIGNERS: u32 = 6;

/// A number: below 32 one of the words that the runtime knows (a bit in `Power::words`), from 32 on an app's, or the name of an act (`settings.order`).
pub type Word = u32;
pub const READ: Word = 0;
pub const WRITE: Word = 1;
pub const INTRODUCE: Word = 2;
pub const ADMIT: Word = 3;
pub const COURIER: Word = 4;
pub const BIND: Word = 5;
pub const GOVERN: Word = 6;
pub const SEAL: Word = 7;
pub const ANCHOR: Word = 8;
pub const DECIDE: Word = 9;
pub const MODERATE: Word = 10;
/// Say who somebody is (a sign-in service).
pub const VOUCH: Word = 11;
/// Come in by oneself.
pub const ENTER: Word = 12;
/// Put a keyring of one's own in the place of another, like for like. Everybody may: only a rule at `/` about it is asked.
pub const RENEW: Word = 13;
pub const FIRST_APP: Word = 32;
const fn bits(words: &[Word]) -> u32 {
    let (mut m, mut i) = (0, 0);
    while i < words.len() {
        m |= 1 << words[i];
        i += 1;
    }
    m
}
/// What nobody lends to a key or a job that works for them.
pub const OWN: u32 = bits(&[ADMIT, COURIER, BIND, GOVERN, SEAL, ANCHOR, VOUCH]);
/// What a key hasn't got while only a sign-in service says whose it is.
pub const UNCONFIRMED_LACKS: u32 = OWN | bits(&[MODERATE]);
/// The same for a keyring that a host has too: it lets devices in, or it would be there for nothing.
pub const KEPT_LACKS: u32 = UNCONFIRMED_LACKS & !bits(&[ADMIT, COURIER]);

// What a key or a person is
/// Removed.
pub const GONE: u16 = 1;
pub const BANNED: u16 = 2;
/// A key of a person: `whose` has all that it may.
pub const ACTS: u16 = 8;
/// Works for `whose`, or for nobody now: it has what it was given itself, as far as they have it too.
pub const LENT: u16 = 16;
pub const UNCONFIRMED: u16 = 32;
/// A keyring that a host has too.
pub const KEPT: u16 = 64;
/// A keyring; `whose` is its person, for whom it doesn't act.
pub const KEYRING: u16 = 128;
/// Made the log.
pub const FOUNDER: u16 = 256;
/// Let in: until then a key is a guest.
pub const JOINED: u16 = 512;
// What a set is, for rules about every one of its kind
/// Whoever shows the secret of an invitation.
pub const INVITATION: u16 = 1024;
/// An organization, as a sign-in service says who is in it.
pub const ORG: u16 = 2048;
/// Who is in it another log says.
pub const ELSEWHERE: u16 = 4096;
// What kind of key or account it is, as whoever writes the rows knows it. It is no right: nobody is asked for it
/// A passkey. A keyring that is none is a code.
pub const PASSKEY: u16 = 4;
/// A code of the owner's that is no keyring.
pub const CODE: u16 = 8192;
/// The account of an agent that a host runs. Like what works for somebody it is none of a crowd, and counts only where it is named.
pub const HOSTED: u16 = 16384;
pub const KINDS: u16 = PASSKEY | CODE | HOSTED;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Limit {
    None,
    /// So many tries in so long. `all`: for everybody who has the row together, else for each person.
    Tries { n: u32, per: u64, all: bool },
    /// So many times in all.
    Times { n: u32, all: bool },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Power {
    /// Bits of the runtime's words, or
    pub words: u32,
    /// one word of an app (0: none). Beside it `words` has `GOVERN` where the same role gives that too.
    pub app: Word,
    pub until: i64,
    pub limit: Limit,
    pub place: Vec<u8>,
}
impl Power {
    pub fn gives(&self, w: Word) -> bool {
        if w < 32 { self.words >> w & 1 == 1 } else { self.app == w }
    }
    pub fn each(&self) -> impl Iterator<Item = Word> + '_ {
        (0..32).filter(|w| self.words >> w & 1 == 1).chain((self.app != 0).then_some(self.app))
    }
    pub fn same_but_end(&self, o: &Power) -> bool {
        self.words == o.words && self.app == o.app && self.limit == o.limit && self.place == o.place
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Row {
    pub flags: u16,
    pub whose: Option<[u8; 32]>,
    /// The keyring by which this key came in, and when its person came back with it (`NOT_HELD`: they never lost the others). Whoever comes back stands
    /// above the keys that were there before, or whoever holds a lost one could shut them out.
    pub came: Option<([u8; 32], i64)>,
    pub sets: Vec<(u32, i64)>,
    pub may: Vec<Power>,
}

/// Somebody whom an `agree` names.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Whom {
    /// Whoever is in this set.
    Set(u32),
    /// Whoever was given this word here, or above it in the same place that governs itself.
    Word(Word),
}

// By which keys somebody agrees (`Agree::keys`)
pub const BY_CODE: u8 = 1;
pub const BY_DEVICE: u8 = 2;
pub const BY_PASSKEY: u8 = 4;
// What else an `agree` says (`Agree::says`)
/// What works for somebody counts by the head.
pub const EACH_AGENT: u8 = 1;
/// Whoever asks for it counts as none, nor does what works for them.
pub const NOT_AUTHOR: u8 = 2;
/// By the signatures of one entry: there each key that is named itself is one.
pub const TOGETHER: u8 = 4;
/// It is for some statements, and writing or ending a rule is none of them.
pub const NO_RULES: u8 = 8;
/// It says more that the module has no use for: a time, some statements, a page, or where the voices stand.
pub const MORE: u8 = 16;
/// `need` in `of` is a part of those who say yes or no, and not of all.
pub const OF_VOICES: u8 = 32;

/// So many of all in `counted` agree, each once however many of these they are. With `of`: more than `need` in `of` parts of them. Who counts the voices
/// tells the ids of the rules that are met; who has one says `voters.rs`.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Agree {
    pub need: u16,
    pub of: u16,
    /// So many, or so many in `least_of` parts, have to say something at least.
    pub least: u16,
    pub least_of: u16,
    /// 0: by any.
    pub keys: u8,
    pub says: u8,
    pub counted: Vec<Whom>,
    /// Who may stop what was agreed, or takes the place of voters that are gone. They don't count, and who comes in among them or leaves is as much for the
    /// rule to decide.
    pub guarded: Vec<Whom>,
}
impl Agree {
    pub fn is(&self, says: u8) -> bool {
        self.says & says != 0
    }
    /// Whether it asks no more than that one who has a word does it: then whoever uses the word meets it (`voters::uses`).
    pub fn is_use(&self) -> bool {
        (self.need, self.of, self.least, self.keys) == (1, 0, 0, 0) && !self.is(NOT_AUTHOR | TOGETHER | NO_RULES | MORE) && self.counted.iter().all(|w| matches!(w, Whom::Word(_)))
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Way {
    /// The power is given at this place or below it.
    Here,
    /// The power gives `govern` too, and is given strictly above this place.
    Above,
    /// Enough of these people agree.
    Agree(Agree),
    /// Whoever comes in was given `read` somewhere, by themselves or in a set that doesn't take in everybody.
    Named,
}
impl Way {
    pub fn counts(&self) -> bool {
        self.kind() == grants::Way::Agree
    }
    pub fn kind(&self) -> grants::Way {
        match self {
            Way::Here => grants::Way::Here,
            Way::Above => grants::Way::Above,
            Way::Agree(_) => grants::Way::Agree,
            Way::Named => grants::Way::Named,
        }
    }
    /// Who counts, and who is guarded without counting.
    pub fn voices(&self) -> [&[Whom]; 2] {
        match self {
            Way::Agree(a) => [&a.counted, &a.guarded],
            _ => [&[], &[]],
        }
    }
}

/// The words of apps, and the acts, that a rule holds back.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Apps {
    All,
    These(Vec<Word>),
}

/// So many rules can stand at one place.
pub const MAX_RULES: usize = 16;

/// Of several that name a word all have to be met, each by one of its ways. One without ways is a seal.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Rule {
    pub id: Id,
    pub words: u32,
    pub apps: Apps,
    /// It holds back giving these words to this set, and not having them. 0: nobody in particular. With `admit` it holds back giving them anything.
    pub to: u32,
    pub fixed: bool,
    pub ways: Vec<Way>,
}
impl Rule {
    pub fn names(&self, w: Word) -> bool {
        if w < 32 {
            return self.words >> w & 1 == 1;
        }
        match &self.apps {
            Apps::All => true,
            Apps::These(some) => some.contains(&w),
        }
    }
    /// Whether it says how this word is used. What is about giving it to somebody isn't.
    pub fn about(&self, w: Word) -> bool {
        self.to == 0 && self.names(w)
    }
    /// A word that it names, for whoever is told of it.
    pub fn first(&self) -> Word {
        match &self.apps {
            _ if self.words != 0 => self.words.trailing_zeros(),
            Apps::These(some) => some.first().copied().unwrap_or(GOVERN),
            Apps::All => GOVERN,
        }
    }
    pub fn counts(&self) -> bool {
        self.ways.iter().any(Way::counts)
    }
    pub fn sealed(&self) -> bool {
        self.ways.is_empty()
    }
    /// Only who stands above its place ends it.
    pub fn fast(&self) -> bool {
        grants::holds_fast(self.sealed(), self.fixed)
    }
}

/// A topic that began. One without a program of its own is run by the topic above it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Topic {
    pub program: Option<[u8; 32]>,
    /// It has a history of its own, which it can only get when it begins.
    pub own: bool,
    /// It says itself who orders and who reads it, and doesn't go by what is said for all that begins beside it.
    pub sets: bool,
}
impl Topic {
    pub fn read(b: &[u8]) -> Option<Topic> {
        let mut r = Reader::new(b);
        let has = r.u8();
        let t = Topic { own: has & 1 != 0, sets: has & 2 != 0, program: (!r.0.is_empty()).then(|| r.id()) };
        r.done().then_some(t)
    }
    pub fn write(&self) -> Vec<u8> {
        let mut o = alloc::vec![self.own as u8 | (self.sets as u8) << 1];
        o.extend(self.program.iter().flatten());
        o
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Who {
    Set(u32),
    Person([u8; 32]),
    Key([u8; 32]),
}
impl Who {
    pub fn key(&self) -> Vec<u8> {
        let mut k = alloc::vec![WHO];
        match self {
            Who::Set(n) => {
                k.push(1);
                k.extend(n.to_le_bytes())
            }
            Who::Person(id) => {
                k.push(2);
                k.extend(id)
            }
            Who::Key(id) => {
                k.push(3);
                k.extend(id)
            }
        }
        k
    }
    pub fn read(key: &[u8]) -> Option<Who> {
        match key {
            [WHO, 1, n @ ..] => Some(Who::Set(u32::from_le_bytes(n.try_into().ok()?))),
            [WHO, 2, id @ ..] => Some(Who::Person(id.try_into().ok()?)),
            [WHO, 3, id @ ..] => Some(Who::Key(id.try_into().ok()?)),
            _ => None,
        }
    }
}

/// Bytes from the front. What doesn't fit reads as nothing: a row that the module itself wrote always fits, and `Row::read` refuses the rest.
pub struct Reader<'a>(pub &'a [u8], pub bool);
impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Reader(b, true)
    }
    pub fn take(&mut self, n: usize) -> &'a [u8] {
        if n > self.0.len() {
            self.1 = false;
            self.0 = &[];
            return &[];
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
    fn n<const N: usize>(&mut self) -> [u8; N] {
        self.take(N).try_into().unwrap_or([0; N])
    }
    pub fn u8(&mut self) -> u8 {
        self.n::<1>()[0]
    }
    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes(self.n())
    }
    pub fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.n())
    }
    pub fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.n())
    }
    pub fn i64(&mut self) -> i64 {
        i64::from_le_bytes(self.n())
    }
    pub fn id(&mut self) -> [u8; 32] {
        self.n()
    }
    pub fn bytes(&mut self) -> &'a [u8] {
        let n = self.u16() as usize;
        self.take(n)
    }
    pub fn done(&self) -> bool {
        self.1 && self.0.is_empty()
    }
}
fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend((b.len() as u16).to_le_bytes());
    out.extend(b)
}

impl Row {
    pub fn read(b: &[u8]) -> Option<Row> {
        let mut r = Reader::new(b);
        let flags = r.u16();
        let has = r.u8();
        let whose = (has & 1 != 0).then(|| r.id());
        let came = (has & 2 != 0).then(|| (r.id(), r.i64()));
        let sets = (0..r.u16()).map_while(|_| r.1.then(|| (r.u32(), r.i64()))).collect();
        let may = (0..r.u16())
            .map_while(|_| {
                r.1.then(|| Power {
                    words: r.u32(),
                    app: r.u32(),
                    until: r.i64(),
                    limit: match r.u8() {
                        1 => Limit::Tries { n: r.u32(), per: r.u64(), all: r.u8() == 1 },
                        2 => Limit::Times { n: r.u32(), all: r.u8() == 1 },
                        _ => Limit::None,
                    },
                    place: r.bytes().to_vec(),
                })
            })
            .collect();
        (r.done() && has < 4).then_some(Row { flags, whose, came, sets, may })
    }
    pub fn write(&self) -> Vec<u8> {
        let mut o = Vec::new();
        o.extend(self.flags.to_le_bytes());
        o.push(self.whose.is_some() as u8 | (self.came.is_some() as u8) << 1);
        o.extend(self.whose.iter().flatten());
        if let Some((through, at)) = &self.came {
            o.extend(through);
            o.extend(at.to_le_bytes())
        }
        o.extend((self.sets.len() as u16).to_le_bytes());
        for (s, u) in &self.sets {
            o.extend(s.to_le_bytes());
            o.extend(u.to_le_bytes())
        }
        o.extend((self.may.len() as u16).to_le_bytes());
        for p in &self.may {
            o.extend(p.words.to_le_bytes());
            o.extend(p.app.to_le_bytes());
            o.extend(p.until.to_le_bytes());
            match p.limit {
                Limit::None => o.push(0),
                Limit::Tries { n, per, all } => {
                    o.push(1);
                    o.extend(n.to_le_bytes());
                    o.extend(per.to_le_bytes());
                    o.push(all as u8)
                }
                Limit::Times { n, all } => {
                    o.push(2);
                    o.extend(n.to_le_bytes());
                    o.push(all as u8)
                }
            }
            put(&mut o, &p.place)
        }
        o
    }
}
/// The rules of a place, as `authority-rows.ts` writes them from the registers:
///
/// ```text
/// rules = n u8, then n rules by their ids in ascending order, each id once
/// rule  = id      32 bytes
///         flags   u8     1: fixed, 2: every word of an app and every act
///         words   u32    bits of the runtime's words: `read` 0 … `moderate` 10, `vouch` 11, `enter` 12, `renew` 13. `*` has those of all words that can be
///                        given, and neither `enter` nor `renew`
///         to      u32    the number of a set: whom giving is held back to. 0: the rule isn't about giving
///         n u8, n words  u32 each, from 32 on: words of apps, and acts. None with flag 2
///         n u8, n ways
/// way   = 0                                         here
///       | 1                                         above
///       | 2   need u16   of u16   least u16   least_of u16   keys u8   says u8   whom   whom
///                                                   so many agree: of whom they count, and who is guarded and doesn't count
///       | 4                                         named
/// whom  = n u8, then n of: kind u8, u32             0: the number of a set, 1: a word, for whoever was given it
/// keys  = 1: a code, 2: a device, 4: a passkey; 0: any
/// says  = 1: agents count by the head, 2: whoever asks for it doesn't count, 4: by the signatures of one entry, 8: not for writing or ending rules,
///         16: more that isn't said here (`voteMs`, `waitMs`, `votes`, `from`, `acts`), 32: `need` in `of` is of
///         those who say yes or no
/// ```
///
/// All numbers are little-endian. `of` is 0 where `need` is a number of people, else more than `need` in `of` parts have to agree; `least` and `least_of` are the
/// same for how many have to say something, and both 0 where the rule doesn't ask for that. A number that doesn't fit
/// is written as the highest: the module doesn't count who agreed, it only looks whether enough are left. Those whom an `agree` names one by one are
/// in a set of its own, and those of its `stop` and `fallback` in another. A place without rules has no row.
pub fn read_rules(b: &[u8]) -> Option<Vec<Rule>> {
    let mut r = Reader::new(b);
    let mut known = true;
    let mut rules: Vec<Rule> = Vec::new();
    for _ in 0..r.u8() {
        let (id, flags, words, to) = (r.id(), r.u8(), r.u32(), r.u32());
        let some: Vec<Word> = (0..r.u8()).map(|_| r.u32()).collect();
        known &= flags < 4 && some.iter().all(|w| *w >= FIRST_APP) && (flags & 2 == 0 || some.is_empty()) && rules.last().is_none_or(|o| o.id < id);
        let ways = (0..r.u8())
            .map(|_| match r.u8() {
                0 => Way::Here,
                1 => Way::Above,
                2 => {
                    let (need, of, least, least_of, keys, says) = (r.u16(), r.u16(), r.u16(), r.u16(), r.u8(), r.u8());
                    let [counted, guarded] = [read_whom(&mut r), read_whom(&mut r)];
                    known &= counted.is_some() && guarded.is_some() && keys < 8 && says < 64;
                    Way::Agree(Agree { need, of, least, least_of, keys, says, counted: counted.unwrap_or_default(), guarded: guarded.unwrap_or_default() })
                }
                kind => {
                    known &= kind == 4;
                    Way::Named
                }
            })
            .collect();
        rules.push(Rule { id, words, apps: if flags & 2 != 0 { Apps::All } else { Apps::These(some) }, to, fixed: flags & 1 != 0, ways });
    }
    (r.done() && known).then_some(rules)
}
fn read_whom(r: &mut Reader) -> Option<Vec<Whom>> {
    let all: Vec<(u8, u32)> = (0..r.u8()).map(|_| (r.u8(), r.u32())).collect();
    let whom = |(kind, n)| match kind {
        0 => Some(Whom::Set(n)),
        1 => Some(Whom::Word(n)),
        _ => None,
    };
    all.into_iter().map(whom).collect()
}
pub fn write_rules(rules: &[Rule]) -> Vec<u8> {
    let mut o = alloc::vec![rules.len() as u8];
    for rule in rules {
        let some: &[Word] = if let Apps::These(some) = &rule.apps { some } else { &[] };
        o.extend(rule.id);
        o.push(rule.fixed as u8 | ((rule.apps == Apps::All) as u8) << 1);
        o.extend(rule.words.to_le_bytes());
        o.extend(rule.to.to_le_bytes());
        o.push(some.len() as u8);
        for w in some {
            o.extend(w.to_le_bytes())
        }
        o.push(rule.ways.len() as u8);
        for way in &rule.ways {
            match way {
                Way::Here => o.push(0),
                Way::Above => o.push(1),
                Way::Named => o.push(4),
                Way::Agree(a) => {
                    o.push(2);
                    for n in [a.need, a.of, a.least, a.least_of] {
                        o.extend(n.to_le_bytes())
                    }
                    o.extend([a.keys, a.says]);
                    for some in way.voices() {
                        o.push(some.len() as u8);
                        for whom in some {
                            let (kind, n) = match whom {
                                Whom::Set(n) => (0, n),
                                Whom::Word(w) => (1, w),
                            };
                            o.push(kind);
                            o.extend(n.to_le_bytes())
                        }
                    }
                }
            }
        }
    }
    o
}

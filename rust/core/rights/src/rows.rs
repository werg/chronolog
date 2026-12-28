//! The rows of rights, and how they are written. All numbers are little-endian.
//!
//! | Table | Key | Value |
//! |---|---|---|
//! | `WHO` | a kind (1) and a set's number (4), or the 32 bytes of a person or a key | [`Row`]: what they are, the sets they are in, what they were given themselves |
//! | `CONDITION` | a place | [`Rule`]s: for these words, one of these ways has to be met |
//! | `VOICES` | the same place | nothing: some rule there counts people, or doesn't let pass what somebody was given on the page together with `govern` |
//! | `TOPIC` | a topic's name | [`Topic`]: that it began, and the program that runs it and all below it |
//! | `HELD` | a place, 0, a word (4) | how many rows give this word there |
//!
//! A place is `/`, the page and all of it; `*`, all topics; `shop`, a topic and all below it; `shop/*`, only what is below; or a kind, a space and a name
//! (`branch main`, `keys 3f…`, `set 0000001f`), which stands right below `/`. No topic has a space in its name.
use alloc::vec::Vec;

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

/// A number: below 32 one of the words that the runtime knows (a bit in `Power::words`), from 32 on an app's.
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Way {
    /// The power is given at this place or below it.
    Here,
    /// It is given together with the word that governs the page: in one row of somebody's own, or by one set.
    Governs,
    /// It is given on the page itself.
    Page,
    /// It is given for all that begins right beside this place (`games/*` for `games/7`).
    Beside,
    /// So many of a set agree. With `of`: `need` in `of` parts of all who are in it, and one more than that isn't whole.
    Agree { set: u32, need: u16, of: u16, wait: u64 },
    /// The same of all who hold a word on the page.
    Holders { word: Word, need: u16, of: u16, wait: u64 },
    /// Whoever comes in was given `read` somewhere, by themselves or in a set that doesn't take in everybody.
    Named,
}
impl Way {
    pub fn counts(&self) -> bool {
        matches!(self, Way::Agree { .. } | Way::Holders { .. })
    }
}

/// Why a rule is there, for whoever may change it.
pub const PLAIN: u8 = 0;
/// A topic with a history of its own begins here: what is given between it and the page stops.
pub const BEGINS: u8 = 1;
/// A rule of the page's quorum under which a person puts a keyring of theirs in the place of another, like for like, without the others.
pub const RENEWS: u8 = 2;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Rule {
    pub kind: u8,
    pub words: u32,
    /// Every word of an app too.
    pub apps: bool,
    pub ways: Vec<Way>,
}
impl Rule {
    /// Whether it holds back even what somebody was given on the page together with `govern`. Few places have such a rule, and every private topic one that lets it pass.
    pub fn firm(&self) -> bool {
        self.counts() || !self.ways.iter().any(|w| matches!(w, Way::Governs | Way::Page))
    }
    pub fn about(&self, w: Word) -> bool {
        if w < 32 { self.words >> w & 1 == 1 } else { self.apps }
    }
    pub fn counts(&self) -> bool {
        self.ways.iter().any(Way::counts)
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
pub fn read_rules(b: &[u8]) -> Option<Vec<Rule>> {
    let mut r = Reader::new(b);
    let rules = (0..r.u8())
        .map_while(|_| {
            r.1.then(|| Rule {
                kind: r.u8(),
                words: r.u32(),
                apps: r.u8() == 1,
                ways: (0..r.u8())
                    .map_while(|_| {
                        r.1.then(|| match r.u8() {
                            0 => Way::Here,
                            1 => Way::Governs,
                            2 => Way::Page,
                            3 => Way::Beside,
                            4 => Way::Agree { set: r.u32(), need: r.u16(), of: r.u16(), wait: r.u64() },
                            6 => Way::Named,
                            _ => Way::Holders { word: r.u32(), need: r.u16(), of: r.u16(), wait: r.u64() },
                        })
                    })
                    .collect(),
            })
        })
        .collect();
    r.done().then_some(rules)
}
pub fn write_rules(rules: &[Rule]) -> Vec<u8> {
    let mut o = alloc::vec![rules.len() as u8];
    for rule in rules {
        o.push(rule.kind);
        o.extend(rule.words.to_le_bytes());
        o.push(rule.apps as u8);
        o.push(rule.ways.len() as u8);
        for way in &rule.ways {
            let (kind, of, need, parts, wait) = match *way {
                Way::Here => (0, 0, 0, 0, 0),
                Way::Governs => (1, 0, 0, 0, 0),
                Way::Page => (2, 0, 0, 0, 0),
                Way::Beside => (3, 0, 0, 0, 0),
                Way::Named => (6, 0, 0, 0, 0),
                Way::Agree { set, need, of, wait } => (4, set, need, of, wait),
                Way::Holders { word, need, of, wait } => (5, word, need, of, wait),
            };
            o.push(kind);
            if way.counts() {
                o.extend(of.to_le_bytes());
                o.extend(need.to_le_bytes());
                o.extend(parts.to_le_bytes());
                o.extend(wait.to_le_bytes())
            }
        }
    }
    o
}

// Places

pub const ROOT: &[u8] = b"/";
pub const TOPICS: &[u8] = b"*";
/// The place at which a set stands: whoever may give there says who is in it and what it has.
pub fn set_place(set: u32) -> Vec<u8> {
    let mut p = b"set ".to_vec();
    p.extend((0..8).rev().map(|i| b"0123456789abcdef"[(set >> (4 * i) & 15) as usize]));
    p
}
fn topic(place: &[u8]) -> bool {
    place != ROOT && !place.contains(&b' ')
}
/// Whether `place` is `at` or stands above it.
pub fn above(place: &[u8], at: &[u8]) -> bool {
    if place == at || place == ROOT {
        return true;
    }
    if !topic(at) || !topic(place) || at == TOPICS {
        return false;
    }
    if place == TOPICS {
        return true;
    }
    let name = place.strip_suffix(b"*").unwrap_or(place);
    // `shop/` is above `shop/x`, and `shop` above `shop/…`
    at.len() > name.len() && at.starts_with(name) && (name.ends_with(b"/") || at[name.len()] == b'/')
}
/// How far down a place stands: of two that both are above a third, the lower one has the higher number.
pub fn depth(place: &[u8]) -> usize {
    if place == ROOT {
        0
    } else if place == TOPICS {
        1
    } else {
        let parts = place.iter().filter(|c| **c == b'/').count();
        if place.ends_with(b"/*") { 2 * parts + 1 } else { 2 * parts + 2 }
    }
}
/// All that stands above `at`, from `/` down, and itself last.
pub fn way(at: &[u8]) -> Vec<Vec<u8>> {
    let mut w = alloc::vec![ROOT.to_vec()];
    if at == ROOT {
        return w;
    }
    if topic(at) && at != TOPICS {
        w.push(TOPICS.to_vec());
        for (i, c) in at.iter().enumerate() {
            if *c == b'/' {
                w.push(at[..i].to_vec());
                if &at[i..] != b"/*" {
                    let mut all = at[..i].to_vec();
                    all.extend(b"/*");
                    w.push(all)
                }
            }
        }
    }
    w.push(at.to_vec());
    w
}
/// `games/*` for `games/7`, `*` for `games`.
pub fn beside(place: &[u8]) -> Vec<u8> {
    match place.iter().rposition(|c| *c == b'/') {
        Some(i) if i > 0 => [&place[..i], b"/*"].concat(),
        _ => TOPICS.to_vec(),
    }
}

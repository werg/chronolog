//! The rows of rights, and how they are written. All numbers are little-endian.
//!
//! | Table | Key | Value |
//! |---|---|---|
//! | `WHO` | a kind (1) and a set's number (4), or the 32 bytes of a person or a key | [`Row`]: what they are, where they were let in, the sets they are in, the ids of the powers that name them |
//! | `POWER` | an id (32) | [`Power`]: who may do what where, given or lent |
//! | `CONDITION` | a place | [`Rule`]s: for these words, one of these ways has to be met (docs/POWERS.md §2.3) |
//! | `VOICES` | whose voice, and the place of the rule that counts it (`index.rs`) | nothing |
//! | `TOPIC` | a topic's name | [`Topic`]: that it began, the program that runs it and all below it, whose it is, and the words that it declares |
//! | `HELD` | a place, 0, a word (4) | how many powers have this word there |
//!
//! What a place is says `chronolog_places`.
use alloc::{rc::Rc, vec::Vec};
use chronolog_grants as grants;
pub use chronolog_grants::{Depth, Id};
pub use chronolog_places::{above, depth, way, ROOT, TOPICS};

pub const WHO: u8 = 1;
pub const CONDITION: u8 = 2;
pub const VOICES: u8 = 3;
pub const HELD: u8 = 4;
/// (5 to 7 and 10 are the module's own lists, `index.rs`.)
pub const TOPIC: u8 = 8;
pub const POWER: u8 = 9;

/// No end.
pub const NEVER: i64 = 9_007_199_254_740_991;
/// The end of what nobody holds.
pub const NOT_HELD: i64 = -1;

/// Sets that every log has.
pub const ANYONE: u32 = 1;
pub const SIGNED_IN: u32 = 2;
/// `@unnamed`: whoever is signed in, or in, and was given nothing by name at the place of the power or above it, now or before. A rule means those at `/`.
pub const VISITORS: u32 = 3;
/// Every organization, and whoever takes an invitation: only rules name them.
pub const ORGS: u32 = 4;
pub const INVITED: u32 = 5;
/// Who signs for the log, by their keys. A rule that names them names whoever is here of them, and nobody one by one.
pub const SIGNERS: u32 = 6;
/// `@joined`: whoever was let in at the place of the power or above it. A rule means those at `/`.
pub const JOINED_HERE: u32 = 7;
/// `@owner`: whose the topic is that is asked about (`Topic::owner`).
pub const OWNERS: u32 = 8;
/// From here on a number stands for one of the log's own sets.
pub const FIRST_SET: u32 = 16;

/// A number: below 32 one of the words that the runtime knows (a bit in `Power::words`, by its place in `LOG_WORDS` of `standard-constants.ts`), from 32 on an app's,
/// or the name of an act (`settings.order`).
pub type Word = u32;
pub const READ: Word = 0;
pub const WRITE: Word = 1;
pub const INTRODUCE: Word = 2;
pub const ADMIT: Word = 3;
/// Make a device of one's own person. Everybody has it for themselves (`lines.rs`), and lends it.
pub const DEVICE: Word = 4;
pub const COURIER: Word = 5;
pub const BIND: Word = 6;
pub const GOVERN: Word = 7;
pub const SEAL: Word = 8;
pub const ANCHOR: Word = 9;
pub const DECIDE: Word = 10;
pub const MODERATE: Word = 11;
/// Say who somebody is (a sign-in service).
pub const VOUCH: Word = 12;
/// Come in by oneself.
pub const ENTER: Word = 13;
/// Keep the log.
pub const HOST: Word = 14;
/// Put a keyring of one's own in the place of another, like for like. Everybody may: only a rule at `/` about it is asked.
pub const RENEW: Word = 15;
/// No word but what `*` has of apps: every word of theirs, also those that nobody has named yet. In `Power::words` it is never a bit.
pub const EVERY: Word = 31;
pub const FIRST_APP: Word = 32;
/// Whether `*` has this word. What holds for the whole log is given by its name.
pub fn starred(w: Word) -> bool {
    !(VOUCH..EVERY).contains(&w)
}
const fn bits(words: &[Word]) -> u32 {
    let (mut m, mut i) = (0, 0);
    while i < words.len() {
        m |= 1 << words[i];
        i += 1;
    }
    m
}
/// What a key hasn't got while only a sign-in service says whose it is (`CONFIRMED_CAPABILITIES` of `model.ts`).
pub const UNCONFIRMED_LACKS: u32 = bits(&[ADMIT, DEVICE, COURIER, BIND, GOVERN, SEAL, ANCHOR, VOUCH, MODERATE]);
/// The same for a keyring that a host has too: it lets devices in, or it would be there for nothing.
pub const KEPT_LACKS: u32 = UNCONFIRMED_LACKS & !bits(&[ADMIT, DEVICE, COURIER]);

// What a key or a person is
/// Removed.
pub const GONE: u16 = 1;
pub const BANNED: u16 = 2;
/// A key of a person: `whose` has all that it may.
pub const ACTS: u16 = 8;
/// An account that is an agent's, and `whose` is who answers for it. It has what names it, as somebody by itself.
pub const AGENT: u16 = 16;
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
/// The account of an agent that a host runs. Like every agent it is none of a crowd, and counts only where it is named.
pub const HOSTED: u16 = 16384;
/// A key that a loan of `device` let in for `whose`: for the names of people it is theirs, and for nothing else. What it has names the key.
pub const DEPUTY: u16 = 32768;
pub const KINDS: u16 = PASSKEY | CODE | HOSTED;

/// What a loan hangs on.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum LentFrom {
    /// All that the lender has.
    Me,
    /// What the lender has by this power.
    Row(Id),
}
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Loan {
    /// A person, or a key that isn't one of a person's confirmed devices.
    pub lender: Who,
    pub from: LentFrom,
    /// Nothing stays that is made by it.
    pub tied: bool,
}
/// So many bytes the conditions of one power have at most, as its row has them (`MAX_ONLY_BYTES` of `power.ts`).
pub const MAX_ONLY_BYTES: usize = 4096;
/// The kind of a condition that counts uses, which no narrowing has as its name (`COUNTED` of `power.ts`): whoever takes the uses reads it. Its value is `COUNT` bytes: n u64, per
/// u64 (0: in all), each u8 (0: all together, 1: each key, 2: each person), and the id (32) under which the uses are counted: of the first power in whose place its power stands, or its own.
pub const COUNTED: &[u8] = b"";
const LIMIT: usize = 17;
pub const COUNT: usize = LIMIT + 32;
/// A condition on a power (`Power.only`, docs/POWERS.md §2.1): what is done has to be one of some things of a kind, or there have to be uses left. What it means is for whoever reads
/// that kind: here they are only compared. So a count is the same as another only under the same id.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Narrowing {
    /// The name of the kind.
    pub of: Vec<u8>,
    /// The things, as they stand in the row.
    pub any: Vec<u8>,
}
/// Somebody may do something at a place and below it. Without `loan` it was given.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Power {
    pub who: Who,
    /// `*`: every word that `starred` says, but what `but` and `but_apps` leave out.
    pub all: bool,
    /// Bits of the runtime's words, and the words of apps, that it names itself. Beside `all` the bits of what `all` has anyway mean nothing.
    pub words: u32,
    pub apps: Vec<Word>,
    pub but: u32,
    pub but_apps: Vec<Word>,
    pub until: i64,
    /// So many loans may follow.
    pub lends: u8,
    /// It goes when who answers for the agent is removed. That is for whoever writes the rows.
    pub ends: bool,
    /// Its words came by the name of a role, and change with that.
    pub role: bool,
    pub place: Vec<u8>,
    pub laws: Vec<Id>,
    /// All of them hold, and it counts only for whoever reads all their kinds (`lines::Narrowed`).
    pub only: Vec<Rc<Narrowing>>,
    pub loan: Option<Loan>,
}
impl Power {
    fn leaves_out(&self, w: Word) -> bool {
        if w < 32 { self.but >> w & 1 == 1 } else { self.but_apps.contains(&w) }
    }
    /// Everybody has `device` for themselves: it is lent, and never given.
    fn can(&self, w: Word) -> bool {
        !self.leaves_out(w) && (w != DEVICE || self.loan.is_some())
    }
    /// It says the word itself, and not only by `*`.
    pub fn names(&self, w: Word) -> bool {
        self.can(w) && if w < 32 { self.words >> w & 1 == 1 } else { self.apps.contains(&w) }
    }
    pub fn gives(&self, w: Word) -> bool {
        self.names(w) || (self.all && starred(w) && self.can(w))
    }
    /// It passes by its `govern` what stands below it. Nobody reads a kind there, so one with conditions doesn't.
    pub fn governs(&self) -> bool {
        self.only.is_empty() && self.gives(GOVERN)
    }
    /// The words that it has, each once. All those of apps by `*` are one, `EVERY`.
    pub fn each(&self) -> impl Iterator<Item = Word> + '_ {
        (0..32).filter(move |w| self.gives(*w)).chain(self.apps.iter().copied().filter(move |w| !self.leaves_out(*w)))
    }
    pub fn given(&self) -> bool {
        self.loan.is_none()
    }
    /// Whether this is no more than `o` is, but for its end: nothing that `o` hasn't, nowhere else, not passed on further, and under all laws and conditions of `o`.
    pub fn within(&self, o: &Power) -> bool {
        self.loan == o.loan
            && above(&o.place, &self.place)
            && self.lends <= o.lends
            && o.laws.iter().all(|l| self.laws.contains(l))
            && o.only.iter().all(|n| self.only.contains(n))
            && self.each().all(|w| o.gives(w))
            && (!self.all || o.but_apps.iter().all(|w| self.but_apps.contains(w)))
    }
    /// What it says, whomever it names.
    pub fn same(&self, o: &Power) -> bool {
        *self == Power { who: self.who.clone(), ..o.clone() }
    }
    /// The same without the ids under which its uses are counted: what an invitation gives is counted apart for each who takes it.
    pub fn unnumbered(&self) -> Power {
        let any = |n: &Narrowing| n.any.iter().take(LIMIT).copied().collect();
        let only = self.only.iter().map(|n| if n.of == COUNTED { Rc::new(Narrowing { of: Vec::new(), any: any(n) }) } else { n.clone() }).collect();
        Power { only, ..self.clone() }
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Row {
    pub flags: u16,
    pub whose: Option<[u8; 32]>,
    /// The keyring by which this key came in, and when its person came back with it (`NOT_HELD`: they never lost the others). Whoever comes back stands
    /// above the keys that were there before, or whoever holds a lost one could shut them out.
    pub came: Option<([u8; 32], i64)>,
    /// Where they were let in, each with the tied loan that it hangs on, or zeros. Of a set: where its name stands, and there its members are for whoever lets in.
    pub inside: Vec<(Vec<u8>, Id)>,
    pub sets: Vec<(u32, i64)>,
    /// The powers that name them, by their ids.
    pub may: Vec<Id>,
}
/// Of an admission that hangs on nothing.
pub const NO_TIE: Id = [0; 32];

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
        if w < EVERY {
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
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Topic {
    pub program: Option<[u8; 32]>,
    /// It has a history of its own, which it can only get when it begins.
    pub own: bool,
    /// It says itself who orders and who reads it, and doesn't go by what is said for all that begins beside it.
    pub sets: bool,
    /// Whose it is, and all below it that is nobody else's.
    pub owner: Option<Who>,
    /// The words that its program declares, by their numbers.
    pub words: Vec<(Word, grants::Lend)>,
}
impl Topic {
    pub fn read(b: &[u8]) -> Option<Topic> {
        let mut r = Reader::new(b);
        let has = r.u8();
        let program = (has & 4 != 0).then(|| r.id());
        let owner = if has & 8 != 0 { Some(r.who()) } else { None };
        let mut known = has < 16 && !matches!(owner, Some(Who::Set(_)));
        let words = (0..r.u16())
            .map_while(|_| {
                let (w, lend) = (r.u32(), r.u8());
                known &= w >= FIRST_APP && lend < 3;
                r.1.then_some((w, match lend { 0 => grants::Lend::Any, 1 => grants::Lend::Once, _ => grants::Lend::Never }))
            })
            .collect();
        (r.done() && known).then_some(Topic { program, own: has & 1 != 0, sets: has & 2 != 0, owner, words })
    }
    pub fn write(&self) -> Vec<u8> {
        let mut o = alloc::vec![self.own as u8 | (self.sets as u8) << 1 | (self.program.is_some() as u8) << 2 | (self.owner.is_some() as u8) << 3];
        if let Some(program) = &self.program {
            o.extend_from_slice(program)
        }
        if let Some(who) = &self.owner {
            o.extend(&who.key()[1..])
        }
        o.extend_from_slice(&(self.words.len() as u16).to_le_bytes());
        for (w, lend) in &self.words {
            o.extend_from_slice(&w.to_le_bytes());
            o.push(match lend { grants::Lend::Any => 0, grants::Lend::Once => 1, grants::Lend::Never => 2 })
        }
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
                k.extend_from_slice(&n.to_le_bytes())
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
    /// Somebody, as a key of `WHO` has them without its table.
    pub fn who(&mut self) -> Who {
        match self.u8() {
            1 => Who::Set(self.u32()),
            2 => Who::Person(self.id()),
            kind => {
                self.1 &= kind == 3;
                Who::Key(self.id())
            }
        }
    }
    /// Ids: how many (u16), and each (32).
    pub fn ids(&mut self) -> Vec<Id> {
        (0..self.u16()).map_while(|_| self.1.then(|| self.id())).collect()
    }
    fn narrowings(&mut self) -> Vec<Rc<Narrowing>> {
        (0..self.u16()).map_while(|_| self.1.then(|| Rc::new(Narrowing { of: self.bytes().to_vec(), any: self.bytes().to_vec() }))).collect()
    }
    fn words(&mut self) -> Vec<Word> {
        (0..self.u16()).map_while(|_| self.1.then(|| self.u32())).collect()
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
    out.extend_from_slice(&(b.len() as u16).to_le_bytes());
    out.extend(b)
}
pub fn put_ids(out: &mut Vec<u8>, ids: &[Id]) {
    out.extend_from_slice(&(ids.len() as u16).to_le_bytes());
    out.extend_from_slice(ids.as_flattened())
}
pub fn put_narrowings(out: &mut Vec<u8>, only: &[Rc<Narrowing>]) {
    out.extend_from_slice(&(only.len() as u16).to_le_bytes());
    for n in only {
        put(out, &n.of);
        put(out, &n.any)
    }
}
fn put_words(out: &mut Vec<u8>, words: &[Word]) {
    out.extend_from_slice(&(words.len() as u16).to_le_bytes());
    for w in words {
        out.extend_from_slice(&w.to_le_bytes())
    }
}

/// ```text
/// who   = flags u16, has u8 (1: whose, 2: came), whose 32?, came (32, i64)?,
///         n u16, n of (place, id 32)      where they were let in, each with the tied loan that it hangs on, or zeros
///         n u16, n of (set u32, until i64)
///         n u16, n ids (32 each)          the powers that name them
/// power = party                           whom it names
///         flags u8    1: `*`, 2: lent from `me`, 4: lent from a power, 8: tied, 16: ends with its person, 32: its words came by a role's name
///         lends u8    how many loans may follow, 8 where it doesn't say
///         until i64   `NEVER` without one
///         words u32, n u16, n words of apps (u32 each)
///         except: words u32, n u16, n words of apps (u32 each)     both nothing without `*`
///         place
///         lender party                    with flag 2 or 4
///         from 32                         with flag 4
///         n u16, n laws (32 each)
///         n u16, n of (of, any)           on what conditions: the name of a kind and its values, each with its size before it (u16), and so has `any` as a whole;
///                                         or no name, and what is counted (`COUNTED`)
/// topic = has u8 (1: a history of its own, 2: says itself who orders it, 4: program, 8: owner), program 32?, owner party?,
///         n u16, n of (word u32, lend u8: 0 any, 1 once, 2 never)
/// place = size u16, name
/// party = 1, set u32 | 2, person 32 | 3, key 32
/// ```
impl Row {
    pub fn read(b: &[u8]) -> Option<Row> {
        let mut r = Reader::new(b);
        let flags = r.u16();
        let has = r.u8();
        let whose = (has & 1 != 0).then(|| r.id());
        let came = (has & 2 != 0).then(|| (r.id(), r.i64()));
        let inside = (0..r.u16()).map_while(|_| r.1.then(|| (r.bytes().to_vec(), r.id()))).collect();
        let sets = (0..r.u16()).map_while(|_| r.1.then(|| (r.u32(), r.i64()))).collect();
        let may = r.ids();
        (r.done() && has < 4).then_some(Row { flags, whose, came, inside, sets, may })
    }
    pub fn write(&self) -> Vec<u8> {
        let mut o = Vec::new();
        o.extend_from_slice(&self.flags.to_le_bytes());
        o.push(self.whose.is_some() as u8 | (self.came.is_some() as u8) << 1);
        if let Some(whose) = &self.whose {
            o.extend_from_slice(whose)
        }
        if let Some((through, at)) = &self.came {
            o.extend(through);
            o.extend_from_slice(&at.to_le_bytes())
        }
        o.extend_from_slice(&(self.inside.len() as u16).to_le_bytes());
        for (place, tie) in &self.inside {
            put(&mut o, place);
            o.extend(tie)
        }
        o.extend_from_slice(&(self.sets.len() as u16).to_le_bytes());
        for (s, u) in &self.sets {
            o.extend_from_slice(&s.to_le_bytes());
            o.extend_from_slice(&u.to_le_bytes())
        }
        put_ids(&mut o, &self.may);
        o
    }
}
impl Power {
    pub fn key(id: &Id) -> Vec<u8> {
        [&[POWER][..], id].concat()
    }
    pub fn read(b: &[u8]) -> Option<Power> {
        let mut r = Reader::new(b);
        let who = r.who();
        let (flags, lends, until) = (r.u8(), r.u8(), r.i64());
        let (words, apps) = (r.u32(), r.words());
        let (but, but_apps) = (r.u32(), r.words());
        let place = r.bytes().to_vec();
        let all = flags & 1 != 0;
        let loan = match flags & 6 {
            0 => None,
            from => {
                let lender = r.who();
                r.1 &= from != 6 && !matches!(lender, Who::Set(_));
                Some(Loan { lender, from: if from == 2 { LentFrom::Me } else { LentFrom::Row(r.id()) }, tied: flags & 8 != 0 })
            }
        };
        let laws = r.ids();
        let only = r.narrowings();
        let known = flags < 64
            && only.iter().all(|n| n.of != COUNTED || n.any.len() == COUNT)
            && only.iter().map(|n| 4 + n.of.len() + n.any.len()).sum::<usize>() <= MAX_ONLY_BYTES
            && (loan.is_some() || flags & 8 == 0)
            && (all || (but == 0 && but_apps.is_empty()))
            && (words | but) >> EVERY == 0
            && apps.iter().chain(&but_apps).all(|w| *w >= FIRST_APP);
        (r.done() && known).then_some(Power { who, all, words, apps, but, but_apps, until, lends, ends: flags & 16 != 0, role: flags & 32 != 0, place, laws, only, loan })
    }
    pub fn write(&self) -> Vec<u8> {
        let mut o = Vec::from(&self.who.key()[1..]);
        let (from, tied) = match &self.loan {
            None => (0, false),
            Some(loan) => (if loan.from == LentFrom::Me { 2 } else { 4 }, loan.tied),
        };
        o.push(self.all as u8 | from | (tied as u8) << 3 | (self.ends as u8) << 4 | (self.role as u8) << 5);
        o.push(self.lends);
        o.extend_from_slice(&self.until.to_le_bytes());
        o.extend_from_slice(&self.words.to_le_bytes());
        put_words(&mut o, &self.apps);
        o.extend_from_slice(&self.but.to_le_bytes());
        put_words(&mut o, &self.but_apps);
        put(&mut o, &self.place);
        if let Some(loan) = &self.loan {
            o.extend(&loan.lender.key()[1..]);
            if let LentFrom::Row(id) = &loan.from {
                o.extend(id)
            }
        }
        put_ids(&mut o, &self.laws);
        put_narrowings(&mut o, &self.only);
        o
    }
}
/// The rules of a place, as `authority-rows.ts` writes them from the registers:
///
/// ```text
/// rules = n u8, then n rules by their ids in ascending order, each id once
/// rule  = id      32 bytes
///         flags   u8     1: fixed, 2: every word of an app and every act
///         words   u32    bits of the runtime's words: `read` 0 … `moderate` 11, `vouch` 12, `enter` 13, `host` 14, `renew` 15. `*` has those of all words that
///                        can be given, and neither `enter` nor `renew`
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
        o.extend_from_slice(&rule.id);
        o.push(rule.fixed as u8 | ((rule.apps == Apps::All) as u8) << 1);
        o.extend_from_slice(&rule.words.to_le_bytes());
        o.extend_from_slice(&rule.to.to_le_bytes());
        o.push(some.len() as u8);
        for w in some {
            o.extend_from_slice(&w.to_le_bytes())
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
                        o.extend_from_slice(&n.to_le_bytes())
                    }
                    o.extend_from_slice(&[a.keys, a.says]);
                    for some in way.voices() {
                        o.push(some.len() as u8);
                        for whom in some {
                            let (kind, n) = match whom {
                                Whom::Set(n) => (0, n),
                                Whom::Word(w) => (1, w),
                            };
                            o.push(kind);
                            o.extend_from_slice(&n.to_le_bytes())
                        }
                    }
                }
            }
        }
    }
    o
}

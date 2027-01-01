//! What each entry does (docs/HOMOMORPHIC.md §12.4). `run` is a function of the config, the state and the entry, and gives the changes or why there are none.
use crate::ceremony::Ceremony;
use crate::entry::Entry;
use crate::state::{at, bytes, text, Draft, Path, State, Writes};
use crate::subject::{Epoch, Job, Key, Label, Phase, Stage, Subject};
use crate::tally::{self, bit, Digest, Tally, Vote, TOGETHER};
use crate::{No, AGAIN, AUTHOR, BOX, CONTENT, DIFFERS, EARLY, EPOCH, KNOWN, MALFORMED, RANK, SCOPE, TURN, UNKNOWN};
use chronolog_he::bgv::possible;
use chronolog_he::ceremony::{box_count, box_digest, box_open_with_coins, domain_id, eid, opened_digest, roster_digest, seed_commit, window_lid, DAY_MS};
use chronolog_he::codec::*;
use chronolog_he::hash::h;
use chronolog_he::lkem::{lk_decaps, lk_secret, LkPublic, LkSecret};
use chronolog_he::params::Set;
use chronolog_he::records::*;
use chronolog_he::HeError;

type Res<T = ()> = Result<T, No>;

/// Where the program stands, and its config.
pub struct Ctx {
    pub log: [u8; 32],
    /// The `domainId` of the `he` domain itself.
    pub me: [u8; 32],
    pub config: HeConfig,
}
impl Ctx {
    /// Refuses a config with an epoch whose `eid` is not that of its roster, number and this domain.
    pub fn new(log: [u8; 32], domain: &str, config: &[u8]) -> Result<Self, HeError> {
        let (me, config) = (domain_id(&log, domain), HeConfig::decode(config)?);
        let named = config.epochs.iter().all(|e| e.eid == eid(&me, e.number, &roster_digest(e.f, &e.seats)));
        if named { Ok(Ctx { log, me, config }) } else { Err(HeError::NotCanonical) }
    }
    /// The length of the windows of a domain that has any.
    fn windows(&self, domain: &[u8; 32]) -> Option<u32> {
        self.config.windows.iter().find(|w| domain_id(&self.log, &w.domain) == *domain).map(|w| w.window_ms)
    }
}
pub struct Fact<'a> {
    /// The key that signed the entry.
    pub author: Option<[u8; 32]>,
    pub at_ms: u64,
    pub payload: &'a [u8],
}

/// As many epochs as there are at once, with those that are being taken away: more than that do not begin.
pub const KEPT: u32 = 16;
/// Values in one row of `values`.
pub const VALUES: usize = 1_024;
/// How many rows of an epoch that is over one entry takes away: more than any of its kind brings, so they always come to an end.
pub fn swept(entry: &Entry) -> u32 {
    16 + match entry {
        Entry::HeUnseal(m) => m.kems.len() as u32,
        Entry::HeResult(m) => m.values.iter().map(Vec::len).sum::<usize>().div_ceil(VALUES) as u32,
        _ => 0,
    }
}
/// What `sweep` has a number for.
const TABLES: [&str; 10] = ["epoch", "failed", "root", "key", "label", "open", "result", "values", "refused", "of"];

/// What a tally is about, beside the name that it belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Part,
    Round1,
    Round2,
    Reseal,
    Reveal,
    Share,
    /// Tally 0 the public key, 1 the sum of round 1, 2 the relinearisation key.
    Confirm,
    /// A job's header, or that it is refused.
    Header,
    Result,
    Seen,
}
impl Kind {
    /// What a seat can ask for what is settled. `HeSeen` settles a question, which is then there or refused.
    pub const ASKED: [(&'static str, Kind); 9] = [
        ("part", Kind::Part),
        ("rkg1", Kind::Round1),
        ("rkg2", Kind::Round2),
        ("reseal", Kind::Reseal),
        ("reveal", Kind::Reveal),
        ("share", Kind::Share),
        ("confirm", Kind::Confirm),
        ("header", Kind::Header),
        ("result", Kind::Result),
    ];
}

fn held(number: u64, name: &'static str) -> Path {
    vec![text("held"), bytes(number.to_be_bytes()), text(name)]
}
fn votes_at(number: u64, of: &[u8; 32], kind: Kind, part: u32) -> Path {
    [held(number, "votes"), vec![bytes([&of[..], &[kind as u8], &(part as u16).to_be_bytes()].concat())]].concat()
}
fn root_key(domain: &[u8; 32], day: u64, window_ms: u32, seat: u8) -> Vec<u8> {
    [&domain[..], &day.to_be_bytes(), &window_ms.to_be_bytes(), &[seat]].concat()
}
/// What is settled is the whole of a post but its seat: this is over the record with seat 0 (`postDigest` in packages/he/src/state.ts).
pub fn post(name: &str, record: &impl Record) -> Digest {
    h("post", &[name.as_bytes(), &[0], &record.encode()].concat())
}
fn content_hash(name: &str) -> [u8; 32] {
    let digits = name.as_bytes().split_at("cas:sha256-".len()).1;
    let value = |d: u8| if d.is_ascii_digit() { d - b'0' } else { d - b'a' + 10 };
    core::array::from_fn(|i| value(digits[2 * i]) << 4 | value(digits[2 * i + 1]))
}

pub fn run(ctx: &Ctx, state: &dyn State, fact: &Fact) -> Res<Writes> {
    let entry = Entry::decode(fact.payload)?;
    let mut f = Fold { ctx, draft: Draft::new(state), now: fact.at_ms, author: fact.author, kept: Vec::new(), all: 0 };
    f.look(swept(&entry));
    match entry {
        Entry::HeDeal(m) => f.deal(m),
        Entry::HeCheck(m) => f.check(m),
        Entry::HeComplain(m) => f.complain(m),
        Entry::HeOpen(m) => f.open(m),
        Entry::HePass(m) => f.pass(m),
        Entry::HeLack(m) => f.lack(m),
        Entry::HeHand(m) => f.hand(m),
        Entry::HeSeen(m) => f.seen(m),
        Entry::HeSubsetMsg(m) => f.subset(m),
        Entry::HeConfirm(m) => f.confirm(m),
        Entry::HeDayRoot(m) => f.day_root(m),
        Entry::HeWant(m) => f.want(m),
        Entry::HeReveal(m) => f.reveal(m),
        Entry::HeUnseal(m) => f.unseal(m),
        Entry::HeHeader(m) => f.header(m),
        Entry::HeRefuse(m) => f.refuse(m),
        Entry::HeShare(m) => f.share(m),
        Entry::HeResult(m) => f.result(m),
    }?;
    Ok(f.draft.writes)
}

/// The state as a seat asks for it, without an entry (`message.rs`).
pub fn reader<'a>(ctx: &'a Ctx, state: &'a dyn State) -> Fold<'a> {
    Fold { ctx, draft: Draft::new(state), now: 0, author: None, kept: Vec::new(), all: 0 }
}

pub struct Fold<'a> {
    ctx: &'a Ctx,
    draft: Draft<'a>,
    now: u64,
    author: Option<[u8; 32]>,
    /// The numbers of the epochs that are kept and did not end, ascending.
    kept: Vec<u64>,
    /// How many there are, with those that did.
    all: u32,
}

/// An epoch's ceremony, with its bytes as they were.
struct Loaded {
    all: Ceremony,
    was: Option<(Epoch, Vec<u8>, Vec<u8>)>,
}

impl Fold<'_> {
    // ---- epochs, and what goes with them ----

    /// Which epochs there are. Of one that is over it takes away some rows: all of them would be too much for one entry.
    fn look(&mut self, most: u32) {
        let mut over = Vec::new();
        for key in self.draft.keys_before(&[text("ends")], KEPT) {
            self.all += 1;
            let (end, number) = key.split_at(8);
            let [end, number] = [end, number].map(|b| u64::from_be_bytes(b.try_into().expect("8 bytes")));
            if self.now >= Epoch::gone(end) { over.push((end, number)) } else { self.kept.push(number) }
        }
        self.kept.sort_unstable();
        let Some(&(end, number)) = over.iter().min() else { return };
        let sweep = vec![text("sweep"), bytes(number.to_be_bytes())];
        let rows = self.draft.keys_before(&sweep, most);
        if rows.len() < most as usize {
            self.draft.cut(sweep);
            self.draft.cut(vec![text("held"), bytes(number.to_be_bytes())]);
            self.draft.drop_row(at("ends", [end.to_be_bytes(), number.to_be_bytes()].concat()));
            self.draft.set(at("past", number.to_be_bytes()), &1u8.into());
        } else {
            for row in &rows {
                self.draft.drop_row([&sweep[..], &[bytes(row.clone())]].concat());
            }
        }
        for row in rows {
            self.draft.drop_row(at(TABLES[row[0] as usize], &row[1..]));
        }
    }
    fn epoch(&self, number: u64) -> Option<Epoch> {
        if !self.kept.contains(&number) {
            return None;
        }
        self.draft.own(&held(number, "is")).map(|b| Epoch::read(&b))
    }
    fn epochs(&self) -> Vec<Epoch> {
        self.kept.iter().filter_map(|n| self.epoch(*n)).collect()
    }
    fn epoch_named(&self, eid: &[u8; 32]) -> Option<Epoch> {
        match self.subject(eid) {
            Some(Subject::Epoch(number)) => self.epoch(number),
            _ => None,
        }
    }
    /// The ready epoch whose days have this one. There is one at most: no epoch gets ready that shares a day with another.
    fn epoch_of_day(&self, day: u64) -> Option<Epoch> {
        self.epochs().into_iter().find(|e| e.phase == Phase::Ready && e.has_day(day))
    }
    fn free(&self, epoch: &Epoch) -> bool {
        !self.epochs().iter().any(|e| e.number != epoch.number && e.phase == Phase::Ready && e.shares_days(epoch))
    }
    /// That the seat's device signed this, and the seat is not convicted.
    fn signed(&self, e: &Epoch, seat: u8) -> Res {
        let its = e.ids.get(seat as usize).is_some_and(|id| self.author == Some(*id));
        if its && e.convicted & bit(seat) == 0 { Ok(()) } else { Err(AUTHOR) }
    }

    // ---- rows ----

    /// A row outside `held`, which goes with its epoch.
    fn publish(&mut self, number: u64, table: &'static str, key: &[u8], value: &Val) {
        let code = TABLES.iter().position(|t| *t == table).expect("a table that is swept") as u8;
        self.draft.set(at(table, key), value);
        self.draft.set(vec![text("sweep"), bytes(number.to_be_bytes()), bytes([&[code][..], key].concat())], &1u8.into());
    }
    fn subject(&self, name: &[u8; 32]) -> Option<Subject> {
        self.draft.own(&at("of", name)).map(|b| Subject::read(&b))
    }
    fn keep(&mut self, name: &[u8; 32], subject: &Subject) {
        self.publish(subject.epoch(), "of", name, &subject.write().into());
    }
    fn key(&self, kid: &[u8; 32]) -> Option<Key> {
        match self.subject(kid) {
            Some(Subject::Key(k)) => Some(k),
            _ => None,
        }
    }
    fn label(&self, lid: &[u8; 32]) -> Option<Label> {
        match self.subject(lid) {
            Some(Subject::Label(l)) => Some(l),
            _ => None,
        }
    }
    fn job(&self, job: &[u8; 32]) -> Res<(Job, Epoch)> {
        let Some(Subject::Job(j)) = self.subject(job) else { return Err(UNKNOWN) };
        let e = self.epoch(j.epoch).ok_or(EPOCH)?;
        Ok((j, e))
    }
    fn refused(&mut self, number: u64, name: &[u8; 32], why: &'static str) {
        self.publish(number, "refused", name, &map(vec![("why", why.into())]));
    }
    fn declares(&self, content: &str) -> Res {
        if self.draft.declared(&content_hash(content)) { Ok(()) } else { Err(CONTENT) }
    }

    // ---- what f + 1 say (§5.5) ----

    /// Counts a seat's posts on some tallies, by rising number. Whether any is its first there, and how many got settled. Whoever had said something else than what settles, or does
    /// so afterwards, signed a contradiction, which is kept.
    fn count(&mut self, e: &Epoch, of: &[u8; 32], kind: Kind, seat: u8, items: &[(u32, Digest)]) -> (bool, u32) {
        let (quorum, mut first, mut settled, mut against) = (e.committee().quorum(), false, 0, Vec::new());
        for part in items.chunk_by(|a, b| a.0 / TOGETHER == b.0 / TOGETHER) {
            let row = votes_at(e.number, of, kind, part[0].0 / TOGETHER);
            let mut all = tally::read(self.draft.own(&row));
            for (i, digest) in part {
                let vote = all[(i % TOGETHER) as usize].vote(seat, *digest, quorum);
                first |= vote != Vote::Again;
                match vote {
                    Vote::Settles { against: others } => {
                        settled += 1;
                        against.extend(others);
                    }
                    Vote::Late { same: false } => against.push((seat, *digest)),
                    _ => {}
                }
            }
            self.draft.set_own(row, &tally::write(&all));
        }
        for (seat, digest) in against {
            let row = at("dissent", [&of[..], &[seat]].concat());
            if !self.draft.has(&row) {
                self.draft.set(row, &(&digest).into());
            }
        }
        (first, settled)
    }
    /// One post on one subject: whether it settles it.
    fn settles(&mut self, e: &Epoch, of: &[u8; 32], kind: Kind, nth: u32, seat: u8, digest: Digest) -> Res<bool> {
        match self.count(e, of, kind, seat, &[(nth, digest)]) {
            (true, settled) => Ok(settled == 1),
            _ => Err(AGAIN),
        }
    }
    /// What is settled of tallies `0..count`.
    fn settled(&self, number: u64, of: &[u8; 32], kind: Kind, count: u32) -> Vec<Option<Digest>> {
        let parts = (0..count.div_ceil(TOGETHER)).flat_map(|part| tally::read(self.draft.own(&votes_at(number, of, kind, part))));
        parts.take(count as usize).map(|t: Tally| t.settled().copied()).collect()
    }
    /// The same of a key, label or job by its name, without an entry. None if it was not taken in.
    pub fn settled_of(&self, name: &[u8; 32], kind: Kind) -> Option<Vec<Option<Digest>>> {
        let number = self.subject(name)?.epoch();
        let count = match kind {
            Kind::Confirm => 3,
            Kind::Header | Kind::Result => 1,
            _ => Epoch::read(&self.draft.own(&held(number, "is"))?).committee().subsets(),
        };
        Some(self.settled(number, name, kind, count))
    }
    /// The seeds of an open label.
    fn seeds(&self, e: &Epoch, lid: &[u8; 32]) -> Vec<[u8; 32]> {
        self.settled(e.number, lid, Kind::Reveal, e.committee().subsets()).into_iter().map(|s| s.expect("every subset is settled")).collect()
    }
    fn members(&self, e: &Epoch, seat: u8, items: &[(u32, Digest)]) -> Res {
        let c = e.committee();
        if items.iter().all(|(rank, _)| c.is_member(*rank, seat)) { Ok(()) } else { Err(RANK) }
    }

    // ---- the ceremony (§5.4) ----

    /// Also of an epoch that ended, as long as it is there.
    pub fn ceremony(&self, number: u64) -> Option<Ceremony> {
        let epoch = Epoch::read(&self.draft.own(&held(number, "is"))?);
        let [slots, complaints] = ["ranks", "complaints"].map(|name| self.draft.long(&held(number, name), &[]).unwrap_or_default());
        Some(Ceremony::read(epoch, &slots, &complaints))
    }
    fn load(&self, number: u64) -> Res<Loaded> {
        if !self.kept.contains(&number) {
            return Err(EPOCH);
        }
        let all = self.ceremony(number).ok_or(EPOCH)?;
        let was = Some((all.epoch.clone(), all.write_slots(), all.write_complaints()));
        Ok(Loaded { all, was })
    }
    /// The epoch's ceremony, which begins with this entry if it has not yet.
    fn begun(&mut self, number: u64) -> Res<Loaded> {
        if self.kept.contains(&number) {
            return self.load(number);
        }
        let of = self.ctx.config.epochs.iter().find(|e| e.number == number).ok_or(EPOCH)?;
        let epoch = Epoch::of(of);
        let past = self.draft.has(&at("past", number.to_be_bytes())) || self.draft.has(&held(number, "is"));
        let now = of.begins_ms <= self.now && self.now < epoch.tail_end();
        if past || !now || self.all >= KEPT || !self.free(&epoch) {
            return Err(EPOCH);
        }
        for (seat, s) in of.seats.iter().enumerate() {
            self.draft.set_own([held(number, "eks"), vec![bytes([seat as u8])]].concat(), &s.ek);
        }
        self.draft.set(at("ends", [epoch.tail_end().to_be_bytes(), number.to_be_bytes()].concat()), &1u8.into());
        self.keep(&epoch.eid, &Subject::Epoch(number));
        self.kept.push(number);
        Ok(Loaded { all: Ceremony::new(epoch), was: None })
    }
    /// Writes what differs, and says whether the epoch is ready or has failed.
    fn store(&mut self, Loaded { mut all, was }: Loaded) {
        let number = all.epoch.number;
        if all.epoch.phase == Phase::Dealing {
            if let Some(why) = all.failure() {
                all.epoch.phase = Phase::Failed;
                self.publish(number, "failed", &number.to_be_bytes(), &map(vec![("why", why.into())]));
            } else if all.complete() && self.free(&all.epoch) {
                all.epoch.phase = Phase::Ready;
                let e = &all.epoch;
                let row = map(vec![
                    ("eid", (&e.eid).into()),
                    ("f", e.f.into()),
                    ("n", e.n().into()),
                    ("startDay", e.start_day.into()),
                    ("days", e.days.into()),
                    ("tailDays", e.tail_days.into()),
                ]);
                self.publish(number, "epoch", &number.to_be_bytes(), &row);
            }
            // Nothing can be complained of any more
            if all.epoch.phase != Phase::Dealing {
                self.draft.cut(held(number, "deals"));
            }
        }
        let (epoch, slots, complaints) = match &was {
            Some((epoch, slots, complaints)) => (Some(epoch), Some(&slots[..]), Some(&complaints[..])),
            None => (None, None, None),
        };
        self.draft.set_long(&held(number, "ranks"), &[], slots, &all.write_slots());
        self.draft.set_long(&held(number, "complaints"), &[], complaints, &all.write_complaints());
        if epoch != Some(&all.epoch) {
            self.draft.set_own(held(number, "is"), &all.epoch.write());
        }
    }
    fn deal_key(dealer: u8, deal: u32) -> Vec<u8> {
        [&[dealer][..], &deal.to_be_bytes()].concat()
    }

    fn deal(&mut self, m: HeDeal) -> Res {
        let mut c = self.begun(m.epoch)?;
        self.signed(&c.all.epoch, m.seat)?;
        c.all.deal(&m)?;
        // Also of subsets that are dealt again meanwhile: a box is judged as it was dealt
        let mut kept = vec![];
        kept.extend((m.commits.len() as u16).to_le_bytes());
        for (rank, commit) in &m.commits {
            kept.extend((*rank as u16).to_le_bytes());
            kept.extend(commit);
        }
        for (to, bx) in &m.boxes {
            kept.push(*to);
            kept.extend(box_digest(bx));
        }
        self.draft.set_long(&held(m.epoch, "deals"), &Self::deal_key(m.seat, m.deal), None, &kept);
        self.store(c);
        Ok(())
    }
    fn lacks_at(number: u64, seat: u8) -> Path {
        [held(number, "lacks"), vec![bytes([seat])]].concat()
    }
    pub fn lacks(&self, number: u64, seat: u8) -> Vec<u32> {
        let row = self.draft.own(&Self::lacks_at(number, seat)).unwrap_or_default();
        row.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]]).into()).collect()
    }
    fn check(&mut self, m: HeCheck) -> Res {
        let mut c = self.load(m.epoch)?;
        self.signed(&c.all.epoch, m.seat)?;
        let (stood, lack) = (c.all.epoch.checked & bit(m.seat) != 0, Self::lacks_at(m.epoch, m.seat));
        let lacked = self.draft.has(&lack);
        c.all.check(m.seat, &m.seen)?;
        if stood && !lacked {
            return Err(AGAIN);
        }
        if lacked {
            self.draft.drop_row(lack);
        }
        self.store(c);
        Ok(())
    }
    fn complain(&mut self, m: HeComplain) -> Res {
        let mut c = self.load(m.epoch)?;
        self.signed(&c.all.epoch, m.seat)?;
        if m.dealer >= c.all.epoch.n() {
            return Err(BOX);
        }
        c.all.complain(m.seat, m.dealer, m.deal)?;
        self.store(c);
        Ok(())
    }
    fn pass(&mut self, m: HePass) -> Res {
        // It may be the first that is heard of an epoch: nobody dealt
        let mut c = self.begun(m.epoch)?;
        self.signed(&c.all.epoch, m.seat)?;
        if m.dealer >= c.all.epoch.n() {
            return Err(TURN);
        }
        c.all.pass(m.seat, m.dealer, &m.on)?;
        self.store(c);
        Ok(())
    }
    fn open(&mut self, m: HeOpen) -> Res {
        let mut c = self.load(m.epoch)?;
        self.signed(&c.all.epoch, m.dealer)?;
        if c.all.epoch.phase != Phase::Dealing {
            return Err(EPOCH);
        }
        let of = c.all.complaint(m.dealer, m.deal, m.to).ok_or(BOX)?.clone();
        let dealt = self.draft.long(&held(m.epoch, "deals"), &Self::deal_key(m.dealer, m.deal)).ok_or(BOX)?;
        let (commits, boxes) = dealt[2..].split_at(34 * u16::from_le_bytes([dealt[0], dealt[1]]) as usize);
        let hash = boxes.chunks_exact(33).find(|b| b[0] == m.to).ok_or(BOX)?;
        if box_digest(&m.bx) != hash[1..] {
            return Err(BOX);
        }
        // The seeds that the box has to have, by the commitments of its own deal, also where a subset was voided since. Otherwise a complaint of a wrong seed would convict the honest
        // seat that made it, once that subset is gone
        let owed = commits.chunks_exact(34).map(|b| (u32::from(u16::from_le_bytes([b[0], b[1]])), &b[2..])).filter(|(rank, _)| c.all.is_member(*rank, m.to));
        let owed: Vec<(u32, &[u8])> = owed.collect();
        let ek = self.draft.own(&[held(m.epoch, "eks"), vec![bytes([m.to])]].concat()).expect("a key for each seat");
        let ek: &[u8; 1184] = ek.as_slice().try_into().expect("1,184 bytes");
        let eid = c.all.epoch.eid;
        let right = match box_open_with_coins(&eid, m.dealer, m.to, ek, &m.coins, &m.bx, owed.len()) {
            Ok(seeds) => seeds.iter().zip(&owed).all(|(seed, (rank, commit))| seed_commit(&eid, *rank, seed) == **commit),
            Err(_) => false,
        };
        let guilty = if right { m.to } else { m.dealer };
        c.all.decide(&of, Some(guilty));
        let row = at("convicted", [&m.epoch.to_be_bytes()[..], &[guilty]].concat());
        self.draft.set(row, &map(vec![("dealer", m.dealer.into()), ("deal", m.deal.into()), ("to", m.to.into())]));
        self.store(c);
        Ok(())
    }
    /// An epoch that is ready, and a seat of it that signed this and is in these subsets.
    fn in_ready(&self, number: u64, seat: u8, ranks: &[u32]) -> Res<Epoch> {
        let e = self.epoch(number).ok_or(EPOCH)?;
        self.signed(&e, seat)?;
        if e.phase != Phase::Ready {
            return Err(EPOCH);
        }
        let c = e.committee();
        if ranks.iter().all(|r| c.is_member(*r, seat)) { Ok(e) } else { Err(RANK) }
    }
    fn lack(&mut self, m: HeLack) -> Res {
        self.in_ready(m.epoch, m.seat, &m.ranks)?;
        if self.lacks(m.epoch, m.seat) == m.ranks {
            return Err(AGAIN);
        }
        let row: Vec<u8> = m.ranks.iter().flat_map(|r| (*r as u16).to_le_bytes()).collect();
        self.draft.set_own(Self::lacks_at(m.epoch, m.seat), &row);
        Ok(())
    }
    /// It changes nothing: it is for its receiver, who holds the seeds against the commitments.
    fn hand(&mut self, m: HeHand) -> Res {
        self.in_ready(m.epoch, m.seat, &m.ranks)?;
        let lacked = self.lacks(m.epoch, m.to);
        if m.to == m.seat || !m.ranks.iter().all(|r| lacked.contains(r)) {
            return Err(RANK);
        }
        if box_count(m.bx.len()) == Some(m.ranks.len()) { Ok(()) } else { Err(BOX) }
    }

    // ---- what programs ask (§12.2) ----

    /// Counts that a seat saw the row. What is asked for stays open until `f + 1` did.
    fn saw(&mut self, e: &Epoch, m: &HeSeen) -> Res<bool> {
        self.signed(e, m.seat)?;
        let all = post("HeSeen", &HeSeen { seat: 0, ..m.clone() });
        let settled = self.settles(e, &all, Kind::Seen, 0, m.seat, all)?;
        if settled {
            self.draft.drop_row(votes_at(e.number, &all, Kind::Seen, 0));
        }
        Ok(settled)
    }
    fn stood_in(&self, scope: &Scope, m: &HeSeen) -> bool {
        scope.domain == domain_id(&self.ctx.log, &m.domain) && scope.topic == m.topic
    }
    fn is_new(&self, name: &[u8; 32]) -> Res {
        if self.draft.has(&at("of", name)) || self.draft.has(&at("refused", name)) { Err(KNOWN) } else { Ok(()) }
    }
    fn seen(&mut self, m: HeSeen) -> Res {
        match m.kind.as_str() {
            "key" => self.key_seen(m),
            "label" => self.label_seen(m),
            _ => self.job_seen(m),
        }
    }
    fn key_seen(&mut self, m: HeSeen) -> Res {
        let r = KeyRequest::decode(&m.row).map_err(|_| MALFORMED)?;
        // No row says so: whoever copied somebody's request into a topic of their own could have it refused with that
        if !self.stood_in(&r.scope, &m) {
            return Err(SCOPE);
        }
        let kid = r.kid();
        self.is_new(&kid)?;
        let e = self.epoch_named(&r.eid).ok_or(EPOCH)?;
        if !self.saw(&e, &m)? {
            return Ok(());
        }
        let in_time = e.phase == Phase::Ready && self.now.saturating_add(r.life) <= e.tail_end();
        if !in_time {
            self.refused(e.number, &kid, "ended");
        } else if !r.shape(e.committee().subsets()).is_ok_and(|shape| possible(&shape)) {
            self.refused(e.number, &kid, "bound");
        } else {
            let key = Key {
                epoch: e.number,
                set: r.set,
                domain: r.scope.domain,
                topic: r.scope.topic,
                dmax: r.dmax,
                jobs: r.jobs,
                least: r.min_contributions,
                life: r.life,
                settled: [0; 3],
                sums: [None, None, None],
                ends: None,
            };
            self.keep(&kid, &Subject::Key(key));
        }
        Ok(())
    }
    /// The label of an epoch in its tail that this request's is, as long as it waits for its condition and was not handed over (§6.7).
    fn to_hand_over(&self, r: &LabelRequest) -> Option<([u8; 32], Label)> {
        self.epochs().into_iter().filter(|e| e.phase == Phase::Ready && self.now >= e.days_end()).find_map(|e| {
            let lid = LabelRequest { eid: e.eid, ..r.clone() }.lid();
            let label = self.label(&lid).filter(|l| !l.window && l.counts && !l.open && l.next.is_none())?;
            Some((lid, label))
        })
    }
    fn label_seen(&mut self, m: HeSeen) -> Res {
        let r = LabelRequest::decode(&m.row).map_err(|_| MALFORMED)?;
        if !self.stood_in(&r.scope, &m) {
            return Err(SCOPE);
        }
        let label = |epoch| Label { epoch, window: false, settled: 0, counts: false, shown: 0, open: false, next: None, resealed: 0 };
        if let Some((old, was)) = self.to_hand_over(&r) {
            // The seats of the epoch in force take it over, under a name with their eid
            let e = self.epoch_of_day(self.now / DAY_MS).ok_or(EPOCH)?;
            let lid = LabelRequest { eid: e.eid, ..r }.lid();
            self.is_new(&lid)?;
            if self.saw(&e, &m)? {
                self.keep(&lid, &Subject::Label(label(e.number)));
                self.keep(&old, &Subject::Label(Label { next: Some(lid), ..was }));
            }
            return Ok(());
        }
        let lid = r.lid();
        self.is_new(&lid)?;
        let e = self.epoch_named(&r.eid).ok_or(EPOCH)?;
        if self.saw(&e, &m)? {
            if e.phase == Phase::Ready && self.now < e.days_end() {
                self.keep(&lid, &Subject::Label(label(e.number)));
            } else {
                self.refused(e.number, &lid, "ended");
            }
        }
        Ok(())
    }
    fn job_seen(&mut self, m: HeSeen) -> Res {
        let j = chronolog_he::circuit::Job::decode(&m.row).map_err(|_| MALFORMED)?;
        let name = job_ref(&m.topic, &m.path, &m.row);
        self.is_new(&name)?;
        // A key counts once its row is there. Of one that is not here nothing says the epoch, so the seats in force answer
        let key = self.key(&j.kid).filter(|k| k.ends.is_some());
        let e = match &key {
            Some(k) => self.epoch(k.epoch),
            None => self.epoch_of_day(self.now / DAY_MS),
        };
        let e = e.ok_or(EPOCH)?;
        if !self.saw(&e, &m)? {
            return Ok(());
        }
        let Some(key) = key.filter(|k| k.domain == domain_id(&self.ctx.log, &m.domain) && k.topic == m.topic) else {
            self.refused(e.number, &name, "scope");
            return Ok(());
        };
        if key.ends.is_some_and(|ends| self.now >= ends) {
            self.refused(e.number, &name, "ended");
            return Ok(());
        }
        let job = Job { epoch: e.number, kid: j.kid, stage: Stage::Seen, header: [0; 32], inputs: 0, included: 0, bits: Vec::new(), count: 0, shared: 0 };
        self.keep(&name, &Subject::Job(job));
        Ok(())
    }

    // ---- keys and labels ----

    fn subset(&mut self, m: HeSubsetMsg) -> Res {
        let mut subject = self.subject(&m.reference).ok_or(UNKNOWN)?;
        let e = self.epoch(subject.epoch()).ok_or(EPOCH)?;
        self.signed(&e, m.seat)?;
        let (kind, settled) = match (&mut subject, m.kind.as_str()) {
            (Subject::Label(l), "lk-part") if !l.window => (Kind::Part, &mut l.settled),
            (Subject::Label(l), "reseal") if !l.window => {
                // The tail has begun, and the label that it goes to has its key
                let next = l.next.and_then(|next| self.label(&next)).is_some_and(|next| next.counts);
                if l.open || self.now < e.days_end() || !next {
                    return Err(EARLY);
                }
                (Kind::Reseal, &mut l.resealed)
            }
            (Subject::Key(k), "bgv-part") => (Kind::Part, &mut k.settled[0]),
            (Subject::Key(k), "rkg1") if k.set == Set::B13 => (Kind::Round1, &mut k.settled[1]),
            (Subject::Key(k), "rkg2") if k.set == Set::B13 => {
                // For two sums there would be two samples with the same errors
                if k.sums[1].is_none() {
                    return Err(EARLY);
                }
                (Kind::Round2, &mut k.settled[2])
            }
            _ => return Err(UNKNOWN),
        };
        self.members(&e, m.seat, &m.items)?;
        self.declares(&m.content)?;
        let (first, now) = self.count(&e, &m.reference, kind, m.seat, &m.items);
        if !first {
            return Err(AGAIN);
        }
        *settled += now;
        self.keep(&m.reference, &subject);
        Ok(())
    }
    fn confirm(&mut self, m: HeConfirm) -> Res {
        let subject = self.subject(&m.reference).ok_or(UNKNOWN)?;
        let e = self.epoch(subject.epoch()).ok_or(EPOCH)?;
        self.signed(&e, m.seat)?;
        let all = e.committee().subsets();
        let (nth, settled) = match (&subject, m.kind.as_str()) {
            (Subject::Label(l), "lk") if !l.window => (0, l.settled),
            (Subject::Key(k), "bgv") => (0, k.settled[0]),
            (Subject::Key(k), "rkg1") if k.set == Set::B13 => (1, k.settled[1]),
            (Subject::Key(k), "rlk") if k.set == Set::B13 => (2, k.settled[2]),
            _ => return Err(UNKNOWN),
        };
        if settled < all {
            return Err(EARLY);
        }
        self.declares(&m.content)?;
        let said = post("HeConfirm", &HeConfirm { seat: 0, ..m.clone() });
        if !self.settles(&e, &m.reference, Kind::Confirm, nth, m.seat, said)? {
            return Ok(());
        }
        match subject {
            Subject::Label(l) => {
                let row = map(vec![("kind", "named".into()), ("eid", (&e.eid).into()), ("pkid", (&m.digest).into()), ("cas", m.content.as_str().into())]);
                self.publish(e.number, "label", &m.reference, &row);
                self.keep(&m.reference, &Subject::Label(Label { counts: true, ..l }));
            }
            Subject::Key(mut k) => {
                k.sums[nth as usize] = Some((m.digest, m.content));
                let cas = match (&k.sums, k.set) {
                    ([Some(pk), _, Some(rlk)], Set::B13) => Some((pk.clone(), Some(rlk.1.clone()))),
                    ([Some(pk), ..], Set::B12) => Some((pk.clone(), None)),
                    _ => None,
                };
                if let Some(((pkid, cas), rlk)) = cas {
                    let ends = self.now.saturating_add(k.life).min(e.tail_end());
                    let mut row = vec![("pkid", (&pkid).into()), ("cas", cas.as_str().into()), ("endsMs", ends.into())];
                    if let Some(rlk) = &rlk {
                        row.push(("rlk", rlk.as_str().into()));
                    }
                    self.publish(e.number, "key", &m.reference, &map(row));
                    k.ends = Some(ends);
                }
                self.keep(&m.reference, &Subject::Key(k));
            }
            _ => unreachable!("only these have a sum"),
        }
        Ok(())
    }

    // ---- windows (§6.3) ----

    fn day_root(&mut self, m: HeDayRoot) -> Res {
        let e = self.in_ready(m.epoch, m.seat, &[])?;
        if self.ctx.windows(&m.domain) != Some(m.window_ms) {
            return Err(UNKNOWN);
        }
        if !e.has_day(m.day) {
            return Err(EPOCH);
        }
        let key = root_key(&m.domain, m.day, m.window_ms, m.seat);
        if self.draft.has(&at("root", key.clone())) {
            return Err(AGAIN);
        }
        self.publish(e.number, "root", &key, &map(vec![("root", (&m.root).into())]));
        Ok(())
    }
    /// Goes by the roots and not by the config, so what was sealed under another length than the one of now still opens.
    fn want(&mut self, m: HeWant) -> Res {
        let e = self.epoch_of_day(m.day).filter(|e| self.now < e.tail_end()).ok_or(EPOCH)?;
        let lid = window_lid(&e.eid, &m.domain, m.window_ms, m.day, m.window);
        self.is_new(&lid)?;
        // Without that many nobody can have sealed to it
        let roots = (0..e.n()).filter(|seat| self.draft.has(&at("root", root_key(&m.domain, m.day, m.window_ms, *seat)))).count();
        if roots < e.committee().quorum() {
            return Err(EARLY);
        }
        // A day of an epoch, so it is a time that there is
        let ends = m.day.saturating_mul(DAY_MS).saturating_add((u64::from(m.window) + 1) * u64::from(m.window_ms));
        let row = map(vec![
            ("kind", "window".into()),
            ("eid", (&e.eid).into()),
            ("domain", (&m.domain).into()),
            ("day", m.day.into()),
            ("window", m.window.into()),
            ("windowMs", m.window_ms.into()),
            ("endsMs", ends.into()),
        ]);
        self.publish(e.number, "label", &lid, &row);
        let label = Label { epoch: e.number, window: true, settled: 0, counts: false, shown: 0, open: false, next: None, resealed: 0 };
        self.keep(&lid, &Subject::Label(label));
        Ok(())
    }
    /// Whether a condition holds the seats judge, and not the program: it cannot see (§6.2).
    fn reveal(&mut self, m: HeReveal) -> Res {
        let mut epoch: Option<Epoch> = None;
        let mut first = false;
        for (lid, seeds) in &m.labels {
            let mut l = self.label(lid).filter(|l| l.window || l.counts).ok_or(UNKNOWN)?;
            let e = match epoch.take() {
                None => {
                    let e = self.epoch(l.epoch).ok_or(EPOCH)?;
                    self.signed(&e, m.seat)?;
                    e
                }
                Some(e) if e.number == l.epoch => e,
                _ => return Err(EPOCH),
            };
            self.members(&e, m.seat, seeds)?;
            // Also once it is open: a seed that is false says who lied
            let (new, settled) = self.count(&e, lid, Kind::Reveal, m.seat, seeds);
            first |= new;
            if settled > 0 {
                l.shown += settled;
                l.open = l.shown == e.committee().subsets();
                if l.open {
                    let digest = opened_digest(&self.seeds(&e, lid));
                    let row = self.draft.get(&at("label", lid)).expect("a label that counts has its row");
                    let Ok(Val::Map(mut fields)) = decode(&row) else { unreachable!("the program wrote it") };
                    fields.push(("open".into(), (&digest).into()));
                    self.publish(e.number, "label", lid, &Val::Map(fields));
                }
                self.keep(lid, &Subject::Label(l));
            }
            epoch = Some(e);
        }
        if first { Ok(()) } else { Err(AGAIN) }
    }
    /// The one place with ring arithmetic. What does not open is written down as that, for everybody alike.
    fn unseal(&mut self, m: HeUnseal) -> Res {
        let mut first = false;
        let mut opened: Vec<([u8; 32], (LkSecret, LkPublic))> = Vec::new();
        for kem in &m.kems {
            let l = self.label(&kem.lid).ok_or(UNKNOWN)?;
            if !l.open {
                return Err(EARLY);
            }
            let e = self.epoch(l.epoch).ok_or(EPOCH)?;
            let id = kem.box_id();
            if self.draft.has(&at("open", id)) {
                continue;
            }
            first = true;
            let i = match opened.iter().position(|(lid, _)| *lid == kem.lid) {
                Some(i) => i,
                None => {
                    opened.push((kem.lid, lk_secret(&kem.lid, &self.seeds(&e, &kem.lid))));
                    opened.len() - 1
                }
            };
            let (_, (sk, pk)) = &opened[i];
            let key = lk_decaps(sk, pk, kem);
            let row = map(vec![("lid", (&kem.lid).into()), ("key", key.as_ref().map_or(Val::Null, |k| k.into()))]);
            self.publish(e.number, "open", &id, &row);
        }
        if first { Ok(()) } else { Err(AGAIN) }
    }

    // ---- jobs (§10.3) ----

    fn header(&mut self, m: HeHeader) -> Res {
        let (mut j, e) = self.job(&m.job)?;
        self.signed(&e, m.seat)?;
        if j.stage != Stage::Seen {
            return Err(KNOWN);
        }
        self.declares(&m.content)?;
        let said = post("HeHeader", &HeHeader { seat: 0, ..m.clone() });
        if !self.settles(&e, &m.job, Kind::Header, 0, m.seat, said)? {
            return Ok(());
        }
        let mut k = self.key(&j.kid).ok_or(EPOCH)?;
        // By one count, in the order of the log, and before any share: of two jobs of which one fits, one is taken
        let why = if k.ends.is_none_or(|ends| self.now >= ends) {
            "ended"
        } else if m.included < k.least {
            "few"
        } else if k.jobs < 1 || m.coefficients > k.dmax {
            "budget"
        } else {
            k.jobs -= 1;
            k.dmax -= m.coefficients;
            self.keep(&j.kid, &Subject::Key(k));
            (j.stage, j.header) = (Stage::Taken, m.header);
            (j.inputs, j.included, j.bits, j.count) = (m.inputs, m.included, m.bits, m.coefficients);
            self.keep(&m.job, &Subject::Job(j));
            return Ok(());
        };
        self.refuse_job(&m.job, j, why);
        Ok(())
    }
    fn refuse_job(&mut self, name: &[u8; 32], j: Job, why: &'static str) {
        self.refused(j.epoch, name, why);
        self.keep(name, &Subject::Job(Job { stage: Stage::Done, ..j }));
    }
    fn refuse(&mut self, m: HeRefuse) -> Res {
        let (j, e) = self.job(&m.job)?;
        self.signed(&e, m.seat)?;
        if j.stage != Stage::Seen {
            return Err(KNOWN);
        }
        // On the same tally as headers: a seat says one of the two
        let said = post("HeRefuse", &HeRefuse { seat: 0, ..m });
        if self.settles(&e, &m.job, Kind::Header, 0, m.seat, said)? {
            self.refuse_job(&m.job, j, "job");
        }
        Ok(())
    }
    /// A job that was taken, of which this is the settled header.
    fn taken(&self, job: &[u8; 32], seat: u8, header: &[u8; 32]) -> Res<(Job, Epoch)> {
        let (j, e) = self.job(job)?;
        self.signed(&e, seat)?;
        match j.stage {
            Stage::Seen => Err(EARLY),
            Stage::Done => Err(KNOWN),
            Stage::Taken if j.header != *header => Err(DIFFERS),
            Stage::Taken => Ok((j, e)),
        }
    }
    fn share(&mut self, m: HeShare) -> Res {
        let (mut j, e) = self.taken(&m.job, m.seat, &m.header)?;
        self.members(&e, m.seat, &m.items)?;
        self.declares(&m.content)?;
        let (first, settled) = self.count(&e, &m.job, Kind::Share, m.seat, &m.items);
        if !first {
            return Err(AGAIN);
        }
        if settled > 0 {
            j.shared += settled;
            self.keep(&m.job, &Subject::Job(j));
        }
        Ok(())
    }
    fn result(&mut self, m: HeResult) -> Res {
        let (j, e) = self.taken(&m.job, m.seat, &m.header)?;
        if j.shared < e.committee().subsets() {
            return Err(EARLY);
        }
        if m.values.iter().map(Vec::len).sum::<usize>() != j.count as usize {
            return Err(DIFFERS);
        }
        let said = post("HeResult", &HeResult { seat: 0, ..m.clone() });
        if !self.settles(&e, &m.job, Kind::Result, 0, m.seat, said)? {
            return Ok(());
        }
        let row = map(vec![
            ("kid", (&j.kid).into()),
            ("header", (&j.header).into()),
            ("inputs", j.inputs.into()),
            ("included", j.included.into()),
            ("bits", j.bits.as_slice().into()),
            ("count", j.count.into()),
        ]);
        self.publish(e.number, "result", &m.job, &row);
        for (c, values) in m.values.concat().chunks(VALUES).enumerate() {
            let values = Val::Array(values.iter().map(|v| (*v).into()).collect());
            self.publish(e.number, "values", &[&m.job[..], &(c as u16).to_be_bytes()].concat(), &values);
        }
        self.keep(&m.job, &Subject::Job(Job { stage: Stage::Done, ..j }));
        Ok(())
    }
}

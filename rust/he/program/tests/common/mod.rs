//! An `he` domain in memory: its state, its seats with all their secrets, and what they post.
#![allow(dead_code)]
use chronolog_he::ceremony::*;
use chronolog_he::codec::*;
use chronolog_he::committee::Committee;
use chronolog_he_program::entry::Entry;
use chronolog_he_program::fold::{run, Ctx, Fact};
use chronolog_he_program::state::{at, State, Step};
use chronolog_he_program::No;
use std::collections::BTreeMap;

pub const LOG: [u8; 32] = [9; 32];
pub const HOUR: u64 = 3_600_000;
/// Every entry declares what it names, unless a test says otherwise.
pub const CAS: &str = "cas:sha256-00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff00ff";

#[derive(Default)]
pub struct Mem {
    pub rows: BTreeMap<Vec<Step>, Vec<u8>>,
    pub undeclared: bool,
}
impl State for Mem {
    fn get(&self, at: &[Step]) -> Option<Vec<u8>> {
        self.rows.get(at).cloned()
    }
    fn keys(&self, at: &[Step], most: u32) -> Vec<Vec<u8>> {
        let below = self.rows.keys().filter(|p| p.len() > at.len() && p.starts_with(at));
        let mut keys: Vec<Vec<u8>> = below.filter_map(|p| if let Step::Bytes(b) = &p[at.len()] { Some(b.clone()) } else { None }).collect();
        keys.dedup();
        keys.truncate(most as usize);
        keys
    }
    fn declared(&self, hash: &[u8; 32]) -> bool {
        assert_eq!((hash[0], hash[1], hash[31]), (0, 255, 255), "the hash in the name");
        !self.undeclared
    }
    fn set(&mut self, at: &[Step], value: &[u8]) {
        assert!(value.len() <= 4_096, "a row of {} bytes at {at:?}", value.len());
        assert!(decode(value).is_ok());
        self.cut(at);
        self.rows.insert(at.to_vec(), value.to_vec());
    }
    fn cut(&mut self, at: &[Step]) {
        self.rows.retain(|p, _| !p.starts_with(at));
    }
}

pub fn id(seat: u8) -> [u8; 32] {
    [seat + 1; 32]
}
fn dk(seat: u8) -> [u8; 64] {
    [seat + 1; 64]
}
fn coins(dealer: u8, to: u8) -> [u8; 32] {
    [dealer * 16 + to; 32]
}
pub fn epoch(number: u64, f: u8, start_day: u64) -> HeEpoch {
    let seats: Vec<Seat> = (0..3 * f + 1).map(|s| Seat { id: id(s), ek: ek_from_seed(&dk(s)) }).collect();
    let eid = eid(&domain_id(&LOG, "he"), number, &roster_digest(f, &seats));
    HeEpoch { number, eid, f, seats, start_day, days: 2, tail_days: 1, begins_ms: (start_day - 1) * DAY_MS, turn_ms: 600_000 }
}

pub struct World {
    pub state: Mem,
    pub config: HeConfig,
    pub now: u64,
    /// The epoch that the functions below are about.
    pub e: HeEpoch,
    pub c: Committee,
    /// Of the subsets as they stand.
    pub seeds: BTreeMap<u32, [u8; 32]>,
    pub boxes: BTreeMap<(u8, u32, u8), Vec<u8>>,
}
impl World {
    /// Epoch 5 of days 100 and 101, with a tail of one day, when its ceremony may begin.
    pub fn new(f: u8) -> Self {
        let e = epoch(5, f, 100);
        let windows = vec![Windows { domain: "vote".into(), window_ms: HOUR as u32 }];
        World {
            state: Mem::default(),
            now: e.begins_ms,
            c: e.committee().unwrap(),
            config: HeConfig { epochs: vec![e.clone()], windows },
            e,
            seeds: BTreeMap::new(),
            boxes: BTreeMap::new(),
        }
    }
    pub fn go_on_with(&mut self, e: HeEpoch) {
        self.config.epochs.push(e.clone());
        (self.now, self.e) = (self.now.max(e.begins_ms), e);
        self.seeds.clear();
        self.boxes.clear();
    }
    pub fn ready(f: u8) -> Self {
        let mut w = World::new(f);
        w.make_ready();
        w
    }
    pub fn make_ready(&mut self) {
        for seat in 0..self.e.seats.len() as u8 {
            self.deal_first(seat);
        }
        for seat in 0..2 * self.e.f + 1 {
            assert!(self.row("epoch", &self.e.number.to_be_bytes()).is_none());
            self.check(seat).unwrap();
        }
        assert!(self.row("epoch", &self.e.number.to_be_bytes()).is_some());
    }

    pub fn ctx(&self) -> Ctx {
        Ctx::new(LOG, "he", &self.config.encode()).unwrap()
    }
    pub fn signed(&mut self, by: Option<[u8; 32]>, entry: impl Into<Entry>) -> Result<(), No> {
        let payload = entry.into().encode();
        let writes = run(&self.ctx(), &self.state, &Fact { author: by, at_ms: self.now, payload: &payload })?;
        writes.apply(&mut self.state);
        Ok(())
    }
    pub fn post(&mut self, seat: u8, entry: impl Into<Entry>) -> Result<(), No> {
        self.signed(Some(id(seat)), entry)
    }
    pub fn row(&self, table: &'static str, key: &[u8]) -> Option<Vec<u8>> {
        self.state.get(&at(table, key))
    }
    /// A field of a row that is a map.
    pub fn field(&self, table: &'static str, key: &[u8], field: &str) -> Option<Val<'static>> {
        let row = self.row(table, key)?;
        let value = Fields::of(decode(&row).unwrap()).unwrap().maybe(field)?;
        Some(match value {
            Val::Bytes(b) => b.into_owned().into(),
            Val::Text(t) => t.into_owned().into(),
            Val::Int(n) => Val::Int(n),
            Val::Null => Val::Null,
            other => panic!("{other:?}"),
        })
    }
    pub fn why(&self, name: &[u8; 32]) -> Option<String> {
        self.field("refused", name, "why").map(|w| w.text().unwrap())
    }
    /// The seats that there is a row of in `convicted`.
    pub fn convicted(&self) -> Vec<u8> {
        self.state.keys(&[Step::Text("convicted")], 99).iter().map(|k| k[8]).collect()
    }
    pub fn failed(&self) -> Option<String> {
        self.field("failed", &self.e.number.to_be_bytes(), "why").map(|w| w.text().unwrap())
    }
    pub fn is_ready(&self) -> bool {
        self.row("epoch", &self.e.number.to_be_bytes()).is_some()
    }

    // The ceremony

    /// A deal of these subsets. In the boxes the seeds of `lies` are wrong.
    pub fn deal(&mut self, seat: u8, deal: u32, ranks: &[u32], lies: &[u32]) -> Result<(), No> {
        let seed = |rank: u32| {
            let mut s = [seat * 16 + deal as u8; 32];
            s[..4].copy_from_slice(&rank.to_le_bytes());
            s
        };
        let commits = ranks.iter().map(|r| (*r, seed_commit(&self.e.eid, *r, &seed(*r)))).collect();
        let mut boxes = Vec::new();
        for to in (0..self.c.n()).filter(|to| *to != seat) {
            let owed = ranks.iter().filter(|r| self.c.is_member(**r, to));
            let seeds: Vec<[u8; 32]> = owed.map(|r| if lies.contains(r) { [0; 32] } else { seed(*r) }).collect();
            if !seeds.is_empty() {
                boxes.push((to, box_seal(&self.e.eid, seat, to, &self.e.seats[to as usize].ek, &coins(seat, to), &seeds).unwrap()));
            }
        }
        self.post(seat, HeDeal { epoch: self.e.number, seat, deal, commits, boxes: boxes.clone() })?;
        self.seeds.extend(ranks.iter().map(|r| (*r, seed(*r))));
        self.boxes.extend(boxes.into_iter().map(|(to, b)| ((seat, deal, to), b)));
        Ok(())
    }
    /// All that is a seat's turn at the beginning. With four seats that is for 0, 1, 2 and 3 the subset 3, 0, 1 and 2, and subset r is all but seat r.
    pub fn firsts(&self, seat: u8) -> Vec<u32> {
        (0..self.c.subsets()).filter(|r| self.c.first_dealer(*r) == seat).collect()
    }
    pub fn deal_first(&mut self, seat: u8) {
        self.deal(seat, 0, &self.firsts(seat), &[]).unwrap();
    }
    pub fn check(&mut self, seat: u8) -> Result<(), No> {
        let commits: Vec<[u8; 32]> = self.c.ranks_of(seat).iter().map(|r| self.seeds.get(r).map_or([0; 32], |s| seed_commit(&self.e.eid, *r, s))).collect();
        self.post(seat, HeCheck { epoch: self.e.number, seat, seen: seen(&self.e.eid, &commits) })
    }
    pub fn complain(&mut self, seat: u8, dealer: u8, deal: u32) -> Result<(), No> {
        self.post(seat, HeComplain { epoch: self.e.number, seat, dealer, deal })
    }
    pub fn open(&mut self, dealer: u8, deal: u32, to: u8) -> Result<(), No> {
        let bx = self.boxes[&(dealer, deal, to)].clone();
        self.post(dealer, HeOpen { epoch: self.e.number, dealer, deal, to, coins: coins(dealer, to), bx })
    }
    pub fn pass(&mut self, seat: u8, dealer: u8, ranks: &[u32]) -> Result<(), No> {
        self.post(seat, HePass { epoch: self.e.number, seat, dealer, on: PassOn::Ranks(ranks.to_vec()) })
    }
    pub fn pass_box(&mut self, seat: u8, dealer: u8, deal: u32, to: u8) -> Result<(), No> {
        self.post(seat, HePass { epoch: self.e.number, seat, dealer, on: PassOn::Box { deal, to } })
    }

    /// The roots of as many seats as it takes for a window of that day to be wanted, unless they are there.
    pub fn roots(&mut self, day: u64, window_ms: u32) {
        let domain = domain_id(&LOG, "vote");
        for seat in 0..self.e.f + 1 {
            if self.root(day, window_ms, seat).is_none() {
                self.post(seat, HeDayRoot { epoch: self.e.number, seat, domain, window_ms, day, root: [1; 32] }).unwrap();
            }
        }
    }
    pub fn root(&self, day: u64, window_ms: u32, seat: u8) -> Option<Vec<u8>> {
        self.row("root", &[&domain_id(&LOG, "vote")[..], &day.to_be_bytes(), &window_ms.to_be_bytes(), &[seat]].concat())
    }

    // What programs ask

    pub fn seen(&mut self, seat: u8, kind: &str, path: u8, row: &[u8]) -> Result<(), No> {
        self.seen_in(seat, kind, "t", path, row)
    }
    pub fn seen_in(&mut self, seat: u8, kind: &str, topic: &str, path: u8, row: &[u8]) -> Result<(), No> {
        self.post(seat, HeSeen { seat, kind: kind.into(), domain: "vote".into(), topic: topic.into(), path: vec![0x81, path], row: row.to_vec() })
    }
    pub fn scope(&self) -> Scope {
        Scope { domain: domain_id(&LOG, "vote"), topic: "t".into(), program: [3; 32] }
    }
    /// A digest for each subset of the seat's. All honest seats say the same.
    pub fn items(&self, seat: u8) -> Vec<(u32, [u8; 32])> {
        self.c.ranks_of(seat).into_iter().map(|r| (r, [r as u8; 32])).collect()
    }
    pub fn part(&mut self, seat: u8, kind: &str, reference: [u8; 32]) -> Result<(), No> {
        let items = self.items(seat);
        self.post(seat, HeSubsetMsg { kind: kind.into(), reference, seat, items, content: CAS.into() })
    }
    /// With four seats it takes three of them: each subset has two of any three in it.
    pub fn parts(&mut self, kind: &str, reference: [u8; 32]) {
        for seat in 0..self.c.n() - self.c.f() {
            self.part(seat, kind, reference).unwrap();
        }
    }
    pub fn confirm(&mut self, seat: u8, kind: &str, reference: [u8; 32], digest: u8) -> Result<(), No> {
        self.post(seat, HeConfirm { kind: kind.into(), reference, seat, digest: [digest; 32], content: CAS.into() })
    }
    pub fn label_seeds(&self, lid: &[u8; 32]) -> Vec<[u8; 32]> {
        self.seeds.values().map(|s| label_seed(s, lid)).collect()
    }
    pub fn reveal(&mut self, seat: u8, lid: [u8; 32]) -> Result<(), No> {
        let seeds = self.c.ranks_of(seat).into_iter().map(|r| (r, label_seed(&self.seeds[&r], &lid))).collect();
        self.post(seat, HeReveal { seat, labels: vec![(lid, seeds)] })
    }
}

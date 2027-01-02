//! A whole group in one place: its owner's dealing, its seats, and somebody who may lie in any message and in any statement.
#![allow(dead_code)]
use chronolog_engine::{open_drawn, Circuit, Gate, Group, Shares, COVER};
use chronolog_engine_life::life::Dealt;
use chronolog_engine_life::{agreed, Event, Life, Member, Named, Phase, Shape, Turn};
use chronolog_shares::ring::{self, Elem};
use chronolog_shares::word::Bits;

/// Numbers that are different each time and the same in each run (splitmix64). Not for secrets.
pub struct Made(pub u64);
impl Made {
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    pub fn key(&mut self) -> [u8; 32] {
        let mut k = [0; 32];
        k.chunks_exact_mut(8).for_each(|c| c.copy_from_slice(&self.next().to_le_bytes()));
        k
    }
    pub fn elem(&mut self) -> Elem<u64> {
        Elem { c0: self.next(), c1: self.next(), c2: self.next(), c3: self.next(), c4: self.next() }
    }
    pub fn bits(&mut self) -> Elem<Bits> {
        let mut lane = || Bits { lanes: self.next() };
        Elem { c0: lane(), c1: lane(), c2: lane(), c3: lane(), c4: lane() }
    }
}

/// One of each thing that the engine does: `a b` and its two lowest bits, one of them times a bit of the input, and two bits as a word.
pub fn small() -> Circuit {
    let gates = vec![
        Gate::Dot { k: 32, of: vec![(0, 1)] },         // 4
        Gate::Split { k: 32, of: 4 },                  // 5 to 36
        Gate::Dot { k: 1, of: vec![(5, 2), (6, 3)] },  // 37
        Gate::Join { k: 32, of: vec![(0, 37), (4, 3)] }, // 38
    ];
    Circuit { inputs: vec![32, 32, 2], gates, outputs: vec![(32, vec![38]), (1, vec![37]), (32, vec![4])] }
}
pub const SMALL: [u64; 3] = [0x0123_4567, 0x89ab_cde1, 3];
pub const SHAPE: Shape = Shape { n: 5, t: 1, redos: 1 };

fn shares<W: chronolog_shares::dealing::Lane>(word: W, n: u8, masks: &[Elem<W>]) -> Vec<Elem<W>> {
    (1..=n)
        .map(|seat| {
            let p = ring::point(seat);
            let over = masks.iter().fold(ring::zero(), |sum, a| ring::mul(&ring::add(&sum, a), &p));
            ring::add(&over, &ring::embed(word))
        })
        .collect()
}
/// The inputs, and a cover for each run that there may be.
pub fn dealt(circuit: &Circuit, shape: Shape, inputs: &[u64], m: &mut Made) -> Vec<Dealt> {
    let (mut words, mut bits) = (Vec::new(), Vec::new());
    for (x, width) in inputs.iter().zip(&circuit.inputs) {
        if *width >= 32 {
            words.push(*x);
        } else {
            bits.extend((0..*width).map(|i| (x >> i) & 1));
        }
    }
    let runs = shape.redos as usize + 1;
    words.extend((0..runs * COVER).map(|_| m.next()));
    bits.extend((0..runs * COVER * 64).map(|_| m.next() & 1));
    let mut out: Vec<Dealt> = (0..shape.n).map(|_| Dealt { words: Vec::new(), bits: Vec::new() }).collect();
    for w in words {
        let masks: Vec<_> = (0..shape.t).map(|_| m.elem()).collect();
        out.iter_mut().zip(shares(w, shape.n, &masks)).for_each(|(d, e)| d.words.push(e));
    }
    for lane in bits.chunks(64) {
        let masks: Vec<_> = (0..shape.t).map(|_| m.bits()).collect();
        let word = Bits { lanes: lane.iter().enumerate().fold(0, |sum, (i, b)| sum | b << i) };
        for (d, e) in out.iter_mut().zip(shares(word, shape.n, &masks)) {
            let bit = |i: usize| [e.c0, e.c1, e.c2, e.c3, e.c4].iter().enumerate().fold(0, |sum, (c, w)| sum | (((w.lanes >> i) & 1) as u8) << c);
            d.bits.extend((0..lane.len()).map(bit));
        }
    }
    out
}

pub struct World<'a> {
    pub circuit: &'a Circuit,
    pub members: Vec<Member<'a>>,
}
/// How one run ended, as the whole group knows it.
pub enum Ended {
    Done(Vec<Shares<Elem<u64>>>),
    Failed(Option<Named>),
}
/// Who lies, and how. What isn't given is honest.
pub struct Liar<'f> {
    pub seat: u8,
    /// `(round, to this place, message)`. False: it never comes.
    pub message: &'f mut dyn FnMut(usize, usize, &mut Vec<u8>) -> bool,
    /// After each round: whether it says that it stopped, and when.
    pub stops: &'f mut dyn FnMut(usize) -> Option<u32>,
    /// All statements, and its own place among them.
    pub statement: &'f mut dyn FnMut(&mut Vec<Vec<u8>>, usize),
}

impl<'a> World<'a> {
    pub fn new(circuit: &'a Circuit, shape: Shape, inputs: &[u64], m: &mut Made) -> World<'a> {
        let dealt = dealt(circuit, shape, inputs, m);
        World::with(circuit, shape, dealt, m)
    }
    pub fn with(circuit: &'a Circuit, shape: Shape, dealt: Vec<Dealt>, m: &mut Made) -> World<'a> {
        let request = m.key();
        let members = dealt.into_iter().zip(1..).map(|(d, me)| Member::new(circuit, shape, me, request, m.key(), d).unwrap()).collect();
        World { circuit, members }
    }
    pub fn life(&self) -> &Life {
        self.members[0].life()
    }
    /// What the group hears, all hear alike.
    pub fn hear(&mut self, event: Event) {
        let counts: Vec<bool> = self.members.iter_mut().map(|m| m.hears(event)).collect();
        assert!(counts.iter().all(|c| *c), "{event:?} said nothing");
        assert!(self.members.iter().all(|m| m.life() == self.members[0].life()));
    }
    pub fn honest(&mut self) -> Ended {
        self.run(Liar { seat: 0, message: &mut |_, _, _| true, stops: &mut |_| None, statement: &mut |_, _| {} })
    }
    /// One run. Who stands by must have nothing to send.
    pub fn run(&mut self, liar: Liar) -> Ended {
        let sits = self.life().sits.clone();
        let n = sits.len();
        let mut turns: Vec<Option<Turn>> = self.members.iter_mut().map(|m| m.begin().unwrap()).collect();
        let mut round = 0;
        loop {
            for (i, turn) in turns.iter().enumerate() {
                assert_eq!(turn.is_some(), sits.contains(&(i as u8 + 1)), "only who computes has anything to send");
            }
            let mut stops: Vec<(u8, u32)> = Vec::new();
            let mut inboxes: Vec<Vec<Option<Vec<u8>>>> = (0..n).map(|to| (0..n).map(|from| (from == to).then(Vec::new)).collect()).collect();
            let mut done = 0;
            for (from, seat) in sits.iter().enumerate() {
                match turns[*seat as usize - 1].take().unwrap() {
                    Turn::Done => done += 1,
                    Turn::Stopped { rounds } if *seat != liar.seat => stops.push((*seat, rounds)),
                    // A liar goes on as if nothing were, with nothing to say
                    Turn::Stopped { .. } => {}
                    Turn::Send(out) => {
                        for (to, mut message) in out.into_iter().enumerate().filter(|(to, _)| *to != from) {
                            let comes = *seat != liar.seat || (liar.message)(round, to, &mut message);
                            inboxes[to][from] = comes.then_some(message);
                        }
                    }
                }
            }
            if let Some(rounds) = (liar.stops)(round) {
                stops.push((liar.seat, rounds));
            }
            if done == n && stops.is_empty() {
                assert!(self.members.iter_mut().all(|m| m.output().is_none()), "before all said that they are done");
                sits.iter().for_each(|s| self.hear(Event::Done(*s)));
                return Ended::Done(sits.iter().map(|s| self.members[*s as usize - 1].output().unwrap()).collect());
            }
            // Who lacks a message waits for it, and then says so
            let lacks: Vec<Vec<bool>> = inboxes.iter().map(|inbox| inbox.iter().map(Option::is_none).collect()).collect();
            if stops.is_empty() {
                stops.extend(sits.iter().zip(&lacks).filter(|(s, l)| **s != liar.seat && l.contains(&true)).map(|(s, _)| (*s, round as u32 + 1)));
            }
            if !stops.is_empty() {
                // What came was read before anybody heard that somebody stopped
                return Ended::Failed(self.name(&sits, stops, inboxes, liar));
            }
            for (to, inbox) in inboxes.into_iter().enumerate() {
                let m = &mut self.members[sits[to] as usize - 1];
                turns[sits[to] as usize - 1] = Some(m.step(inbox.into_iter().map(Option::unwrap).collect()).unwrap());
            }
            round += 1;
        }
    }
    fn name(&mut self, sits: &[u8], stops: Vec<(u8, u32)>, inboxes: Vec<Vec<Option<Vec<u8>>>>, liar: Liar) -> Option<Named> {
        for (seat, rounds) in &stops {
            self.hear(Event::Halted { seat: *seat, stopped: Some(*rounds) });
        }
        for seat in sits.iter().filter(|s| stops.iter().all(|(t, _)| t != *s)) {
            self.hear(Event::Halted { seat: *seat, stopped: None });
        }
        let mut lacks: Vec<Vec<bool>> = inboxes.iter().map(|inbox| inbox.iter().map(Option::is_none).collect()).collect();
        for (to, inbox) in inboxes.into_iter().enumerate() {
            if let Some(inbox) = inbox.into_iter().collect::<Option<Vec<_>>>() {
                // They count only if the group speaks of this round. Of the next one nobody sent any
                if self.members[sits[to] as usize - 1].late(inbox) {
                    lacks[to].fill(true);
                }
            }
        }
        let mut said = Vec::new();
        for (place, seat) in sits.iter().enumerate() {
            let m = &mut self.members[*seat as usize - 1];
            said.push(m.statement(&lacks[place]).map(Option::unwrap).unwrap_or_default());
            assert!(m.statement(&lacks[place]).is_err() || said[place].is_empty(), "it is said once");
        }
        if let Some(place) = sits.iter().position(|s| *s == liar.seat) {
            (liar.statement)(&mut said, place);
        }
        let lines: Vec<(u8, Vec<u8>)> = self.members.iter_mut().zip(1..).filter_map(|(m, s)| Some((s, m.line(&said)?))).collect();
        assert!(lines.iter().all(|(s, _)| !sits.contains(s)));
        let verdicts: Vec<Option<Named>> = self.members.iter().map(|m| m.verdict(&said, &lines)).collect();
        assert!(verdicts.iter().all(|v| *v == verdicts[0]), "the same statements, and another verdict");
        let named = agreed(&verdicts, self.life().shape.enough());
        self.hear(Event::Named(named));
        named
    }
    /// What the owner of the output reads.
    pub fn output(&self, sits: &[u8], shares: &[Shares<Elem<u64>>]) -> Option<Vec<u64>> {
        open_drawn(self.circuit, &Group::drawn(sits, self.life().shape.t)?, shares)
    }
}
pub fn phase(w: &World) -> Phase {
    w.life().phase
}

// ---- A statement, taken apart as `Statement::bytes` lays it out ----

pub struct Raw {
    pub heard: Vec<u8>,
    pub told: Vec<u8>,
    pub public: Vec<u8>,
    /// `held`, `gave`, `zeros`, `gave_zeros`, `sent`, `got`, each with one piece for each seat.
    pub tables: Option<Vec<Vec<Vec<u8>>>>,
}
impl Raw {
    pub fn read(raw: &[u8], n: usize) -> Option<Raw> {
        if *raw.first()? != 2 {
            return None;
        }
        let (heard, rest) = raw[1..].split_at(32 * n);
        let (told, rest) = rest.split_at(32);
        let (size, rest) = rest.split_at(4);
        let (public, rest) = rest.split_at(u32::from_be_bytes(size.try_into().unwrap()) as usize);
        let tables = (rest[0] == 1).then(|| {
            let piece = (rest.len() - 1) / (6 * n);
            rest[1..].chunks(piece * n).map(|t| t.chunks(piece).map(<[u8]>::to_vec).collect()).collect()
        });
        Some(Raw { heard: heard.to_vec(), told: told.to_vec(), public: public.to_vec(), tables })
    }
    pub fn bytes(&self) -> Vec<u8> {
        let mut out = vec![2];
        out.extend(&self.heard);
        out.extend(&self.told);
        out.extend((self.public.len() as u32).to_be_bytes());
        out.extend(&self.public);
        out.push(u8::from(self.tables.is_some()));
        self.tables.iter().flatten().flatten().for_each(|p| out.extend(p));
        out
    }
}
/// The liar says of every message and of every dealing just what the other one says.
pub fn agrees_with_all(said: &mut [Vec<u8>], liar: usize) {
    let n = said.len();
    let all: Vec<Option<Raw>> = said.iter().map(|s| Raw::read(s, n)).collect();
    let (Some(mut own), Some(other)) = (Raw::read(&said[liar], n), all[(liar + 1) % n].as_ref()) else { return };
    own.public = other.public.clone();
    own.told = other.heard[32 * liar..32 * (liar + 1)].to_vec();
    for (j, raw) in all.iter().enumerate().filter(|(j, _)| *j != liar) {
        let Some(raw) = raw else { return };
        own.heard[32 * j..32 * (j + 1)].copy_from_slice(&raw.told);
    }
    let own_told = own.told.clone();
    own.heard[32 * liar..32 * (liar + 1)].copy_from_slice(&own_told);
    if let Some(t) = &other.tables {
        // If it has nothing to say by itself, it takes what has the right form
        let mine = own.tables.get_or_insert_with(|| t.clone());
        for (j, raw) in all.iter().enumerate().filter(|(j, _)| *j != liar) {
            let Some(theirs) = raw.as_ref().and_then(|r| r.tables.as_ref()) else { return };
            for (here, there) in [(0, 1), (1, 0), (2, 3), (3, 2), (4, 5), (5, 4)] {
                mine[here][j] = theirs[there][liar].clone();
            }
        }
    }
    said[liar] = own.bytes();
}

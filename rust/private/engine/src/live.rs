//! A drawn seat among the others. If it writes down what it sees, `audit.rs` can go through the run again.
use crate::drawn::{Col, Column, Drawn, Elems, Hand, Link, Open, Opens, Pools, Shown, Tables, Up, Wants};
use crate::line::{agree, bytes_of, greet, put_elem, Kind, Line, Reader, Stop};
use crate::plan::Need;
use crate::ring::{self, Elem};
use crate::scheme::End;
use crate::shamir::dot;
use crate::tower::Big;
use crate::word::{Bits, Word};
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use chronolog_shares::dealing::{Key, Opener};
use core::cell::RefCell;
use sha2::{Digest, Sha256};

/// Numbers that were opened in one go.
pub(crate) struct Opening<W> {
    pub said: Vec<Elem<W>>,
    /// What this seat sent, and, where it opened, what each seat sent to it.
    pub mine: Vec<Elem<W>>,
    pub got: Vec<Vec<Elem<W>>>,
}
/// For each number how many of its bits count, and each seat's share of it.
pub(crate) type Told<W> = Vec<(u8, Vec<Elem<W>>)>;
pub(crate) struct Reveal {
    pub what: Shown,
    pub words: Told<u64>,
    pub lanes: Told<Bits>,
    /// None if they don't lie on one polynomial.
    pub values: Option<Elems>,
}
/// Where a check ended that passed.
pub(crate) struct Mark {
    pub openings: usize,
    pub reveals: usize,
    pub sizes: [Vec<usize>; 2],
}
#[derive(Default)]
pub(crate) struct Notes {
    /// For each round whether a seat has to send the same to all others.
    pub public: Vec<bool>,
    /// What this seat dealt to each, and what each dealt to it.
    pub gave: Vec<Column>,
    pub got: Vec<Column>,
    /// Who opened the first number of each.
    pub turns: Vec<usize>,
    pub words: Vec<Opening<u64>>,
    pub lanes: Vec<Opening<Bits>>,
    pub reveals: Vec<Reveal>,
    /// The factors of the end of the last check (`End::by`).
    pub by: (Vec<[Big<u64>; 3]>, Vec<[Big<Bits>; 3]>),
    pub marks: Vec<Mark>,
    /// What this seat saw opened, if it came to compare that and no check passed since.
    pub seen: Option<Key>,
}

pub(crate) struct Live {
    line: Line,
    tables: Rc<Tables>,
    seen: Sha256,
    /// Who opens next.
    turn: usize,
    notes: Option<Rc<RefCell<Notes>>>,
}
impl Live {
    /// The first two rounds.
    pub async fn start(line: Line, tables: Tables, context: &Key, seed: &Key, need: &Need, notes: Option<Rc<RefCell<Notes>>>) -> Result<Drawn<Live>, Stop> {
        let link = Live { line, tables: Rc::new(tables), seen: Sha256::new(), turn: 0, notes };
        let tables = link.tables.clone();
        let (n, t, me) = (tables.n, tables.t, tables.me);
        link.note(|notes| notes.public.push(false));
        let keys = greet(&link.line, n, me, context, seed).await?;
        let (wants, hand) = (Wants::of(need), Hand { tables: &tables, keys: &keys, seed });
        let (widths, lane_widths) = (wants[0].widths(t), wants[1].widths(t));
        let mut out = vec![Vec::new(); n];
        let gave = hand.deal(&tables.words, 0, &widths, &mut out)?;
        let gave_lanes = hand.deal(&tables.lanes, 1, &lane_widths, &mut out)?;
        let inn = if widths.is_empty() && lane_widths.is_empty() { vec![Vec::new(); n] } else { link.swap(out, false).await };
        let mut readers = Reader::all(&inn);
        let got = hand.dealt(&gave[me], 0, &widths, &mut readers)?;
        let got_lanes = hand.dealt(&gave_lanes[me], 1, &lane_widths, &mut readers)?;
        Reader::ends(&readers)?;
        let (gave_zeros, zeros) = hand.zeros(&tables.words, 0, wants[0].zeros(t));
        let (gave_zero_lanes, zero_lanes) = hand.zeros(&tables.lanes, 1, wants[1].zeros(t));
        let got = columns(got, zeros, got_lanes, zero_lanes);
        let pools = Pools::filled(&tables, &wants, &got.iter().map(Some).collect::<Vec<_>>());
        link.note(|notes| (notes.gave, notes.got) = (columns(gave, gave_zeros, gave_lanes, gave_zero_lanes), got));
        Drawn::start(pools, link, &need.bits).await
    }
    fn note(&self, write: impl FnOnce(&mut Notes)) {
        if let Some(notes) = &self.notes {
            write(&mut notes.borrow_mut());
        }
    }
    async fn swap(&self, out: Vec<Vec<u8>>, public: bool) -> Vec<Vec<u8>> {
        self.note(|notes| notes.public.push(public));
        self.line.swap(out).await
    }
    /// The same to everybody. What the seat would send to itself lies among what came.
    async fn tell(&self, mine: Vec<u8>) -> Vec<Vec<u8>> {
        let mut out = vec![mine.clone(); self.tables.n];
        out[self.tables.me] = Vec::new();
        let mut inn = self.swap(out, true).await;
        inn[self.tables.me] = mine;
        inn
    }
}
type Dealt<W> = Vec<Vec<Elem<W>>>;
fn columns(random: Dealt<u64>, zeros: Dealt<u64>, lanes: Dealt<Bits>, zero_lanes: Dealt<Bits>) -> Vec<Column> {
    let words = random.into_iter().zip(zeros).map(|(random, zeros)| Col { random, zeros });
    let lanes = lanes.into_iter().zip(zero_lanes).map(|(random, zeros)| Col { random, zeros });
    words.zip(lanes).map(|(words, lanes)| Column { words, lanes }).collect()
}

impl Link for Live {
    /// Who opens uses all `2t + 1` shares, and has none to compare them with.
    async fn open(&mut self, words: &[Up<u64>], lanes: &[Up<Bits>]) -> Result<Opens, Stop> {
        let (n, me, turn, first) = (self.tables.n, self.tables.me, self.turn, words.len());
        let opens = |i: usize| (turn + i) % n;
        self.turn = opens(first + lanes.len());
        let mut out = vec![Vec::new(); n];
        words.iter().enumerate().for_each(|(i, u)| put_elem(&mut out[opens(i)], &u.share, u.bits));
        lanes.iter().enumerate().for_each(|(i, u)| put_elem(&mut out[opens(first + i)], &u.share, u.bits));
        let mine = core::mem::take(&mut out[me]);
        let mut inn = self.swap(out, false).await;
        inn[me] = mine;
        let mut readers = Reader::all(&inn);
        let mut said = Vec::new();
        let got = say(&mut said, &self.tables.words.word, &mut readers, words, |i| opens(i) == me)?;
        let got_lanes = say(&mut said, &self.tables.lanes.word, &mut readers, lanes, |i| opens(first + i) == me)?;
        Reader::ends(&readers)?;
        let inn = self.tell(said).await;
        let mut readers = Reader::all(&inn);
        let said = words.iter().enumerate().map(|(i, u)| heard(&mut readers[opens(i)], u, &mut self.seen)).collect::<Result<Vec<_>, _>>()?;
        let said_lanes = lanes.iter().enumerate().map(|(i, u)| heard(&mut readers[opens(first + i)], u, &mut self.seen)).collect::<Result<Vec<_>, _>>()?;
        Reader::ends(&readers)?;
        self.note(|notes| {
            notes.turns.push(turn);
            notes.words.push(Opening { said: said.clone(), mine: words.iter().map(|u| u.share).collect(), got });
            notes.lanes.push(Opening { said: said_lanes.clone(), mine: lanes.iter().map(|u| u.share).collect(), got: got_lanes });
        });
        Ok((claimed(said, words), claimed(said_lanes, lanes)))
    }
    /// The honest seats' shares alone say which polynomial it is.
    async fn reveal(&mut self, what: Shown, words: &[(Elem<u64>, u8)], lanes: &[(Elem<Bits>, u8)]) -> Result<Elems, Stop> {
        let mut mine = Vec::new();
        words.iter().for_each(|(e, bits)| put_elem(&mut mine, e, *bits));
        lanes.iter().for_each(|(e, bits)| put_elem(&mut mine, e, *bits));
        let inn = self.tell(mine).await;
        let mut readers = Reader::all(&inn);
        let words = words.iter().map(|(_, bits)| told(&mut readers, *bits)).collect::<Result<Vec<_>, _>>()?;
        let lanes = lanes.iter().map(|(_, bits)| told(&mut readers, *bits)).collect::<Result<Vec<_>, _>>()?;
        Reader::ends(&readers)?;
        let values = fitted(&self.tables.words.opener, &words).zip(fitted(&self.tables.lanes.opener, &lanes));
        self.note(|notes| notes.reveals.push(Reveal { what, words, lanes, values: values.clone() }));
        values.ok_or(Stop::Check)
    }
    async fn vanish(&mut self, words: Option<End<Big<u64>, u64>>, lanes: Option<End<Big<Bits>, Bits>>) -> Result<(), Stop> {
        fn all<W: Kind>(end: &Option<End<Big<W>, W>>) -> Vec<(Elem<W>, u8)> {
            end.iter().flat_map(|end| end.shown.plus(&end.opened).parts.map(|e| (e, 64))).collect()
        }
        let (w, b) = (all(&words), all(&lanes));
        self.note(|notes| notes.by = (words.map(|e| e.by).unwrap_or_default(), lanes.map(|e| e.by).unwrap_or_default()));
        let (w, b) = self.reveal(Shown::End, &w, &b).await?;
        if w.iter().all(|e| ring::same(e, &ring::zero())) && b.iter().all(|e| ring::same(e, &ring::zero())) {
            Ok(())
        } else {
            Err(Stop::Check)
        }
    }
    async fn agree(&mut self) -> Result<(), Stop> {
        self.note(|notes| {
            notes.public.push(true);
            notes.seen = Some(self.seen.clone().finalize().into());
        });
        agree(&self.line, self.tables.n, self.tables.me, &self.seen).await
    }
    fn skip(&mut self, _: &mut Pools) -> bool {
        false
    }
    fn passed(&mut self, pools: &Pools) {
        self.note(|notes| {
            notes.seen = None;
            notes.marks.push(Mark { openings: notes.turns.len(), reveals: notes.reveals.len(), sizes: pools.sizes() });
        });
    }
}

fn claimed<W: Kind>(said: Vec<Elem<W>>, up: &[Up<W>]) -> Vec<Open<W>> {
    said.into_iter().zip(up).map(|(said, up)| Open { said, claim: up.claim(&said) }).collect()
}
/// Opens what is this seat's to open, and writes it down for everybody. What it got for it comes back.
fn say<W: Kind>(said: &mut Vec<u8>, row: &[Elem<W>], readers: &mut [Reader<'_>], up: &[Up<W>], mine: impl Fn(usize) -> bool) -> Result<Vec<Vec<Elem<W>>>, Stop> {
    let mut all = Vec::new();
    for (_, u) in up.iter().enumerate().filter(|(i, _)| mine(*i)) {
        let shares = readers.iter_mut().map(|r| r.elem(u.bits)).collect::<Result<Vec<_>, _>>()?;
        put_elem(said, &dot(row, &shares).ok_or(Stop::Broken)?, u.bits);
        all.push(shares);
    }
    Ok(all)
}
fn heard<W: Kind>(reader: &mut Reader<'_>, u: &Up<W>, seen: &mut Sha256) -> Result<Elem<W>, Stop> {
    let e: Elem<W> = reader.elem(u.bits)?;
    for w in [&e.c0, &e.c1, &e.c2, &e.c3, &e.c4] {
        seen.update(&w.raw().to_le_bytes()[..bytes_of(u.bits)]);
    }
    Ok(e)
}
fn told<W: Kind>(readers: &mut [Reader<'_>], bits: u8) -> Result<(u8, Vec<Elem<W>>), Stop> {
    Ok((bits, readers.iter_mut().map(|r| r.elem(bits)).collect::<Result<_, _>>()?))
}
/// Shares modulo `2^bits` don't fit together above that, so they are opened times `2^(64 - bits)`.
fn fitted<W: Kind>(opener: &Opener<W>, all: &[(u8, Vec<Elem<W>>)]) -> Option<Vec<Elem<W>>> {
    let down = |w: &W, bits: u8| W::of(w.raw() >> (64 - bits));
    let one = |(bits, shares): &(u8, Vec<Elem<W>>)| {
        let e = opener.open(&shares.iter().map(|e| ring::scale(e, &W::shade(*bits))).collect::<Vec<_>>())?;
        Some(Elem { c0: down(&e.c0, *bits), c1: down(&e.c1, *bits), c2: down(&e.c2, *bits), c3: down(&e.c3, *bits), c4: down(&e.c4, *bits) })
    };
    all.iter().map(one).collect()
}

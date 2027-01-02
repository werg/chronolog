//! What the seats of a failed run say, as bytes, and in which order it is looked at. **What one says has to reach all alike,** by the log or by a broadcast. Then all honest seats
//! come to one verdict, those too that only stood by.
use crate::judge::{differ, judge, off, sum, Line, Named, Rows};
use crate::ring::{self, Elem};
use crate::shamir::weights;
use crate::word::Word;
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use chronolog_engine::audit::{input_line, Again, Claims, Digests, Failed, Known, Pieces};
use chronolog_engine::seat::Run;
use chronolog_engine::{Circuit, Group, Shares, Stop};
use chronolog_shares::dealing::{read_shares, share_bytes, stream, Key, Lane, SHARE_BYTES};

const BASE: &[u8] = b"chronolog-life-base/v1";
/// How many sets of seats are tried to find the polynomial of the owner's shares. With one liar among 31 seats and degree 13 half of the sets have none.
const SETS: u32 = 256;

/// What a seat that computed says about the run up to the round after which the first one stopped.
pub enum Statement {
    /// More than `t` messages of these rounds are missing. So whoever claimed to have stopped there can't have got so far.
    TooFar,
    /// The seat at this place sent no message that could be read.
    Against(u8),
    Part(Box<Part>),
}
pub struct Part {
    digests: Digests,
    public: Public,
    /// The same, as it was sent.
    raw: Vec<u8>,
    claims: Option<Claims>,
}
/// What all who heard the same say alike.
struct Public {
    failed: Failed,
    known: Option<Known>,
    key: Option<Key>,
}

// ---- As bytes ----

fn put_pieces(out: &mut Vec<u8>, all: &[Pieces]) {
    for p in all {
        out.extend(share_bytes(&p.words));
        out.extend(share_bytes(&p.lanes));
    }
}
fn size(p: &Pieces) -> (usize, usize) {
    (p.words.len(), p.lanes.len())
}

struct Given<'a>(&'a [u8]);
impl<'a> Given<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(count)?;
        self.0 = b;
        Some(a)
    }
    fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn flag(&mut self) -> Option<bool> {
        match self.byte()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
    fn size(&mut self) -> Option<usize> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?) as usize)
    }
    fn key(&mut self) -> Option<Key> {
        self.take(32)?.try_into().ok()
    }
    fn keys(&mut self, count: usize) -> Option<Vec<Key>> {
        (0..count).map(|_| self.key()).collect()
    }
    fn elems<W: Lane>(&mut self, count: usize) -> Option<Vec<Elem<W>>> {
        read_shares(self.take(count.checked_mul(SHARE_BYTES)?)?)
    }
    fn pieces(&mut self, (words, lanes): (usize, usize)) -> Option<Pieces> {
        Some(Pieces { words: self.elems(words)?, lanes: self.elems(lanes)? })
    }
    fn many(&mut self, count: usize, size: (usize, usize)) -> Option<Vec<Pieces>> {
        (0..count).map(|_| self.pieces(size)).collect()
    }
    fn ends(&self) -> Option<()> {
        self.0.is_empty().then_some(())
    }
}

impl Public {
    fn bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match &self.failed {
            Failed::Nothing => out.push(0),
            Failed::Seats(places) => {
                out.extend([1, places.len() as u8]);
                out.extend(places);
            }
            Failed::Numbers => out.push(2),
        }
        out.push(u8::from(self.known.is_some()));
        if let Some(k) = &self.known {
            let (words, lanes) = k.total.first().map_or((0, 0), size);
            out.extend((words as u32).to_be_bytes());
            out.extend((lanes as u32).to_be_bytes());
            out.push(u8::from(k.inputs));
            [&k.total, &k.due, &k.said].into_iter().for_each(|all| put_pieces(&mut out, all));
        }
        out.push(u8::from(self.key.is_some()));
        out.extend(self.key.iter().flatten());
        out
    }
    fn read(raw: &[u8], n: usize) -> Option<Public> {
        let mut at = Given(raw);
        let failed = match at.byte()? {
            0 => Failed::Nothing,
            1 => {
                let count = at.byte()? as usize;
                Failed::Seats(at.take(count)?.to_vec())
            }
            2 => Failed::Numbers,
            _ => return None,
        };
        let known = if at.flag()? {
            let (size, inputs) = ((at.size()?, at.size()?), at.flag()?);
            Some(Known { total: at.many(n, size)?, due: at.many(n, size)?, said: at.many(n, size)?, inputs })
        } else {
            None
        };
        let key = if at.flag()? { Some(at.key()?) } else { None };
        at.ends()?;
        Some(Public { failed, known, key })
    }
    /// How many elements there are of each thing.
    fn size(&self) -> (usize, usize) {
        self.known.as_ref().and_then(|k| k.total.first()).map_or((0, 0), size)
    }
}
impl Statement {
    /// Of a seat that got all messages of these rounds. **Once in a run.**
    pub fn of(again: &Again) -> Statement {
        if let Some(Stop::Message { from }) = again.stop() {
            return Statement::Against(from);
        }
        let failed = again.failed();
        let known = if failed == Failed::Numbers { again.known() } else { None };
        let public = Public { failed, known, key: again.key() };
        Statement::Part(Box::new(Part { digests: again.digests(), raw: public.bytes(), public, claims: again.claims() }))
    }
    pub fn bytes(&self) -> Vec<u8> {
        match self {
            Statement::TooFar => vec![0],
            Statement::Against(place) => vec![1, *place],
            Statement::Part(p) => {
                let mut out = vec![2];
                p.digests.heard.iter().for_each(|k| out.extend(k));
                out.extend(p.digests.told);
                out.extend((p.raw.len() as u32).to_be_bytes());
                out.extend(&p.raw);
                out.push(u8::from(p.claims.is_some()));
                if let Some(c) = &p.claims {
                    [&c.held, &c.gave, &c.zeros, &c.gave_zeros, &c.sent, &c.got].into_iter().for_each(|all| put_pieces(&mut out, all));
                }
                out
            }
        }
    }
    /// From one of `n` seats that compute. None if it has another form.
    pub fn read(raw: &[u8], n: usize) -> Option<Statement> {
        let mut at = Given(raw);
        let statement = match at.byte()? {
            0 => Statement::TooFar,
            1 => Statement::Against(at.byte().filter(|place| (*place as usize) < n)?),
            2 => {
                let (heard, told) = (at.keys(n)?, at.key()?);
                let size = at.size()?;
                let raw = at.take(size)?.to_vec();
                let public = Public::read(&raw, n)?;
                let s = public.size();
                let claims = if at.flag()? {
                    Some(Claims {
                        held: at.many(n, s)?,
                        gave: at.many(n, s)?,
                        zeros: at.many(n, s)?,
                        gave_zeros: at.many(n, s)?,
                        sent: at.many(n, s)?,
                        got: at.many(n, s)?,
                    })
                } else {
                    None
                };
                Statement::Part(Box::new(Part { digests: Digests { told, heard }, public, raw, claims }))
            }
            _ => return None,
        };
        at.ends()?;
        Some(statement)
    }
}
fn piece_bytes(p: &Pieces) -> Vec<u8> {
    let mut out = Vec::new();
    put_pieces(&mut out, core::slice::from_ref(p));
    out
}

// ---- Who lied ----

/// A run that failed: who computed, by their numbers in the group, and who said first that it stopped.
pub struct Trial<'a> {
    pub seats: &'a [u8],
    pub t: usize,
    pub stopper: usize,
    /// What each of `seats` said. None if it can't be read.
    pub said: &'a [Option<Statement>],
}
/// A hash as a number, so that one rule compares both.
fn number(k: &Key) -> Elem<u64> {
    let w = |i: usize| k[8 * i..8 * i + 8].iter().rev().fold(0, |sum, b| sum << 8 | u64::from(*b));
    Elem { c0: w(0), c1: w(1), c2: w(2), c3: w(3), c4: 0 }
}

impl Trial<'_> {
    fn alone(&self, place: usize) -> Named {
        Named { one: self.seats[place] as usize, other: self.seats[place] as usize }
    }
    fn in_group(&self, n: Named) -> Named {
        Named { one: self.seats[n.one] as usize, other: self.seats[n.other] as usize }
    }
    /// What at least `t + 1` of the seats say about what all heard: then it is what the honest ones say.
    fn public<'p>(&self, parts: &[&'p Part]) -> Option<&'p Part> {
        parts.iter().find(|p| parts.iter().filter(|q| q.raw == p.raw).count() > self.t).copied()
    }
    fn parts(&self) -> Option<Vec<&Part>> {
        self.said
            .iter()
            .map(|s| match s {
                Some(Statement::Part(p)) => Some(&**p),
                _ => None,
            })
            .collect()
    }
    /// With which numbers those who stand by have to make their lines, if nobody lied about the run and it failed where the owner's shares are in.
    pub fn asks(&self) -> Option<Key> {
        let public = &self.public(&self.parts()?)?.public;
        if public.known.as_ref()?.inputs && self.lied().is_none() {
            public.key
        } else {
            None
        }
    }
    /// Two seats of which one lied, or one that did, by their numbers in the group. None if nobody did, or nobody can say.
    pub fn lied(&self) -> Option<Named> {
        let n = self.seats.len();
        if let Some(place) = self.said.iter().position(Option::is_none) {
            return Some(self.alone(place));
        }
        let far = |s: &Option<Statement>| matches!(s, Some(Statement::TooFar));
        if self.said.iter().filter(|s| far(s)).count() > self.t {
            return Some(self.alone(self.stopper));
        }
        // Fewer say so. Then no honest one does
        if let Some(place) = self.said.iter().position(far) {
            return Some(self.alone(place));
        }
        for (place, s) in self.said.iter().enumerate() {
            if let Some(Statement::Against(from)) = s {
                return Some(self.in_group(Named { one: place, other: *from as usize }));
            }
        }
        let parts = self.parts()?;
        // First what each seat had to say to all alike
        let heard: Vec<Vec<_>> = parts.iter().map(|p| p.digests.heard.iter().map(number).collect()).collect();
        let told: Vec<Vec<_>> = parts.iter().map(|p| vec![number(&p.digests.told); n]).collect();
        if let Some(named) = differ(&heard, &told) {
            return Some(self.in_group(named));
        }
        // From here on all heard the same
        let right = self.public(&parts)?;
        if let Some(place) = parts.iter().position(|p| p.raw != right.raw) {
            return Some(self.alone(place));
        }
        match &right.public.failed {
            Failed::Nothing => return Some(self.alone(self.stopper)),
            Failed::Seats(places) => return Some(self.alone(places.first().map_or(self.stopper, |p| *p as usize).min(n - 1))),
            Failed::Numbers => {}
        }
        let known = right.public.known.as_ref()?;
        // Without the owner's cover no honest seat says anything
        if parts.iter().filter(|p| p.claims.is_none()).count() > self.t {
            return None;
        }
        if let Some(place) = parts.iter().position(|p| p.claims.is_none()) {
            return Some(self.alone(place));
        }
        let claims = self.claims(&parts)?;
        let (words, lanes) = right.public.size();
        (0..words)
            .find_map(|k| self.contradicts(known, &claims, |p| p.words.get(k).copied()))
            .or_else(|| (0..lanes).find_map(|k| self.contradicts(known, &claims, |p| p.lanes.get(k).copied())))
    }
    fn claims<'p>(&self, parts: &[&'p Part]) -> Option<Vec<&'p Claims>> {
        parts.iter().map(|p| p.claims.as_ref()).collect()
    }
    /// For one of the elements: who contradicts somebody, or what all heard.
    fn contradicts<W: Lane>(&self, known: &Known, claims: &[&Claims], of: impl Fn(&Pieces) -> Option<Elem<W>>) -> Option<Named> {
        let (n, t) = (self.seats.len(), self.t);
        let row = |all: &[Pieces]| all.iter().map(&of).collect::<Option<Vec<_>>>();
        let table = |f: fn(&Claims) -> &Vec<Pieces>| claims.iter().map(|c| row(f(c))).collect::<Option<Vec<_>>>();
        let line = Line {
            held: table(|c| &c.held)?,
            gave: table(|c| &c.gave)?,
            zeros: table(|c| &c.zeros)?,
            gave_zeros: table(|c| &c.gave_zeros)?,
            sent: table(|c| &c.sent)?,
            got: table(|c| &c.got)?,
            total: row(&known.total)?,
            due: row(&known.due)?,
            said: row(&known.said)?,
        };
        let others = self.seats[t + 1..].iter().map(|x| weights(self.seats, t + 1, *x)).collect::<Option<_>>()?;
        let rows = Rows { all: weights(self.seats, n, 0)?, first: weights(self.seats, t + 1, 0)?, others, need: t + 1 };
        judge(&line, &rows, known.inputs).map(|named| self.in_group(named))
    }
    /// The number of a seat whose share of the owner's words is off the polynomial of all others. **It changed its share, or the owner dealt it a wrong one,** and nobody can tell which. `lines` is what those
    /// who stood by say about the owner's shares (`chronolog_engine::audit::input_line`), with their numbers. Only where `asks` has something.
    pub fn off_share(&self, lines: &[(u8, Pieces)]) -> Option<usize> {
        let key = self.asks()?;
        let parts = self.parts()?;
        let public = &self.public(&parts)?.public;
        let (known, claims) = (public.known.as_ref()?, self.claims(&parts)?);
        let (words, lanes) = public.size();
        (0..words)
            .find_map(|k| self.off_one(known, &claims, lines, &key, |p| p.words.get(k).copied()))
            .or_else(|| (0..lanes).find_map(|k| self.off_one(known, &claims, lines, &key, |p| p.lanes.get(k).copied())))
    }
    /// All else fits, so what is left over is each seat's share from the owner.
    fn off_one<W: Lane>(&self, known: &Known, claims: &[&Claims], lines: &[(u8, Pieces)], key: &Key, of: impl Fn(&Pieces) -> Option<Elem<W>>) -> Option<usize> {
        let row = |all: &[Pieces]| all.iter().map(&of).collect::<Option<Vec<_>>>();
        let held = claims.iter().map(|c| row(&c.held)).collect::<Option<Vec<_>>>()?;
        let total = row(&known.total)?;
        let own = self.seats.iter().zip(&held).zip(&total).map(|((seat, held), total)| (*seat, ring::sub(total, &sum(held))));
        let (seats, said): (Vec<u8>, Vec<_>) = own.chain(lines.iter().filter_map(|(seat, p)| Some((*seat, of(p)?)))).unzip();
        let place = (0..SETS).find_map(|set| off_with(&seats, &said, self.t, &drawn(key, set, seats.len(), self.t + 1)))?;
        Some(seats[place] as usize)
    }
}
/// `count` different places of `all`, the same for everybody.
fn drawn(key: &Key, set: u32, all: usize, count: usize) -> Vec<usize> {
    let mut places: Vec<usize> = (0..all).collect();
    for (i, r) in stream(key, &[BASE, &[0], &set.to_be_bytes()].concat(), count).iter().enumerate() {
        places.swap(i, i + (r % (all - i) as u64) as usize);
    }
    places.truncate(count);
    places
}
fn off_with<W: Word + Copy>(seats: &[u8], said: &[Elem<W>], t: usize, base: &[usize]) -> Option<usize> {
    let from: Vec<u8> = base.iter().map(|i| seats[*i]).collect();
    let values: Vec<Elem<W>> = base.iter().map(|i| said[*i]).collect();
    let rows = seats.iter().map(|x| weights(&from, t + 1, *x)).collect::<Option<Vec<_>>>()?;
    off(&rows, &values, said, 2 * t + 1)
}
/// What a seat that stood by says of the owner's shares, as it came. None if it has another form.
fn read_line(raw: &[u8], size: (usize, usize)) -> Option<Pieces> {
    let mut at = Given(raw);
    let pieces = at.pieces(size)?;
    at.ends()?;
    Some(pieces)
}

// ---- What a seat does ----

/// What a seat that computed says, **once in a run**, about the first `rounds` of them, after which the first one stopped. All as it was given to `Seat::drawn`, and what came in each round. Of a round that it
/// waited for in vain `lacks` says for each place whether its message is missing, **after as long a wait as a message of an honest seat may take:** if one is only late, two honest seats are named. That isn't looked at
/// if the seat has as many rounds.
pub fn statement(run: &Run<'_>, group: &Group, inputs: Shares<Elem<u64>>, inboxes: &[Vec<Vec<u8>>], rounds: usize, lacks: &[bool]) -> Result<Statement, &'static str> {
    if let Some(inboxes) = inboxes.get(..rounds) {
        return Ok(Statement::of(&Again::new(run, group, inputs, inboxes)?));
    }
    if inboxes.len() + 1 < rounds {
        return Ok(Statement::TooFar);
    }
    let first = lacks.iter().position(|l| *l).ok_or("nothing is missing, so the round has to be taken first")?;
    // `t` of `2t + 1`
    let many = lacks.iter().filter(|l| **l).count() > group.len() / 2;
    Ok(if many { Statement::TooFar } else { Statement::Against(first as u8) })
}
fn read_all(said: &[Vec<u8>]) -> Vec<Option<Statement>> {
    said.iter().map(|raw| Statement::read(raw, said.len())).collect()
}
/// From a seat that stands by, and **once in a run:** what it says of the owner's shares. None if nobody has to. `said` are all statements, by place.
pub fn line(circuit: &Circuit, (seats, t): (&[u8], usize), stopper: usize, said: &[Vec<u8>], inputs: &Shares<Elem<u64>>) -> Option<Vec<u8>> {
    let said = read_all(said);
    let key = Trial { seats, t, stopper, said: &said }.asks()?;
    Some(piece_bytes(&input_line(circuit, &key, inputs)?))
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// It lied, or one of the two did.
    Lied(Named),
    /// This one's share is off, be it by its own fault or by the owner's.
    Off(usize),
    /// Nobody lied about the run, and those who stand by have to say their `line`. With more of them it may be `Off`.
    Lines,
    Nobody,
}
/// Who lied, from all statements by place, and the lines of those who stand by, with their numbers. The same for all who have the same of these. It is one seat's verdict, and only what `t + 1` say counts.
pub fn verdict((seats, t): (&[u8], usize), stopper: usize, said: &[Vec<u8>], lines: &[(u8, Vec<u8>)]) -> Verdict {
    if said.len() != seats.len() || stopper >= seats.len() {
        return Verdict::Nobody;
    }
    let said = read_all(said);
    let trial = Trial { seats, t, stopper, said: &said };
    if let Some(named) = trial.lied() {
        return Verdict::Lied(named);
    }
    if trial.asks().is_none() {
        return Verdict::Nobody;
    }
    let size = trial.parts().and_then(|parts| Some(trial.public(&parts)?.public.size()));
    let mut read: Vec<(u8, Pieces)> = Vec::new();
    for (seat, raw) in lines {
        // One of each, and only from who didn't compute
        if !seats.contains(seat) && read.iter().all(|(s, _)| s != seat) {
            read.extend(size.and_then(|size| read_line(raw, size)).map(|p| (*seat, p)));
        }
    }
    trial.off_share(&read).map_or(Verdict::Lines, Verdict::Off)
}

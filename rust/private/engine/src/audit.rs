//! Who lied, after a check of drawn seats failed. Each seat plays its part again from its seed and from what it got, and says things about the failed check that fit together
//! if all were honest. `chronolog_engine_life` compares them and names two seats of which one lied, or one.
//!
//! **What is said.** In a check each number that was opened has one random factor. `said` is the sum of these products, and everything else is a sum with the same factors:
//! what each seat sent to who opened (`sent`), what each got (`got`), the masks by who dealt them (`held` and `gave`), and the shares of 0 (`zeros` and `gave_zeros`). Given
//! what was opened a share is a sum of what the dealers dealt, so what one of them is responsible for comes out of a run with its numbers alone.
//!
//! **Why that says nothing about a hidden word.** What a dealer dealt for a check has a part that it dealt for nothing else, 9 numbers times nine independent elements of the
//! ring of degree 45 (`Need::alone`). So each of `held` and `gave` is uniform, but for what `total` says, which follows from what was revealed in the run. The same holds
//! for the shares of 0. How a seat's `sent` splits among who opens is hidden by the masks of each single number, and its sum is known too. In the first check after the
//! inputs came in what is left over is the sum of the owner's shares, and the owner's own cover hides that (`input_line`). **It holds once for each run:** who is asked twice,
//! after different messages, gives two sums with one mask.
use crate::check::zero_factors;
use crate::circuit::Circuit;
use crate::drawn::{coin, whole, Column, Drawn, Elems, Given, Link, Open, Opens, Pools, Shown, Tables, Up, Wants};
use crate::line::{Kind, Stop};
use crate::live::{Notes, Opening, Told};
use crate::plan::Plan;
use crate::ring::{self, Elem};
use crate::run::run;
use crate::scheme::End;
use crate::seat::{planned, Group, Run, Seat, Shares, Step};
use crate::tower::{self, Big};
use crate::word::{Bits, Word};
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use chronolog_shares::dealing::Key;
use core::cell::RefCell;
use core::future::Future;
use core::pin::pin;
use core::task::{Context, Waker};
use sha2::{Digest, Sha256};

const TOLD: &[u8] = b"chronolog-engine-told/v1";

/// What is said of one thing: nine elements for a whole check's words, and nine for its bits. If the seats failed at a coin or at the factors, one for each that was shown.
#[derive(Clone)]
pub struct Pieces {
    pub words: Vec<Elem<u64>>,
    pub lanes: Vec<Elem<Bits>>,
}
impl Pieces {
    fn less(&self, other: &Pieces) -> Pieces {
        fn less<W: Kind>(a: &[Elem<W>], b: &[Elem<W>]) -> Vec<Elem<W>> {
            a.iter().zip(b).map(|(a, b)| ring::sub(a, b)).collect()
        }
        Pieces { words: less(&self.words, &other.words), lanes: less(&self.lanes, &other.lanes) }
    }
}

/// A hash of what the seat had to say to all alike, and by the place of each seat one of what it heard in the same rounds. Messages to one seat alone need none: who got another
/// one than was sent claims other numbers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Digests {
    pub told: Key,
    pub heard: Vec<Key>,
}
/// What this seat says, by the place of the other one.
#[derive(Clone)]
pub struct Claims {
    /// From the other's dealing to this seat, and from this seat's to the other.
    pub held: Vec<Pieces>,
    pub gave: Vec<Pieces>,
    pub zeros: Vec<Pieces>,
    pub gave_zeros: Vec<Pieces>,
    /// To the other, for what it opened, and from the other, for what this seat opened.
    pub sent: Vec<Pieces>,
    pub got: Vec<Pieces>,
}
/// What everybody who heard the same knows about each seat.
#[derive(Clone)]
pub struct Known {
    /// What its `held` have to add up to. If `inputs`, its `input_line` is missing in it.
    pub total: Vec<Pieces>,
    /// Without its `zeros`, what its `sent` have to add up to.
    pub due: Vec<Pieces>,
    /// What it said of the numbers that it opened.
    pub said: Vec<Pieces>,
    pub inputs: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Failed {
    /// Nothing that everybody heard is wrong.
    Nothing,
    /// The seats at these places said something else than what they saw opened.
    Seats(Vec<u8>),
    Numbers,
}

/// What the check is told in place of what was opened without its mask.
#[derive(Clone, Copy)]
enum Tell {
    /// The same as in the run, as far as the numbers in the pools go.
    Own,
    Zeros,
    All,
    /// Of the numbers that this seat opens, and else 0.
    Said(usize),
    /// What was sent to who opens, and what came from a seat to this one.
    Sent(usize),
    Got(usize),
}
/// The others, as they were written down.
struct Echo<'a> {
    notes: &'a Notes,
    tell: Tell,
    n: usize,
    me: usize,
    opening: usize,
    reveal: usize,
    mark: usize,
    caught: &'a RefCell<Option<Pieces>>,
}
impl Echo<'_> {
    fn told<W: Kind>(&self, of: &Opening<W>, up: &[Up<W>], first: usize) -> Vec<Open<W>> {
        let mut got = of.got.iter();
        let one = |(i, (u, said)): (usize, (&Up<W>, &Elem<W>))| {
            let opener = (first + i) % self.n;
            let got = if opener == self.me { got.next() } else { None };
            let claim = match self.tell {
                Tell::Own => u.claim(said),
                Tell::Zeros => u.zero,
                Tell::All => u.counts(said),
                Tell::Said(by) if by == opener => *said,
                Tell::Sent(to) if to == opener => of.mine[i],
                Tell::Got(from) => got.map_or(ring::zero(), |all| all[from]),
                _ => ring::zero(),
            };
            Open { said: *said, claim }
        };
        up.iter().zip(&of.said).enumerate().map(one).collect()
    }
    fn catch(&self, pieces: Pieces) -> Stop {
        *self.caught.borrow_mut() = Some(pieces);
        Stop::Over
    }
}
impl Link for Echo<'_> {
    async fn open(&mut self, words: &[Up<u64>], lanes: &[Up<Bits>]) -> Result<Opens, Stop> {
        let (at, notes) = (self.opening, self.notes);
        self.opening += 1;
        let (Some(turn), Some(w), Some(b)) = (notes.turns.get(at), notes.words.get(at), notes.lanes.get(at)) else { return Err(Stop::Broken) };
        Ok((self.told(w, words, *turn), self.told(b, lanes, *turn + words.len())))
    }
    async fn reveal(&mut self, _: Shown, words: &[(Elem<u64>, u8)], lanes: &[(Elem<Bits>, u8)]) -> Result<Elems, Stop> {
        fn counted<W: Kind>(all: &[(Elem<W>, u8)]) -> Vec<Elem<W>> {
            all.iter().map(|(e, bits)| ring::scale(e, &W::shade(*bits))).collect()
        }
        let at = self.reveal;
        self.reveal += 1;
        if self.reveal == self.notes.reveals.len() {
            return Err(self.catch(Pieces { words: counted(words), lanes: counted(lanes) }));
        }
        self.notes.reveals.get(at).and_then(|r| r.values.clone()).ok_or(Stop::Broken)
    }
    async fn vanish(&mut self, words: Option<End<Big<u64>, u64>>, lanes: Option<End<Big<Bits>, Bits>>) -> Result<(), Stop> {
        fn opened<W: Kind>(end: Option<End<Big<W>, W>>) -> Vec<Elem<W>> {
            end.iter().flat_map(|end| end.opened.parts).collect()
        }
        Err(self.catch(Pieces { words: opened(words), lanes: opened(lanes) }))
    }
    async fn agree(&mut self) -> Result<(), Stop> {
        Ok(())
    }
    fn skip(&mut self, pools: &mut Pools) -> bool {
        let Some(mark) = self.notes.marks.get(self.mark) else { return false };
        self.mark += 1;
        (self.opening, self.reveal) = (mark.openings, mark.reveals);
        pools.cut(&mark.sizes);
        true
    }
    fn passed(&mut self, _: &Pools) {}
}

/// A seat's part of a run that failed, played again.
pub struct Again {
    plan: Plan,
    tables: Tables,
    wants: [Wants; 2],
    notes: Notes,
    context: Key,
    covered: bool,
    stop: Option<Stop>,
    outs: Vec<Vec<Vec<u8>>>,
    inns: Vec<Vec<Vec<u8>>>,
}
impl Again {
    /// All as it was given to `Seat::drawn`, and what came in each round **up to the one after which the first seat stopped,** for all seats alike.
    pub fn new(given: &Run<'_>, group: &Group, inputs: Shares<Elem<u64>>, inboxes: &[Vec<Vec<u8>>]) -> Result<Again, &'static str> {
        let plan = planned(given, group, &inputs)?;
        let t = group.drawn_by().ok_or("among three named seats nobody can say who lied")?;
        let tables = Tables::new(group.seats(), t, given.place).ok_or("these seats have no points")?;
        let covered = inputs.words.len() > plan.input_words.len();
        let notes = Rc::new(RefCell::new(Notes::default()));
        let mut seat = Seat::noted(given, group, inputs, Some(notes.clone()))?;
        let mut outs = Vec::new();
        let mut at = seat.step(Vec::new());
        for inbox in inboxes {
            at = match at {
                Step::Send(out) => {
                    outs.push(out);
                    seat.step(inbox.clone())
                }
                end => end,
            };
        }
        let stop = if let Step::Stopped(stop) = at { Some(stop) } else { None };
        drop(seat);
        let notes = Rc::try_unwrap(notes).map_err(|_| "the seat still writes")?.into_inner();
        let wants = Wants::of(&plan.need);
        Ok(Again { plan, tables, wants, notes, context: given.context, covered, stop, outs, inns: inboxes.to_vec() })
    }
    /// How this seat ended, if it did by then.
    pub fn stop(&self) -> Option<Stop> {
        self.stop
    }
    pub fn digests(&self) -> Digests {
        let (n, me) = (self.tables.n, self.tables.me);
        let told = self.hash(&self.outs, (me + 1) % n, me);
        Digests { told, heard: (0..n).map(|j| if j == me { told } else { self.hash(&self.inns[..self.outs.len()], j, j) }).collect() }
    }
    /// Of the messages that seat `from` sent to all alike, as they lie at `place` in each round.
    fn hash(&self, rounds: &[Vec<Vec<u8>>], place: usize, from: usize) -> Key {
        let mut hash = Sha256::new().chain_update(TOLD).chain_update([0]).chain_update(self.context).chain_update([from as u8]);
        for (round, _) in rounds.iter().zip(&self.notes.public).filter(|(_, public)| **public) {
            let message = round.get(place).map_or(&[][..], Vec::as_slice);
            hash.update((message.len() as u64).to_le_bytes());
            hash.update(message);
        }
        hash.finalize().into()
    }
    pub fn failed(&self) -> Failed {
        if self.stop != Some(Stop::Check) {
            return Failed::Nothing;
        }
        let Some(seen) = self.notes.seen else { return Failed::Numbers };
        let other = |m: &Vec<u8>| m.as_slice() != seen.as_slice();
        let places = self.inns[self.outs.len() - 1].iter().enumerate().filter(|(j, m)| *j != self.tables.me && other(m)).map(|(j, _)| j as u8);
        Failed::Seats(places.collect())
    }
    /// Whether the numbers that the check failed on are the first that the owner's shares are in.
    fn inputs(&self) -> bool {
        let end = self.notes.reveals.last().is_some_and(|r| r.what == Shown::End);
        end && !(self.plan.input_words.is_empty() && self.plan.input_bits == 0) && self.notes.marks.len() == self.plan.ahead.len()
    }

    /// What the seat shows last in the run, or of the end of a check only the part from all that was opened, if it holds what `columns` say and the check is told `tell`.
    fn caught(&self, tell: Tell, columns: &[Option<&Column>]) -> Option<Pieces> {
        let caught = RefCell::new(None);
        {
            let link = Echo { notes: &self.notes, tell, n: self.tables.n, me: self.tables.me, opening: 0, reveal: 0, mark: 0, caught: &caught };
            let pools = Pools::filled(&self.tables, &self.wants, columns);
            let nothing = Shares { words: vec![ring::zero(); self.plan.input_words.len()], bits: vec![0; self.plan.input_bits] };
            let again = pin!(async {
                let s = Drawn::start(pools, link, &self.plan.need.bits).await?;
                run(s, &self.plan, nothing).await
            });
            // It waits for nobody
            let _ = again.poll(&mut Context::from_waker(Waker::noop()));
        }
        caught.into_inner()
    }
    fn nobody(&self) -> Vec<Option<&Column>> {
        vec![None; self.tables.n]
    }
    fn only<'a>(&'a self, dealer: usize, column: &'a Column) -> Vec<Option<&'a Column>> {
        let mut columns = self.nobody();
        columns[dealer] = Some(column);
        columns
    }

    /// **To be said once in a run,** and only if the numbers failed. None without a cover of the owner's, if its shares matter: then nobody can be named.
    pub fn claims(&self) -> Option<Claims> {
        if self.failed() != Failed::Numbers || (self.inputs() && !self.covered) {
            return None;
        }
        let (me, notes) = (self.tables.me, &self.notes);
        let base = self.caught(Tell::Own, &self.nobody())?;
        let all = |tell: fn(usize) -> Tell| (0..self.tables.n).map(|j| self.caught(tell(j), &self.nobody())).collect::<Option<Vec<_>>>();
        let held = |columns: &[Column], dealer: &dyn Fn(usize) -> usize, tell: Tell| {
            columns.iter().enumerate().map(|(j, column)| self.caught(tell, &self.only(dealer(j), column))).collect::<Option<Vec<_>>>()
        };
        let less = |all: Vec<Pieces>| all.iter().map(|p| p.less(&base)).collect::<Vec<_>>();
        Some(Claims {
            held: less(held(&notes.got, &|j| j, Tell::Own)?),
            gave: less(held(&notes.gave, &|_| me, Tell::Own)?),
            zeros: self.products(held(&notes.got, &|j| j, Tell::Zeros)?),
            gave_zeros: self.products(held(&notes.gave, &|_| me, Tell::Zeros)?),
            sent: self.products(all(Tell::Sent)?),
            got: self.products(all(Tell::Got)?),
        })
    }
    /// A coin and the factors are no sums of what was opened with these factors, so nothing of that is said.
    fn products(&self, all: Vec<Pieces>) -> Vec<Pieces> {
        if self.notes.reveals.last().is_some_and(|r| r.what == Shown::End) {
            return all;
        }
        all.iter().map(|p| p.less(p)).collect()
    }
    pub fn known(&self) -> Option<Known> {
        let (n, notes) = (self.tables.n, &self.notes);
        let last = notes.reveals.last()?;
        let base = self.caught(Tell::Own, &self.nobody())?;
        if last.what != Shown::End {
            fn of<W: Kind>(all: &Told<W>, seat: usize) -> Vec<Elem<W>> {
                all.iter().map(|(bits, shares)| ring::scale(&shares[seat], &W::shade(*bits))).collect()
            }
            let total: Vec<_> = (0..n).map(|i| Pieces { words: of(&last.words, i), lanes: of(&last.lanes, i) }.less(&base)).collect();
            let nothing = vec![base.less(&base); n];
            return Some(Known { total, due: nothing.clone(), said: nothing, inputs: false });
        }
        let first = notes.marks.last().map_or(0, |m| m.reveals);
        let factors = notes.reveals[first..].iter().find(|r| r.what == Shown::Factors);
        let values = factors.and_then(|r| r.values.as_ref());
        let all = self.caught(Tell::All, &self.nobody())?;
        let (mut total, mut due) = (Vec::with_capacity(n), Vec::with_capacity(n));
        for i in 0..n {
            let (words, due_words) = parts(i, &notes.by.0, factors.map(|r| &r.words).zip(values.map(|v| &v.0)), &last.words, &all.words)?;
            let (lanes, due_lanes) = parts(i, &notes.by.1, factors.map(|r| &r.lanes).zip(values.map(|v| &v.1)), &last.lanes, &all.lanes)?;
            total.push(Pieces { words, lanes }.less(&base));
            due.push(Pieces { words: due_words, lanes: due_lanes });
        }
        let said = (0..n).map(|j| self.caught(Tell::Said(j), &self.nobody())).collect::<Option<Vec<_>>>()?;
        Some(Known { total, due, said, inputs: self.inputs() })
    }
    /// The last coin, from which `input_line` has its factors.
    pub fn key(&self) -> Option<Key> {
        let last = self.notes.reveals.iter().rev().find(|r| r.what == Shown::Coin)?;
        last.values.as_ref()?.0.first().map(coin)
    }
}

/// For one seat: the part of its share of the end that is from all that was opened, and what it then has to have sent but for shares of 0. That is its product of the last two
/// factors, which is the sum of all its products in the check, and its masks.
fn parts<W: Kind>(
    seat: usize,
    by: &[[Big<W>; 3]],
    factors: Option<(&Told<W>, &Vec<Elem<W>>)>,
    end: &Told<W>,
    all: &[Elem<W>],
) -> Option<(Vec<Elem<W>>, Vec<Elem<W>>)> {
    if end.is_empty() {
        return Some((Vec::new(), Vec::new()));
    }
    let of = |told: &[(u8, Vec<Elem<W>>)]| whole(&told.iter().map(|(_, shares)| shares[seat]).collect::<Vec<_>>());
    let (mut shown, mut products) = (Big::zero(), Big::zero());
    if !by.is_empty() {
        let (told, values) = factors?;
        for ((by, told), values) in by.iter().zip(told.chunks_exact(18)).zip(values.chunks_exact(18)) {
            let (x, y, sx, sy) = (of(&told[..9])?, of(&told[9..])?, whole(&values[..9])?, whole(&values[9..])?);
            shown = shown.plus(&x.minus(&sx).times(&by[0])).plus(&y.minus(&sy).times(&by[1])).minus(&sx.times(&sy).times(&by[2]));
            products = products.plus(&x.times(&y).times(&by[2]));
        }
    }
    let opened = of(end)?.minus(&shown);
    let due = products.plus(&whole(all)?).minus(&opened);
    Some((opened.parts.to_vec(), due.parts.to_vec()))
}

/// What a seat's share of the end has in it from the owner's dealing. All seats that hold shares say it, those too that only stand by: then those of the honest ones lie on one
/// polynomial, and who is off it changed its shares. `key` is the computing seats' `Again::key`. None without a cover. **A seat says it once for each cover.**
pub fn input_line(circuit: &Circuit, key: &Key, shares: &Shares<Elem<u64>>) -> Option<Pieces> {
    fn line<W: Kind>(key: &Key, proofs: usize, shares: &[(Elem<W>, u8)], cover: &Big<W>) -> Vec<Elem<W>> {
        let factors = zero_factors::<W>(key, proofs, shares.len());
        let sum = shares.iter().zip(&factors).fold(*cover, |sum, ((x, bits), f)| sum.plus(&tower::scale(f, &ring::scale(x, &W::shade(*bits)))));
        Big::zero().minus(&sum).parts.to_vec()
    }
    circuit.kinds().ok()?;
    let plan = Plan::new(circuit, true);
    let given = Given::new(shares, plan.input_words.len())?;
    let (cover, lane_cover) = given.cover?;
    if given.lanes.iter().map(|(_, bits)| *bits as usize).sum::<usize>() != plan.input_bits {
        return None;
    }
    let load = plan.loads.first()?;
    let [of_words, of_lanes] = load.kinds();
    let words: Vec<_> = given.words.into_iter().zip(plan.input_words).collect();
    Some(Pieces {
        words: if of_words { line(key, load.words.iter().flatten().count(), &words, &cover) } else { Vec::new() },
        lanes: if of_lanes { line(key, usize::from(load.lanes.is_some()), &given.lanes, &lane_cover) } else { Vec::new() },
    })
}

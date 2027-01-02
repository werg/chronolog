//! A seat, as whoever carries its messages sees it.
use crate::circuit::Circuit;
use crate::drawn::{Tables, COVER};
use crate::line::{low, Line, Stop};
use crate::live::{Live, Notes};
use crate::plan::Plan;
use crate::rep3::{opened, Pair};
use crate::ring::{self, Elem};
use crate::run::run;
use crate::shamir::{dot, weights};
use crate::three::Three;
use crate::word::{Bits, Word};
use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use chronolog_shares::dealing::{stream, Key, Opener, Part};
use core::cell::RefCell;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};

/// Who computes. There is no way to make one that the rules of the engine don't allow.
#[derive(Clone, Debug)]
pub struct Group {
    /// The points of drawn seats. None for three named ones.
    seats: Vec<u8>,
    t: u8,
}
impl Group {
    pub fn three() -> Group {
        Group { seats: Vec::new(), t: 1 }
    }
    /// **Exactly `2t + 1` seats,** with different numbers from 1 to 31. With more, a liar gets answers that it can compare (docs/PRIVATE_COMPUTE_PHASE2-4.md §2.4). The
    /// others of a drawn group stand by and send nothing.
    pub fn drawn(seats: &[u8], t: u8) -> Option<Group> {
        let good = t > 0 && seats.len() == 2 * t as usize + 1 && !seats.contains(&0) && crate::shamir::fit(seats, seats.len());
        good.then(|| Group { seats: seats.to_vec(), t })
    }
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        if self.seats.is_empty() {
            3
        } else {
            self.seats.len()
        }
    }
    /// Their numbers, none for three named ones.
    pub fn seats(&self) -> &[u8] {
        &self.seats
    }
    /// `t` of drawn seats.
    pub fn drawn_by(&self) -> Option<usize> {
        (!self.seats.is_empty()).then_some(self.t as usize)
    }
}

/// One seat's shares of a circuit's inputs or outputs, in its order: the words, and apart from them the bits, one in each byte.
///
/// For drawn seats the owner may add shares of `COVER` random words, and of 64 times as many random bits. **Without them, and with the same ones in two runs, nobody can find
/// out afterwards who lied** (`audit.rs`).
#[derive(Clone, Default)]
pub struct Shares<P> {
    pub words: Vec<P>,
    pub bits: Vec<u8>,
}
impl Shares<Pair<u64>> {
    /// From a dealing among three (`chronolog_shares::dealing::Dealing::held`), which has bits in lanes of 64. `count` of them are the circuit's.
    pub fn from_parts(held: &Pair<Part>, count: usize) -> Option<Self> {
        let words = held.own.words.iter().zip(&held.next.words).map(|(a, b)| Pair { own: *a, next: *b }).collect();
        let at = |p: &Part, i: usize| Some(((p.bits.get(i / 64)?.lanes >> (i % 64)) & 1) as u8);
        let bits = (0..count).map(|i| Some(at(&held.own, i)? | at(&held.next, i)? << 1)).collect::<Option<_>>()?;
        Some(Shares { words, bits })
    }
}
impl Shares<Elem<u64>> {
    /// From a dealing to drawn seats, which has bits in lanes of 64. `count` of them are the circuit's.
    pub fn from_lanes(words: Vec<Elem<u64>>, lanes: &[Elem<Bits>], count: usize) -> Option<Self> {
        let bit = |i: usize| {
            let e = lanes.get(i / 64)?;
            Some([e.c0, e.c1, e.c2, e.c3, e.c4].iter().enumerate().fold(0, |sum, (j, c)| sum | (((c.lanes >> (i % 64)) & 1) as u8) << j))
        };
        Some(Shares { words, bits: (0..count).map(bit).collect::<Option<_>>()? })
    }
}

pub enum Step<P> {
    /// A message for each place of the group, this seat's own empty. Then it waits for one from each.
    Send(Vec<Vec<u8>>),
    /// Its shares of the outputs. **They go to whoever the output is for, sealed, and to nobody else.**
    Done(Shares<P>),
    Stopped(Stop),
}

pub struct Seat<P> {
    line: Line,
    n: usize,
    run: Option<Pin<Box<dyn Future<Output = Result<Shares<P>, Stop>>>>>,
    started: bool,
}

/// What everybody in a run has to give alike, but for `place` and `seed`.
pub struct Run<'a> {
    pub circuit: &'a Circuit,
    /// The seat's place in the group, from 0.
    pub place: usize,
    /// A hash of the request, the attempt, the group and the circuit. Two runs never have the same.
    pub context: Key,
    /// From the device's source of random numbers, for this run alone. **With the same seed and another input, or other messages, a seat would give away shares.**
    pub seed: Key,
}

pub(crate) fn planned<P>(run: &Run<'_>, group: &Group, inputs: &Shares<P>) -> Result<Plan, &'static str> {
    run.circuit.kinds()?;
    if run.place >= group.len() {
        return Err("no such place in the group");
    }
    let drawn = group.drawn_by().is_some();
    let plan = Plan::new(run.circuit, drawn);
    let (words, bits) = (plan.input_words.len(), plan.input_bits);
    let given = (inputs.words.len(), inputs.bits.len());
    if given != (words, bits) && !(drawn && given == (words + COVER, bits + 64 * COVER)) {
        return Err("these aren't shares of the circuit's inputs");
    }
    Ok(plan)
}

impl Seat<Pair<u64>> {
    pub fn three(given: &Run<'_>, inputs: Shares<Pair<u64>>) -> Result<Self, &'static str> {
        let plan = planned(given, &Group::three(), &inputs)?;
        let line = Line::default();
        let (mine, place, context, seed) = (line.clone(), given.place, given.context, given.seed);
        Ok(Seat::new(line, 3, async move {
            let s = Three::start(mine, place, &context, &seed).await?;
            run(s, &plan, inputs).await
        }))
    }
}
impl Seat<Elem<u64>> {
    pub fn drawn(given: &Run<'_>, group: &Group, inputs: Shares<Elem<u64>>) -> Result<Self, &'static str> {
        Seat::noted(given, group, inputs, None)
    }
    pub(crate) fn noted(given: &Run<'_>, group: &Group, inputs: Shares<Elem<u64>>, notes: Option<Rc<RefCell<Notes>>>) -> Result<Self, &'static str> {
        let t = group.drawn_by().ok_or("three named seats have shares of another kind")?;
        let plan = planned(given, group, &inputs)?;
        let line = Line::default();
        let tables = Tables::new(&group.seats, t, given.place).ok_or("these seats have no points")?;
        let (mine, context, seed) = (line.clone(), given.context, given.seed);
        Ok(Seat::new(line, group.len(), async move {
            let s = Live::start(mine, tables, &context, &seed, &plan.need, notes).await?;
            run(s, &plan, inputs).await
        }))
    }
}
impl<P> Seat<P> {
    fn new(line: Line, n: usize, run: impl Future<Output = Result<Shares<P>, Stop>> + 'static) -> Self {
        Seat { line, n, run: Some(Box::pin(run)), started: false }
    }
    /// One step. `inbox` has a message from each place, the seat's own empty. At the first step nothing of it is looked at.
    ///
    /// After an end or a stop the seat has forgotten its shares, and nothing makes it go on.
    pub fn step(&mut self, mut inbox: Vec<Vec<u8>>) -> Step<P> {
        let Some(run) = self.run.as_mut() else { return Step::Stopped(Stop::Over) };
        if self.started {
            if inbox.len() != self.n {
                inbox = vec![Vec::new(); self.n];
            }
            self.line.0.borrow_mut().inn = Some(inbox);
        }
        self.started = true;
        match run.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Pending => {
                if let Some(out) = self.line.0.borrow_mut().out.take() {
                    return Step::Send(out);
                }
                self.run = None;
                Step::Stopped(Stop::Broken)
            }
            Poll::Ready(end) => {
                self.run = None;
                match end {
                    Ok(shares) => Step::Done(shares),
                    Err(stop) => Step::Stopped(stop),
                }
            }
        }
    }
}

/// How many words and bits come out.
fn shape(circuit: &Circuit) -> (usize, usize) {
    let words = circuit.outputs.iter().filter(|(k, of)| crate::circuit::is_word(*k) && of.len() == 1).count();
    (words, circuit.outputs.iter().map(|(_, of)| of.len()).sum::<usize>() - words)
}
/// The outputs as numbers, from the words and the bits.
fn assembled(circuit: &Circuit, words: Vec<u64>, bits: Vec<u8>) -> Option<Vec<u64>> {
    let (mut words, mut bits) = (words.into_iter(), bits.into_iter());
    circuit
        .outputs
        .iter()
        .map(|(k, of)| {
            if crate::circuit::is_word(*k) && of.len() == 1 {
                words.next().map(|w| w & low(*k))
            } else {
                (0..of.len()).try_fold(0, |sum, i| Some(sum | u64::from(bits.next()?) << i))
            }
        })
        .collect()
}
fn widths(circuit: &Circuit) -> impl Iterator<Item = u8> + '_ {
    circuit.outputs.iter().filter(|(k, of)| crate::circuit::is_word(*k) && of.len() == 1).map(|(k, _)| *k)
}

/// What the asker of a run among three reads from the seats' shares. None if they don't fit together: then one of the seats lied after the check.
pub fn open_three(circuit: &Circuit, seats: &[Shares<Pair<u64>>; 3]) -> Option<Vec<u64>> {
    circuit.kinds().ok()?;
    let (w, b) = shape(circuit);
    if seats.iter().any(|s| s.words.len() != w || s.bits.len() != b) {
        return None;
    }
    let [one, two, three] = seats;
    let words = widths(circuit).enumerate().map(|(i, k)| {
        let cut = |p: &Pair<u64>| Pair { own: p.own & low(k), next: p.next & low(k) };
        opened(&cut(&one.words[i]), &cut(&two.words[i]), &cut(&three.words[i]))
    });
    let words = words.collect::<Option<Vec<_>>>()?;
    let bits = (0..b).map(|i| {
        let pair = |s: &Shares<Pair<u64>>| Pair { own: Bits { lanes: u64::from(s.bits[i] & 1) }, next: Bits { lanes: u64::from((s.bits[i] >> 1) & 1) } };
        opened(&pair(one), &pair(two), &pair(three)).map(|b| b.lanes as u8)
    });
    let bits = bits.collect::<Option<Vec<_>>>()?;
    assembled(circuit, words, bits)
}

/// What a drawn seat may show the others of its shares of the outputs: each plus its share of a random number that only whoever the output is for knows, in `pads` as the outputs are. What all
/// of these open to (`open_drawn`) is an output plus its number, and says nothing. Nor do the shares, since the pads' are as random.
pub fn masked(circuit: &Circuit, outputs: &Shares<Elem<u64>>, pads: &Shares<Elem<u64>>) -> Option<Shares<Elem<u64>>> {
    let (w, b) = shape(circuit);
    if [outputs, pads].iter().any(|s| s.words.len() != w || s.bits.len() != b) {
        return None;
    }
    let words = widths(circuit).zip(outputs.words.iter().zip(&pads.words)).map(|(k, (x, pad))| {
        let sum = ring::add(x, pad);
        // What lies above an output's width may say something about other words
        Elem { c0: sum.c0 & low(k), c1: sum.c1 & low(k), c2: sum.c2 & low(k), c3: sum.c3 & low(k), c4: sum.c4 & low(k) }
    });
    Some(Shares { words: words.collect(), bits: outputs.bits.iter().zip(&pads.bits).map(|(x, pad)| (x ^ pad) & 0x1f).collect() })
}

fn bit(share: u8) -> Elem<Bits> {
    let at = |j: u8| Bits { lanes: u64::from((share >> j) & 1) };
    Elem { c0: at(0), c1: at(1), c2: at(2), c3: at(3), c4: at(4) }
}
/// The same for drawn seats, from all of them in their order.
pub fn open_drawn(circuit: &Circuit, group: &Group, seats: &[Shares<Elem<u64>>]) -> Option<Vec<u64>> {
    circuit.kinds().ok()?;
    let (w, b) = shape(circuit);
    if group.drawn_by().is_none() || seats.len() != group.len() || seats.iter().any(|s| s.words.len() != w || s.bits.len() != b) {
        return None;
    }
    let (for_words, for_bits) = (Opener::<u64>::new(&group.seats, group.t)?, Opener::<Bits>::new(&group.seats, group.t)?);
    let words = widths(circuit).enumerate().map(|(i, k)| {
        // Times 2^(64 - k): shares modulo 2^k don't fit together above that
        let up = 1u64 << (64 - k);
        let e = for_words.open(&seats.iter().map(|s| ring::scale(&s.words[i], &up)).collect::<Vec<_>>())?;
        ring::is_word(&e).then_some(e.c0 >> (64 - k))
    });
    let words = words.collect::<Option<Vec<_>>>()?;
    let bits = (0..b).map(|i| {
        let e = for_bits.open(&seats.iter().map(|s| bit(s.bits[i])).collect::<Vec<_>>())?;
        ring::is_word(&e).then_some(e.c0.lanes as u8)
    });
    let bits = bits.collect::<Option<Vec<_>>>()?;
    assembled(circuit, words, bits)
}

const MISFITS: &[u8] = b"chronolog-engine-misfits/v1";
/// How many sets of `t + 1` seats are tried. With `t` = 13 and six misfits, which are the most that count, one in 170 sets has none of them.
const SETS: u32 = 4_096;

/// Of shares that `open_drawn` doesn't take, the places of those that are off the one polynomial on which all others lie. Empty if all do. None if more than `t / 2` are off: with so many others a polynomial could be one of theirs.
///
/// **Who lies off needn't have lied.** With more than `t / 2` liars an honest seat can be off theirs, and whoever dealt the pads may have dealt it a wrong one.
pub fn misfits(circuit: &Circuit, group: &Group, seats: &[Shares<Elem<u64>>]) -> Option<Vec<usize>> {
    circuit.kinds().ok()?;
    let ((w, b), t) = (shape(circuit), group.drawn_by()?);
    if seats.len() != group.len() || seats.iter().any(|s| s.words.len() != w || s.bits.len() != b) {
        return None;
    }
    let words: Vec<Vec<Elem<u64>>> = widths(circuit).enumerate().map(|(i, k)| seats.iter().map(|s| ring::scale(&s.words[i], &(1u64 << (64 - k)))).collect()).collect();
    let bits: Vec<Vec<Elem<Bits>>> = (0..b).map(|i| seats.iter().map(|s| bit(s.bits[i])).collect()).collect();
    (0..SETS).find_map(|set| {
        let mut base: Vec<usize> = (0..seats.len()).collect();
        for (i, r) in stream(&[0; 32], &[MISFITS, &[0], &set.to_be_bytes()].concat(), t + 1).iter().enumerate() {
            base.swap(i, i + (r % (seats.len() - i) as u64) as usize);
        }
        base.truncate(t + 1);
        let (by_words, by_bits) = (off(&group.seats, &base, &words)?, off(&group.seats, &base, &bits)?);
        let out: Vec<usize> = (0..seats.len()).filter(|i| by_words[*i] || by_bits[*i]).collect();
        (out.len() <= t / 2).then_some(out)
    })
}
/// For each seat whether any of its shares is off the polynomial through those at `base`.
fn off<W: Word + Copy>(points: &[u8], base: &[usize], all: &[Vec<Elem<W>>]) -> Option<Vec<bool>> {
    let from: Vec<u8> = base.iter().map(|i| points[*i]).collect();
    let rows = points.iter().map(|x| weights::<W>(&from, from.len(), *x)).collect::<Option<Vec<_>>>()?;
    let fits = |seat: usize, shares: &Vec<Elem<W>>| {
        let values: Vec<Elem<W>> = base.iter().map(|i| shares[*i]).collect();
        dot(&rows[seat], &values).is_some_and(|value| ring::same(&value, &shares[seat]))
    };
    Some((0..points.len()).map(|seat| !all.iter().all(|shares| fits(seat, shares))).collect())
}

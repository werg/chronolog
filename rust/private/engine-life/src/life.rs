//! Who computes and who stands by. `Life` is the group's state: all its members keep the same one, from the same events in the same order. `Member` is one seat that follows it.
//!
//! **A run that failed begins again from the owner's shares,** with a new seed and new masks, and who stood by takes the seats that fell empty. Every seat holds shares from the
//! start, so nobody has to hand anything over, and an engine has no snapshot. What was sent before is worth nothing afterwards.
//!
//! **Who stands by sends nothing while a run goes on,** and gets nothing. With a seat more that sends, a liar would have answers to compare (§2.4).
use crate::judge::Named;
use crate::naming::{piece_bytes, read_line, Statement, Trial};
use crate::ring::Elem;
use alloc::vec::Vec;
use chronolog_engine::audit::{input_line, Again};
use chronolog_engine::seat::Run;
use chronolog_engine::{Circuit, Group, Seat, Shares, Step, COVER};
use chronolog_shares::dealing::{stream, Key};
use sha2::{Digest, Sha256};

const SEED: &[u8] = b"chronolog-life-seed/v1";
const RUN: &[u8] = b"chronolog-life-run/v1";

/// `n` seats with the numbers 1 to `n`. `2t + 1` of them compute, and fewer than `t + 1` may lie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    pub n: u8,
    pub t: u8,
    /// How often a run that failed may begin again.
    pub redos: u8,
}
impl Shape {
    fn computing(&self) -> usize {
        2 * self.t as usize + 1
    }
    /// How many seats have to say the same.
    pub fn enough(&self) -> usize {
        self.t as usize + 1
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// This seat has its shares of the output.
    Done(u8),
    /// This seat goes no further: its engine stopped after so many rounds, or it waited in vain for a message of the last of so many, or it only heard that somebody stopped. The
    /// first such word has to be of one that stopped or waited.
    Halted { seat: u8, stopped: Option<u32> },
    /// What the group came to say about who lied (`judge::agreed`), or that it came to nothing.
    Named(Option<Named>),
    /// This seat isn't there any more, as the group says.
    Gone(u8),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Runs,
    /// Somebody stopped. Nobody goes on, and each who computes says whether it stopped too. **Before that nobody says anything else:** the seats speak of the rounds up to the
    /// first stop, and only once.
    Halts,
    /// The seats say what they have to (`naming.rs`) about so many rounds.
    Names { stopper: u8, rounds: u32 },
    /// All who compute are done. **Only now a seat gives away its shares of the output.**
    Done,
    Failed,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Life {
    pub shape: Shape,
    /// How many runs failed.
    pub failed: u8,
    /// Who computes, in the order of their places.
    pub sits: Vec<u8>,
    pub out: Vec<u8>,
    pub done: Vec<u8>,
    /// Who halted, and after how many rounds it stopped by itself.
    pub halted: Vec<(u8, Option<u32>)>,
    pub phase: Phase,
}
impl Life {
    pub fn new(shape: Shape) -> Option<Life> {
        let good = shape.t > 0 && shape.n <= 31 && shape.computing() <= shape.n as usize;
        good.then(|| Life { shape, failed: 0, sits: (1..=shape.computing() as u8).collect(), out: Vec::new(), done: Vec::new(), halted: Vec::new(), phase: Phase::Runs })
    }
    /// Whether this seat may send anything that belongs to the run.
    pub fn sends(&self, seat: u8) -> bool {
        self.phase == Phase::Runs && self.sits.contains(&seat)
    }
    /// Who holds shares and isn't out, but for those who compute.
    pub fn stands_by(&self) -> Vec<u8> {
        (1..=self.shape.n).filter(|s| !self.sits.contains(s) && !self.out.contains(s)).collect()
    }
    /// False if the event says nothing at this time, and then nothing changes.
    pub fn step(&mut self, event: Event) -> bool {
        match (self.phase, event) {
            (Phase::Runs, Event::Done(seat)) if self.sits.contains(&seat) && !self.done.contains(&seat) => {
                self.done.push(seat);
                if self.done.len() == self.sits.len() {
                    self.phase = Phase::Done;
                }
                true
            }
            (Phase::Runs, Event::Halted { seat, stopped: Some(rounds) }) if self.sits.contains(&seat) => {
                self.halted.push((seat, Some(rounds)));
                self.phase = Phase::Halts;
                true
            }
            (Phase::Halts, Event::Halted { seat, stopped }) if self.sits.contains(&seat) && !self.halted.iter().any(|(s, _)| *s == seat) => {
                self.halted.push((seat, stopped));
                let first = self.halted.iter().filter_map(|(s, rounds)| Some((*rounds.as_ref()?, *s))).min();
                if let (true, Some((rounds, stopper))) = (self.halted.len() == self.sits.len(), first) {
                    self.phase = Phase::Names { stopper, rounds };
                }
                true
            }
            (Phase::Names { .. }, Event::Named(None)) => {
                self.phase = Phase::Failed;
                true
            }
            (Phase::Names { .. }, Event::Named(Some(named))) => {
                let (one, other) = (named.one as u8, named.other as u8);
                if ![one, other].iter().all(|s| self.is_in(*s)) {
                    return false;
                }
                self.again(&[one, other]);
                true
            }
            (Phase::Runs | Phase::Halts | Phase::Names { .. }, Event::Gone(seat)) if self.is_in(seat) => {
                if self.sits.contains(&seat) {
                    self.again(&[seat]);
                } else {
                    self.out.push(seat);
                }
                true
            }
            _ => false,
        }
    }
    fn is_in(&self, seat: u8) -> bool {
        (1..=self.shape.n).contains(&seat) && !self.out.contains(&seat)
    }
    /// These are out, whoever stands by takes their places, and the run begins again. The others keep their order.
    fn again(&mut self, out: &[u8]) {
        for seat in out {
            if !self.out.contains(seat) {
                self.out.push(*seat);
            }
        }
        self.done.clear();
        self.halted.clear();
        self.failed += 1;
        let spares = self.stands_by();
        self.sits.retain(|s| !self.out.contains(s));
        self.sits.extend(spares);
        self.sits.truncate(self.shape.computing());
        let full = self.sits.len() == self.shape.computing() && self.failed <= self.shape.redos;
        self.phase = if full { Phase::Runs } else { Phase::Failed };
    }
}

/// What the owner dealt to one seat: the shares of the circuit's inputs, and after them for each run that there may be `COVER` random words and 64 times as many random bits.
#[derive(Clone)]
pub struct Dealt {
    pub words: Vec<Elem<u64>>,
    pub bits: Vec<u8>,
}
impl Dealt {
    /// For one run. None if there isn't as much as that.
    fn shares(&self, circuit: &Circuit, redos: u8, run: u8) -> Option<Shares<Elem<u64>>> {
        let is_word = |width: &&u8| matches!(**width, 32 | 64);
        let words = circuit.inputs.iter().filter(is_word).count();
        let bits = circuit.inputs.iter().filter(|w| !is_word(w)).map(|w| *w as usize).sum::<usize>();
        let (runs, run) = (redos as usize + 1, run as usize);
        if self.words.len() != words + runs * COVER || self.bits.len() != bits + runs * 64 * COVER {
            return None;
        }
        let of = |from: usize, size: usize| from + run * size..from + (run + 1) * size;
        Some(Shares {
            words: [&self.words[..words], &self.words[of(words, COVER)]].concat(),
            bits: [&self.bits[..bits], &self.bits[of(bits, 64 * COVER)]].concat(),
        })
    }
}

pub enum Turn {
    /// For each place of those who compute a message, this seat's own empty.
    Send(Vec<Vec<u8>>),
    /// To be told to the group as `Event::Done`. The shares stay here until all are (`Member::output`).
    Done,
    /// To be told as `Event::Halted`, and nothing else of it.
    Stopped { rounds: u32 },
}
struct Now {
    place: usize,
    seat: Seat<Elem<u64>>,
    inboxes: Vec<Vec<Vec<u8>>>,
    output: Option<Shares<Elem<u64>>>,
}
/// One seat of the group, whether it computes or stands by.
pub struct Member<'a> {
    circuit: &'a Circuit,
    life: Life,
    me: u8,
    request: Key,
    seed: Key,
    dealt: Dealt,
    now: Option<Now>,
    /// Whether it said already what it says once in a run.
    said: bool,
    lined: bool,
}
impl<'a> Member<'a> {
    /// `request`: a hash of what is asked and of the group. `seed`: from the device's source of random numbers, for this request alone.
    pub fn new(circuit: &'a Circuit, shape: Shape, me: u8, request: Key, seed: Key, dealt: Dealt) -> Result<Self, &'static str> {
        let life = Life::new(shape).ok_or("no such group")?;
        if !(1..=shape.n).contains(&me) {
            return Err("no such seat in the group");
        }
        circuit.kinds()?;
        dealt.shares(circuit, shape.redos, 0).ok_or("these aren't shares of the circuit's inputs with a cover for each run")?;
        Ok(Member { circuit, life, me, request, seed, dealt, now: None, said: false, lined: false })
    }
    pub fn life(&self) -> &Life {
        &self.life
    }
    /// Two runs never have the same of either. Who sits at which place is in the first.
    fn keys(&self) -> (Key, Key) {
        let context = Sha256::new().chain_update(RUN).chain_update([0]).chain_update(self.request).chain_update([self.life.failed]).chain_update(&self.life.sits);
        let mut seed = [0; 32];
        let raw = stream(&self.seed, &[SEED, &[0, self.life.failed]].concat(), 4);
        seed.chunks_exact_mut(8).zip(raw).for_each(|(c, w)| c.copy_from_slice(&w.to_le_bytes()));
        (context.finalize().into(), seed)
    }
    fn shares(&self) -> Result<Shares<Elem<u64>>, &'static str> {
        self.dealt.shares(self.circuit, self.life.shape.redos, self.life.failed).ok_or("there is no cover left")
    }
    fn group(&self) -> Result<Group, &'static str> {
        Group::drawn(&self.life.sits, self.life.shape.t).ok_or("no such seats")
    }
    /// The first messages of a run, or none from a seat that stands by.
    pub fn begin(&mut self) -> Result<Option<Turn>, &'static str> {
        let Some(place) = self.life.sits.iter().position(|s| *s == self.me) else { return Ok(None) };
        if self.now.is_some() || self.life.phase != Phase::Runs {
            return Err("there is nothing to begin");
        }
        let (context, seed) = self.keys();
        let seat = Seat::drawn(&Run { circuit: self.circuit, place, context, seed }, &self.group()?, self.shares()?)?;
        self.now = Some(Now { place, seat, inboxes: Vec::new(), output: None });
        self.go(Vec::new()).map(Some)
    }
    /// With the messages of one round, one from each place.
    pub fn step(&mut self, inbox: Vec<Vec<u8>>) -> Result<Turn, &'static str> {
        if !self.life.sends(self.me) {
            return Err("this seat has nothing to send");
        }
        if inbox.len() != self.life.sits.len() {
            return Err("not one message from each");
        }
        self.now.as_mut().ok_or("the run didn't begin")?.inboxes.push(inbox.clone());
        self.go(inbox)
    }
    fn go(&mut self, inbox: Vec<Vec<u8>>) -> Result<Turn, &'static str> {
        let now = self.now.as_mut().ok_or("the run didn't begin")?;
        Ok(match now.seat.step(inbox) {
            Step::Send(out) => Turn::Send(out),
            Step::Done(shares) => {
                now.output = Some(shares);
                Turn::Done
            }
            Step::Stopped(_) => Turn::Stopped { rounds: now.inboxes.len() as u32 },
        })
    }
    /// A round whose messages all came after this seat halted, as long as there are fewer than those that the seats speak of. Nothing goes out any more.
    pub fn late(&mut self, inbox: Vec<Vec<u8>>) -> bool {
        let (Phase::Names { rounds, .. }, Some(now)) = (self.life.phase, &mut self.now) else { return false };
        let counts = inbox.len() == self.life.sits.len() && now.inboxes.len() < rounds as usize;
        if counts {
            now.inboxes.push(inbox);
        }
        counts
    }
    /// This seat's shares of the output, for whoever it is for. Only after all are done.
    pub fn output(&mut self) -> Option<Shares<Elem<u64>>> {
        if self.life.phase == Phase::Done {
            self.now.as_mut()?.output.take()
        } else {
            None
        }
    }
    /// What happened in the group. False if it says nothing now. Where a run begins again, `begin` comes next.
    pub fn hears(&mut self, event: Event) -> bool {
        let failed = self.life.failed;
        let counts = self.life.step(event);
        if self.life.failed != failed || self.life.phase == Phase::Failed {
            // Nobody asks about the old run again
            (self.now, self.said, self.lined) = (None, false, false);
        }
        counts
    }

    /// After all halted, and once: what this seat says about the run. None from one that didn't compute. `lacks` says for each place whether its message of the round that this
    /// seat waited for is missing, **after as long a wait as a message of an honest seat may take.** If one is only late, two honest seats are named. It isn't looked at if
    /// this seat got as far as the one which stopped.
    pub fn statement(&mut self, lacks: &[bool]) -> Result<Option<Vec<u8>>, &'static str> {
        let Phase::Names { rounds, .. } = self.life.phase else { return Err("nobody stopped") };
        if self.said {
            return Err("it was said already");
        }
        let Some(now) = &self.now else { return Ok(None) };
        let (have, rounds) = (now.inboxes.len(), rounds as usize);
        let statement = if have >= rounds {
            let (context, seed) = self.keys();
            let run = Run { circuit: self.circuit, place: now.place, context, seed };
            Statement::of(&Again::new(&run, &self.group()?, self.shares()?, &now.inboxes[..rounds])?)
        } else {
            let first = lacks.iter().position(|l| *l).ok_or("nothing is missing, so the round has to be taken first (`late`)")?;
            if have + 1 < rounds || lacks.iter().filter(|l| **l).count() > self.life.shape.t as usize {
                Statement::TooFar
            } else {
                Statement::Against(first as u8)
            }
        };
        self.said = true;
        Ok(Some(statement.bytes()))
    }
    fn trial<'s>(&'s self, said: &'s [Option<Statement>]) -> Option<Trial<'s>> {
        let Phase::Names { stopper, .. } = self.life.phase else { return None };
        let stopper = self.life.sits.iter().position(|s| *s == stopper)?;
        (said.len() == self.life.sits.len()).then_some(Trial { seats: &self.life.sits, t: self.life.shape.t as usize, stopper, said })
    }
    fn read(&self, said: &[Vec<u8>]) -> Vec<Option<Statement>> {
        said.iter().map(|raw| Statement::read(raw, self.life.sits.len())).collect()
    }
    /// From a seat that stands by, and once in a run: what it says of the owner's shares. None if nobody has to. `said`: all statements, by place.
    pub fn line(&mut self, said: &[Vec<u8>]) -> Option<Vec<u8>> {
        if self.lined || !self.life.stands_by().contains(&self.me) {
            return None;
        }
        let said = self.read(said);
        let key = self.trial(&said)?.asks()?;
        let line = input_line(self.circuit, &key, &self.shares().ok()?)?;
        self.lined = true;
        Some(piece_bytes(&line))
    }
    /// Who lied, from all statements by place, and the lines of those who stand by, with their numbers. The same for all honest members. It is this seat's verdict, and only
    /// what enough of them say counts (`judge::agreed` with `Shape::enough`).
    pub fn verdict(&self, said: &[Vec<u8>], lines: &[(u8, Vec<u8>)]) -> Option<Named> {
        let said = self.read(said);
        let trial = self.trial(&said)?;
        let by = self.life.stands_by();
        let mut seen = [false; 32];
        let mut read = Vec::new();
        for (seat, raw) in lines {
            // One of each, and only from who may
            if by.contains(seat) && !core::mem::replace(&mut seen[*seat as usize], true) {
                read.extend(trial.size().and_then(|size| read_line(raw, size)).map(|p| (*seat, p)));
            }
        }
        trial.named(&read)
    }
}

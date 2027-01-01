//! What the program keeps of an epoch, a key, a label and a job.
use chronolog_he::ceremony::DAY_MS;
use chronolog_he::codec::{decode, encode, HeEpoch, Val};
use chronolog_he::committee::Committee;
use chronolog_he::params::Set;
use chronolog_he::HeError;

/// A list of values, read one after the other. The program wrote it itself, so what does not fit is a fault of its own and ends the call.
struct List<'a>(std::vec::IntoIter<Val<'a>>);
impl<'a> List<'a> {
    fn of(v: Val<'a>) -> Self {
        List(v.array().expect("a list").into_iter())
    }
    fn next<T>(&mut self, read: impl FnOnce(Val<'a>) -> Result<T, HeError>) -> T {
        read(self.0.next().expect("one more value")).expect("a value of its kind")
    }
    fn maybe<T>(&mut self, read: impl FnOnce(Val<'a>) -> Result<T, HeError>) -> Option<T> {
        self.next(|v| if v.is_null() { Ok(None) } else { read(v).map(Some) })
    }
}
fn flag(v: Val) -> Result<bool, HeError> {
    v.uint().map(|n| n == 1)
}
fn or_null<'a>(v: Option<impl Into<Val<'a>>>) -> Val<'a> {
    v.map_or(Val::Null, Into::into)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Dealing,
    Ready,
    Failed,
}
/// An epoch as it was when its ceremony began. No later config changes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Epoch {
    pub number: u64,
    pub eid: [u8; 32],
    pub f: u8,
    /// The devices of the seats.
    pub ids: Vec<[u8; 32]>,
    pub start_day: u64,
    pub days: u32,
    pub tail_days: u32,
    pub phase: Phase,
    /// Bits of seats.
    pub convicted: u16,
    pub checked: u16,
    /// The number of each seat's next deal.
    pub next: Vec<u32>,
}
impl Epoch {
    pub fn of(e: &HeEpoch) -> Self {
        Epoch {
            number: e.number,
            eid: e.eid,
            f: e.f,
            ids: e.seats.iter().map(|s| s.id).collect(),
            start_day: e.start_day,
            days: e.days,
            tail_days: e.tail_days,
            phase: Phase::Dealing,
            convicted: 0,
            checked: 0,
            next: vec![0; e.seats.len()],
        }
    }
    pub fn n(&self) -> u8 {
        self.ids.len() as u8
    }
    pub fn committee(&self) -> Committee {
        Committee::new(self.n(), self.f).expect("the config was checked")
    }
    pub fn has_day(&self, day: u64) -> bool {
        day >= self.start_day && day - self.start_day < u64::from(self.days)
    }
    pub fn shares_days(&self, other: &Epoch) -> bool {
        self.has_day(other.start_day) || other.has_day(self.start_day)
    }
    /// When its days are over and its tail begins.
    pub fn days_end(&self) -> u64 {
        self.start_day.saturating_add(u64::from(self.days)).saturating_mul(DAY_MS)
    }
    pub fn tail_end(&self) -> u64 {
        self.days_end().saturating_add(u64::from(self.tail_days) * DAY_MS)
    }
    /// A day later, when seats erase its seeds (§5.8). Until then a job that was taken can still be answered.
    pub fn gone(tail_end: u64) -> u64 {
        tail_end.saturating_add(DAY_MS)
    }
    pub fn write(&self) -> Vec<u8> {
        let phase = match self.phase {
            Phase::Dealing => 0u8,
            Phase::Ready => 1,
            Phase::Failed => 2,
        };
        encode(&Val::Array(vec![
            self.number.into(),
            (&self.eid).into(),
            self.f.into(),
            self.ids.as_flattened().into(),
            self.start_day.into(),
            self.days.into(),
            self.tail_days.into(),
            phase.into(),
            self.convicted.into(),
            self.checked.into(),
            Val::Array(self.next.iter().map(|n| (*n).into()).collect()),
        ]))
    }
    pub fn read(b: &[u8]) -> Self {
        let mut l = List::of(decode(b).expect("an epoch"));
        Epoch {
            number: l.next(Val::uint),
            eid: l.next(Val::fixed),
            f: l.next(Val::u8),
            ids: l.next(|v| Ok(v.bytes()?.chunks_exact(32).map(|id| id.try_into().expect("32 bytes")).collect())),
            start_day: l.next(Val::uint),
            days: l.next(Val::u32),
            tail_days: l.next(Val::u32),
            phase: match l.next(Val::uint) {
                0 => Phase::Dealing,
                1 => Phase::Ready,
                _ => Phase::Failed,
            },
            convicted: l.next(Val::u16),
            checked: l.next(Val::u16),
            next: l.next(|v| v.array()?.into_iter().map(Val::u32).collect()),
        }
    }
}

/// What `f + 1` confirmed: a digest, and the content that it stands for.
pub type Sum = ([u8; 32], String);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    pub epoch: u64,
    pub set: Set,
    pub domain: [u8; 32],
    pub topic: String,
    /// Coefficients and jobs that are left. They are taken off when a job's header settles, before any share (§8.6).
    pub dmax: u32,
    pub jobs: u32,
    pub least: u32,
    pub life: u64,
    /// How many subsets are settled: of the parts, of round 1 and of round 2.
    pub settled: [u32; 3],
    /// Confirmed: the public key, the sum of round 1, the relinearisation key.
    pub sums: [Option<Sum>; 3],
    /// From when its key counts.
    pub ends: Option<u64>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Label {
    pub epoch: u64,
    /// A window's label. Else a named one.
    pub window: bool,
    pub settled: u32,
    /// A named label's public key counts.
    pub counts: bool,
    /// Subsets whose seed is settled.
    pub shown: u32,
    pub open: bool,
    /// The label of the next epoch that it is handed over to.
    pub next: Option<[u8; 32]>,
    pub resealed: u32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Seen,
    Taken,
    Done,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Job {
    pub epoch: u64,
    pub kid: [u8; 32],
    pub stage: Stage,
    pub header: [u8; 32],
    pub inputs: u32,
    pub included: u32,
    pub bits: Vec<u8>,
    pub count: u32,
    /// Subsets whose shares are settled.
    pub shared: u32,
}
/// What a name of 32 bytes stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subject {
    Epoch(u64),
    Key(Key),
    Label(Label),
    Job(Job),
}
impl Subject {
    pub fn epoch(&self) -> u64 {
        match self {
            Subject::Epoch(n) => *n,
            Subject::Key(k) => k.epoch,
            Subject::Label(l) => l.epoch,
            Subject::Job(j) => j.epoch,
        }
    }
    pub fn write(&self) -> Vec<u8> {
        let all: Vec<Val> = match self {
            Subject::Epoch(n) => vec!["epoch".into(), (*n).into()],
            Subject::Key(k) => vec![
                "key".into(),
                k.epoch.into(),
                k.set.name().into(),
                (&k.domain).into(),
                k.topic.as_str().into(),
                k.dmax.into(),
                k.jobs.into(),
                k.least.into(),
                k.life.into(),
                Val::Array(k.settled.iter().map(|n| (*n).into()).collect()),
                Val::Array(k.sums.iter().map(|s| or_null(s.as_ref().map(|(d, cas)| Val::Array(vec![d.into(), cas.as_str().into()])))).collect()),
                or_null(k.ends),
            ],
            Subject::Label(l) => vec![
                "label".into(),
                l.epoch.into(),
                u8::from(l.window).into(),
                l.settled.into(),
                u8::from(l.counts).into(),
                l.shown.into(),
                u8::from(l.open).into(),
                or_null(l.next.as_ref()),
                l.resealed.into(),
            ],
            Subject::Job(j) => vec![
                "job".into(),
                j.epoch.into(),
                (&j.kid).into(),
                match j.stage {
                    Stage::Seen => 0u8,
                    Stage::Taken => 1,
                    Stage::Done => 2,
                }
                .into(),
                (&j.header).into(),
                j.inputs.into(),
                j.included.into(),
                j.bits.as_slice().into(),
                j.count.into(),
                j.shared.into(),
            ],
        };
        encode(&Val::Array(all))
    }
    pub fn read(b: &[u8]) -> Self {
        let mut l = List::of(decode(b).expect("a subject"));
        match l.next(Val::text).as_str() {
            "epoch" => Subject::Epoch(l.next(Val::uint)),
            "key" => Subject::Key(Key {
                epoch: l.next(Val::uint),
                set: l.next(|v| Set::from_name(&v.text()?)),
                domain: l.next(Val::fixed),
                topic: l.next(Val::text),
                dmax: l.next(Val::u32),
                jobs: l.next(Val::u32),
                least: l.next(Val::u32),
                life: l.next(Val::uint),
                settled: l.next(|v| {
                    let mut l = List::of(v);
                    Ok([l.next(Val::u32), l.next(Val::u32), l.next(Val::u32)])
                }),
                sums: l.next(|v| {
                    let mut l = List::of(v);
                    let mut one = || {
                        l.maybe(|v| {
                            let (digest, cas) = v.pair()?;
                            Ok((digest.fixed()?, cas.text()?))
                        })
                    };
                    Ok([one(), one(), one()])
                }),
                ends: l.maybe(Val::uint),
            }),
            "label" => Subject::Label(Label {
                epoch: l.next(Val::uint),
                window: l.next(flag),
                settled: l.next(Val::u32),
                counts: l.next(flag),
                shown: l.next(Val::u32),
                open: l.next(flag),
                next: l.maybe(Val::fixed),
                resealed: l.next(Val::u32),
            }),
            _ => Subject::Job(Job {
                epoch: l.next(Val::uint),
                kid: l.next(Val::fixed),
                stage: match l.next(Val::uint) {
                    0 => Stage::Seen,
                    1 => Stage::Taken,
                    _ => Stage::Done,
                },
                header: l.next(Val::fixed),
                inputs: l.next(Val::u32),
                included: l.next(Val::u32),
                bits: l.next(|v| Ok(v.bytes()?.into_owned())),
                count: l.next(Val::u32),
                shared: l.next(Val::u32),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_kept_comes_back() {
        let key = Key {
            epoch: 3,
            set: Set::B13,
            domain: [1; 32],
            topic: "vote/7".into(),
            dmax: 9,
            jobs: 1,
            least: 2,
            life: 5,
            settled: [4, 3, 0],
            sums: [Some(([2; 32], "cas:x".into())), None, None],
            ends: None,
        };
        let label = Label { epoch: 3, window: false, settled: 4, counts: true, shown: 1, open: false, next: Some([7; 32]), resealed: 0 };
        let job = Job { epoch: 3, kid: [3; 32], stage: Stage::Taken, header: [4; 32], inputs: 9, included: 8, bits: vec![255, 0], count: 4, shared: 2 };
        for s in [Subject::Epoch(u64::MAX), Subject::Key(Key { ends: Some(8), ..key.clone() }), Subject::Key(key), Subject::Label(label), Subject::Job(job)] {
            assert_eq!(Subject::read(&s.write()), s);
        }
        let epoch = Epoch {
            number: 1, eid: [1; 32], f: 1, ids: vec![[1; 32], [2; 32], [3; 32], [4; 32]], start_day: 5, days: 2, tail_days: 1,
            phase: Phase::Failed, convicted: 3, checked: 9, next: vec![0, 1, 2, 3],
        };
        assert_eq!(Epoch::read(&epoch.write()), epoch);
        assert_eq!((epoch.days_end(), epoch.tail_end()), (7 * DAY_MS, 8 * DAY_MS));
        assert_eq!([4, 5, 6, 7].map(|d| epoch.has_day(d)), [false, true, true, false]);
    }
}

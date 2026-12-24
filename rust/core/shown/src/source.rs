//! What a domain keeps of a source it goes by (docs/SHOWN.md §4), in the bytes that stand in its state.

use crate::value::Item;
use crate::word::{Made, Seen, Word};
use crate::{Of, Refused};
use alloc::{format, vec::Vec};
use chronolog_signers::{goes_over, hash::*, Id, Keys, Step};

pub const MAX_HELD_ROOTS: usize = 16;
pub const MAX_HELD_STEPS: usize = 16;
/// So much later than the entry that shows it may a root be: clocks differ.
pub const MAX_AHEAD_MS: u64 = 60_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    pub of: Of,
    /// Where the paths that count begin.
    pub at: Vec<Vec<Vec<u8>>>,
    pub need: Option<(u64, u64)>,
    pub who: Option<Vec<Id>>,
    pub old: Option<u64>,
    pub age: Option<u64>,
    pub stops: bool,
    raw: Vec<u8>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Root {
    pub root: Id,
    pub through_ms: u64,
    pub authority_ms: u64,
    pub step: Step,
    pub weight: u64,
}
/// Why a source counts for nothing until its rule is said anew.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End {
    Split(Id, Id),
    Step(Step),
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub rule: Rule,
    pub steps: Vec<Seen>,
    pub roots: Vec<Root>,
    pub ended: Option<End>,
}

fn step(item: &Item) -> Option<Step> {
    let [number, hash] = item.fields(["number", "hash"])?;
    Some(Step {
        number: number.count()?,
        hash: hash.hex()?,
    })
}
fn write_step(step: &Step) -> Vec<u8> {
    fields([("number", number(step.number)), ("hash", hex(&step.hash))])
}
/// Whether this root is of a time at which the next step was made: whoever signed it so was asked no more.
fn overtaken(steps: &[Seen], root: &Root) -> bool {
    let at = steps.iter().position(|s| s.step == root.step);
    let next = at.and_then(|at| steps.get(at + 1)).and_then(|s| s.made);
    next.is_some_and(|made| root.through_ms >= made.at)
}
fn bool(yes: bool) -> Vec<u8> {
    alloc::vec![if yes { 0xf5 } else { 0xf4 }]
}

impl Rule {
    fn read(item: &Item) -> Option<Rule> {
        let [of, at, need, who, sample, old, age, stronger, _from] = item.fields([
            "of", "at", "need", "who", "sample", "old", "age", "stronger", "from",
        ])?;
        let [log, domain] = of.items()?;
        if !sample.is_null() {
            return None;
        }
        Some(Rule {
            of: Of {
                log: log.hex()?,
                domain: domain.text()?.into(),
            },
            at: at.list()?.iter().map(Item::path).collect::<Option<_>>()?,
            need: need.or_null(|need| {
                let [n, d] = need.items()?;
                Some((n.count()?, d.count()?))
            })?,
            who: who.or_null(|who| who.list()?.iter().map(Item::hex).collect())?,
            old: old.or_null(Item::count)?,
            age: age.or_null(Item::count)?,
            stops: stronger.text()? == "stop",
            raw: item.raw.into(),
        })
    }
}

impl Record {
    pub fn read(bytes: &[u8]) -> Option<Record> {
        let item = crate::value::read(bytes)?;
        let [rule, steps, roots, ended] = item.fields(["rule", "steps", "roots", "ended"])?;
        let seen = |item: &Item| {
            let [n, hash, made] = item.fields(["number", "hash", "made"])?;
            let made = made.or_null(|made| {
                let [keys, at, wait_ms] = made.fields(["keys", "at", "waitMs"])?;
                let [passkey, code, half] = keys.fields(["passkey", "code", "half"])?;
                Some(Made {
                    keys: Keys {
                        passkey: passkey.bool()?,
                        code: code.bool()?,
                        half: half.bool()?,
                    },
                    at: at.count()?,
                    wait_ms: wait_ms.count()?,
                })
            })?;
            Some(Seen {
                step: Step {
                    number: n.count()?,
                    hash: hash.hex()?,
                },
                made,
            })
        };
        let root = |item: &Item| {
            let [root, through, authority, under, weight] =
                item.fields(["root", "throughMs", "authorityMs", "step", "weight"])?;
            Some(Root {
                root: root.hex()?,
                through_ms: through.count()?,
                authority_ms: authority.count()?,
                step: step(under)?,
                weight: weight.count()?,
            })
        };
        Some(Record {
            rule: Rule::read(rule)?,
            steps: steps.list()?.iter().map(seen).collect::<Option<_>>()?,
            roots: roots.list()?.iter().map(root).collect::<Option<_>>()?,
            ended: ended.or_null(|ended| {
                if let Some([split]) = ended.fields(["split"]) {
                    let [one, other] = split.items()?;
                    return Some(End::Split(one.hex()?, other.hex()?));
                }
                ended
                    .fields(["step"])
                    .and_then(|[at]| step(at))
                    .map(End::Step)
            })?,
        })
    }

    /// The same bytes on every device.
    pub fn write(&self) -> Vec<u8> {
        let seen = |s: &Seen| {
            let made = or_null(&s.made, |m| {
                let keys = fields([
                    ("passkey", bool(m.keys.passkey)),
                    ("code", bool(m.keys.code)),
                    ("half", bool(m.keys.half)),
                ]);
                fields([
                    ("keys", keys),
                    ("at", number(m.at)),
                    ("waitMs", number(m.wait_ms)),
                ])
            });
            fields([
                ("number", number(s.step.number)),
                ("hash", hex(&s.step.hash)),
                ("made", made),
            ])
        };
        let root = |r: &Root| {
            fields([
                ("root", hex(&r.root)),
                ("throughMs", number(r.through_ms)),
                ("authorityMs", number(r.authority_ms)),
                ("step", write_step(&r.step)),
                ("weight", number(r.weight)),
            ])
        };
        let ended = or_null(&self.ended, |end| match end {
            End::Split(one, other) => fields([("split", list(alloc::vec![hex(one), hex(other)]))]),
            End::Step(step) => fields([("step", write_step(step))]),
        });
        fields([
            ("rule", self.rule.raw.clone()),
            ("steps", list(self.steps.iter().map(seen).collect())),
            ("roots", list(self.roots.iter().map(root).collect())),
            ("ended", ended),
        ])
    }

    /// The steps after a word that goes through these, and how many of those here fell away: a step after one that is held takes the place of what came after that one
    /// here, where the source's own rule lets it. None: the word leads to no step that could follow those here.
    fn go_on(&self, through: &[Seen]) -> Option<(Vec<Seen>, usize)> {
        let place = |seen: &Seen| self.steps.iter().position(|held| held.step == seen.step);
        let met = through.iter().rposition(|seen| place(seen).is_some())?;
        let at = place(&through[met])?;
        let Some(next) = through.get(met + 1) else {
            return Some((self.steps.clone(), self.steps.len()));
        };
        if let Some(over) = self.steps.get(at + 1) {
            let (held, next) = (over.made?, next.made?);
            if next.at < held.at
                || !goes_over(held.keys, next.at - held.at, next.keys, held.wait_ms)
            {
                return None;
            }
        }
        let mut steps = [&self.steps[..=at], &through[met + 1..]].concat();
        steps.drain(..steps.len().saturating_sub(MAX_HELD_STEPS));
        Some((steps, at + 1))
    }

    /// What a word for `root` makes of the record. The root it was brought for comes back too. `at`: the entry's date.
    pub fn take(&mut self, root: Id, word: &Word, at: Option<u64>) -> Result<Root, Refused> {
        let on = self.go_on(&word.through);
        let last = self.steps[self.steps.len() - 1].step;
        let moves = |(steps, _): &(Vec<Seen>, usize)| steps[steps.len() - 1].step != last;
        // Of two roots for one time one signer lied. The next step says who signs from then on
        let split = matches!(self.ended, Some(End::Split(..))) && on.as_ref().is_some_and(moves);
        if self.ended.is_some() && !split {
            return Err(Refused::Ended);
        }
        // Whether it is enough for this rule. That it is enough for the source's own list was seen before
        let (signed, of) = self
            .rule
            .who
            .as_ref()
            .map_or((word.weight, word.total), |who| {
                (
                    who.iter().filter(|id| word.by.contains(*id)).count() as u64,
                    who.len() as u64,
                )
            });
        let (n, d) = self.rule.need.unwrap_or((0, 1));
        if signed as u128 * d as u128 <= n as u128 * of as u128 {
            return Err(Refused::Few);
        }
        let (steps, stay) = on.ok_or(Refused::Step)?;
        let step = word.through[word.through.len() - 1].step;
        let held = Root {
            root,
            through_ms: word.through_ms,
            authority_ms: word.authority_ms,
            step,
            weight: word.weight,
        };
        if at.is_some_and(|at| held.through_ms > at.saturating_add(MAX_AHEAD_MS)) {
            return Err(Refused::Early);
        }
        if overtaken(&steps, &held) {
            return Err(Refused::Step);
        }
        let fell = &self.steps[stay..];
        if !fell.is_empty() && self.rule.stops {
            self.ended = Some(End::Step(step));
            return Ok(held);
        }
        let mut roots: Vec<Root> = self
            .roots
            .iter()
            .filter(|r| !split && !fell.iter().any(|gone| gone.step == r.step))
            .filter(|r| steps == self.steps || !overtaken(&steps, r))
            .copied()
            .collect();
        let same_time =
            |r: &&Root| r.through_ms == held.through_ms && r.authority_ms == held.authority_ms;
        if let Some(other) = roots
            .iter()
            .filter(same_time)
            .find(|r| r.step == step && r.root != root)
        {
            if steps[steps.len() - 1].step != step {
                return Err(Refused::Step);
            }
            self.ended = Some(End::Split(other.root, root));
            self.steps = steps;
            return Ok(held);
        }
        let newest = roots
            .iter()
            .map(|r| r.through_ms)
            .fold(held.through_ms, u64::max);
        let stands = |r: &Root| {
            self.rule
                .old
                .is_none_or(|old| r.through_ms.saturating_add(old) >= newest)
        };
        if !stands(&held) {
            return Err(Refused::Old);
        }
        if !roots.iter().filter(same_time).any(|r| r.root == root) {
            roots.push(held);
        }
        roots.retain(stands);
        roots.sort_by(|a, b| {
            b.through_ms
                .cmp(&a.through_ms)
                .then(b.authority_ms.cmp(&a.authority_ms))
                .then(a.root.cmp(&b.root))
        });
        roots.truncate(MAX_HELD_ROOTS);
        self.steps = steps;
        self.roots = roots;
        self.ended = None;
        Ok(held)
    }

    /// The root that it holds.
    pub fn held(&self, root: &Id) -> Result<Root, Refused> {
        if self.ended.is_some() {
            return Err(Refused::Ended);
        }
        self.roots
            .iter()
            .find(|r| r.root == *root)
            .copied()
            .ok_or(Refused::Root)
    }

    /// Whether the rule lets an entry dated `at` go by rows at these paths.
    pub fn fits<'p>(
        &self,
        mut paths: impl Iterator<Item = &'p Vec<Vec<u8>>>,
        at: Option<u64>,
    ) -> Result<(), Refused> {
        if !paths.all(|path| self.rule.at.iter().any(|start| path.starts_with(start))) {
            return Err(Refused::Path);
        }
        let newest = self.roots.first().map_or(0, |r| r.through_ms);
        if self
            .rule
            .age
            .zip(at)
            .is_some_and(|(age, at)| at.saturating_sub(newest) > age)
        {
            return Err(Refused::Old);
        }
        Ok(())
    }

    /// The topic of a source's record in the state of the domain that goes by it.
    pub fn topic(name: &str) -> alloc::string::String {
        format!("source/{name}")
    }
}

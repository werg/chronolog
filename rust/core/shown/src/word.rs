//! Whose word a root is (docs/SHOWN.md §6): from a step that the reader knows, or the log's genesis, over the steps since, to the votes for it.

use crate::entry::{in_genesis, Entry, Part};
use crate::value::Item;
use crate::{who, Keys, Of, Refused, Verify};
use alloc::{collections::BTreeMap, collections::BTreeSet, format, string::String, vec::Vec};
use chronolog_signers::{
    ask, now_hash, say, stands_alone, start_hash, step_hash, Id, Kind, Now, Outcome, State, Step,
    MAX_SIGNERS,
};

/// A step of a source as it was seen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub step: Step,
    /// None where a record or a word begins: nobody goes back over that.
    pub made: Option<Made>,
}
/// The keys behind a step, when it was made, and how long one with more behind it can take its place: 0 if none can.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Made {
    pub keys: chronolog_signers::Keys,
    pub at: u64,
    pub wait_ms: u64,
}

pub struct Word {
    /// The step it starts from and all after it, one by one. Begins with step 0 only if that is the genesis of this log.
    pub through: Vec<Seen>,
    pub through_ms: u64,
    pub authority_ms: u64,
    pub by: BTreeSet<Id>,
    pub weight: u64,
    pub total: u64,
}

const NO: Refused = Refused::Word;

pub fn read(of: &Of, root: &Id, word: &Item, keys: &Keys, verify: Verify) -> Result<Word, Refused> {
    let [start, steps, votes] = word.items().ok_or(NO)?;
    let (steps, votes) = (steps.list().ok_or(NO)?, votes.list().ok_or(NO)?);
    if votes.first().and_then(Item::text) != Some("votes") {
        return Err(Refused::Kind);
    }
    let mut state = start_of(of, start, !steps.is_empty())?;
    let mut through = alloc::vec![Seen {
        step: state.signers.step,
        made: None
    }];
    for step in steps {
        let before = state.signers.clone();
        let at = after(&of.log, &mut state, step, keys, verify).ok_or(NO)?;
        let now = &state.signers;
        // One that a sign-in alone made counts for nothing, so it is only shown with what goes back over it. Any other that takes the place of a step in this very word leads
        // nowhere new
        if now.step.number == before.step.number && stands_alone(&before, now.step.number) {
            through.pop();
        } else if now.step.number != before.step.number + 1 {
            return Err(NO);
        }
        // Nor does any step take the place of one that got its yes late
        let firm = before.now.need.is_some()
            || (now.keys.passkey && now.keys.code)
            || now.keys == Default::default();
        through.push(Seen {
            step: now.step,
            made: Some(Made {
                keys: now.keys,
                at,
                wait_ms: if firm { 0 } else { before.now.wait_ms },
            }),
        });
    }
    // A step that nothing but a sign-in stands behind
    if state
        .signers
        .former
        .iter()
        .any(|f| f.until_ms == chronolog_signers::NEVER)
    {
        return Err(NO);
    }
    voted(of, root, &state, &votes[1..], keys, verify)
        .map(|w| Word { through, ..w })
        .ok_or(NO)
}

/// Compact sibling-domain word (`['votes', ...]`) verified directly against the log's own signer state
/// (`docs/CROSS_DOMAIN.md §2.1`), without foreign genesis or step replay.
pub fn read_self(
    of: &Of,
    root: &Id,
    state: &State,
    word: &Item,
    keys: &Keys,
    verify: Verify,
) -> Result<Word, Refused> {
    let votes = word.list().ok_or(NO)?;
    if votes.first().and_then(Item::text) != Some("votes") {
        return Err(Refused::Kind);
    }
    let through = alloc::vec![Seen {
        step: state.signers.step,
        made: None,
    }];
    voted(of, root, state, &votes[1..], keys, verify)
        .map(|w| Word { through, ..w })
        .ok_or(NO)
}

fn purpose(domain: &str, has: impl Fn(&str) -> bool) -> String {
    let own = format!("roots:{domain}");
    if has(&own) {
        own
    } else {
        "roots".into()
    }
}

/// Who signs at the step that a word starts from. `walks`: steps follow, and the rule by which one follows from another looks at everybody.
fn start_of(of: &Of, start: &Item, walks: bool) -> Result<State, Refused> {
    let [kind, now, lists, link @ ..] = start.list().ok_or(NO)? else {
        return Err(NO);
    };
    let lists = lists
        .list()
        .filter(|all| all.len() <= 1024 && !link.is_empty())
        .ok_or(NO)?;
    let now = who::hash_or(now, who::now)
        .filter(|now| !walks || now.is_err())
        .ok_or(NO)?;
    let mut hashes = BTreeMap::from([(
        String::new(),
        now.as_ref().map_or_else(now_hash, |hash| *hash),
    )]);
    let mut shown = BTreeMap::new();
    for item in lists {
        let [name, value] = item.items().ok_or(NO)?;
        let name: String = name.text().ok_or(NO)?.into();
        if hashes.contains_key(&name) {
            return Err(NO);
        }
        let hash = match who::hash_or(value, who::list)
            .filter(|list| !walks || matches!(list, Err(list) if list.whole))
            .ok_or(NO)?
        {
            Ok(hash) => hash,
            Err(list) => {
                shown.insert(name.clone(), list.list);
                list.hash
            }
        };
        hashes.insert(name, hash);
    }
    if !shown.contains_key(&purpose(&of.domain, |name| hashes.contains_key(name))) {
        return Err(NO);
    }
    let step = match (kind.text(), link) {
        (Some("genesis"), [part]) => {
            let part = Part::read(part).ok_or(NO)?;
            // The log's id covers it, so nobody else could have begun this log
            let begun = in_genesis(&of.log, &part, "start")
                && part.values[1].digest() == Some(start_hash(&hashes));
            begun.then(Step::default).ok_or(NO)?
        }
        (Some("step"), [number, before, changes]) => {
            let number = number.count().filter(|n| *n > 0).ok_or(NO)?;
            let (before, changes) = (before.hex().ok_or(NO)?, changes.hex().ok_or(NO)?);
            Step {
                number,
                hash: step_hash(&of.log, number, &before, &changes, &hashes),
            }
        }
        (Some("genesis" | "step"), _) => return Err(NO),
        _ => return Err(Refused::Kind),
    };
    let nobody = Now {
        devices: BTreeMap::new(),
        proofs: BTreeMap::new(),
        helpers: None,
        by: BTreeSet::new(),
        wait_ms: 0,
        need: None,
        handed: BTreeMap::new(),
    };
    let mut state = State::first(now.err().unwrap_or(nobody), shown);
    state.signers.step = step;
    Ok(state)
}

/// One more step by the log's own rule, `[ask, words, kinds]`, and when it was made.
///
/// `kinds` is what the log knew each admitted key as. Nobody has to believe it: a wrong one puts the key on other lists, so the step gets another hash, and no vote
/// stands under that. The same goes for all else that the log looks at and this can't.
fn after(log: &Id, state: &mut State, item: &Item, keys: &Keys, verify: Verify) -> Option<u64> {
    let [first, words, kinds] = item.items()?;
    let (words, kinds) = (words.list()?, kinds.list()?);
    if kinds.len() > 256 || words.len() > 2 * MAX_SIGNERS {
        return None;
    }
    let mut known = BTreeMap::new();
    for kind in kinds {
        let [key, what] = kind.items()?;
        let what = match what.text()? {
            "device" => Kind::Device,
            "keyring" => Kind::Keyring,
            _ => return None,
        };
        known.insert(key.hex()?, what);
    }
    let (mut asked, mut admitted, mut made) = ([0; 32], BTreeSet::new(), None);
    state.asks.clear();
    for (i, item) in core::iter::once(first).chain(words).enumerate() {
        let entry = Entry::read(item)?;
        // After the word that made it only the late yes comes, to one that a sign-in alone had made; or it was said where an app decides what its people sign
        let last = &state.signers;
        if made.is_some() && !stands_alone(last, last.step.number) || entry.domain != "authority" {
            return None;
        }
        let (id, at) = (entry.opened(log, keys, verify)?, entry.at?);
        let [part] = &entry.parts[..] else {
            return None;
        };
        let [name, relation, value] = part.values else {
            return None;
        };
        if name.text() != Some("say/0") {
            return None;
        }
        let step = |item: &Item| {
            let [number, hash] = item.fields(["number", "hash"])?;
            Some(Step {
                number: number.count()?,
                hash: hash.digest()?,
            })
        };
        let out = match (relation.text()?, i) {
            ("signers_ask", 0) => {
                let [changes, named] = value.fields(["changes", "step"])?;
                let changes = who::changes(changes)?;
                admitted.extend(changes.iter().filter_map(|c| {
                    if let chronolog_signers::Change::Admit { key, .. } = c {
                        Some(*key)
                    } else {
                        None
                    }
                }));
                asked = id;
                let kind_of =
                    |key: &Id, _: &[Id]| admitted.get(key).and_then(|key| known.get(key)).copied();
                ask(
                    log,
                    state,
                    id,
                    entry.by,
                    &changes,
                    step(named)?,
                    at,
                    &kind_of,
                )
            }
            ("signers_say", 1..) => {
                let [about, named, word] = value.fields(["ask", "step", "word"])?;
                let word = who::word(word)?;
                if about.digest()? != asked {
                    return None;
                }
                let kind_of =
                    |key: &Id, _: &[Id]| admitted.get(key).and_then(|key| known.get(key)).copied();
                say(
                    log,
                    state,
                    asked,
                    id,
                    entry.by,
                    word,
                    step(named)?,
                    at,
                    &kind_of,
                )
            }
            _ => return None,
        };
        match out.ok()? {
            Outcome::Waits => {}
            Outcome::Stopped => return None,
            Outcome::Step(_) | Outcome::Confirmed => made = Some(at),
        }
    }
    made
}

/// What enough of the signers signed of `root`, as a word without its steps.
fn voted(
    of: &Of,
    root: &Id,
    state: &State,
    votes: &[Item],
    keys: &Keys,
    verify: Verify,
) -> Option<Word> {
    let list = state
        .lists
        .get(&purpose(&of.domain, |name| state.lists.contains_key(name)))?;
    let domain = format!("votes/{}", of.domain);
    let (mut by, mut weight, mut agreed) = (BTreeSet::new(), 0u64, None);
    for vote in votes {
        let entry = Entry::read(vote)?;
        let signer = list.signers.get(&entry.by)?;
        if !by.insert(entry.by) || entry.domain != domain || entry.parts.len() != 2 {
            return None;
        }
        let part = |name| {
            entry
                .parts
                .iter()
                .find(|p| p.name() == name)
                .map(|p| &p.values[1..])
        };
        let under = match part("under")? {
            [none] if none.is_null() => Step::default(),
            [number, hash] => Step {
                number: number.count().filter(|n| *n > 0)?,
                hash: hash.digest()?,
            },
            _ => return None,
        };
        let [through, authority, signed, picture] = part("root")? else {
            return None;
        };
        let (through, said) = (
            through.count()?,
            (through.count()?, authority.count()?, signed.digest()?),
        );
        picture.or_null(Item::digest)?;
        if under != state.signers.step
            || agreed.is_some_and(|before| before != said)
            || entry.at?.max(through) as u128 >= signer.until as u128 * 60_000
        {
            return None;
        }
        // Last, since it takes the time
        entry.opened(&of.log, keys, verify)?;
        agreed = Some(said);
        weight += signer.weight;
    }
    let (through_ms, authority_ms, signed) = agreed?;
    (signed == *root && weight >= list.need).then_some(Word {
        through: Vec::new(),
        through_ms,
        authority_ms,
        by,
        weight,
        total: list.total,
    })
}

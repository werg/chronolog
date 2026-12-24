//! Lists and what changes them, read from bytes: the same forms as `isSignerList`, `isSignersNow`, `areSignerChanges` and `isSignersWord` in packages/authority.

use crate::value::{from_hex, is_name, Item, Value};
use alloc::{collections::BTreeMap, collections::BTreeSet, string::String, vec::Vec};
use chronolog_signers::{
    hash::*, list_of, Change, Helpers, Id, List, Now, Proof, Quorum, Settings, Signer, Word,
    MAX_CHANGES, MAX_COUNTERS, MAX_HELPERS, MAX_SIGNERS, MAX_WEIGHT,
};

const MAX_WAIT_MS: u64 = 366 * 24 * 60 * 60 * 1000;

fn least(item: &Item, least: u64) -> Option<u64> {
    item.count().filter(|n| *n >= least)
}
fn by_id<T>(
    item: &Item,
    most: usize,
    read: impl Fn(&Item) -> Option<T>,
) -> Option<BTreeMap<Id, T>> {
    let all = item.map().filter(|all| all.len() <= most)?;
    all.iter()
        .map(|(key, value)| Some((from_hex(key)?, read(value)?)))
        .collect()
}
fn by_name<T>(
    item: &Item,
    most: usize,
    read: impl Fn(&Item) -> Option<T>,
) -> Option<BTreeMap<String, T>> {
    let all = item.map().filter(|all| all.len() <= most)?;
    all.iter()
        .map(|(name, value)| Some((is_name(name).then(|| (*name).into())?, read(value)?)))
        .collect()
}

pub fn settings(item: &Item) -> Option<Settings> {
    let [quorum, low, liars, span, tie] =
        item.fields(["quorum", "least", "liars", "spanMs", "tie"])?;
    Some(Settings {
        quorum: match quorum.text() {
            Some("majority") => Quorum::Majority,
            Some("all") => Quorum::All,
            Some("any") => Quorum::Any,
            Some(_) => return None,
            None => Quorum::Weight(least(quorum, 1)?),
        },
        least: low.or_null(|n| least(n, 1))?,
        liars: liars.count()?,
        span_ms: span.or_null(Item::count)?,
        tie_in: match tie.text()? {
            "in" => true,
            "out" => false,
            _ => return None,
        },
    })
}

fn proofs(item: &Item) -> Option<BTreeMap<Id, Proof>> {
    by_id(item, 16, |kind| match kind.text()? {
        "passkey" => Some(Proof::Passkey),
        "code" => Some(Proof::Code),
        _ => None,
    })
}
fn helpers(item: &Item) -> Option<Option<Helpers>> {
    item.or_null(|item| {
        let [weights, threshold] = item.fields(["weights", "threshold"])?;
        Some(Helpers {
            weights: by_id(weights, MAX_HELPERS, |w| {
                least(w, 1).filter(|w| *w <= 0xffff)
            })?,
            threshold: least(threshold, 1)?,
        })
    })
}
fn wait(item: &Item) -> Option<u64> {
    item.count().filter(|ms| *ms <= MAX_WAIT_MS)
}

/// Who counts the days: each once, in order.
fn counting(item: &Item) -> Option<BTreeSet<Id>> {
    let all = item.list().filter(|all| all.len() <= MAX_COUNTERS)?;
    let ids = all.iter().map(Item::hex).collect::<Option<Vec<_>>>()?;
    ids.windows(2)
        .all(|two| two[0] < two[1])
        .then(|| ids.into_iter().collect())
}

pub fn now(item: &Item) -> Option<Now> {
    let [devices, sure, people, by, wait_ms, need, handed] = item.fields([
        "devices", "proofs", "helpers", "by", "waitMs", "need", "handed",
    ])?;
    Some(Now {
        devices: by_id(devices, MAX_SIGNERS, |n| n.count())?,
        proofs: proofs(sure)?,
        helpers: helpers(people)?,
        by: counting(by)?,
        wait_ms: wait(wait_ms)?,
        need: need.or_null(|n| least(n, 1))?,
        handed: by_id(handed, MAX_SIGNERS, |id| id.hex())?,
    })
}

fn change(item: &Item) -> Option<Change> {
    if let Some([keys]) = item.fields(["remove"]) {
        let all = keys
            .list()
            .filter(|all| (1..=MAX_SIGNERS).contains(&all.len()))?;
        return Some(Change::Remove(
            all.iter().map(Item::hex).collect::<Option<_>>()?,
        ));
    }
    let admit = |key: &Item, lists: &Item, until| {
        Some(Change::Admit {
            key: key.hex()?,
            lists: by_name(lists, 64, |w| least(w, 1))?,
            until,
        })
    };
    if let Some([key, lists]) = item.fields(["admit", "lists"]) {
        return admit(key, lists, None);
    }
    if let Some([key, lists, until]) = item.fields(["admit", "lists", "until"]) {
        return admit(key, lists, Some(least(until, 1)?));
    }
    if let Some([sure, people]) = item.fields(["proofs", "helpers"]) {
        return Some(Change::Proofs {
            proofs: proofs(sure)?,
            helpers: helpers(people)?,
        });
    }
    if let Some([key, with]) = item.fields(["service", "with"]) {
        let (key, with) = (key.hex()?, with.or_null(Item::hex)?);
        return (with != Some(key)).then_some(Change::Service { key, with });
    }
    if let Some([by, wait_ms]) = item.fields(["by", "waitMs"]) {
        return Some(Change::Days {
            by: counting(by)?,
            wait_ms: wait(wait_ms)?,
        });
    }
    if let Some([need]) = item.fields(["need"]) {
        return Some(Change::Need(need.or_null(|n| least(n, 1))?));
    }
    if let Some([list, how]) = item.fields(["list", "settings"]) {
        return Some(Change::List {
            list: list.name()?,
            settings: settings(how)?,
        });
    }
    if let Some([ends]) = item.fields(["goesOn"]) {
        return Some(Change::GoesOn(by_name(ends, 256, |end| {
            let [at, votes] = end.list()? else {
                return None;
            };
            let votes = votes.list().filter(|all| all.len() <= MAX_SIGNERS)?;
            let votes = votes.iter().map(Item::hex).collect::<Option<Vec<_>>>()?;
            votes
                .is_sorted_by(|a, b| a < b)
                .then_some((at.count()?, votes))
        })?));
    }
    let [orders] = item.fields(["orders"])?;
    let hex = |text: &str| {
        !text.is_empty()
            && text.len().is_multiple_of(2)
            && text.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    };
    Some(Change::Orders(by_name(orders, 256, |o| {
        o.text().filter(|text| hex(text)).map(Into::into)
    })?))
}
pub fn changes(item: &Item) -> Option<Vec<Change>> {
    let all = item
        .list()
        .filter(|all| (1..=MAX_CHANGES).contains(&all.len()))?;
    let read = all.iter().map(change).collect::<Option<Vec<_>>>()?;
    let once = |of: fn(&Change) -> bool| read.iter().filter(|c| of(c)).count() <= 1;
    (once(|c| matches!(c, Change::Orders(_))) && once(|c| matches!(c, Change::GoesOn(_)))).then_some(read)
}

/// The votes that a yes brings of those it lets go are for the log itself: here only their form counts.
pub fn word(item: &Item) -> Option<Word> {
    if let Some([yes]) = item.fields(["yes"]) {
        by_id(yes, MAX_SIGNERS, |votes| {
            by_name(votes, 256, |id| id.or_null(Item::hex)).map(|_| ())
        })?;
        return Some(Word::Yes);
    }
    if let Some([no]) = item.fields(["no"]) {
        return no.bool()?.then_some(Word::No);
    }
    let [from, to] = item.fields(["from", "to"])?;
    let (from, to) = (from.count()?, to.count()?);
    (to >= from).then_some(Word::Waited { from, to })
}

/// A list of which some signers are shown, with its hash.
pub struct Shown {
    pub list: List,
    pub hash: Id,
    /// All its signers are shown, and what it says of itself follows from them.
    pub whole: bool,
}

/// `[rules, settings, need, least, liars, total, count, signers, digests beside them]`
pub fn list(item: &Item) -> Option<Shown> {
    let [rules, how, need, low, liars, total, count, members, beside] = item.items()?;
    let mut list = List {
        rules: rules.text()?.into(),
        settings: settings(how)?,
        signers: BTreeMap::new(),
        need: need.count()?,
        least: low.count()?,
        liars: liars.count()?,
        total: total.count()?,
    };
    let (count, members) = (
        count.count()?,
        members.list().filter(|all| all.len() <= MAX_SIGNERS)?,
    );
    let mut shown: Vec<(u64, Id)> = Vec::new();
    for member_of in members {
        let [i, id, weight, until, since] = member_of.items()?;
        let (i, id) = (i.count()?, id.digest()?);
        let signer = Signer {
            weight: weight.count().filter(|w| *w <= MAX_WEIGHT)?,
            until: until.count()?,
            since: since.count()?,
        };
        if i >= count
            || shown.last().is_some_and(|(before, _)| *before >= i)
            || list
                .signers
                .last_key_value()
                .is_some_and(|(before, _)| *before >= id)
        {
            return None;
        }
        shown.push((i, member((&id, &signer))));
        list.signers.insert(id, signer);
    }
    let mut beside = beside.list()?.iter();
    let root = if count == 0 {
        [0; 32]
    } else {
        root(0, count, &shown, &mut beside)?
    };
    if beside.next().is_some() {
        return None;
    }
    let same = |made: List| made == list;
    let whole = shown.len() as u64 == count
        && is_name(&list.rules)
        && list.signers.values().all(|s| s.weight >= 1 && s.until >= 1)
        && list_of(list.rules.clone(), list.settings, list.signers.clone()).is_some_and(same);
    Some(Shown {
        hash: list_head_hash(&list, count, &root),
        list,
        whole,
    })
}
/// The root over the signers `from..to`: from those that are shown, and the digests beside them in the order of the walk.
fn root<'i, 'a: 'i>(
    from: u64,
    to: u64,
    shown: &[(u64, Id)],
    beside: &mut impl Iterator<Item = &'i Item<'a>>,
) -> Option<Id> {
    match shown {
        [] => beside.next()?.digest(),
        [(_, one)] if to - from == 1 => Some(*one),
        _ => {
            let middle = from + (to - from).next_power_of_two() / 2;
            let (left, right) = shown.split_at(shown.partition_point(|(i, _)| *i < middle));
            Some(inner(
                &root(from, middle, left, beside)?,
                &root(middle, to, right, beside)?,
            ))
        }
    }
}

/// `value` as the hash that stands for it, or what `read` makes of it.
pub fn hash_or<T>(item: &Item, read: impl FnOnce(&Item) -> Option<T>) -> Option<Result<Id, T>> {
    if let Value::Text(_) = item.value {
        item.hex().map(Ok)
    } else {
        read(item).map(Err)
    }
}

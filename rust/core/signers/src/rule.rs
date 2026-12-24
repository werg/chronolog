//! The rule itself, in the order of packages/authority/src/signers.ts.

use crate::*;
use alloc::string::ToString;

/// Why a fact does nothing: the code that the log gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Unauthorized,
    AskUnknown,
    StepTaken,
    Waits,
    Full,
    Invalid,
}

impl Refused {
    pub fn code(self) -> &'static str {
        match self {
            Refused::Unauthorized => "SIGNERS_UNAUTHORIZED",
            Refused::AskUnknown => "SIGNERS_ASK_UNKNOWN",
            Refused::StepTaken => "SIGNERS_STEP_TAKEN",
            Refused::Waits => "SIGNERS_WAITS",
            Refused::Full => "SIGNERS_FULL",
            Refused::Invalid => "SIGNERS_INVALID",
        }
    }
}

/// What the log knows a key as, and beside which others it is asked about.
pub type KindOf<'a> = &'a dyn Fn(&Id, &[Id]) -> Option<Kind>;

impl Keys {
    fn how_many(self) -> u32 {
        self.passkey as u32 + self.code as u32 + self.half as u32
    }
    fn both_proofs(self) -> bool {
        self.passkey && self.code
    }
    fn strength(self) -> u32 {
        2 * self.how_many() + self.both_proofs() as u32
    }
}

impl Now {
    /// Whether a key has a word in who signs.
    fn has_word(&self, key: &Id) -> bool {
        self.devices.contains_key(key)
            || self.proofs.contains_key(key)
            || self
                .helpers
                .as_ref()
                .is_some_and(|h| h.weights.contains_key(key))
    }

    /// The keys behind what these say, and how many of them are devices.
    pub fn keys_of<'a>(&self, who: impl IntoIterator<Item = &'a Id>) -> (Keys, u64) {
        let (mut passkey, mut code, mut count, mut weight) = (false, false, 0u64, 0u64);
        for key in who {
            if self.devices.contains_key(key) {
                count += 1;
            } else if let Some(proof) = self.proofs.get(key) {
                match proof {
                    Proof::Passkey => passkey = true,
                    Proof::Code => code = true,
                }
            } else {
                weight += self
                    .helpers
                    .as_ref()
                    .and_then(|h| h.weights.get(key))
                    .copied()
                    .unwrap_or(0);
            }
        }
        let code = code || self.helpers.as_ref().is_some_and(|h| weight >= h.threshold);
        let half = self
            .need
            .map_or(2 * count > self.devices.len() as u64, |need| count >= need);
        (
            Keys {
                passkey,
                code,
                half,
            },
            count,
        )
    }

    /// Whether a change may be carried out now. Any two of the owner's keys act at once, one alone waits until `over`, at least half of those
    /// who count the days, say that they have passed; in a group enough of them act at once.
    fn may_change(&self, keys: Keys, over: usize) -> bool {
        if self.need.is_some() {
            return keys.half;
        }
        let n = keys.how_many();
        n >= 2 || n == 1 && !self.by.is_empty() && over >= self.by.len().div_ceil(2)
    }

    /// Who stands where this key once stood.
    fn stands(&self, key: &Id) -> Id {
        *self.handed.get(key).unwrap_or(key)
    }

    /// Whether those who said no stop what waits.
    fn may_stop(&self, (by, count): (Keys, u64)) -> bool {
        match self.need {
            None => count > 0 && by.how_many() > 0,
            Some(need) => self.devices.len() as u64 - count < need,
        }
    }

    /// What is wrong with who stands where.
    fn fits(&self, lists: &BTreeMap<String, List>) -> bool {
        let n = self.devices.len() as u64;
        let proven = || self.proofs.keys();
        if self.devices.len() > MAX_SIGNERS || proven().any(|k| self.devices.contains_key(k)) {
            return false;
        }
        // A proof signs nothing but the list of keys
        if lists
            .iter()
            .any(|(purpose, l)| purpose != "list" && proven().any(|k| l.signers.contains_key(k)))
        {
            return false;
        }
        if let Some(h) = &self.helpers {
            if h.weights.len() > MAX_HELPERS || h.threshold > h.weights.values().sum::<u64>() {
                return false;
            }
            if h.weights.keys().any(|k| {
                self.devices.contains_key(k) || self.proofs.contains_key(k) || self.by.contains(k)
            }) {
                return false;
            }
        }
        let owner = !self.proofs.is_empty() || self.helpers.is_some();
        // Whoever counts the days is none of the owner's own keys
        if self
            .by
            .iter()
            .any(|by| self.proofs.contains_key(by) || owner && self.devices.contains_key(by))
        {
            return false;
        }
        // More than two thirds of a group make a step, and it has neither proofs nor days
        self.need
            .is_none_or(|need| !owner && self.by.is_empty() && need <= n && 3 * need > 2 * n)
    }
}

/// Of two steps after the same list, whether a log that has held one for `held_ms` goes over to the other. The days are those of the list before both.
pub fn goes_over(held: Keys, held_ms: u64, other: Keys, wait_ms: u64) -> bool {
    held_ms < wait_ms && other.strength() > held.strength()
}

/// A list as its settings and signers make it, if it can stand.
pub fn list_of(rules: String, settings: Settings, signers: BTreeMap<Id, Signer>) -> Option<List> {
    let (n, total) = (
        signers.len(),
        signers.values().map(|s| s.weight).sum::<u64>(),
    );
    if n > MAX_SIGNERS || signers.values().any(|s| s.weight > MAX_WEIGHT) {
        return None;
    }
    let need = match settings.quorum {
        _ if total == 0 => 1,
        Quorum::Any => 1,
        Quorum::All => total,
        Quorum::Majority => total / 2 + 1,
        Quorum::Weight(w) => w.min(total),
    };
    // As many as it takes have no end
    if total > 0
        && signers
            .values()
            .filter(|s| s.until == NO_END)
            .map(|s| s.weight)
            .sum::<u64>()
            < need
    {
        return None;
    }
    if n > MAX_WITHOUT && settings.least.is_some_and(|least| least < need) {
        return None;
    }
    let least = settings
        .least
        .unwrap_or(if n == 2 { 1 } else { need })
        .min(need);
    let liars = settings
        .liars
        .min(total.saturating_sub(1) / 3)
        .min(need - 1);
    Some(List {
        rules,
        settings,
        signers,
        need,
        least,
        liars,
        total,
    })
}

/// Whether nothing but a sign-in stands behind a step: no reader goes by it until a key from before says yes (`say`).
pub fn stands_alone(signers: &Signers, number: u64) -> bool {
    signers
        .former
        .iter()
        .any(|f| f.number == number && f.until_ms == NEVER)
}

/// Whether these changes let in `author`, and at most put out others and give the owner proofs, in this order. No more is done by a sign-in alone.
fn takes_over(changes: &[Change], author: &Id) -> bool {
    let [Change::Admit { key, .. }, rest @ ..] = changes else {
        return false;
    };
    let rest = match rest {
        [Change::Remove(_), rest @ ..] => rest,
        rest => rest,
    };
    key == author && matches!(rest, [] | [Change::Proofs { .. }])
}

/// Whether nothing but a sign-in stands behind what waits: its days run, and none of the owner's keys said yes.
fn by_sign_in(ask: &Ask, now: &Now) -> bool {
    takes_over(&ask.changes, &ask.author)
        && ask.since.is_some()
        && now.keys_of(&ask.yes).0.how_many() == 0
}

/// Whether these changes leave everything as it is with `now`.
fn restores(changes: &[Change], now: &Now) -> bool {
    matches!(changes, [Change::Days { by, wait_ms }] if *by == now.by && *wait_ms == now.wait_ms)
}

/// The lists after these changes, if they can be made. `claims`: whether they are a takeover, which may name others among those removed than signers.
fn changed(
    state: &State,
    author: &Id,
    changes: &[Change],
    kind_of: KindOf,
    claims: bool,
) -> Option<(Now, BTreeMap<String, List>)> {
    let mut now = state.signers.now.clone();
    let since = state.signers.step.number + 1;
    let mut drafts: BTreeMap<String, (Settings, BTreeMap<Id, Signer>)> = state
        .lists
        .iter()
        .map(|(p, l)| (p.clone(), (l.settings, l.signers.clone())))
        .collect();
    for change in changes {
        match change {
            Change::Remove(keys) => {
                for key in keys {
                    let key = now.stands(key);
                    let mut was = now.devices.remove(&key).is_some();
                    for (_, signers) in drafts.values_mut() {
                        was |= signers.remove(&key).is_some();
                    }
                    if !was && !claims {
                        return None;
                    }
                    now.handed.retain(|_, there| *there != key);
                }
            }
            Change::Admit { key, lists, until } => {
                if now.devices.contains_key(key) || now.handed.contains_key(key) {
                    return None;
                }
                let keyring = match kind_of(key, &[])? {
                    Kind::Device => false,
                    Kind::Keyring | Kind::Held => true,
                    _ => return None,
                };
                // A keyring signs nothing but the list of keys
                if keyring && lists.keys().any(|purpose| purpose != "list") {
                    return None;
                }
                if !keyring {
                    now.devices.insert(*key, since);
                }
                for (purpose, weight) in lists {
                    drafts.get_mut(purpose)?.1.insert(
                        *key,
                        Signer {
                            weight: *weight,
                            until: until.unwrap_or(NO_END),
                            since,
                        },
                    );
                }
            }
            Change::Proofs { proofs, helpers } => {
                // With one that the service has too, the service would be one of the owner's three keys
                if proofs
                    .keys()
                    .any(|key| kind_of(key, &[]) == Some(Kind::Held))
                {
                    return None;
                }
                (now.proofs, now.helpers) = (proofs.clone(), helpers.clone());
            }
            Change::Service { key, with } => {
                let key = now.stands(key);
                if now.devices.contains_key(&key)
                    || with.is_some_and(|with| {
                        with == key
                            || now.handed.contains_key(&with)
                            || kind_of(&with, &[]).is_some()
                    })
                {
                    return None;
                }
                let mut was = now.by.contains(&key);
                for (_, signers) in drafts.values_mut() {
                    if let Some(had) = signers.remove(&key) {
                        was = true;
                        if let Some(with) = with {
                            signers.insert(*with, Signer { since, ..had });
                        }
                    }
                }
                if !was {
                    return None;
                }
                now.handed.retain(|_, there| *there != key);
                if now.by.remove(&key) {
                    now.by.extend(with);
                }
            }
            Change::Days { by, wait_ms } => {
                (now.by, now.wait_ms) = (by.clone(), *wait_ms);
            }
            Change::Need(need) => {
                // Roots and views take what a step takes, unless somebody set another number
                let quorum = |need: Option<u64>| need.map_or(Quorum::Any, Quorum::Weight);
                for purpose in ["roots", "list"] {
                    if let Some((settings, _)) = drafts
                        .get_mut(purpose)
                        .filter(|(s, _)| s.quorum == quorum(now.need))
                    {
                        settings.quorum = quorum(*need);
                    }
                }
                now.need = *need;
            }
            Change::List { list, settings } => drafts.get_mut(list)?.0 = *settings,
            Change::Orders(_) | Change::GoesOn(_) => {}
        }
    }
    let mut lists = BTreeMap::new();
    for (purpose, (settings, signers)) in drafts {
        let had = &state.lists[&purpose];
        if signers.is_empty() && !had.signers.is_empty() {
            return None;
        }
        let list = list_of(had.rules.clone(), settings, signers)?;
        lists.insert(purpose, list);
    }
    if now.need.is_some() {
        let all: Vec<Id> = now.devices.keys().copied().collect();
        if all
            .iter()
            .enumerate()
            .any(|(i, key)| kind_of(key, &all[..i]) == Some(Kind::Again))
        {
            return None;
        }
    }
    if let Some(next) = hands_on(author, changes, state) {
        now.handed.clone_from(&state.signers.now.handed);
        for there in now.handed.values_mut().filter(|there| *there == author) {
            *there = next;
        }
        now.handed.insert(*author, next);
    }
    now.fits(&lists).then_some((now, lists))
}

/// `author` asks for changes with the fact `id`, which is its own yes too. Whatever is refused changes nothing.
///
/// Whether the log knew somebody from before nobody sees here. So anybody may ask to go back over a step that a sign-in alone made, if that leaves all as it was, and where no list has
/// them that stands alone in its turn.
#[allow(clippy::too_many_arguments)]
pub fn ask(
    log: &Id,
    state: &mut State,
    id: Id,
    author: Id,
    changes: &[Change],
    named: Step,
    at: u64,
    kind_of: KindOf,
) -> Result<Outcome, Refused> {
    let back = named
        .number
        .checked_add(1)
        .filter(|n| stands_alone(&state.signers, *n))
        .and_then(|n| state.before.get(&n))
        .is_some_and(|was| restores(changes, &was.signers.now));
    under(state, &author, named, at, back, &|s| {
        let now = &s.signers.now;
        let device = || kind_of(&author, &[]) == Some(Kind::Device);
        let claims = takes_over(changes, &author);
        let signs_in = claims
            && now.need.is_none()
            && now.helpers.is_none()
            && now.proofs.is_empty()
            && !now.has_word(&author)
            && device();
        // A device that signs nothing yet may ask to be let in itself
        let itself = matches!(changes, [Change::Admit { key, .. }] if *key == author) && device();
        if !now.has_word(&author)
            && !back
            && !signs_in
            && !itself
            && hands_on(&author, changes, s).is_none()
        {
            return Err(Refused::Unauthorized);
        }
        changed(s, &author, changes, kind_of, claims).ok_or(Refused::Invalid)?;
        let (after, now) = (s.signers.step.number, s.signers.now.clone());
        // Of each author one proposal
        s.asks.retain(|_, a| {
            a.author != author || a.since.is_some() && (a.after != after || !by_sign_in(a, &now))
        });
        s.asks.insert(
            id,
            Ask {
                after,
                changes: changes.to_vec(),
                author,
                yes: BTreeSet::new(),
                no: BTreeSet::new(),
                since: signs_in.then_some(at),
                over: BTreeSet::new(),
            },
        );
        word(log, s, id, id, author, Word::Yes, at, back, kind_of)
    })
}

/// The key that these changes put in the place of `author`'s own, with just what that one has, if they do nothing else. Then one yes of any other of the
/// owner's devices or proofs is enough.
fn hands_on(author: &Id, changes: &[Change], state: &State) -> Option<Id> {
    let now = &state.signers.now;
    match changes {
        _ if now.handed.len() >= MAX_SIGNERS => None,
        [Change::Service { key, with }] if key == author => *with,
        [Change::Remove(gone), Change::Admit { key, lists, until }] => {
            let had: Vec<_> = state
                .lists
                .iter()
                .filter_map(|(purpose, l)| Some((purpose, l.signers.get(author)?)))
                .collect();
            (now.devices.contains_key(author)
                && now.need.is_none()
                && gone.as_slice() == [*author]
                && lists.len() == had.len()
                && had.iter().all(|(purpose, s)| {
                    lists.get(*purpose) == Some(&s.weight) && s.until == until.unwrap_or(NO_END)
                }))
            .then_some(*key)
        }
        _ => None,
    }
}

/// `author` says a word to the ask `id`, with the fact `fact`.
///
/// A yes may also come late, to a step that nothing but a sign-in stands behind, by whoever was on a list before it and after it: from then on it is a step like any other, with the
/// same hash.
#[allow(clippy::too_many_arguments)]
pub fn say(
    log: &Id,
    state: &mut State,
    id: Id,
    fact: Id,
    author: Id,
    said: Word,
    named: Step,
    at: u64,
    kind_of: KindOf,
) -> Result<Outcome, Refused> {
    if let Some(number) = named.number.checked_add(1) {
        let after = state
            .before
            .get(&(number + 1))
            .map_or(&state.signers, |b| &b.signers);
        let late = state.before.get(&number).is_some_and(|was| {
            was.ask == id
                && was.signers.step == named
                && was.signers.now.has_word(&author)
                && after.now.has_word(&author)
        });
        if said == Word::Yes && late && stands_alone(&state.signers, number) {
            // Whoever goes back over a later step comes to it as it is now
            let later = state.before.range_mut(number + 1..);
            for signers in later
                .map(|(_, b)| &mut b.signers)
                .chain([&mut state.signers])
            {
                signers.former.retain(|f| f.number != number);
            }
            return Ok(Outcome::Confirmed);
        }
    }
    under(state, &author, named, at, false, &|s| {
        word(log, s, id, fact, author, said, at, false, kind_of)
    })
}

/// Does what a fact says under the step it names: the last one, or one from which the log can still go another way.
fn under(
    state: &mut State,
    author: &Id,
    named: Step,
    at: u64,
    back: bool,
    run: &dyn Fn(&mut State) -> Result<Outcome, Refused>,
) -> Result<Outcome, Refused> {
    if named == state.signers.step {
        let mut next = state.clone();
        let out = run(&mut next)?;
        *state = next;
        return Ok(out);
    }
    let next = named.number.checked_add(1);
    let was = next.and_then(|n| state.before.get(&n));
    let until = state
        .signers
        .former
        .iter()
        .find(|f| Some(f.number) == next)
        .map(|f| f.until_ms);
    let (Some(was), Some(until)) = (was, until) else {
        return Err(taken(state, author, back));
    };
    if at < was.at || at >= until || was.signers.step != named {
        return Err(taken(state, author, back));
    }
    let mut past = went_back(state, named.number);
    let out = run(&mut past)?;
    if let Outcome::Step(step) = out {
        // Held for as long as it was in force when this one came
        if step.hash == was.hash
            || !back
                && !goes_over(
                    was.keys,
                    at - was.at,
                    past.signers.keys,
                    was.signers.now.wait_ms,
                )
        {
            return Err(Refused::StepTaken);
        }
        past.asks.clear();
        *state = past;
        return Ok(out);
    }
    state.asks.retain(|_, a| a.after != named.number);
    state.asks.extend(past.asks);
    Ok(out)
}

fn taken(state: &State, author: &Id, back: bool) -> Refused {
    if state.signers.now.has_word(author) || back {
        Refused::StepTaken
    } else {
        Refused::Unauthorized
    }
}

/// The state as it was after the step `number`, with what is asked for since then.
fn went_back(state: &State, number: u64) -> State {
    let mut out = state.clone();
    out.asks.retain(|_, a| a.after == number);
    // Later ones may stand with one that a sign-in made (`word`)
    for was in out.before.split_off(&(number + 1)).into_values().rev() {
        out.signers = was.signers;
        out.lists.extend(was.lists);
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn word(
    log: &Id,
    state: &mut State,
    id: Id,
    fact: Id,
    author: Id,
    said: Word,
    at: u64,
    back: bool,
    kind_of: KindOf,
) -> Result<Outcome, Refused> {
    let signers = state.signers.clone();
    let (now, number) = (&signers.now, signers.step.number + 1);
    let waited = if let Word::Waited { from, to } = said {
        Some((from, to))
    } else {
        None
    };
    if waited.is_some() && !now.by.contains(&author) {
        return Err(Refused::Unauthorized);
    }
    // Whoever asked for themselves has said so, and it is no yes of an owner's key
    if waited.is_none() && fact != id && !now.has_word(&author) {
        return Err(Refused::Unauthorized);
    }
    let mut asked = state
        .asks
        .get(&id)
        .filter(|a| a.after == signers.step.number)
        .ok_or(Refused::AskUnknown)?
        .clone();
    let signs_in = by_sign_in(&asked, now);
    if said == Word::No {
        asked.no.insert(author);
    }
    if now.may_stop(now.keys_of(&asked.no)) {
        state.asks.remove(&id);
        return Ok(Outcome::Stopped);
    }
    // Said once is said
    if said == Word::Yes && !asked.yes.insert(author)
        || waited.is_some() && !asked.over.insert(author)
    {
        return Ok(Outcome::Waits);
    }
    let claims = takes_over(&asked.changes, &asked.author);
    let (keys, count) = now.keys_of(&asked.yes);
    let alone = signs_in && keys.how_many() == 0;
    asked.since = if keys.how_many() == 0 && !alone {
        None
    } else {
        asked.since.or(Some(at))
    };
    if let Some((from, to)) = waited {
        // The days begin with the first key and are over
        if asked.since.is_none_or(|since| from < since)
            || to > at
            || to < from
            || to - from < now.wait_ms
        {
            return Err(Refused::Unauthorized);
        }
    }
    let follows = hands_on(&asked.author, &asked.changes, state).is_some()
        && asked.yes.iter().any(|key| {
            *key != asked.author && (now.devices.contains_key(key) || now.proofs.contains_key(key))
        });
    let days = !now.by.is_empty() && asked.over.len() >= now.by.len().div_ceil(2);
    let enough = if alone {
        days
    } else {
        now.may_change(keys, asked.over.len())
    };
    if !back && !follows && !enough {
        // One waits under each key. Whoever could stop the others puts theirs in their place, in one act
        if said == Word::Yes {
            let others: Vec<Id> = state
                .asks
                .iter()
                .filter(|(other, a)| **other != id && a.since.is_some() && a.after == asked.after)
                .map(|(other, _)| *other)
                .collect();
            for other in others {
                let (theirs, _) = now.keys_of(&state.asks[&other].yes);
                if now.may_stop((keys, count)) {
                    state.asks.remove(&other);
                } else if keys.passkey && theirs.passkey || keys.code && theirs.code {
                    return Err(Refused::Waits);
                }
            }
        }
        state.asks.insert(id, asked);
        return Ok(Outcome::Waits);
    }
    let mut former: Vec<Former> = signers
        .former
        .iter()
        .filter(|f| at < f.until_ms)
        .copied()
        .collect();
    let last = keys.both_proofs() || now.need.is_some();
    if !last && former.len() >= MAX_FORMER
        || former
            .iter()
            .find(|f| f.until_ms != NEVER)
            .is_some_and(|f| number - f.number >= MAX_BEFORE)
    {
        return Err(Refused::Full);
    }
    let (after, lists) =
        changed(state, &asked.author, &asked.changes, kind_of, claims).ok_or(Refused::Invalid)?;
    // A shorter wait takes passkey and code, or a change that waited, and no former step that can be gone back over
    if after.wait_ms < now.wait_ms && !(former.is_empty() && (waited.is_some() || last)) {
        return Err(Refused::Invalid);
    }
    let mut hashes: BTreeMap<String, Id> = lists
        .iter()
        .map(|(purpose, l)| (purpose.clone(), list_hash(l)))
        .collect();
    hashes.insert("".to_string(), now_hash(&after));
    let step = Step {
        number,
        hash: step_hash(
            log,
            number,
            &signers.step.hash,
            &changes_hash(&asked.changes),
            &hashes,
        ),
    };
    if !last {
        former.push(Former {
            number,
            until_ms: if alone || back && !now.has_word(&author) {
                NEVER
            } else {
                at.saturating_add(now.wait_ms)
            },
        });
    }
    let had = state
        .lists
        .iter()
        .filter(|(purpose, l)| lists[*purpose] != **l)
        .map(|(purpose, l)| (purpose.clone(), l.clone()))
        .collect();
    state.before.insert(
        number,
        Before {
            hash: step.hash,
            ask: id,
            keys,
            at,
            signers: signers.clone(),
            lists: had,
        },
    );
    // Whoever goes back over a step takes what came later along. Of a step that a sign-in made that is ever more, so what later ones changed stands with it once they
    // can't be gone back over
    let from = former
        .iter()
        .find(|f| f.until_ms != NEVER)
        .map_or(number + 1, |f| f.number);
    let past: Vec<u64> = state.before.range(..from).map(|(n, _)| *n).collect();
    for n in past {
        if former.iter().any(|f| f.number == n) {
            continue;
        }
        let was = state.before.remove(&n).expect("it is there");
        if let Some(under) = former.iter().rfind(|f| f.number < n) {
            let first = state
                .before
                .get_mut(&under.number)
                .expect("each that can be gone back over is kept");
            for (purpose, list) in was.lists {
                first.lists.entry(purpose).or_insert(list);
            }
        }
    }
    state.lists = lists;
    state.signers = Signers {
        step,
        keys,
        former,
        now: after,
    };
    // Whoever could stop what still waits may be another one now
    state.asks.clear();
    Ok(Outcome::Step(step))
}

//! What an owner makes before a run, and what a seat makes of what the run opened.
use crate::standard::item;
use crate::{leaf_text, Act, Batch, Hashes, Id, Shown, Standard, MOST_ATTEMPTS, MOST_SLOTS, MOST_WORD};
use alloc::vec;
use alloc::vec::Vec;
use chronolog_shares::dealing::stream;
use chronolog_tree::{layout, Store};

const SECRETS: &[u8] = b"chronolog-outcome-secret/v1";

/// What all owners of one request make their secrets for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terms {
    pub draft: Id,
    pub batch: Batch,
    /// Bytes of a word after the slot's four.
    pub payload: usize,
}
impl Terms {
    /// How many indices there are, and how many places a word has. None: nobody makes secrets for these.
    pub fn sizes(&self) -> Option<(usize, usize)> {
        let b = &self.batch;
        let good = (1..=MOST_SLOTS).contains(&b.slots)
            && (1..=MOST_ATTEMPTS).contains(&b.attempts)
            && self.payload <= MOST_WORD - 4
            // The word has 32 bits for the slot
            && b.first.checked_add(b.slots - 1).is_some_and(|last| last <= u64::from(u32::MAX));
        good.then(|| ((b.slots * b.attempts) as usize, 8 * (4 + self.payload)))
    }
}

/// The secrets of one index: for each place that for 0 and that for 1. They follow from the owner's seed, so the owner keeps nothing else. What they are for is in the
/// tag. So a seed that serves for two requests gives each its own.
fn secrets(terms: &Terms, owner: &Id, seed: &Id, index: u64, places: usize) -> Vec<Id> {
    let tag = [SECRETS, &[0], &terms.draft, owner, &index.to_be_bytes()].concat();
    let raw = stream(seed, &tag, 8 * places);
    raw.chunks_exact(4)
        .map(|words| {
            let mut secret = [0; 32];
            secret.chunks_exact_mut(8).zip(words).for_each(|(to, w)| to.copy_from_slice(&w.to_le_bytes()));
            secret
        })
        .collect()
}

/// What the owner deals as hidden inputs of the run with this index: the bytes of its secrets, in the order in which `circuit::with_secrets` takes them.
///
/// `seed` is 32 bytes from the device's source of random numbers. **Whoever has it can act in the owner's name.**
pub fn inputs(terms: &Terms, owner: &Id, seed: &Id, index: u64) -> Option<Vec<u64>> {
    let (count, places) = terms.sizes()?;
    if index >= count as u64 {
        return None;
    }
    Some(secrets(terms, owner, seed, index, places).iter().flatten().map(|b| u64::from(*b)).collect())
}

/// The file that the owner publishes before the run: the names of all secrets, by index, place and value. It says nothing of the secrets. Its root (`Names::root`) goes
/// into the request, or into the owner's own entry.
pub fn prepare(terms: &Terms, owner: &Id, seed: &Id) -> Option<Vec<u8>> {
    let (count, places) = terms.sizes()?;
    let mut file = Vec::with_capacity(count.checked_mul(64 * places)?);
    for index in 0..count as u64 {
        secrets(terms, owner, seed, index, places).iter().for_each(|s| file.extend_from_slice(&Standard.secret(s)));
    }
    Some(file)
}

/// The leaves as a list in canonical CBOR. There are 2^19 at most.
fn list(leaves: &[Id]) -> Vec<u8> {
    let n = leaves.len() as u32;
    let size = n.to_be_bytes();
    let mut out = match n {
        0..=23 => vec![0x80 | size[3]],
        24..=0xff => vec![0x98, size[3]],
        0x100..=0xffff => vec![0x99, size[2], size[3]],
        _ => vec![0x9a, size[0], size[1], size[2], size[3]],
    };
    leaves.iter().for_each(|leaf| out.extend(item(leaf)));
    out
}

/// One owner's file, read. Each seat reads it before it takes part, and compares the root with the one that the request has.
pub struct Names {
    names: Vec<Id>,
    /// Names of one index.
    each: usize,
    store: Store,
    tree: chronolog_tree::Id,
}
impl Names {
    /// None: it isn't for these terms, or a place has one name for both values, so that nobody could tell which was meant.
    pub fn read(terms: &Terms, owner: &Id, file: &[u8]) -> Option<Names> {
        let (count, places) = terms.sizes()?;
        let each = 2 * places;
        if file.len() != count.checked_mul(each)?.checked_mul(32)? {
            return None;
        }
        let names: Vec<Id> = file.chunks_exact(32).map(|name| core::array::from_fn(|i| name[i])).collect();
        if names.chunks_exact(2).any(|two| two[0] == two[1]) {
            return None;
        }
        let leaves: Vec<Id> = names.chunks_exact(each).enumerate().map(|(j, of)| Standard.text(&leaf_text(&terms.draft, owner, j as u64, of))).collect();
        let mut store = Store::new();
        let tree = store.build(&list(&leaves), None).ok()?;
        Some(Names { names, each, store, tree })
    }
    pub fn root(&self) -> Id {
        self.store.digest(self.tree)
    }
    fn of(&self, index: u64) -> Option<&[Id]> {
        self.names.chunks_exact(self.each).nth(usize::try_from(index).ok()?)
    }
    fn path(&mut self, index: u64) -> Option<Vec<u8>> {
        self.store.prove(self.tree, &[layout::number(i64::try_from(index).ok()?)], false).ok()
    }
}

/// The act that a run with this index opened (`circuit::opened`), which anybody can post. None: the run says that there is nothing to do. An error: what was opened isn't what the owners
/// named. Then a seat lied when it opened its shares, or an owner dealt other secrets than they named.
pub fn act(owners: &mut [Names], index: u64, opened: &[Vec<Id>]) -> Result<Option<Act>, &'static str> {
    if owners.is_empty() || owners.len() != opened.len() {
        return Err("not one list of secrets for each owner");
    }
    if opened.iter().flatten().all(|s| *s == [0; 32]) {
        return Ok(None);
    }
    let mut word: Option<Vec<u8>> = None;
    let mut shown = Vec::new();
    for (names, secrets) in owners.iter_mut().zip(opened) {
        let of = names.of(index).ok_or("no secrets were made for this index")?;
        if 2 * secrets.len() != of.len() {
            return Err("not one secret for each place");
        }
        let (mut says, mut others) = (vec![0u8; secrets.len() / 8], Vec::with_capacity(secrets.len()));
        for (p, (secret, two)) in secrets.iter().zip(of.chunks_exact(2)).enumerate() {
            let name = Standard.secret(secret);
            let on = name == two[1];
            if !on && name != two[0] {
                return Err("a secret that the owner didn't name");
            }
            says[p / 8] |= u8::from(on) << (p % 8);
            others.push(two[usize::from(!on)]);
        }
        if word.as_ref().is_some_and(|w| *w != says) { return Err("the owners' secrets say different things") }
        word = Some(says);
        let path = names.path(index).ok_or("no path to this leaf")?;
        shown.push(Shown { secrets: secrets.clone(), others, path });
    }
    Ok(word.map(|word| Act { index, word, shown }))
}

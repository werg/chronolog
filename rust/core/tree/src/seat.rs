//! A seat (docs/AUTHORITY_MODEL.md §2.10): one person in a log, as a record of 64 bytes in the list `seats`. It is two digests, one for each way
//! to show it: the half without a name, which only hidden proofs open, and the root of a small tree of salted *slots*, of which somebody who
//! shows a right by name opens two, the device and the cohort asked about. Numbers are little-endian, times in minutes since 1970.

use crate::hash::{bytes, node, pair, Block};
use crate::{keys, layout, Digest};
use alloc::vec::Vec;

/// The end of a cohort that has none.
pub const NO_END: u32 = u32::MAX;
/// The fewest slots a seat has, and how many steps the most of them take to the root. Twice as many whenever they do not suffice.
pub const SLOTS: usize = 4;
pub const MAX_STEPS: usize = 11;

/// What a log knows of one person: the fact that last wrote the seat, their devices in ascending order, their cohorts by number,
/// and optional salted subject (e.g. accountId) and handle digests committed under the same slot root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    pub fact: Digest,
    pub seat: u32,
    pub devices: Vec<Digest>,
    pub cohorts: Vec<(u32, u32)>,
    pub subject: Option<Digest>,
    pub handle: Option<Digest>,
}

/// One slot as somebody shows it: its salt, its place among the slots, and the digests beside its way up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    pub salt: Digest,
    pub at: u32,
    pub beside: Vec<Digest>,
}

fn block(first: &Digest, rest: &[u32]) -> Block {
    let mut block = [0; 64];
    block[..32].copy_from_slice(first);
    for (to, n) in block[32..].chunks_exact_mut(4).zip(rest) {
        to.copy_from_slice(&n.to_le_bytes());
    }
    block
}
/// Whoever knows the seed can try out every slot; whoever knows a salt, only that slot.
fn seed(fact: &Digest, seat: u32) -> Digest {
    node(&keys::SEAT_SEED, &block(fact, &[seat]))
}
fn salt(seed: &Digest, slot: u32) -> Digest {
    node(&keys::SEAT_SALT, &block(seed, &[slot]))
}
fn device_slot(salt: &Digest, device: &Digest) -> Digest {
    pair(&keys::SEAT_DEVICE, salt, device)
}
fn cohort_slot(salt: &Digest, cohort: u32, until: u32) -> Digest {
    node(&keys::SEAT_COHORT, &block(salt, &[cohort, until]))
}
fn subject_slot(salt: &Digest, subject: &Digest) -> Digest {
    pair(&keys::SEAT_SUBJECT, salt, subject)
}
fn handle_slot(salt: &Digest, handle: &Digest) -> Digest {
    pair(&keys::SEAT_HANDLE, salt, handle)
}

/// A seat's slots, devices first, then cohorts, then optional subject and handle, then empty ones up to a power of two; sorted by digest, so that a place says nothing.
pub struct Slots {
    /// digest, salt and number before sorting
    all: Vec<(Digest, Digest, u32)>,
    devices: u32,
    subject_at: Option<u32>,
    handle_at: Option<u32>,
}

impl Person {
    /// `None` for a person who is written down wrongly: devices or cohorts twice or out of order, or more of them than slots.
    pub fn slots(&self) -> Option<Slots> {
        let ordered = self.devices.windows(2).all(|two| two[0] < two[1]) && self.cohorts.windows(2).all(|two| two[0].0 < two[1].0);
        let base = self.devices.len() + self.cohorts.len();
        let subject_at = self.subject.map(|_| base);
        let handle_at = self.handle.map(|_| base + usize::from(self.subject.is_some()));
        let used = base + usize::from(self.subject.is_some()) + usize::from(self.handle.is_some());
        let count = used.max(SLOTS).next_power_of_two();
        if !ordered || count > 1 << (MAX_STEPS - 1) {
            return None;
        }
        let seed = seed(&self.fact, self.seat);
        let mut all: Vec<_> = (0..count)
            .map(|i| {
                let salt = salt(&seed, i as u32);
                let digest = if let Some(device) = self.devices.get(i) {
                    device_slot(&salt, device)
                } else if let Some(&(cohort, until)) = self.cohorts.get(i.wrapping_sub(self.devices.len())) {
                    cohort_slot(&salt, cohort, until)
                } else if subject_at == Some(i) {
                    subject_slot(&salt, self.subject.as_ref().unwrap())
                } else if handle_at == Some(i) {
                    handle_slot(&salt, self.handle.as_ref().unwrap())
                } else {
                    node(&keys::SEAT_EMPTY, &block(&salt, &[]))
                };
                (digest, salt, i as u32)
            })
            .collect();
        all.sort_unstable();
        Some(Slots {
            all,
            devices: self.devices.len() as u32,
            subject_at: subject_at.map(|n| n as u32),
            handle_at: handle_at.map(|n| n as u32),
        })
    }

    /// The 64 bytes that stand in the list for this person, with `unnamed` as the record behind the half without a name.
    pub fn record(&self, unnamed: &[u8; 64]) -> Option<[u8; 64]> {
        let mut record = [0; 64];
        record[..32].copy_from_slice(&node(&keys::SEAT_SELF, unnamed));
        record[32..].copy_from_slice(&self.slots()?.root());
        Some(record)
    }

    /// What this person's device shows for one of its cohorts: the slot of each.
    pub fn show(&self, device: &Digest, cohort: u32) -> Option<(Opened, Opened)> {
        let device = self.devices.binary_search(device).ok()? as u32;
        let cohort = self.cohorts.binary_search_by_key(&cohort, |c| c.0).ok()? as u32;
        let slots = self.slots()?;
        Some((slots.open(device), slots.open(slots.devices + cohort)))
    }

    /// What this person's device shows for one of its cohorts together with its optional committed subject and/or handle slots.
    pub fn show_bound(&self, device: &Digest, cohort: u32, with_subject: bool, with_handle: bool) -> Option<Vec<Opened>> {
        let device = self.devices.binary_search(device).ok()? as u32;
        let cohort = self.cohorts.binary_search_by_key(&cohort, |c| c.0).ok()? as u32;
        let slots = self.slots()?;
        let mut out = Vec::with_capacity(2 + usize::from(with_subject) + usize::from(with_handle));
        out.push(slots.open(device));
        out.push(slots.open(slots.devices + cohort));
        if with_subject {
            out.push(slots.open(slots.subject_at?));
        }
        if with_handle {
            out.push(slots.open(slots.handle_at?));
        }
        Some(out)
    }
}

impl Slots {
    fn rows(&self) -> Vec<Vec<Digest>> {
        let mut rows = alloc::vec![self.all.iter().map(|slot| slot.0).collect::<Vec<_>>()];
        while rows[rows.len() - 1].len() > 1 {
            rows.push(rows[rows.len() - 1].chunks_exact(2).map(|two| pair(&keys::SEAT_INNER, &two[0], &two[1])).collect());
        }
        rows
    }
    pub fn root(&self) -> Digest {
        self.rows().pop().unwrap()[0]
    }
    fn open(&self, number: u32) -> Opened {
        let at = self.all.iter().position(|slot| slot.2 == number).unwrap();
        let mut rows = self.rows();
        rows.pop();
        Opened { salt: self.all[at].1, at: at as u32, beside: rows.iter().enumerate().map(|(step, row)| row[(at >> step) ^ 1]).collect() }
    }
}

/// Up from `digest`, number `at` in its row. `None` if the way is too short for that number.
fn climb(key: &Digest, mut digest: Digest, mut at: u32, beside: &[Digest]) -> Option<Digest> {
    for other in beside {
        digest = if at & 1 == 1 { pair(key, other, &digest) } else { pair(key, &digest, other) };
        at >>= 1;
    }
    (at == 0).then_some(digest)
}

/// Whether `device` stands under this root of slots with `cohort` until `until`. Which kind of slot each is, says this function and never the evidence.
pub fn in_slots(root: &Digest, slots: &(Opened, Opened), device: &Digest, cohort: u32, until: u32) -> bool {
    let steps = slots.0.beside.len();
    let up = |digest, slot: &Opened| climb(&keys::SEAT_INNER, digest, slot.at, &slot.beside) == Some(*root);
    steps == slots.1.beside.len()
        && (2..MAX_STEPS).contains(&steps)
        && up(device_slot(&slots.0.salt, device), &slots.0)
        && up(cohort_slot(&slots.1.salt, cohort, until), &slots.1)
}

/// Whether `device` stands under this root of slots with `cohort` until `until`, and any requested `subject` and/or `handle` digest.
/// Slot order is fixed by the caller's ask (`[device, cohort, subject?, handle?]`) and each kind uses its own hash key.
pub fn in_slots_bound(
    root: &Digest,
    slots: &[Opened],
    device: &Digest,
    cohort: u32,
    until: u32,
    subject: Option<&Digest>,
    handle: Option<&Digest>,
) -> bool {
    let expected = 2 + usize::from(subject.is_some()) + usize::from(handle.is_some());
    if slots.len() != expected {
        return false;
    }
    let steps = slots[0].beside.len();
    if !(2..MAX_STEPS).contains(&steps) || !slots.iter().all(|s| s.beside.len() == steps) {
        return false;
    }
    let up = |digest, slot: &Opened| climb(&keys::SEAT_INNER, digest, slot.at, &slot.beside) == Some(*root);
    if !up(device_slot(&slots[0].salt, device), &slots[0]) || !up(cohort_slot(&slots[1].salt, cohort, until), &slots[1]) {
        return false;
    }
    let mut idx = 2;
    if let Some(subj) = subject {
        if !up(subject_slot(&slots[idx].salt, subj), &slots[idx]) {
            return false;
        }
        idx += 1;
    }
    if let Some(h) = handle {
        if !up(handle_slot(&slots[idx].salt, h), &slots[idx]) {
            return false;
        }
    }
    true
}

/// Opened slots of one seat as bytes: how many steps (1), then for each the place (4), the salt and the digests beside its way (32 each).
pub fn slots_slice_bytes(slots: &[Opened]) -> Vec<u8> {
    let mut out = alloc::vec![slots[0].beside.len() as u8];
    for slot in slots {
        out.extend(slot.at.to_le_bytes());
        out.extend(slot.salt);
        out.extend(slot.beside.iter().flatten());
    }
    out
}

/// Two opened slots of one seat as bytes: how many steps (1), then for each the place (4), the salt and the digests beside its way (32 each).
pub fn slots_bytes(slots: &(Opened, Opened)) -> Vec<u8> {
    let mut out = alloc::vec![slots.0.beside.len() as u8];
    for slot in [&slots.0, &slots.1] {
        out.extend(slot.at.to_le_bytes());
        out.extend(slot.salt);
        out.extend(slot.beside.iter().flatten());
    }
    out
}

/// `None` for bytes that are not exactly `count` slots.
pub fn read_slots_n(bytes: &[u8], count: usize) -> Option<Vec<Opened>> {
    let (&steps, rest) = bytes.split_first()?;
    let (steps, size) = (steps as usize, 36 + 32 * steps as usize);
    if count == 0 || !(2..MAX_STEPS).contains(&steps) || rest.len() != count * size {
        return None;
    }
    let slot = |bytes: &[u8]| Opened {
        at: u32::from_le_bytes(bytes[..4].try_into().unwrap()),
        salt: bytes[4..36].try_into().unwrap(),
        beside: bytes[36..].chunks_exact(32).map(|digest| digest.try_into().unwrap()).collect(),
    };
    Some((0..count).map(|i| slot(&rest[i * size..(i + 1) * size])).collect())
}

/// `None` for bytes that are not exactly two slots.
pub fn read_slots(bytes: &[u8]) -> Option<(Opened, Opened)> {
    let mut slots = read_slots_n(bytes, 2)?;
    let second = slots.pop()?;
    let first = slots.pop()?;
    Some((first, second))
}

/// Evidence for a right by name: the seat's place in the list, the half without a name as a digest, the root of its slots, and two of them.
pub struct Evidence {
    pub seat: u32,
    pub unnamed: Digest,
    pub beside: Vec<Digest>,
    pub shown: Digest,
    pub slots: (Opened, Opened),
}

/// Whether `device` stands in one seat with `cohort` until `until`, in the list with this root and depth.
pub fn shown(root: &Digest, depth: u32, evidence: &Evidence, device: &Digest, cohort: u32, until: u32) -> bool {
    if evidence.beside.len() != depth as usize || depth > 32 || !in_slots(&evidence.shown, &evidence.slots, device, cohort, until) {
        return false;
    }
    let mut record = [0; 64];
    record[..32].copy_from_slice(&evidence.unnamed);
    record[32..].copy_from_slice(&evidence.shown);
    climb(&keys::LIST_INNER, layout::record(&record), evidence.seat, &evidence.beside) == Some(*root)
}

/// The half that only proofs without a name open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unnamed {
    /// `commitment` of the person's secrets, or `vacant` where none counts.
    pub who: Digest,
    /// Cohorts without an end, and cohorts that end, by bit.
    pub cohorts: u64,
    pub ending: u64,
    /// The earliest end among those that end, 0 for none.
    pub end: u32,
    /// Since when the secret counts, 0 where none does; and since when they are a member.
    pub secret_since: u32,
    pub member_since: u32,
}

impl Unnamed {
    /// `None` where cohorts end without an end, or the other way round.
    pub fn bytes(&self) -> Option<[u8; 64]> {
        let mut out = [0; 64];
        out[..32].copy_from_slice(&self.who);
        out[32..40].copy_from_slice(&self.cohorts.to_le_bytes());
        out[40..48].copy_from_slice(&self.ending.to_le_bytes());
        for (to, n) in out[48..].chunks_exact_mut(4).zip([self.end, self.secret_since, self.member_since]) {
            to.copy_from_slice(&n.to_le_bytes());
        }
        ((self.ending == 0) == (self.end == 0)).then_some(out)
    }
}

/// What the log gets of the secret that changes when a device leaves.
pub fn changing(secret: &[u8; 32]) -> Digest {
    bytes(&keys::CHANGING, secret)
}
/// What it gets of the one that stays.
pub fn lasting(stays: &[u8; 32]) -> Digest {
    bytes(&keys::LASTING, stays)
}
/// What stands in a seat for both, from their digests.
pub fn commitment(changing: &Digest, lasting: &Digest) -> Digest {
    pair(&keys::COMMITMENT, changing, lasting)
}
/// What stands there where no secret counts: from what stood there before (zeros: nothing) and the id of the fact that writes it.
pub fn vacant(before: &Digest, fact: &Digest) -> Digest {
    pair(&keys::VACANT, before, fact)
}
/// The mark a member leaves for one purpose, from the first 28 bytes of the hash of the log and the purpose. With the number of the seat in it,
/// whoever got hold of somebody's secret can't make their mark from a seat of their own.
pub fn mark(secret: &[u8; 32], purpose: &Digest, seat: u32) -> Digest {
    let mut place = *purpose;
    place[28..].copy_from_slice(&seat.to_le_bytes());
    pair(&keys::TAG, secret, &place)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DenseList;

    fn id(n: u32) -> Digest {
        node(&[7; 32], &block(&[0; 32], &[n]))
    }
    fn person(seat: u32, devices: u32, cohorts: u32) -> Person {
        let mut devices: Vec<_> = (0..devices).map(|n| id(seat * 100 + n)).collect();
        devices.sort_unstable();
        Person {
            fact: id(9_000 + seat),
            seat,
            devices,
            cohorts: (0..cohorts).map(|n| (n * 3, if n == 1 { 29_800_000 } else { NO_END })).collect(),
            subject: None,
            handle: None,
        }
    }

    #[test]
    fn every_right_is_shown_and_no_other() {
        let people: Vec<_> = (0..9).map(|n| person(n, n % 4 + 1, n * 2 + 2)).collect();
        let unnamed = [5; 64];
        let list = DenseList::new(people.iter().map(|p| layout::record(&p.record(&unnamed).unwrap())).collect());
        let (root, depth) = (list.root(), list.depth());
        for p in &people {
            for device in &p.devices {
                for &(cohort, until) in &p.cohorts {
                    let slots = p.show(device, cohort).unwrap();
                    let bytes = slots_bytes(&slots);
                    assert_eq!(read_slots(&bytes).as_ref(), Some(&slots));
                    assert_eq!(read_slots(&bytes[..bytes.len() - 1]), None);
                    // Two slots the other way round are none
                    assert!(!in_slots(&p.slots().unwrap().root(), &(slots.1.clone(), slots.0.clone()), device, cohort, until));
                    let good = Evidence { seat: p.seat, unnamed: node(&keys::SEAT_SELF, &unnamed), beside: list.path(p.seat as u64), shown: p.slots().unwrap().root(), slots };
                    assert!(shown(&root, depth, &good, device, cohort, until));
                    assert!(!shown(&root, depth, &good, &id(1), cohort, until) || *device == id(1));
                    assert!(!shown(&root, depth, &good, device, cohort + 1, until));
                    assert!(!shown(&root, depth, &good, device, cohort, until - 1));
                    assert!(!shown(&root, depth + 1, &good, device, cohort, until));
                    let mut elsewhere = Evidence { seat: p.seat ^ 1, ..good };
                    assert!(!shown(&root, depth, &elsewhere, device, cohort, until));
                    // The same way under a number that is not in the list
                    elsewhere.seat = p.seat | 1 << 31;
                    assert!(!shown(&root, depth, &elsewhere, device, cohort, until));
                }
            }
        }
    }

    #[test]
    fn two_seats_cannot_be_mixed() {
        let (a, b) = (person(0, 1, 2), person(1, 1, 3));
        let list = DenseList::new([&a, &b].map(|p| layout::record(&p.record(&[0; 64]).unwrap())).to_vec());
        let (device, _) = a.show(&a.devices[0], 0).unwrap();
        let (_, cohort) = b.show(&b.devices[0], 6).unwrap();
        for seat in 0..2 {
            for whose in [&a, &b] {
                let mixed = Evidence { seat, unnamed: node(&keys::SEAT_SELF, &[0; 64]), beside: list.path(seat as u64), shown: whose.slots().unwrap().root(), slots: (device.clone(), cohort.clone()) };
                assert!(!shown(&list.root(), list.depth(), &mixed, &a.devices[0], 6, NO_END));
            }
        }
    }

    #[test]
    fn a_person_written_down_wrongly_has_no_seat() {
        let good = person(3, 2, 2);
        assert!(good.slots().is_some());
        let mut twice = good.clone();
        twice.devices[1] = twice.devices[0];
        assert!(twice.slots().is_none());
        assert!(Person { cohorts: alloc::vec![(4, 1), (4, 2)], ..good.clone() }.slots().is_none());
        assert!(Person { cohorts: (0..1023).map(|n| (n, NO_END)).collect(), ..good.clone() }.slots().is_none());
        assert_eq!(Person { cohorts: (0..1022).map(|n| (n, NO_END)).collect(), ..good }.slots().unwrap().all.len(), 1024);
    }

    #[test]
    fn subject_and_handle_slots_are_bound_and_domain_separated() {
        let subj_a = id(50_001);
        let subj_b = id(50_002);
        let handle_a = id(60_001);
        let handle_b = id(60_002);
        let mut a = person(0, 2, 2);
        a.subject = Some(subj_a);
        a.handle = Some(handle_a);
        let mut b = person(1, 1, 2);
        b.subject = Some(subj_b);

        let root_a = a.slots().unwrap().root();
        let root_b = b.slots().unwrap().root();
        let dev_a = a.devices[0];
        let dev_b = b.devices[0];

        // 3 slots: device + cohort + subject
        let slots3 = a.show_bound(&dev_a, 0, true, false).unwrap();
        let bytes3 = slots_slice_bytes(&slots3);
        assert_eq!(read_slots_n(&bytes3, 3).as_ref(), Some(&slots3));
        assert_eq!(read_slots_n(&bytes3, 2), None);
        assert!(in_slots_bound(&root_a, &slots3, &dev_a, 0, NO_END, Some(&subj_a), None));
        assert!(!in_slots_bound(&root_a, &slots3, &dev_a, 0, NO_END, Some(&subj_b), None));
        // Swapping device and subject slots fails because SEAT_DEVICE != SEAT_SUBJECT
        assert!(!in_slots_bound(&root_a, &[slots3[2].clone(), slots3[1].clone(), slots3[0].clone()], &subj_a, 0, NO_END, Some(&dev_a), None));

        // 4 slots: device + cohort + subject + handle
        let slots4 = a.show_bound(&dev_a, 0, true, true).unwrap();
        let bytes4 = slots_slice_bytes(&slots4);
        assert_eq!(read_slots_n(&bytes4, 4).as_ref(), Some(&slots4));
        assert!(in_slots_bound(&root_a, &slots4, &dev_a, 0, NO_END, Some(&subj_a), Some(&handle_a)));
        assert!(!in_slots_bound(&root_a, &slots4, &dev_a, 0, NO_END, Some(&subj_a), Some(&handle_b)));
        // Swapping subject and handle slots fails because SEAT_SUBJECT != SEAT_HANDLE
        assert!(!in_slots_bound(&root_a, &[slots4[0].clone(), slots4[1].clone(), slots4[3].clone(), slots4[2].clone()], &dev_a, 0, NO_END, Some(&handle_a), Some(&subj_a)));

        // Seat without handle refuses show_bound(..., with_handle = true)
        assert!(b.show_bound(&dev_b, 0, true, true).is_none());
        let b_slots3 = b.show_bound(&dev_b, 0, true, false).unwrap();
        assert!(in_slots_bound(&root_b, &b_slots3, &dev_b, 0, NO_END, Some(&subj_b), None));
        // Mixing seat A's subject slot into seat B fails
        assert!(!in_slots_bound(&root_b, &[b_slots3[0].clone(), b_slots3[1].clone(), slots3[2].clone()], &dev_b, 0, NO_END, Some(&subj_a), None));
    }
}

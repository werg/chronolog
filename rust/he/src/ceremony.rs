//! Names, commitments, seeds, boxes, intake keys and the roots of windows (docs/HOMOMORPHIC.md §5 and §6.3). `LabelRequest::lid` names a label, and
//! `Round::rid` a round.

use crate::codec::Seat;
use crate::committee::{Committee, MAX_SUBSETS};
use crate::hash::{h, prf, prf_xof, xof};
use crate::HeError;
use alloc::vec::Vec;

pub const DAY_MS: u64 = 86_400_000;

// Names

/// The 32 bytes that stand for a domain of a log, which is a name.
pub fn domain_id(log: &[u8; 32], name: &str) -> [u8; 32] {
    h("domain", &[&log[..], name.as_bytes()].concat())
}
/// The seats in ascending order of their ids. SHA-256 of a key, as Chronolog names keys everywhere.
pub fn roster_digest(f: u8, seats: &[Seat]) -> [u8; 32] {
    let mut x = alloc::vec![f];
    for s in seats {
        x.extend(s.id);
        x.extend(sha256(&s.ek));
    }
    h("roster", &x)
}
/// `he_domain` is the `domain_id` of the `he` domain itself, so two of them never share a label, a key or a round.
pub fn eid(he_domain: &[u8; 32], epoch: u64, roster_digest: &[u8; 32]) -> [u8; 32] {
    h("eid", &[&he_domain[..], &epoch.to_le_bytes(), roster_digest].concat())
}

// Seeds of subsets

/// A rank is below 715, so it fits the two bytes that the hashes have for it.
pub(crate) fn rank16(rank: u32) -> [u8; 2] {
    assert!(rank < MAX_SUBSETS, "no subset has this rank");
    (rank as u16).to_le_bytes()
}
pub fn seed_commit(eid: &[u8; 32], rank: u32, seed: &[u8; 32]) -> [u8; 32] {
    h("seed-commit", &[&eid[..], &rank16(rank), seed].concat())
}
/// What a seat says it saw: the commitments of all its subsets, by ascending rank.
pub fn seen(eid: &[u8; 32], commits: &[[u8; 32]]) -> [u8; 32] {
    h("seen", &[&eid[..], commits.as_flattened()].concat())
}
/// What the program keeps of each box of a deal.
pub fn box_digest(bx: &[u8]) -> [u8; 32] {
    h("box", bx)
}
/// What the row of an open label has: over the seeds of all subsets for that label, by rank.
pub fn opened_digest(seeds: &[[u8; 32]]) -> [u8; 32] {
    h("seeds", seeds.as_flattened())
}
pub fn key_seed(seed_a: &[u8; 32], kid: &[u8; 32]) -> [u8; 32] {
    prf(seed_a, "key", kid)
}
/// The subset's part of a round's check key. **Nobody may show it before the round's inputs are final** (§9.1).
pub fn coin(seed_a: &[u8; 32], rid: &[u8; 32]) -> [u8; 32] {
    prf(seed_a, "check", rid)
}
/// A round's check key from the coins of all subsets, by rank.
pub fn check_key(coins: &[[u8; 32]]) -> [u8; 32] {
    h("check-key", coins.as_flattened())
}
/// For a named label and for a window alike.
pub fn label_seed(seed_a: &[u8; 32], lid: &[u8; 32]) -> [u8; 32] {
    prf(seed_a, "label", lid)
}

// Intake keys (§5.7)

/// `d_A ‖ z_A`.
fn intake_seed(seed_a: &[u8; 32]) -> [u8; 64] {
    prf_xof(seed_a, "intake", &[]).take()
}
/// `ek_A`, to which contributors encrypt what is for the subset.
pub fn intake_key(seed_a: &[u8; 32]) -> [u8; 1184] {
    ek_from_seed(&intake_seed(seed_a))
}
/// The digest that seats confirm of `ek_{A_0} ‖ … ‖ ek_{A_{S−1}}`.
pub fn intake_list_digest(list: &[u8]) -> [u8; 32] {
    h("intake-list", list)
}
/// The subset's own half. Every member has the same, so one ciphertext gives all of them one secret, also where nobody made it by the rules.
#[cfg(feature = "rounds")]
pub(crate) struct Intake(kem::Pair);
#[cfg(feature = "rounds")]
impl Intake {
    pub(crate) fn new(seed_a: &[u8; 32]) -> Self {
        Intake(kem::Pair::new(&intake_seed(seed_a)))
    }
    pub(crate) fn open(&self, kemct: &[u8; KEMCT]) -> [u8; 32] {
        self.0.decapsulate(kemct)
    }
}

// Windows

/// The day and the window of an author time. `window_ms` must divide a day.
pub fn window_of(time: u64, window_ms: u32) -> Result<(u64, u32), HeError> {
    let per_day = windows_per_day(window_ms)?;
    let window = (time % DAY_MS / u64::from(window_ms)) as u32;
    debug_assert!(window < per_day);
    Ok((time / DAY_MS, window))
}
pub fn windows_per_day(window_ms: u32) -> Result<u32, HeError> {
    const DAY: u32 = DAY_MS as u32;
    if window_ms > 0 && DAY.is_multiple_of(window_ms) { Ok(DAY / window_ms) } else { Err(HeError::NotCanonical) }
}
/// The label of a window. `window_ms` is in it, since a window with another end is another label.
pub fn window_lid(eid: &[u8; 32], domain: &[u8; 32], window_ms: u32, day: u64, window: u32) -> [u8; 32] {
    h("lid-win", &[&eid[..], domain, &window_ms.to_le_bytes(), &day.to_le_bytes(), &window.to_le_bytes()].concat())
}

// A seat's parts of a day, under one root (§6.3)

/// The leaf of subset `rank` and a window, from the packed `b̂` of that subset (`lkem::lk_part`).
pub fn window_leaf(rank: u32, window: u32, part: &[u8]) -> [u8; 32] {
    h("win-leaf", &[&rank16(rank)[..], &window.to_le_bytes(), &h("win-part", part)].concat())
}
/// Where the leaf lies in the seat's tree, and how many leaves that has: by the seat's ranks, and for each by window. None if the seat is not in the
/// subset or the day has no such window. 64 bits, since 495 ranks of 86,400,000 windows are more than 32 hold.
pub fn leaf_place(c: &Committee, seat: u8, rank: u32, window: u32, per_day: u32) -> Option<(u64, u64)> {
    let ranks = c.ranks_of(seat);
    let at = ranks.binary_search(&rank).ok().filter(|_| window < per_day)?;
    Some((at as u64 * per_day as u64 + window as u64, ranks.len() as u64 * per_day as u64))
}
fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    h("merkle", &[&left[..], right].concat())
}
/// The root that `HeDayRoot` has, over the leaves filled up to a power of two with zeros, and the hashes beside the way to it from leaf `at`, the
/// lowest first. Panics if there is no such leaf.
pub fn day_path(leaves: &[[u8; 32]], at: usize) -> ([u8; 32], Vec<[u8; 32]>) {
    assert!(at < leaves.len(), "there is no such leaf");
    let (mut row, mut at, mut path) = (leaves.to_vec(), at, Vec::new());
    row.resize(leaves.len().next_power_of_two(), [0; 32]);
    while row.len() > 1 {
        path.push(row[at ^ 1]);
        row = row.chunks_exact(2).map(|p| node(&p[0], &p[1])).collect();
        at >>= 1;
    }
    (row[0], path)
}
pub fn day_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    day_path(leaves, 0).0
}

/// That a seat's root has a part: the root as the log has it for the seat, domain and day, and the hashes beside the way to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartProof {
    pub seat: u8,
    pub root: [u8; 32],
    pub path: Vec<[u8; 32]>,
}
/// Whether the seat's root has this packed part for subset `rank` and the window.
pub fn part_proved(c: &Committee, rank: u32, window: u32, per_day: u32, part: &[u8], proof: &PartProof) -> bool {
    let Some((at, leaves)) = leaf_place(c, proof.seat, rank, window, per_day) else { return false };
    if proof.path.len() != leaves.next_power_of_two().trailing_zeros() as usize {
        return false;
    }
    let up = proof.path.iter().enumerate().fold(window_leaf(rank, window, part), |x, (i, beside)| {
        if at >> i & 1 == 0 { node(&x, beside) } else { node(beside, &x) }
    });
    up == proof.root
}
/// Whether the part counts: `f + 1` different members of the subset have it under their roots, so an honest one does. A proof that is wrong is as
/// none. Nobody may encrypt to a part for which this does not hold: whoever chooses a part after seeing the others can read the window.
pub fn part_counts(c: &Committee, rank: u32, window: u32, per_day: u32, part: &[u8], proofs: &[PartProof]) -> bool {
    let mut seats: Vec<u8> = proofs.iter().filter(|p| part_proved(c, rank, window, per_day, part, p)).map(|p| p.seat).collect();
    seats.sort_unstable();
    seats.dedup();
    seats.len() >= c.quorum()
}

// The box (§5.3)

/// The bytes of an ML-KEM-768 ciphertext.
pub const KEMCT: usize = 1088;
/// How many seeds a box of this length has, if it is one: 1,120 + 32k bytes, k from 1 to 715.
pub fn box_count(len: usize) -> Option<usize> {
    let body = len.checked_sub(KEMCT + 32)?;
    (body % 32 == 0 && (1..=MAX_SUBSETS as usize).contains(&(body / 32))).then_some(body / 32)
}
fn context(eid: &[u8; 32], from: u8, to: u8, count: usize) -> Vec<u8> {
    [&eid[..], &(from as u16).to_le_bytes(), &(to as u16).to_le_bytes(), &(count as u16).to_le_bytes()].concat()
}
/// Adds the stream to the seeds, or takes it off again.
fn mask(ss: &[u8; 32], ctx: &[u8], body: &mut [u8]) {
    let mut stream = alloc::vec![0; body.len()];
    xof("box-stream", &[&ss[..], ctx].concat()).fill(&mut stream);
    body.iter_mut().zip(stream).for_each(|(b, s)| *b ^= s);
}
fn mac(ss: &[u8; 32], ctx: &[u8], kemct: &[u8], ct: &[u8]) -> [u8; 32] {
    h("box-mac", &[&ss[..], ctx, &sha256(kemct), ct].concat())
}
/// Without showing by its time where two values differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |d, (a, b)| d | (a ^ b)) == 0
}

/// `coins` must be fresh for every box and seat. Refuses an `ek` that is none, and anything but 1 to 715 seeds.
pub fn box_seal(eid: &[u8; 32], from: u8, to: u8, ek: &[u8; 1184], coins: &[u8; 32], seeds: &[[u8; 32]]) -> Result<Vec<u8>, HeError> {
    if !(1..=MAX_SUBSETS as usize).contains(&seeds.len()) {
        return Err(HeError::Box);
    }
    let (kemct, ss) = kem::encapsulate(ek, coins)?;
    let ctx = context(eid, from, to, seeds.len());
    let mut ct = seeds.as_flattened().to_vec();
    mask(&ss, &ctx, &mut ct);
    let tag = mac(&ss, &ctx, &kemct, &ct);
    Ok([&kemct[..], &ct, &tag].concat())
}
/// Opens the box with the shared secret that `secret` gives for its `kemct`.
fn open(
    eid: &[u8; 32],
    from: u8,
    to: u8,
    bx: &[u8],
    count: usize,
    secret: impl FnOnce(&[u8; KEMCT]) -> Result<[u8; 32], HeError>,
) -> Result<Vec<[u8; 32]>, HeError> {
    if box_count(bx.len()) != Some(count) {
        return Err(HeError::Box);
    }
    let (kemct, rest) = bx.split_first_chunk::<KEMCT>().ok_or(HeError::Box)?;
    let (ct, tag) = rest.split_at(32 * count);
    let (ss, ctx) = (secret(kemct)?, context(eid, from, to, count));
    if !same(&mac(&ss, &ctx, kemct, ct), tag) {
        return Err(HeError::Box);
    }
    let mut body = ct.to_vec();
    mask(&ss, &ctx, &mut body);
    Ok(body.as_chunks::<32>().0.to_vec())
}
/// `dk_seed` is the seed of the seat's ML-KEM key, `d ‖ z`. The seeds still have to be held against their commitments.
pub fn box_open(eid: &[u8; 32], from: u8, to: u8, dk_seed: &[u8; 64], bx: &[u8], count: usize) -> Result<Vec<[u8; 32]>, HeError> {
    open(eid, from, to, bx, count, |kemct| Ok(kem::Pair::new(dk_seed).decapsulate(kemct)))
}
/// Opens it as anybody can once the dealer has shown the coins. Refuses a `kemct` that the coins do not give.
pub fn box_open_with_coins(
    eid: &[u8; 32],
    from: u8,
    to: u8,
    ek: &[u8; 1184],
    coins: &[u8; 32],
    bx: &[u8],
    count: usize,
) -> Result<Vec<[u8; 32]>, HeError> {
    open(eid, from, to, bx, count, |kemct| {
        let (made, ss) = kem::encapsulate(ek, coins)?;
        if made == *kemct { Ok(ss) } else { Err(HeError::Box) }
    })
}

/// The check of an encapsulation key in FIPS 203 §7.2: each of its 768 numbers of 12 bits is below 3329. The length is the type's.
pub fn ek_valid(ek: &[u8; 1184]) -> bool {
    ek[..1152].chunks_exact(3).all(|b| {
        let (b0, b1, b2) = (b[0] as u16, b[1] as u16, b[2] as u16);
        b0 | (b1 & 15) << 8 < 3329 && b1 >> 4 | b2 << 4 < 3329
    })
}

/// The public key of a seat's ML-KEM key, from its seed `d ‖ z`.
pub fn ek_from_seed(dk_seed: &[u8; 64]) -> [u8; 1184] {
    kem::public(dk_seed)
}

fn sha256(x: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(x).into()
}

/// ML-KEM-768 as the crate `ml-kem` has it, and nothing of its types outside.
pub(crate) mod kem {
    use super::{ek_valid, HeError, KEMCT};
    use ml_kem::{Ciphertext, Decapsulate, DecapsulationKey, EncapsulationKey, KeyExport, MlKem768, Seed, B32};

    fn b32(x: &[u8]) -> B32 {
        B32::try_from(x).expect("32 bytes")
    }

    pub struct Pair(DecapsulationKey<MlKem768>);
    impl Pair {
        /// `KeyGen_internal(d, z)`.
        pub fn new(seed: &[u8; 64]) -> Self {
            Pair(DecapsulationKey::from_seed(Seed::try_from(&seed[..]).expect("64 bytes")))
        }
        /// `Decaps`. For a `kemct` that nobody made by the rules it gives a secret that nobody knows, and that follows from the key.
        pub fn decapsulate(&self, kemct: &[u8; KEMCT]) -> [u8; 32] {
            let ct = Ciphertext::<MlKem768>::try_from(&kemct[..]).expect("1,088 bytes");
            self.0.decapsulate(&ct).as_slice().try_into().expect("32 bytes")
        }
    }
    pub fn public(seed: &[u8; 64]) -> [u8; 1184] {
        Pair::new(seed).0.encapsulation_key().to_bytes().as_slice().try_into().expect("1,184 bytes")
    }

    /// `Encaps_internal(ek, coins)`.
    pub fn encapsulate(ek: &[u8; 1184], coins: &[u8; 32]) -> Result<([u8; KEMCT], [u8; 32]), HeError> {
        if !ek_valid(ek) {
            return Err(HeError::Box);
        }
        let ek = EncapsulationKey::<MlKem768>::new(&(&ek[..]).try_into().expect("1,184 bytes")).map_err(|_| HeError::Box)?;
        let (ct, ss) = ek.encapsulate_deterministic(&b32(coins));
        Ok((ct.as_slice().try_into().expect("1,088 bytes"), ss.as_slice().try_into().expect("32 bytes")))
    }
}

//! Everybody's place from the seed. It is the same hash with which the members of a log are drawn: `keyed` of `packages/peer-session/src/member-draw.ts`, under the
//! label `executor/` and the class.
use crate::{Key, Stand};
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

const LABEL: &str = "chronolog/member-draw/executor/";

pub fn key_of(bytes: [u8; 32]) -> Key {
    let (mut high, mut low) = ([0; 16], [0; 16]);
    high.copy_from_slice(&bytes[..16]);
    low.copy_from_slice(&bytes[16..]);
    Key { high: u128::from_be_bytes(high), low: u128::from_be_bytes(low) }
}

/// The head of an item in canonical CBOR: its kind, and its number in as few bytes as it takes.
fn head(hash: &mut Sha256, kind: u8, n: usize) {
    let (n, kind) = (n as u64, kind << 5);
    match n {
        0..=23 => hash.update([kind | n as u8]),
        24..=0xff => hash.update([kind | 24, n as u8]),
        0x100..=0xffff => { hash.update([kind | 25]); hash.update((n as u16).to_be_bytes()) }
        0x1_0000..=0xffff_ffff => { hash.update([kind | 26]); hash.update((n as u32).to_be_bytes()) }
        _ => { hash.update([kind | 27]); hash.update(n.to_be_bytes()) }
    }
}

/// Where `seed` puts a name among those of its class.
pub fn place(seed: &[u8; 32], class: &str, name: &str) -> Key {
    let mut hash = Sha256::new();
    head(&mut hash, 4, 3);
    head(&mut hash, 3, LABEL.len() + class.len());
    hash.update(LABEL);
    hash.update(class);
    head(&mut hash, 2, seed.len());
    hash.update(seed);
    head(&mut hash, 2, name.len());
    hash.update(name);
    key_of(hash.finalize().into())
}

/// The lowest place first, as `drawn` wants them. Who is there twice stays so, and then nobody is drawn.
pub fn in_order(mut pool: Vec<Stand>) -> Vec<Stand> {
    pool.sort_unstable_by_key(|s| (s.place.high, s.place.low));
    pool
}

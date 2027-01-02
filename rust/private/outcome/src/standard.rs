//! The hashes that Chronolog's programs use, and the list of leaves in the form of the state tree (docs/STATE_TREE.md).
use crate::{Hashes, Id, MOST_ATTEMPTS, MOST_SLOTS};
use alloc::vec::Vec;
use chronolog_tree::{layout, Answer, Limits, Store};
use sha2::{Digest, Sha256};

pub struct Standard;

/// A leaf as the tree keeps it: 32 bytes in canonical CBOR.
pub(crate) fn item(leaf: &Id) -> Vec<u8> {
    [&[0x58, 32][..], leaf].concat()
}

impl Hashes for Standard {
    fn secret(&self, secret: &Id) -> Id {
        Sha256::digest(secret).into()
    }
    fn text(&self, text: &[u8]) -> Id {
        Sha256::digest(text).into()
    }
    fn under(&self, root: &Id, index: u64, leaf: &Id, path: &[u8]) -> bool {
        let Ok(step) = i64::try_from(index) else { return false };
        let value = item(leaf);
        // No list is longer, so what opens one item of the longest is enough for any
        let limits = Limits::of(1, 0, 1, layout::depth(MOST_SLOTS * MOST_ATTEMPTS) as usize, value.len());
        let mut store = Store::with_most(4 * limits.nodes + 64);
        let Ok(tree) = store.open_witness(root, path, limits) else { return false };
        matches!(store.get(tree, &[layout::number(step)]), Ok(Answer::Value(_, bytes)) if bytes == value)
    }
}

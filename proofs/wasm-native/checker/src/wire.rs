//! A proof as bytes. This is the one place that knows the form, and [`FORMAT`] changes with whatever changes a proof: chips, sizes, the closing module, rates, hashes.

use chronolog_wasm_native::{sizes::Sizes, stated::Shards};

/// What a proof begins with. The profile in `packages/materializer/src/wasi-process-verifier.ts` has the same name.
pub const FORMAT: &[u8] = b"wasm-native/v1\0";
/// More than any proof of one shard has. A checker holds all of it in memory.
pub const MAX_BYTES: usize = 2 * 1024 * 1024;
const NONE: u8 = u8::MAX;

pub fn write(shards: &Shards) -> Vec<u8> {
    let mut out = FORMAT.to_vec();
    match &shards.sizes {
        Sizes::Class(class) => out.extend([0, *class as u8]),
        Sizes::Each(all) => {
            out.extend([1, all.len() as u8]);
            out.extend(all.iter().map(|n| n.map_or(NONE, |n| n as u8)));
        }
    }
    out.extend((shards.proofs.len() as u32).to_le_bytes());
    for proof in &shards.proofs {
        out.extend((proof.len() as u32).to_le_bytes());
        out.extend(proof);
    }
    out
}

/// None unless these are all the bytes of a proof, written as [`write`] does.
pub fn read(bytes: &[u8]) -> Option<Shards> {
    if bytes.len() > MAX_BYTES {
        return None;
    }
    let mut rest = bytes.strip_prefix(FORMAT)?;
    let [kind, n] = *take(&mut rest, 2)? else {
        return None;
    };
    let sizes = match kind {
        0 => Sizes::Class(n as usize),
        1 => {
            let each = take(&mut rest, n as usize)?.iter();
            Sizes::Each(each.map(|n| (*n != NONE).then_some(*n as usize)).collect())
        }
        _ => return None,
    };
    let n = number(&mut rest)?;
    let mut proofs = vec![];
    for _ in 0..n {
        let len = number(&mut rest)?;
        proofs.push(take(&mut rest, len)?.to_vec());
    }
    rest.is_empty().then_some(Shards { sizes, proofs })
}

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = rest.split_at_checked(n)?;
    *rest = tail;
    Some(head)
}
fn number(rest: &mut &[u8]) -> Option<usize> {
    Some(u32::from_le_bytes(take(rest, 4)?.try_into().ok()?) as usize)
}

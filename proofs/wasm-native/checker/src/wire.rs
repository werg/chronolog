//! A proof as bytes. This is the one place that knows the form, and [`FORMAT`] changes with whatever changes a proof: chips, sizes, the closing module, rates, hashes.

use chronolog_wasm_native::{opened, sizes::Sizes, stated::Shards};

/// What a proof begins with. The profile in `packages/materializer/src/wasi-process-verifier.ts` has the same name.
pub const FORMAT: &[u8] = b"wasm-native/v1\0";
/// More than any proof of one shard has. A checker holds all of it in memory.
pub const MAX_BYTES: usize = 2 * 1024 * 1024;
const NONE: u8 = u8::MAX;

/// Which module of ours a proof is made with: the one that only names a run, or the system, which answers whatever a program calls (`stated::process`). A proof says so itself. That decides nothing about
/// what it shows: either way the run is one of the program that the checker was given, and has the name that it was given.
/// The checker takes runs with the system only if they name what they used of their programs' files (`opened`): all lines of the programs need too much memory as WebAssembly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum With {
    Names = 0,
    System = 1,
    /// 2, 4 and 5 are those of folded proofs.
    Files = 3,
}

/// A proof that names what it used: that comes last.
pub fn write_opened(proof: &opened::Proof) -> Vec<u8> {
    let mut out = write(With::Files, &proof.shards);
    out.extend(&proof.used);
    out
}

pub fn write(with: With, shards: &Shards) -> Vec<u8> {
    let mut out = FORMAT.to_vec();
    out.push(with as u8);
    match &shards.sizes {
        Sizes::Class(class) => out.extend([0, *class as u8]),
        Sizes::Each(all, seconds) => {
            out.extend([1, all.len() as u8]);
            out.extend(all.iter().map(|n| n.map_or(NONE, |n| n as u8)));
            out.push(seconds.len() as u8);
            out.extend(seconds.iter().flat_map(|(chip, n)| [*chip as u8, *n as u8]));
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
pub fn read(bytes: &[u8]) -> Option<(With, Shards)> {
    let (with, shards, rest) = parts(bytes)?;
    (with != With::Files && rest.is_empty()).then_some((with, shards))
}
/// The same for [`write_opened`]: the shards, and what the run used.
pub fn read_opened(bytes: &[u8]) -> Option<(Shards, &[u8])> {
    let (with, shards, used) = parts(bytes)?;
    (with == With::Files).then_some((shards, used))
}
fn parts(bytes: &[u8]) -> Option<(With, Shards, &[u8])> {
    if bytes.len() > MAX_BYTES {
        return None;
    }
    let mut rest = bytes.strip_prefix(FORMAT)?;
    let [with, kind, n] = *take(&mut rest, 3)? else {
        return None;
    };
    let with = match with {
        0 => With::Names,
        1 => With::System,
        3 => With::Files,
        _ => return None,
    };
    let sizes = match kind {
        0 => Sizes::Class(n as usize),
        1 => {
            let each = take(&mut rest, n as usize)?.iter();
            let seconds = take(&mut rest, 1)?[0] as usize;
            let seconds = take(&mut rest, 2 * seconds)?.as_chunks::<2>().0.iter();
            Sizes::Each(
                each.map(|n| (*n != NONE).then_some(*n as usize)).collect(),
                seconds.map(|s| s.map(usize::from).into()).collect(),
            )
        }
        _ => return None,
    };
    let n = number(&mut rest)?;
    let mut proofs = vec![];
    for _ in 0..n {
        let len = number(&mut rest)?;
        proofs.push(take(&mut rest, len)?.to_vec());
    }
    Some((with, Shards { sizes, proofs }, rest))
}

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = rest.split_at_checked(n)?;
    *rest = tail;
    Some(head)
}
fn number(rest: &mut &[u8]) -> Option<usize> {
    Some(u32::from_le_bytes(take(rest, 4)?.try_into().ok()?) as usize)
}

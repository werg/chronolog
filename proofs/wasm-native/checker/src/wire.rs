//! A proof as bytes. This is the one place that knows the form, and [`FORMAT`] changes with whatever changes a proof: chips, sizes, the closing module, rates, hashes.

use chronolog_wasm_native::{
    Error,
    batch::Entry,
    folded::{Folded, What},
    known::LINE_BITS,
    listed::Beside,
    machine::LEAST,
    modules::Rooted,
    opened,
    sizes::Sizes,
    stated::{Shards, TOO_LARGE},
};

use crate::Listed;

/// What a proof begins with. The profile in `packages/materializer/src/wasi-process-verifier.ts` has the same name.
pub const FORMAT: &[u8] = b"wasm-native/v1\0";
/// More than any proof of one shard has. A checker holds all of it in memory.
pub const MAX_BYTES: usize = 2 * 1024 * 1024;
const NONE: u8 = u8::MAX;

/// Which module of ours a proof is made with: the one that only names a run, or the system, which answers whatever a program calls (`stated::process`). A proof says so itself. That decides nothing about
/// what it shows: either way the run is one of the program that the checker was given, and has the name that it was given.
/// The checker takes the second kind only by the roots of all modules that the run knows, and the third by the hashes of their files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum With {
    Names = 0,
    System = 1,
    /// Beside the system, and naming what it used of its programs' files (`opened`). 2, 4 and 5 are those of folded proofs.
    Files = 3,
    /// One slice of a job (docs/WASM_NATIVE_JOBS.md). The numbers in between are other forms of proofs.
    Slice = 6,
}

/// A proof that names what it used: that comes last.
pub fn write_opened(proof: &opened::Proof) -> Vec<u8> {
    let mut out = write(With::Files, &proof.shards);
    out.extend(&proof.used);
    out
}

/// The bytes of a proof that is handed out: one of more than [`MAX_BYTES`] is refused here, since no device takes it. It has several shards, or its run knows many modules, each of which adds what opens its tables.
pub fn hand_out(with: With, shards: &Shards) -> Result<Vec<u8>, Error> {
    let bytes = write(with, shards);
    match bytes.len() > MAX_BYTES {
        true => Err(format!("{TOO_LARGE}: a proof of {} bytes, and a device takes {MAX_BYTES}", bytes.len()).into()),
        false => Ok(bytes),
    }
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

/// Stand where another proof says [`With`] what it is. 3 is [`With::Files`].
const FOLDED_RUN: u8 = 2;
const FOLDED_TRANSLATION: u8 = 4;
const BATCH: u8 = 5;
const FOLDED_PROCESS: u8 = 7;
const FOLDED_SLICE: u8 = 8;
const SLICE_CHAIN: u8 = 9;

/// One proof for all shards. Which circuit checks it is found by its size in the checker's own list, so there is nothing about that here.
pub fn write_folded(what: What, of: &Folded) -> Vec<u8> {
    let what = match what {
        What::Run => FOLDED_RUN,
        What::Translation => FOLDED_TRANSLATION,
        What::Process => FOLDED_PROCESS,
        What::Slice => FOLDED_SLICE,
    };
    [FORMAT, &[what, of.size], &of.proof].concat()
}

/// One proof of a list of folded ones (`batch`). The list isn't in it.
pub fn write_batch(proof: &[u8]) -> Vec<u8> {
    [FORMAT, &[BATCH], proof].concat()
}

/// One proof of a chain of folded slice proofs (`slice_chain`).
pub fn write_slice_chain(proof: &[u8]) -> Vec<u8> {
    [FORMAT, &[SLICE_CHAIN], proof].concat()
}

/// What the bytes of a proof can be.
#[derive(Clone, Debug)]
pub enum Read {
    Shards(With, Shards),
    Folded(What, Folded),
    Batch(Vec<u8>),
    SliceChain(Vec<u8>),
}

/// None unless these are all the bytes of a proof, written as [`write`] or [`write_folded`] does.
pub fn read(bytes: &[u8]) -> Option<Read> {
    if bytes.len() > MAX_BYTES {
        return None;
    }
    let mut rest = bytes.strip_prefix(FORMAT)?;
    if let [what @ (FOLDED_RUN | FOLDED_TRANSLATION | FOLDED_PROCESS | FOLDED_SLICE), size, proof @ ..] = rest {
        let what = match *what {
            FOLDED_RUN => What::Run,
            FOLDED_PROCESS => What::Process,
            FOLDED_SLICE => What::Slice,
            _ => What::Translation,
        };
        let (size, proof) = (*size, proof.to_vec());
        return Some(Read::Folded(what, Folded { size, proof }));
    }
    if let [BATCH, proof @ ..] = rest {
        return Some(Read::Batch(proof.to_vec()));
    }
    if let [SLICE_CHAIN, proof @ ..] = rest {
        return Some(Read::SliceChain(proof.to_vec()));
    }
    let (with, shards, after) = parts(rest)?;
    (with != With::Files && after.is_empty()).then_some(Read::Shards(with, shards))
}

/// The same for [`write_opened`]: the shards, and what the run used.
pub fn read_opened(bytes: &[u8]) -> Option<(Shards, &[u8])> {
    if bytes.len() > MAX_BYTES {
        return None;
    }
    let (with, shards, used) = parts(bytes.strip_prefix(FORMAT)?)?;
    (with == With::Files).then_some((shards, used))
}

/// The shards after the form's name, and what follows them.
fn parts(mut rest: &[u8]) -> Option<(With, Shards, &[u8])> {
    let [with, kind, n] = *take(&mut rest, 3)? else {
        return None;
    };
    let with = match with {
        0 => With::Names,
        1 => With::System,
        3 => With::Files,
        6 => With::Slice,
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

/// The bytes of a list, as [`read_list`] reads them.
pub fn write_list(of: &[Entry]) -> Vec<u8> {
    let one = |entry: &Entry| match entry {
        Entry::Run { name, program } => [&[RUN][..], name, program].concat(),
        Entry::Translation { program } => [&[TRANSLATION][..], program].concat(),
        Entry::Process { name, list } => [&[PROCESS][..], name, list].concat(),
    };
    of.iter().flat_map(one).collect()
}
/// A list for a batch: for each entry [`RUN`] and 64 bytes, the run's name and what its program is known by, or [`TRANSLATION`] and 32, what the program is known by, or [`PROCESS`] and 64, the run's name and what the
/// list of modules is known by that the caller trusts. None if there is anything else.
pub fn read_list(mut rest: &[u8]) -> Option<Vec<Entry>> {
    // Only the chunks of files may be larger
    if rest.len() > MAX_BYTES {
        return None;
    }
    let mut all = vec![];
    let digest = |rest: &mut &[u8]| <[u8; 32]>::try_from(take(rest, 32)?).ok();
    while let Some((kind, after)) = rest.split_first() {
        rest = after;
        all.push(match *kind {
            RUN => Entry::Run {
                name: digest(&mut rest)?,
                program: digest(&mut rest)?,
            },
            TRANSLATION => Entry::Translation {
                program: digest(&mut rest)?,
            },
            PROCESS => Entry::Process {
                name: digest(&mut rest)?,
                list: digest(&mut rest)?,
            },
            _ => return None,
        });
    }
    Some(all)
}
const RUN: u8 = 1;
const TRANSLATION: u8 = 2;
const PROCESS: u8 = 3;

/// The bytes of a module's root for [`read_roots`]: beside what it runs, the rows of its two tables as powers of two, and the root.
pub fn write_root(of: &Listed) -> [u8; ROOT] {
    let mut out = [0; ROOT];
    out[..3].copy_from_slice(&[of.beside as u8, of.root.log_rows[0] as u8, of.root.log_rows[1] as u8]);
    out[3..].copy_from_slice(&of.root.root);
    out
}
/// None if there is anything else, or a table of more rows than any module can have.
pub fn read_roots(bytes: &[u8]) -> Option<Vec<Listed>> {
    if bytes.len() > MAX_BYTES {
        return None;
    }
    let (all, rest) = bytes.as_chunks::<ROOT>();
    let one = |[beside, lines, cells, root @ ..]: &[u8; ROOT]| {
        let beside = match beside {
            1 => Beside::Nothing,
            2 => Beside::System,
            3 => Beside::Slices,
            4 => Beside::Folded,
            5 => Beside::FoldedSlice,
            _ => return None,
        };
        let log_rows = [*lines as usize, *cells as usize];
        let right = log_rows.iter().all(|n| (LEAST..=LINE_BITS as usize).contains(n));
        right.then_some(Listed { beside, root: Rooted { log_rows, root: *root } })
    };
    rest.is_empty().then(|| all.iter().map(one).collect())?
}
const ROOT: usize = 35;

fn take<'a>(rest: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = rest.split_at_checked(n)?;
    *rest = tail;
    Some(head)
}
fn number(rest: &mut &[u8]) -> Option<usize> {
    Some(u32::from_le_bytes(take(rest, 4)?.try_into().ok()?) as usize)
}

//! Whether a program has a run with this name: the check of `chronolog_wasm_native::stated` with the interface that `packages/materializer/src/receipt-runtime.ts` expects of a checker, and no imports.
//!
//! The program is one that the caller has, or one that is hidden and known by its commitment. That a commitment is of a real module is another proof, for which there is [`translated`].
//! Whatever goes wrong inside is a panic, and that ends the module: a caller takes nothing but the answer 1 for a yes.

pub mod wire;

use chronolog_wasm_native::{
    batch,
    folded::{self, Folded, What},
    listed::Beside,
    machine::MOST_MODULES,
    modules::Rooted,
    opened,
    slice_chain,
    slices::SHOWS,
    stated::{self, Commitment, Proof, Shards},
    used::Why,
};
use wire::{Read, With};

/// The largest module that is taken. There is no room to lower a larger one, and that ends the checker anyway, on every device alike, for they all give it the same memory. How much room a module takes hangs on
/// its code: ordinary programs of 640 KB fit. Whoever has the root of a larger one from a list needs no room for it.
pub const MAX_MODULE_BYTES: usize = 1_000_000;

/// By whom the run is.
pub enum By<'a> {
    Module(&'a [u8]),
    /// Those that the run knows, the program first, by their roots from a list that the caller trusts as it trusts this checker: a root of anything else than a module's own lines would let its runs say anything.
    Roots(&'a [Listed]),
    Hidden(Commitment),
}

/// A module's root, and what runs beside it there: its lines are others for each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listed {
    pub beside: Beside,
    pub root: Rooted,
}

pub fn holds(proof: &[u8], run: &[u8], by: By) -> bool {
    if matches!(by, By::Module(module) if module.len() > MAX_MODULE_BYTES) {
        return false;
    }
    match wire::read(proof) {
        Some(Read::Shards(With::Slice, shards)) if !matches!(by, By::Hidden(_)) => {
            let Ok(shows): Result<[u8; SHOWS], _> = run.try_into() else { return false };
            slice_shards_hold(shards, shows, by)
        }
        Some(Read::Folded(What::Slice, proof)) => {
            let Ok(shows): Result<[u8; SHOWS], _> = run.try_into() else { return false };
            match by {
                By::Roots(all) => folded_slice_holds(&proof, shows, all),
                _ => false,
            }
        }
        other => {
            let Ok(run): Result<[u8; 32], _> = run.try_into() else { return false };
            match other {
                Some(Read::Shards(With::Names, shards)) => shards_hold(Beside::Nothing, shards, run, by),
                // Only by roots: how many modules a run knows stands nowhere else
                Some(Read::Shards(With::System, shards)) if matches!(by, By::Roots(_)) => shards_hold(Beside::System, shards, run, by),
                Some(Read::Folded(What::Run, proof)) => folded_holds(&proof, run, by),
                Some(Read::Folded(What::Process, proof)) => match by {
                    By::Roots(all) => process_holds(&proof, run, all),
                    _ => false,
                },
                _ => false,
            }
        }
    }
}

fn slice_shards_hold(shards: Shards, shows: [u8; SHOWS], by: By) -> bool {
    match by {
        By::Module(module) => stated::rooted(Beside::Slices, module, false)
            .is_ok_and(|root| stated::verify_slice_by(&stated::checked_by(Beside::Slices, &[root]), &shows, &shards).is_ok()),
        By::Roots(all) => {
            let roots: Vec<Rooted> = all.iter().filter(|m| m.beside == Beside::Slices).map(|m| m.root).collect();
            roots.len() == all.len()
                && (1..=MOST_MODULES).contains(&roots.len())
                && stated::verify_slice_by(&stated::checked_by(Beside::Slices, &roots), &shows, &shards).is_ok()
        }
        By::Hidden(_) => false,
    }
}

fn folded_slice_holds(proof: &Folded, shows: [u8; SHOWS], all: &[Listed]) -> bool {
    let roots: Vec<Rooted> = all.iter().filter(|m| m.beside == Beside::FoldedSlice).map(|m| m.root).collect();
    if roots.is_empty() || roots.len() != all.len() {
        return false;
    }
    folded::slice_list(proof.size.into(), &roots).is_ok_and(|list| {
        folded::verify(What::Slice, &[&shows[..], &list.known_by()].concat(), proof).is_ok()
    })
}

/// Whether a `SliceChain` proof holds for `statement = [job(32), from_state(32), to_state(32), gave(32)]`,
/// `step_count`, and the given `Beside::FoldedSlice` module roots (for `size`).
pub fn slice_chain_holds(proof: &[u8], statement: &[u8], step_count: u32, size: u8, all: &[Listed]) -> bool {
    let Ok(statement): Result<[u8; 128], _> = statement.try_into() else {
        return false;
    };
    let [job, from, to, gave]: [[u8; 32]; 4] = std::array::from_fn(|i| statement[32 * i..][..32].try_into().expect("32 bytes"));
    let roots: Vec<Rooted> = all.iter().filter(|m| m.beside == Beside::FoldedSlice).map(|m| m.root).collect();
    if roots.is_empty() || roots.len() != all.len() {
        return false;
    }
    let Some(Read::SliceChain(proof)) = wire::read(proof) else {
        return false;
    };
    folded::slice_list(size.into(), &roots)
        .is_ok_and(|list| slice_chain::verify(&job, &from, &to, &gave, step_count, &list.known_by(), &proof).is_ok())
}

fn shards_hold(beside: Beside, shards: Shards, run: [u8; 32], by: By) -> bool {
    let hidden = match by {
        By::Module(_) | By::Roots(_) => None,
        By::Hidden(program) => Some(program),
    };
    let proof = Proof {
        run,
        program: hidden,
        shards,
    };
    match by {
        // Of our own modules there are only constants here, so all that is lowered is the caller's
        By::Module(module) => stated::rooted(beside, module, false)
            .is_ok_and(|root| stated::verify_by(&stated::checked_by(beside, &[root]), &proof).is_ok()),
        By::Roots(all) => {
            // Only beside the system there can be others
            let n = if beside == Beside::System { 1..=MOST_MODULES } else { 1..=1 };
            let roots: Vec<Rooted> = all.iter().filter(|m| m.beside == beside).map(|m| m.root).collect();
            roots.len() == all.len() && n.contains(&roots.len()) && stated::verify_by(&stated::checked_by(beside, &roots), &proof).is_ok()
        }
        By::Hidden(program) => stated::verify_hidden(&program, &proof).is_ok(),
    }
}

/// What a program that isn't hidden is known by in folded proofs. Whoever has the module can make it.
pub fn known_by(module: &[u8]) -> Option<Commitment> {
    if module.len() > MAX_MODULE_BYTES {
        return None;
    }
    let (program, secret) = stated::in_the_open(module).ok()?;
    stated::commitment(&program, &secret)
}

/// The circuits of folded proofs are for hidden programs. One that is known is hidden by a salt that everybody has, and what it is known by is made here from the module, never taken from anyone.
fn folded_holds(proof: &Folded, run: [u8; 32], by: By) -> bool {
    let program = match by {
        By::Hidden(program) => Some(program),
        By::Module(module) => known_by(module),
        // That takes the module
        By::Roots(_) => None,
    };
    program.is_some_and(|program| {
        folded::verify(What::Run, &[run, program].concat(), proof).is_ok()
    })
}

/// A run with the system says the list of its modules by their places. The list is made here, of those that the caller names and trusts, with nothing in the places that are left.
fn process_holds(proof: &Folded, run: [u8; 32], all: &[Listed]) -> bool {
    let roots: Vec<Rooted> = all.iter().filter(|m| m.beside == Beside::Folded).map(|m| m.root).collect();
    if roots.is_empty() || roots.len() != all.len() {
        return false;
    }
    folded::list(proof.size.into(), &roots).is_ok_and(|list| folded::verify(What::Process, &[run, list.known_by()].concat(), proof).is_ok())
}

/// Whether what a hidden program is known by was made of a real module, lowered by the rules, and of its hash. Without that a run could be of other code than of the module that its name has.
pub fn translated(proof: &[u8], program: &[u8]) -> bool {
    match wire::read(proof) {
        Some(Read::Folded(What::Translation, proof)) => {
            folded::verify(What::Translation, program, &proof).is_ok()
        }
        _ => false,
    }
}

/// Whether everything in a list holds (`wire::read_list`), by one proof for all of it.
pub fn all_hold(proof: &[u8], list: &[u8]) -> bool {
    match (wire::read(proof), wire::read_list(list)) {
        (Some(Read::Batch(proof)), Some(list)) => batch::verify(&list, &proof).is_ok(),
        _ => false,
    }
}

/// The most that the chunks of a run's files may have.
pub const MAX_CHUNKS_BYTES: usize = 32 * 1024 * 1024;

/// What [`chronolog_zk_verify_file`] says. A run without the content that its files' hashes name isn't refused: with it there may be another answer.
pub const REFUSED: u32 = 0;
pub const HOLDS: u32 = 1;
pub const MISSING: u32 = 2;

/// The hash of a module's open file, for who has the module. `exceptions`: for a library, the one for programs with exceptions.
pub fn file_hash(module: &[u8], exceptions: bool) -> Option<[u8; 32]> {
    if module.len() > MAX_MODULE_BYTES {
        return None;
    }
    opened::file_of(module, exceptions).ok().map(|file| opened::hash_of(&file))
}

/// Whether the program of the first of these files has a run with this name, in which it may start those of the others. `files`: their hashes. `chunks`: what `opened::supply` gives of them.
pub fn holds_by_files(proof: &[u8], run: &[u8], files: &[u8], chunks: &[u8]) -> u32 {
    if chunks.len() > MAX_CHUNKS_BYTES || files.len() > wire::MAX_BYTES {
        return REFUSED;
    }
    let (Ok(run), Some((shards, used))) = (run.try_into(), wire::read_opened(proof)) else {
        return REFUSED;
    };
    let (files, []) = files.as_chunks::<32>() else {
        return REFUSED;
    };
    let used = used.to_vec();
    match opened::verify(&opened::SYSTEM, files, &opened::Proof { run, used, shards }, chunks) {
        Ok(()) => HOLDS,
        Err(Why::Missing) => MISSING,
        Err(Why::Refused) => REFUSED,
    }
}

/// Nothing here is random. Who asks for a number anyway gets none.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(
    _: *mut u8,
    _: usize,
) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

#[unsafe(no_mangle)]
pub extern "C" fn chronolog_zk_alloc(len: usize) -> *mut u8 {
    if len == 0 || len > MAX_CHUNKS_BYTES {
        return core::ptr::null_mut();
    }
    Box::into_raw(vec![0u8; len].into_boxed_slice()) as *mut u8
}

/// # Safety
/// `ptr` is what `chronolog_zk_alloc` returned for `len`, and wasn't freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn chronolog_zk_free(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len != 0 {
        drop(unsafe { Box::from_raw(core::ptr::slice_from_raw_parts_mut(ptr, len)) });
    }
}

/// # Safety
/// `ptr` points to `len` bytes, or is null.
unsafe fn bytes<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    match ptr.is_null() {
        true => &[],
        false => unsafe { core::slice::from_raw_parts(ptr, len) },
    }
}

/// Every proof of this kind says by which program it is.
#[unsafe(no_mangle)]
pub extern "C" fn chronolog_zk_verify(_: *const u8, _: usize, _: *const u8, _: usize) -> u32 {
    0
}

/// By a hidden program: `image` is what it is known by, 32 bytes.
/// # Safety
/// The pointers are to as many bytes as is said.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn chronolog_zk_verify_image(
    proof: *const u8,
    proof_len: usize,
    run: *const u8,
    run_len: usize,
    image: *const u8,
) -> u32 {
    let (proof, run, image) = unsafe {
        (
            bytes(proof, proof_len),
            bytes(run, run_len),
            bytes(image, 32),
        )
    };
    let Ok(image) = image.try_into() else {
        return 0;
    };
    u32::from(holds(proof, run, By::Hidden(image)))
}

/// That everything in a list holds.
/// # Safety
/// The pointers are to as many bytes as is said.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn chronolog_zk_verify_batch(
    proof: *const u8,
    proof_len: usize,
    list: *const u8,
    list_len: usize,
) -> u32 {
    let (proof, list) = unsafe { (bytes(proof, proof_len), bytes(list, list_len)) };
    u32::from(all_hold(proof, list))
}

/// Writes 32 bytes to `to`: what a program that isn't hidden is known by in such a list. 0 if this isn't a module that there are proofs of.
/// # Safety
/// The pointers are to as many bytes as is said.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn chronolog_zk_known_by(module: *const u8, module_len: usize, to: *mut u8) -> u32 {
    match known_by(unsafe { bytes(module, module_len) }) {
        Some(known_by) if !to.is_null() => {
            unsafe { core::ptr::copy_nonoverlapping(known_by.as_ptr(), to, 32) };
            1
        }
        _ => 0,
    }
}

/// That what a hidden program is known by, `image`, belongs to a module.
/// # Safety
/// The pointers are to as many bytes as is said.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn chronolog_zk_verify_translation(
    proof: *const u8,
    proof_len: usize,
    image: *const u8,
) -> u32 {
    let (proof, image) = unsafe { (bytes(proof, proof_len), bytes(image, 32)) };
    u32::from(translated(proof, image))
}

/// By the modules with these roots (`wire::read_roots`), which are from a list that the caller trusts.
/// # Safety
/// The pointers are to as many bytes as is said.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn chronolog_zk_verify_roots(
    proof: *const u8,
    proof_len: usize,
    run: *const u8,
    run_len: usize,
    roots: *const u8,
    roots_len: usize,
) -> u32 {
    let (proof, run, roots) = unsafe { (bytes(proof, proof_len), bytes(run, run_len), bytes(roots, roots_len)) };
    u32::from(wire::read_roots(roots).is_some_and(|roots| holds(proof, run, By::Roots(&roots))))
}

/// Writes to `to` what [`chronolog_zk_verify_roots`] takes for this module, 35 bytes. `beside`: 1 for a run that only has a name, 2 for one with the system, 3 for a slice, 4 for a folded one with the system, 5 for a folded slice; `exceptions`: 1 for a library of programs
/// with exceptions, else 0. 0 if there are no such proofs of this module.
/// # Safety
/// The pointers are to as many bytes as is said.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn chronolog_zk_root(module: *const u8, module_len: usize, beside: u32, exceptions: u32, to: *mut u8) -> u32 {
    let beside = match beside {
        1 => Beside::Nothing,
        2 => Beside::System,
        3 => Beside::Slices,
        4 => Beside::Folded,
        5 => Beside::FoldedSlice,
        _ => return 0,
    };
    let module = unsafe { bytes(module, module_len) };
    if exceptions > 1 || module.len() > MAX_MODULE_BYTES || to.is_null() {
        return 0;
    }
    let Ok(root) = stated::rooted(beside, module, exceptions == 1) else {
        return 0;
    };
    let root = wire::write_root(&Listed { beside, root });
    unsafe { core::ptr::copy_nonoverlapping(root.as_ptr(), to, root.len()) };
    1
}

/// Verifies a `SliceChain` proof for `statement = [job(32), from_state(32), to_state(32), gave(32)]` (128 bytes),
/// `step_count`, and `size` against `Beside::FoldedSlice` roots.
/// # Safety
/// The pointers are to as many bytes as is said.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn chronolog_zk_verify_slice_chain(
    proof: *const u8,
    proof_len: usize,
    statement: *const u8,
    statement_len: usize,
    step_count: u32,
    size: u32,
    roots: *const u8,
    roots_len: usize,
) -> u32 {
    let Ok(size) = u8::try_from(size) else { return 0 };
    let (proof, statement, roots) = unsafe {
        (
            bytes(proof, proof_len),
            bytes(statement, statement_len),
            bytes(roots, roots_len),
        )
    };
    u32::from(wire::read_roots(roots).is_some_and(|roots| slice_chain_holds(proof, statement, step_count, size, &roots)))
}

/// By this module.
/// # Safety
/// The pointers are to as many bytes as is said.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn chronolog_zk_verify_module(
    proof: *const u8,
    proof_len: usize,
    run: *const u8,
    run_len: usize,
    module: *const u8,
    module_len: usize,
) -> u32 {
    let (proof, run, module) = unsafe {
        (
            bytes(proof, proof_len),
            bytes(run, run_len),
            bytes(module, module_len),
        )
    };
    u32::from(holds(proof, run, By::Module(module)))
}

/// Writes the hash by which [`chronolog_zk_verify_file`] knows this module, 32 bytes, and says 1. `exceptions`: 1 for a library of programs with exceptions, else 0. 0: it is no module by the rules, or too large to be
/// lowered here.
/// # Safety
/// The pointers are to as many bytes as is said.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn chronolog_zk_file_hash(
    module: *const u8,
    module_len: usize,
    exceptions: u32,
    out: *mut u8,
) -> u32 {
    if exceptions > 1 || module.is_null() || out.is_null() {
        return 0;
    }
    let Some(hash) = file_hash(unsafe { bytes(module, module_len) }, exceptions == 1) else {
        return 0;
    };
    unsafe { core::ptr::copy_nonoverlapping(hash.as_ptr(), out, hash.len()) };
    1
}

/// By the hashes of files, 32 bytes for each. Another answer than 0 and 1: `chunks` isn't what those hashes name.
/// # Safety
/// The pointers are to as many bytes as is said.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn chronolog_zk_verify_file(
    proof: *const u8,
    proof_len: usize,
    run: *const u8,
    run_len: usize,
    files: *const u8,
    files_len: usize,
    chunks: *const u8,
    chunks_len: usize,
) -> u32 {
    let [proof, run, files, chunks] = [
        (proof, proof_len),
        (run, run_len),
        (files, files_len),
        (chunks, chunks_len),
    ]
    .map(|(at, len)| unsafe { bytes(at, len) });
    holds_by_files(proof, run, files, chunks)
}

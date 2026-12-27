//! Whether a program has a run with this name: the check of `chronolog_wasm_native::stated` with the interface that `packages/materializer/src/receipt-runtime.ts` expects of a checker, and no imports.
//!
//! The program is one that the caller has, or one that is hidden and known by its commitment. That a commitment is of a real module is another proof, for which there is [`translated`].
//! Whatever goes wrong inside is a panic, and that ends the module: a caller takes nothing but the answer 1 for a yes.

pub mod wire;

use chronolog_wasm_native::{
    Error,
    batch,
    folded::{self, Folded, What},
    machine::Program,
    stated::{self, Commitment, Proof, Shards},
};
use wire::{Read, With};

/// The largest module that is taken.
pub const MAX_MODULE_BYTES: usize = 2 * 1024 * 1024;

/// By whom the run is.
pub enum By<'a> {
    Module(&'a [u8]),
    Hidden(Commitment),
}

/// What is proved and checked of a module that all may know.
///
/// The lines aren't pinned. A commitment to them takes as much room as the run's own tables, and a checker, which keeps nothing from one check to the next, would make it each time.
pub fn program(module: &[u8]) -> Result<Program, Error> {
    stated::program(module).map(unpinned)
}
/// Of a hidden program, too, the lines that all may know are only those that close a run.
pub fn unpinned(program: Program) -> Program {
    let pinned = false;
    Program { pinned, ..program }
}

pub fn holds(proof: &[u8], run: &[u8], by: By) -> bool {
    let Ok(run) = run.try_into() else {
        return false;
    };
    if matches!(by, By::Module(module) if module.len() > MAX_MODULE_BYTES) {
        return false;
    }
    match wire::read(proof) {
        Some(Read::Shards(With::Names, shards)) => shards_hold(shards, run, by),
        Some(Read::Folded(What::Run, proof)) => folded_holds(&proof, run, by),
        _ => false,
    }
}

fn shards_hold(shards: Shards, run: [u8; 32], by: By) -> bool {
    let hidden = match by {
        By::Module(_) => None,
        By::Hidden(program) => Some(program),
    };
    let proof = Proof {
        run,
        program: hidden,
        shards,
    };
    match by {
        By::Module(module) => program(module).is_ok_and(|p| stated::verify(&p, &proof).is_ok()),
        By::Hidden(program) => {
            stated::verify_hidden_by(&unpinned(stated::hidden()), &program, &proof).is_ok()
        }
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
    };
    program.is_some_and(|program| {
        folded::verify(What::Run, &[run, program].concat(), proof).is_ok()
    })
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
    if len == 0 || len > wire::MAX_BYTES.max(MAX_MODULE_BYTES) {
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

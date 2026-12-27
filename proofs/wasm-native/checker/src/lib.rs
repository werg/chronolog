//! Whether a program has a run with this name: the check of `chronolog_wasm_native::stated` with the interface that `packages/materializer/src/receipt-runtime.ts` expects of a checker, and no imports.
//!
//! The program is one that the caller has, or one that is hidden and known by its commitment. That a commitment is of a real module is another proof (`stated::Translation`), which this doesn't check.
//! Whatever goes wrong inside is a panic, and that ends the module: a caller takes nothing but the answer 1 for a yes.

pub mod wire;

use chronolog_wasm_native::{
    Error,
    machine::Program,
    opened,
    stated::{self, Commitment, Proof},
    used::Why,
};
use wire::With;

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
    let (Ok(run), Some((with, shards))) = (run.try_into(), wire::read(proof)) else {
        return false;
    };
    if with != With::Names {
        return false;
    }
    match by {
        By::Module(module) => {
            if module.len() > MAX_MODULE_BYTES {
                return false;
            }
            let proof = Proof {
                run,
                program: None,
                shards,
            };
            program(module).is_ok_and(|p| stated::verify(&p, &proof).is_ok())
        }
        By::Hidden(program) => {
            let proof = Proof {
                run,
                program: Some(program),
                shards,
            };
            stated::verify_hidden_by(&unpinned(stated::hidden()), &program, &proof).is_ok()
        }
    }
}

/// The most that the chunks of a run's files may have.
pub const MAX_CHUNKS_BYTES: usize = 32 * 1024 * 1024;

/// What [`chronolog_zk_verify_file`] says. A run without the content that its files' hashes name isn't refused: with it there may be another answer.
pub const REFUSED: u32 = 0;
pub const HOLDS: u32 = 1;
pub const MISSING: u32 = 2;

/// The hash of a module's open file, for who has the module.
pub fn file_hash(module: &[u8]) -> Option<[u8; 32]> {
    if module.len() > MAX_MODULE_BYTES {
        return None;
    }
    opened::file_of(module).ok().map(|file| opened::hash_of(&file))
}

/// Whether the program of the first of these files has a run with this name, in which it may start those of the others. `files`: their hashes. `chunks`: what `opened::supply` gives of them.
pub fn holds_by_files(proof: &[u8], run: &[u8], files: &[u8], chunks: &[u8]) -> u32 {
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

/// Writes the hash by which [`chronolog_zk_verify_file`] knows this module, 32 bytes, and says 1. 0: it is no module by the rules, or too large to be lowered here.
/// # Safety
/// The pointers are to as many bytes as is said.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn chronolog_zk_file_hash(
    module: *const u8,
    module_len: usize,
    out: *mut u8,
) -> u32 {
    if module.is_null() || out.is_null() {
        return 0;
    }
    let Some(hash) = file_hash(unsafe { bytes(module, module_len) }) else {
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

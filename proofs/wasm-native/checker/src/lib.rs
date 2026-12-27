//! Whether a program has a run with this name: the check of `chronolog_wasm_native::stated` with the interface that `packages/materializer/src/receipt-runtime.ts` expects of a checker, and no imports.
//!
//! The program is one that the caller has, or one that is hidden and known by its commitment. That a commitment is of a real module is another proof (`stated::Translation`), which this doesn't check.
//! Whatever goes wrong inside is a panic, and that ends the module: a caller takes nothing but the answer 1 for a yes.

pub mod wire;

use chronolog_wasm_native::{
    Error,
    machine::Program,
    stated::{self, Commitment, Proof},
};
use wire::With;

/// The largest module that is taken.
pub const MAX_MODULE_BYTES: usize = 2 * 1024 * 1024;

/// By whom the run is.
pub enum By<'a> {
    Module(&'a [u8]),
    Hidden(Commitment),
}

/// What is proved and checked of a module that all may know. Another module that the run could start isn't given to a checker yet, so a run that knows of one has no proof here.
///
/// The lines aren't pinned. A commitment to them takes as much room as the run's own tables, and a checker, which keeps nothing from one check to the next, would make it each time.
pub fn program(with: With, module: &[u8]) -> Result<Program, Error> {
    let program = match with {
        With::Names => stated::program(module),
        With::System => stated::process(module, &[]),
    };
    let pinned = false;
    program.map(|p| Program { pinned, ..p })
}

pub fn holds(proof: &[u8], run: &[u8], by: By) -> bool {
    let (Ok(run), Some((with, shards))) = (run.try_into(), wire::read(proof)) else {
        return false;
    };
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
            program(with, module).is_ok_and(|p| stated::verify(&p, &proof).is_ok())
        }
        // The system knows its programs by what they are
        By::Hidden(_) if with == With::System => false,
        By::Hidden(program) => {
            let proof = Proof {
                run,
                program: Some(program),
                shards,
            };
            stated::verify_hidden(&program, &proof).is_ok()
        }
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

//! Chronolog's Wasm preparation and scheduling passes compiled to a zero-import WebAssembly module
//! so the TypeScript runtime and the Rust proof system run the exact same code.
//!
//! ABI matches `rust/core/tree-wasm` and `rust/file-view`:
//! - `input(size)` allocates/returns a buffer for the caller to write input bytes into.
//! - `output()` and `output_size()` expose the result bytes (or UTF-8 rejection reason on error).
#![allow(static_mut_refs)]

mod pausing_ffi;
mod pool;
mod schedule_ffi;

#[global_allocator]
static ALLOCATOR: pool::Pool = pool::Pool;

use std::borrow::Cow;

use chronolog_wasi_proof_core::{
    exceptions::{has_exceptions as core_has_exceptions, lower_exceptions as core_lower_exceptions, shared_tag as core_shared_tag},
    meter::{meter_options as core_meter_options, LinkingMode, MeterOptions, WordsImports},
    schedule::ProcessSchedule,
    side_atomics::{has_wasm_threads as core_has_threads, lower_threads as core_lower_threads},
    state_format::ProcessState,
};
use chronolog_wasi_proof_core::pausing::PausingPart;
use pausing_ffi::PausingStore;
use schedule_ffi::ScheduleStore;

struct State {
    input: Vec<u8>,
    output: Vec<u8>,
    schedules: ScheduleStore,
    pausing: PausingStore,
    parts: Vec<PausingPart>,
    heights: Vec<u32>,
}

static mut STATE: Option<State> = None;

fn state() -> &'static mut State {
    unsafe {
        STATE.get_or_insert_with(|| State {
            input: Vec::new(),
            output: Vec::new(),
            schedules: ScheduleStore::new(),
            pausing: PausingStore::new(),
            parts: Vec::new(),
            heights: Vec::new(),
        })
    }
}

/// Room for a call of `size` bytes, or null if out of memory.
#[no_mangle]
pub extern "C" fn input(size: usize) -> *mut u8 {
    let buf = &mut state().input;
    // Release oversized buffers on the next small call (e.g., after CPython/Clang).
    if buf.len() < size || buf.len() > (1 << 20).max(4 * size) {
        *buf = Vec::new();
        if buf.try_reserve_exact(size).is_err() {
            return core::ptr::null_mut();
        }
        buf.resize(size, 0);
    }
    buf.as_mut_ptr()
}

#[no_mangle]
pub extern "C" fn output() -> *const u8 {
    state().output.as_ptr()
}

#[no_mangle]
pub extern "C" fn output_size() -> usize {
    state().output.len()
}

fn linking_mode(code: u32) -> Option<LinkingMode> {
    match code {
        0 => Some(LinkingMode::None),
        1 => Some(LinkingMode::Main),
        2 => Some(LinkingMode::Side),
        _ => None,
    }
}

fn set_error(out: &mut Vec<u8>, msg: &str) -> i32 {
    out.clear();
    out.extend_from_slice(msg.as_bytes());
    -1
}

/// Returns `shared_tag(name)` for the UTF-8 tag name in `input[..size]`.
#[no_mangle]
pub extern "C" fn shared_tag(size: usize) -> u32 {
    let s = state();
    match core::str::from_utf8(&s.input[..size]) {
        Ok(name) => core_shared_tag(name),
        Err(_) => 0,
    }
}

/// Returns `1` if the module in `input[..size]` uses Wasm exceptions, `0` if not, or `-1` on rejection.
#[no_mangle]
pub extern "C" fn has_exceptions(size: usize) -> i32 {
    let State { input, output, .. } = state();
    output.clear();
    match core_has_exceptions(&input[..size]) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(rejected) => set_error(output, &rejected.0),
    }
}

/// Lowers Wasm exceptions in `input[..size]` under `linking` (0 = static, 1 = main, 2 = side).
/// Returns:
/// - `0`: unchanged (caller keeps original bytes; no copy needed)
/// - `1`: lowered bytes written to `output`
/// - `-1`: rejected (reason string in `output`)
#[no_mangle]
pub extern "C" fn lower_exceptions(size: usize, linking: u32) -> i32 {
    let State { input, output, .. } = state();
    output.clear();
    let Some(mode) = linking_mode(linking) else {
        return set_error(output, "invalid_linking_mode");
    };
    match core_lower_exceptions(&input[..size], mode) {
        Ok(Cow::Borrowed(_)) => 0,
        Ok(Cow::Owned(bytes)) => {
            *output = bytes;
            1
        }
        Err(rejected) => set_error(output, &rejected.0),
    }
}

/// Returns `1` if the module in `input[..size]` has a shared memory, `0` if not, or `-1` on rejection.
#[no_mangle]
pub extern "C" fn has_threads(size: usize) -> i32 {
    let State { input, output, .. } = state();
    output.clear();
    match core_has_threads(&input[..size]) {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(rejected) => set_error(output, &rejected.0),
    }
}

/// Lowers Wasm threads/atomics in `input[..size]` (`side != 0` for side modules).
/// Returns `0` if unchanged, `1` if lowered (bytes in `output`), or `-1` on rejection.
#[no_mangle]
pub extern "C" fn lower_threads(size: usize, side: u32) -> i32 {
    let State { input, output, .. } = state();
    output.clear();
    match core_lower_threads(&input[..size], side != 0) {
        Ok(Cow::Borrowed(_)) => 0,
        Ok(Cow::Owned(bytes)) => {
            *output = bytes;
            1
        }
        Err(rejected) => set_error(output, &rejected.0),
    }
}

/// Decodes a canonical `ProcessState` binary in `input[..size]`, verifies canonical re-encoding,
/// and writes its 32-byte state name (`ProcessState::name()`) to `output`.
/// Returns `1` on success, `-1` on decode/canonicality failure (reason in `output`).
#[no_mangle]
pub extern "C" fn check_process_state(size: usize) -> i32 {
    let State { input, output, .. } = state();
    output.clear();
    let bytes = &input[..size];
    let parsed = match ProcessState::decode(bytes) {
        Ok(p) => p,
        Err(why) => return set_error(output, why),
    };
    let reencoded = parsed.encode();
    if reencoded != bytes {
        return set_error(output, "non_canonical_process_state");
    }
    output.extend_from_slice(&parsed.name());
    1
}

/// Meters (or validates) the Wasm module in `input[..size]`.
#[no_mangle]
pub extern "C" fn meter_module(
    size: usize,
    flags: u32,
    linking: u32,
    memory_max_pages: u32,
    max_call_depth: u32,
) -> i32 {
    let State { input, output, .. } = state();
    output.clear();
    let Some(mode) = linking_mode(linking) else {
        return set_error(output, "invalid_linking_mode");
    };
    let mut wasm_slice = &input[..size];
    let mut interpreter_instructions = None;
    let mut words = None;
    if flags & 128 != 0 {
        let Some((len_b, rest)) = wasm_slice.split_first_chunk::<4>() else {
            return set_error(output, "invalid_meter_extras");
        };
        let extra_len = u32::from_le_bytes(*len_b) as usize;
        let Some((mut ext, wasm)) = rest.split_at_checked(extra_len) else {
            return set_error(output, "invalid_meter_extras");
        };
        wasm_slice = wasm;
        let mut take = |n: usize| -> Option<&[u8]> {
            let (h, t) = ext.split_at_checked(n)?;
            ext = t;
            Some(h)
        };
        let Some(has_interp) = take(1).map(|b| b[0]) else { return set_error(output, "invalid_meter_extras"); };
        if has_interp != 0 {
            let Some(b) = take(8) else { return set_error(output, "invalid_meter_extras"); };
            interpreter_instructions = Some(i64::from_le_bytes(b.try_into().unwrap()));
        }
        let Some(has_words) = take(1).map(|b| b[0]) else { return set_error(output, "invalid_meter_extras"); };
        if has_words != 0 {
            let Some(mlen) = take(4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize) else {
                return set_error(output, "invalid_meter_extras");
            };
            let Some(mbytes) = take(mlen) else { return set_error(output, "invalid_meter_extras"); };
            let Ok(module) = core::str::from_utf8(mbytes) else { return set_error(output, "invalid_meter_extras"); };
            let Some(nf) = take(4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize) else {
                return set_error(output, "invalid_meter_extras");
            };
            let mut functions = Vec::with_capacity(nf);
            for _ in 0..nf {
                let Some(nlen) = take(4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize) else {
                    return set_error(output, "invalid_meter_extras");
                };
                let Some(nbytes) = take(nlen) else { return set_error(output, "invalid_meter_extras"); };
                let Ok(name) = core::str::from_utf8(nbytes) else { return set_error(output, "invalid_meter_extras"); };
                let Some(plen) = take(4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize) else {
                    return set_error(output, "invalid_meter_extras");
                };
                let Some(params) = take(plen) else { return set_error(output, "invalid_meter_extras"); };
                let Some(rlen) = take(4).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize) else {
                    return set_error(output, "invalid_meter_extras");
                };
                let Some(results) = take(rlen) else { return set_error(output, "invalid_meter_extras"); };
                functions.push((name.to_string(), params.to_vec(), results.to_vec()));
            }
            words = Some(WordsImports { module: module.to_string(), functions });
        }
    }
    let opts = MeterOptions {
        validate_only: flags & 1 != 0,
        forbid_floats: flags & 2 != 0,
        allow_wasi_imports: flags & 4 != 0,
        allow_proc_imports: flags & 8 != 0,
        allow_http_wait: flags & 16 != 0,
        memory_max_bytes: if flags & 32 != 0 { Some(u64::from(memory_max_pages) * 65_536) } else { None },
        linking: mode,
        max_call_depth: i64::from(max_call_depth),
        fixed_memories: flags & 64 != 0,
        interpreter_instructions,
        words,
        tight: flags & 256 != 0,
    };
    match core_meter_options(wasm_slice, &opts) {
        Ok(metered) => {
            output.extend_from_slice(&metered.max_memory_bytes.to_le_bytes());
            if !opts.validate_only {
                output.extend_from_slice(&metered.bytes);
            }
            1
        }
        Err(rejected) => set_error(output, &rejected.0),
    }
}

#[no_mangle]
pub extern "C" fn sched_new(limit_mem: u64, limit_procs: u32) -> u32 {
    state().schedules.insert(ProcessSchedule::new(limit_mem, limit_procs as usize))
}

#[no_mangle]
pub extern "C" fn sched_drop(handle: u32) {
    state().schedules.remove(handle);
}

#[no_mangle]
pub extern "C" fn sched_query(handle: u32, op: u32, a: u32, b: u32, c: u32) -> i64 {
    let State { schedules, output, .. } = state();
    schedule_ffi::query(schedules, handle, op, a, b, c, output)
}

#[no_mangle]
pub extern "C" fn sched_exec(handle: u32, op: u32, a: u32, b: u32, c: u32, d: u64) -> i32 {
    let State { schedules, output, .. } = state();
    schedule_ffi::exec(schedules, handle, op, a, b, c, d, output)
}

#[no_mangle]
pub extern "C" fn sched_buf(handle: u32, op: u32, size: usize) -> i32 {
    let State { input, output, schedules, .. } = state();
    schedule_ffi::buf_op(schedules, handle, op, &input[..size], output)
}

#[no_mangle]
pub extern "C" fn sched_restore(limit_mem: u64, limit_procs: u32, size: usize) -> i32 {
    let State { input, output, schedules, .. } = state();
    schedule_ffi::restore(schedules, limit_mem, limit_procs, &input[..size], output)
}

#[no_mangle]
pub extern "C" fn pausing_compile(
    size: usize,
    flags: u32,
    linking: u32,
    pages: u32,
    memory_max_pages: u32,
    max_depth: u32,
    stack_bytes: u64,
) -> i32 {
    let State { input, output, pausing, parts, heights, .. } = state();
    let (parts, heights) = (std::mem::take(parts), std::mem::take(heights));
    let Some(mode) = linking_mode(linking) else {
        return set_error(output, "invalid_linking_mode");
    };
    let parts = if flags & 128 != 0 { parts } else { Vec::new() };
    let prepared = (flags & 256 != 0).then_some(heights);
    pausing_ffi::compile(pausing, &input[..size], flags, mode, pages, memory_max_pages, max_depth, stack_bytes, parts, prepared, output)
}

#[no_mangle]
pub extern "C" fn pausing_heights(size: usize) {
    let State { input, heights, .. } = state();
    pausing_ffi::set_heights(heights, &input[..size]);
}

#[no_mangle]
pub extern "C" fn pausing_part(size: usize, first: u32) -> i32 {
    let State { input, output, parts, .. } = state();
    pausing_ffi::add_part(parts, &input[..size], first != 0, output)
}

#[no_mangle]
pub extern "C" fn pausing_works(
    size: usize,
    flags: u32,
    linking: u32,
    pages: u32,
    memory_max_pages: u32,
    max_depth: u32,
    stack_bytes: u64,
) -> i32 {
    let State { input, output, .. } = state();
    let Some(mode) = linking_mode(linking) else {
        return set_error(output, "invalid_linking_mode");
    };
    pausing_ffi::works(&input[..size], flags, mode, pages, memory_max_pages, max_depth, stack_bytes, output)
}

#[no_mangle]
pub extern "C" fn pausing_emit_part(
    size: usize,
    linking: u32,
    forks: u32,
    pages: u32,
    checks: u32,
    exact_trap: u32,
) -> i32 {
    let State { input, output, .. } = state();
    let Some(mode) = linking_mode(linking) else {
        return set_error(output, "invalid_linking_mode");
    };
    pausing_ffi::emit_part(&input[..size], mode, forks != 0, pages, checks, exact_trap != 0, output)
}

#[no_mangle]
pub extern "C" fn pausing_open(size: usize, pages: u32, exact_trap: u32, import_memory: u32) -> i32 {
    let State { input, output, pausing, .. } = state();
    pausing_ffi::open(pausing, &input[..size], pages, exact_trap != 0, import_memory != 0, output)
}

#[no_mangle]
pub extern "C" fn pausing_emit(key: u64, size: usize, has_parts: u32) -> i32 {
    let State { input, output, pausing, .. } = state();
    pausing_ffi::emit_cached(pausing, key, &input[..size], has_parts != 0, output)
}

#[no_mangle]
pub extern "C" fn pausing_frames_of(key: u64, number: u32) -> i32 {
    let State { output, pausing, .. } = state();
    pausing_ffi::frames_of_cached(pausing, key, number, output)
}

#[no_mangle]
pub extern "C" fn pausing_resume_module(key: u64, size: usize) -> i32 {
    let State { input, output, pausing, .. } = state();
    pausing_ffi::resume_module_cached(pausing, key, &input[..size], output)
}

#[no_mangle]
pub extern "C" fn pausing_active_data(key: u64) -> i32 {
    let State { output, pausing, .. } = state();
    pausing_ffi::active_data_cached(pausing, key, output)
}

#[no_mangle]
pub extern "C" fn pausing_cache_count() -> u32 {
    state().pausing.len() as u32
}

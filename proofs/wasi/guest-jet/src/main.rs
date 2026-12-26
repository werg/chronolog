//! Jet guest: the metered module, translated ahead of time to RV32IM, runs natively in the zkVM.
//!
//! The image commits to the translation: the module's blob DAG root, the metered digest, the
//! memory limit and the translator pin are constants of this binary and the translated code is
//! its text. It shares the host, the outcome mapping and the journal with the reference guest
//! (`chronolog-wasi-proof-core`), so an equivalent execution commits a byte-identical journal.
//! A jet runs one module: a run that spawns a child is outside it (the reference image proves it).
#![no_main]
risc0_zkvm::guest::entry!(main);

use chronolog_wasi_proof_core::host::{Instance, Process, Shared, Spawner, Stop, Turn};
use chronolog_wasi_proof_core::schedule::ProcessEnd;
use chronolog_wasi_proof_core::statement::{Header, Invocation, ModuleIdentity};
use chronolog_wasi_proof_core::{classify, conclude as finish, root_process, setup, End};
use risc0_zkvm::guest::env;

include!(concat!(env!("OUT_DIR"), "/jet_meta.rs"));

/// The translator pin, kept in the image so the binding is auditable from the ELF alone.
#[used]
#[link_section = ".rodata.chronolog_jet_translator"]
static TRANSLATOR_PIN: &str = TRANSLATOR;

extern "C" {
    static chronolog_jet_has_start: u32;
    fn chronolog_jet_instantiate();
    fn chronolog_jet_start();
    fn chronolog_jet_memory(len: *mut u64) -> *mut u8;
    fn chronolog_jet_fuel() -> *mut u64;
    fn chronolog_jet_depth() -> *mut u32;
    fn chronolog_jet_grow_refused() -> *mut u32;
}

struct State {
    header: Header,
    id: ModuleIdentity,
    shared: Shared,
    process: Process,
    instantiating: bool,
}

/// Children run other modules, which this image does not contain.
struct NoChildren;

impl Spawner for NoChildren {
    fn spawn(&mut self, _: &mut Shared, _: usize, _: Process, _: Option<usize>) -> Result<ProcessEnd, Stop> {
        Err(Stop::Unsupported("a child process in a jet (the reference image proves runs with children)".into()))
    }
}

static mut STATE: Option<State> = None;

#[allow(static_mut_refs)]
fn state() -> &'static mut State {
    unsafe { STATE.as_mut().expect("jet state") }
}

struct JetInstance;

impl Instance for JetInstance {
    fn memory(&mut self) -> &mut [u8] {
        let mut len = 0u64;
        unsafe {
            let ptr = chronolog_jet_memory(&mut len);
            if ptr.is_null() {
                return &mut [];
            }
            core::slice::from_raw_parts_mut(ptr, len as usize)
        }
    }
    fn fuel(&mut self) -> i64 {
        unsafe { *chronolog_jet_fuel() as i64 }
    }
    fn set_fuel(&mut self, value: i64) {
        unsafe { *chronolog_jet_fuel() = value as u64 }
    }
}

fn conclude(end: End) -> ! {
    const SIGBUS: i32 = 7;
    let st = state();
    let result = match end {
        End::Stopped(Stop::Turn(how)) if matches!(*how, Turn::KillSelf(_)) => {
            let Turn::KillSelf(sig) = *how else { unreachable!() };
            match st.shared.give_shared(1, &mut JetInstance, None) {
                Ok(0) => {
                    st.shared.root_signal = Some(sig);
                    Ok(128 + sig)
                }
                Ok(_) => {
                    st.shared.root_signal = Some(SIGBUS);
                    Ok(128 + SIGBUS)
                }
                Err(stop) => Err(stop),
            }
        }
        other => match classify(&mut st.shared, &mut JetInstance, other) {
            Ok(code) => match st.shared.give_shared(1, &mut JetInstance, None) {
                Ok(0) => Ok(code),
                Ok(_) => {
                    st.shared.root_signal = Some(SIGBUS);
                    Ok(128 + SIGBUS)
                }
                Err(stop) => Err(stop),
            },
            Err(stop) => Err(stop),
        },
    };
    let finished = finish(&st.header, &st.id, &mut st.shared, Some(st.process.sink), result).unwrap_or_else(|e| panic!("{e}"));
    env::commit_slice(&finished.journal);
    env::exit(0)
}

#[no_mangle]
pub extern "C" fn chronolog_jet_host_call(module: *const u8, module_len: u32, field: *const u8, field_len: u32, args: *const u64, nargs: u32) -> u64 {
    let (module, field, args) = unsafe {
        (
            core::str::from_utf8_unchecked(core::slice::from_raw_parts(module, module_len as usize)),
            core::str::from_utf8_unchecked(core::slice::from_raw_parts(field, field_len as usize)),
            core::slice::from_raw_parts(args, nargs as usize),
        )
    };
    let st = state();
    match st.process.call(&mut st.shared, &mut NoChildren, &mut JetInstance, module, field, args) {
        Ok(v) => u64::from(v),
        Err(stop) => conclude(End::Stopped(stop.alone())),
    }
}

#[no_mangle]
pub extern "C" fn chronolog_jet_trap(code: u32) -> ! {
    let st = state();
    if st.instantiating || code >= 0xffff_fff0 {
        panic!("HOST_FAULT: trap {code} outside guest execution (the runtime raises)");
    }
    let (depth, grow_refused) = unsafe { (i64::from(*chronolog_jet_depth() as i32), *chronolog_jet_grow_refused() != 0) };
    conclude(End::Trap { depth, grow_refused })
}

#[no_mangle]
pub extern "C" fn chronolog_jet_alloc_zeroed(size: u32, align: u32) -> *mut u8 {
    if size == 0 {
        return align as usize as *mut u8;
    }
    let layout = std::alloc::Layout::from_size_align(size as usize, align as usize).expect("layout");
    unsafe { std::alloc::alloc_zeroed(layout) }
}

// The libm subset wasm2c calls that the platform does not export; wasm-exact (round half even).
#[no_mangle]
pub extern "C" fn nearbyint(x: f64) -> f64 {
    libm::rint(x)
}
#[no_mangle]
pub extern "C" fn nearbyintf(x: f32) -> f32 {
    libm::rintf(x)
}

fn main() {
    let input = read_input();
    let (inv, module) = Invocation::decode(&input).expect("WASI_PROCESS_INPUT_INVALID");
    assert!(module.is_empty(), "the jet carries its module");
    assert_eq!(inv.max_memory_bytes, MAX_MEMORY_BYTES, "JET_MEMORY_LIMIT: this jet was built for another maxMemoryBytes");
    assert_eq!(inv.program_memory(), MAX_MEMORY_BYTES, "JET_MEMORY_LIMIT: the program's package limits its memory below the jet build");
    let (header, mut shared, launch, stdin) = setup(inv);
    let _ = shared.next();
    let process = root_process(&mut shared, launch, stdin);
    unsafe {
        STATE = Some(State { header, id: ModuleIdentity { module: MODULE }, shared, process, instantiating: true });
        chronolog_jet_instantiate();
    }
    let st = state();
    st.instantiating = false;
    if unsafe { chronolog_jet_has_start } == 0 {
        conclude(End::Rejected);
    }
    st.shared.sync_to(&mut JetInstance);
    unsafe {
        *chronolog_jet_depth() = 0;
        chronolog_jet_start();
    }
    let _ = TRANSLATOR_PIN.len();
    conclude(End::Returned)
}

/// The host writes the input length (one word), then the bytes.
fn read_input() -> Vec<u8> {
    let mut len = [0u32; 1];
    env::read_slice(&mut len);
    let mut input = vec![0u8; len[0] as usize];
    env::read_slice(&mut input);
    input
}

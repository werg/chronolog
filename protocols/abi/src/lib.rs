//! Bounded reactor ABI. There is no I/O, asynchronous continuation or application executor.
//! Host writes only into the allocated initialized input buffer and copies output before
//! another call. Rust never dereferences a caller-supplied pointer or owns host memory.
use chronolog_consensus_cores::step::{MAX_STEP_BYTES, Profile, StepMachine};
use std::cell::RefCell;
thread_local! {
    static INPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static OUTPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static MACHINE: RefCell<Option<StepMachine>> = const { RefCell::new(None) };
}
#[unsafe(no_mangle)]
pub extern "C" fn chronolog_init(profile: u32) -> u32 {
    MACHINE.with_borrow_mut(|machine| {
        if machine.is_some() {
            return 0;
        }
        let profile = match profile {
            0 => Profile::RaftCft,
            1 => Profile::TendermintBft,
            _ => return 0,
        };
        *machine = Some(StepMachine::new(profile));
        1
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn chronolog_input(length: u32) -> *mut u8 {
    if length == 0 || length as usize > MAX_STEP_BYTES {
        return std::ptr::null_mut();
    }
    INPUT.with_borrow_mut(|input| {
        input.resize(length as usize, 0);
        input.as_mut_ptr()
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn chronolog_step() -> u32 {
    let input = INPUT.with_borrow(|input| serde_json::from_slice(input));
    let result = match input {
        Ok(input) => MACHINE.with_borrow_mut(|machine| match machine {
            Some(machine) => machine.step(input),
            None => serde_json::json!({"id":0,"error":"initialize required"}),
        }),
        Err(error) => serde_json::json!({"id":0,"error":format!("input encoding:{error}")}),
    };
    let bytes = serde_json::to_vec(&result).expect("JSON response serialization");
    if bytes.len() > MAX_STEP_BYTES {
        return 0;
    }
    OUTPUT.with_borrow_mut(|output| *output = bytes);
    1
}
#[unsafe(no_mangle)]
pub extern "C" fn chronolog_output() -> *const u8 {
    OUTPUT.with_borrow(|output| output.as_ptr())
}
#[unsafe(no_mangle)]
pub extern "C" fn chronolog_output_len() -> u32 {
    OUTPUT.with_borrow(|output| output.len() as u32)
}

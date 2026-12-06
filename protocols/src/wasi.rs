//! A separately allocated continuation stack for Binaryen Asyncify. The caller invokes this
//! exactly once before `_start`; allocation uses the same Rust allocator as the engine.
//! The export attribute names the ABI symbol. No unsafe memory operation is used here.
#[unsafe(export_name = "chronolog_async_stack")]
pub extern "C" fn async_stack() -> *mut u8 {
    Box::leak(vec![0_u8; 2 * 1024 * 1024 + 8].into_boxed_slice()).as_mut_ptr()
}

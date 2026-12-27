//! For programs that are run in sealed process proofs (docs/PRIVATE_STATE.md).
//!
//! `start!` is the start of such a program: it reads all of the input, and prints what the program says or why it refuses. A proof costs by the byte of
//! the module and by the step, so there is no standard library, and memory is taken and never given back.
#![no_std]
extern crate alloc;

pub mod state;
#[cfg(target_arch = "wasm32")]
pub mod wasi;
#[cfg(target_arch = "wasm32")]
pub use wasi::holds;
/// For tests of the parts: `HOLDS` stands for a proof.
#[cfg(not(target_arch = "wasm32"))]
pub fn holds(receipt: &[u8], _journal: &[u8], _image: Option<&[u8; 32]>) -> bool {
    receipt == b"HOLDS"
}

/// The start of a program: `fn(args, input) -> Result<Vec<u8>, &'static str>`. It exits with 0 and the answer, or with 1, the refusal on the error stream and no output.
#[macro_export]
macro_rules! start {
    ($answer:expr) => {
        #[cfg(target_arch = "wasm32")]
        #[global_allocator]
        static MEMORY: $crate::wasi::Once = $crate::wasi::Once;
        #[cfg(target_arch = "wasm32")]
        #[panic_handler]
        fn panic(_: &core::panic::PanicInfo) -> ! {
            $crate::wasi::exit(101)
        }
        #[cfg(target_arch = "wasm32")]
        #[no_mangle]
        pub extern "C" fn _start() {
            $crate::wasi::run($answer)
        }
        #[cfg(not(target_arch = "wasm32"))]
        fn main() {
            let _ = $answer;
            panic!("this is a program for wasm32");
        }
    };
}

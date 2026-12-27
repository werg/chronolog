//! Single-pass `#![no_std]` WebAssembly compiler frontend for Proof-Carrying Jet Compilation.
//!
//! Compiles validated `chronolog-wasm-rules/v3` modules (including all 236 fixed-width 128-bit
//! SIMD instructions, canonical NaNs, weighted call depth, and stretch-metered fuel) in one
//! linear pass into an explicit-stack Register/Slot IR (`ir`), which `exec` runs and the Wasm-native machine takes its lines from.

#![no_std]
extern crate alloc;

pub mod abi;
pub mod exec;
pub mod frontend;
pub mod ir;
pub mod simd;
pub mod softfloat;

pub use abi::{CompileStats, HostHelperId, ImportFunc, SlotHeader, TargetArch, TrapKind};
pub use chronolog_wasi_proof_core::stops;
pub use frontend::compile_module;
pub use ir::{CompiledFunc, CompiledModule, Op};

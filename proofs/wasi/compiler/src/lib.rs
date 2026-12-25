//! Single-pass `#![no_std]` WebAssembly compiler frontend for Proof-Carrying Jet Compilation.
//!
//! Compiles validated `chronolog-wasm-rules/v1` modules (including all 236 fixed-width 128-bit
//! SIMD instructions, canonical NaNs, weighted call depth, and stretch-metered fuel) in one
//! linear pass into an explicit-stack Register/Slot IR (`ir`), ready for mechanical RV64IM or
//! RV32IM PIC slot emission and directly verifiable via `exec`.

#![no_std]
extern crate alloc;

pub mod abi;
pub mod exec;
pub mod frontend;
pub mod ir;
pub mod rv64im;
pub mod simd;
pub mod softfloat;
pub mod sp1_elf;

pub use abi::{CompileStats, HostHelperId, ImportFunc, SlotHeader, TargetArch, TrapKind};
pub use frontend::compile_module;
pub use ir::{CompiledFunc, CompiledModule, Op};
pub use rv64im::{emit_rv64im, Rv64Config, Rv64Image};
pub use sp1_elf::{stamp_sp1_elf, BundleMeta, StampedModuleMeta};

//! Single-pass `#![no_std]` WebAssembly compiler frontend for Proof-Carrying Jet Compilation.
//!
//! Compiles validated `chronolog-wasm-rules/v2` modules (including all 236 fixed-width 128-bit
//! SIMD instructions, canonical NaNs, weighted call depth, and stretch-metered fuel) in one
//! linear pass into an explicit-stack Register/Slot IR (`ir`), ready for mechanical RV64IM or
//! RV32IM PIC slot emission and directly verifiable via `exec`.

#![no_std]
extern crate alloc;

pub mod abi;
pub mod exec;
pub mod frontend;
pub mod ir;
pub mod quantum_aot;
pub mod rv64im;
pub mod simd;
pub mod softfloat;
pub mod sp1_elf;

pub use abi::{CompileStats, HostHelperId, ImportFunc, SlotHeader, TargetArch, TrapKind};
pub use frontend::compile_module;
pub use ir::{CompiledFunc, CompiledModule, Op};
pub use quantum_aot::{
    aot_checkpoint_root, decode_aot_checkpoint, decode_aot_quantum_witness, encode_aot_checkpoint,
    encode_aot_quantum_witness, run_aot_quantum_step, run_aot_quantum_step_compiled,
    run_aot_quantum_step_with_drive, AotCallFrame, AotQuantumSnapshot, AotQuantumStepResult,
    AotQuantumWitness, AOT_QUANTUM_CKPT_MAGIC, AOT_QUANTUM_WITNESS_MAGIC,
};
pub use rv64im::{emit_rv64im, emit_rv64im_quantum, Rv64Config, Rv64Image, AOT_YIELD_FUEL};
pub use sp1_elf::{stamp_sp1_elf, BundleMeta, StampedModuleMeta};

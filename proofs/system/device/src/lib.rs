//! The job engine as a device runs it (`docs/JOB_ENGINE.md`): the core and its loop as one WebAssembly module, and each program
//! as a module of its own beside it, which this one reaches only through what it imports.
//!
//! The device starts a job (`start`), then asks whose turn it is (`next`) and runs that program. Each call of the program
//! goes to `call`, and when the program stops, `stopped` says what comes of it. A program is never run from within here.

// What a device does with each is said in `packages/materializer/src/job-device.ts`
#[cfg(target_arch = "wasm32")]
mod engine;

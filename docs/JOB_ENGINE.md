# One job engine, for running and for proofs

Status: the plan, decided 2026-12-29. Stage 1 is built.

## Why

No step of a Chronolog OS job can be proved today. Slices refuse POSIX processes, which the OS's shell job uses, and a chain names one time and id, while each step has its own ([WASM_NATIVE_JOBS.md](WASM_NATIVE_JOBS.md), "Limits of this version").

There are two engines. Devices run steps with TypeScript (`wasi-proc-v3-quantum.ts`). Proofs are of Rust (`proofs/system/core`), which mirrors runs that go to their end in one piece. Making them agree for one process on a mounted drive took eight separate fixes (0c6b001a8). Most of what OS jobs still lack in the Rust engine (several processes in a saved state, noted steps, terminals, job control, watches, exchanges, `/proc`, writing chronolog files) would have to be written in Rust anyway. So it is written once, and devices run it.

## The engine

- `proofs/system/core`, with its job loop (`job.rs`), is built to WebAssembly and is what a device steps a job with. Programs still run natively in the device's engine, in their pausable form (`wasm-pausing`), which is already one Rust pass.
- The loop reaches a program through an interface and never by borrowing its memory: read, write, run until it stops, fork, save, restore. The prover's machine, the reference interpreter and a device each implement it.
- The loop is a state machine that holds nothing while a program runs. It says who runs; each host call of that program is given to it; then it is told how the program stopped. So a device runs the program as it runs any other module, and no call goes back into the engine while the engine is inside of another. The loop is built so: `Job::next`, then the program, whose calls go to `Job::host`, then `Job::leave`. The reference's compiler and the proof system's guest, which run programs themselves, go through `run_job`.
- Where content is missing, the engine stops and names the hash. The device fetches it and makes the step again, as it does today.
- The engine's instance stays between steps, so warm steps cost what they cost today.
- A device's checkpoint is the state that a proof names, in one binary form. It names files by the root of their content and does not repeat their bytes.
- The behaviour tests of today's engine are what the new one has to pass. Then the TypeScript engine is deleted, one-shot runs included.

## Rules that change first

All of these are cheap now and can't be changed once others hold logs.

| Rule today | Becomes | Why |
| --- | --- | --- |
| A step's time and id are part of what all steps of a job have in common | they are input of the step | sessions' jobs can't be proved otherwise |
| A fork is charged by the pages that aren't zero (changed, 2026-12-29) | by the size of the memory | counting them is about 450,000 proved steps for each 64 KiB |
| A proof's `grants` lists every package as JSON | one root of the set | parsed, sorted and hashed in every step |
| Which steps are noted and not saved depends on reads, sizes, memory and the number of processes | a step that asked nothing of the log or of accounts, within step and fuel bounds | each condition is a rule to prove |
| A step that writes under another account is made again with the process held | the call waits, as any blocked call | a restart inside of a step |
| What a step wrote is staged inline or by reference, with several forms of list | one ordered list, by reference | the forms exist to save space, and each is code to prove |
| A job of one process has rules of its own | every job is a job of some processes | one rule, not two |

Not decided, and to be measured first: the layout of content. A leaf's bytes begin 25 bytes into the hashed message, and a node lists its children twice. Both make the proof work harder for every page. Changing the layout changes every reference. SHA-256 stays: devices hash it natively, and its row in the proof can be made about half as large without any change of format ([WASM_NATIVE_FOLDING.md](WASM_NATIVE_FOLDING.md)).

## Sizes of steps

A proof has room for 2^29 steps of the machine, and a unit of fuel is about half a step. So a step of more than about a billion fuel has no proof. Chronolog OS gives steps up to 16 billion (`slice-fuel.ts`). The prover will cut a step into parts of its own and join them, so that the log need not change.

## Stages

1. **Time and id per step.** The statement, the chain, the prover and the reader.
2. **The loop behind the interface**, with a device's implementation: one shell pipeline run by the Rust engine on native instances, compared with today's engine, and the cost of a call measured. Built ([below](#on-a-device)).
3. **One state form** for jobs of several processes, and devices save it. The form is built (`proofs/system/core/src/saved.rs`); no device keeps one yet.
4. **Proofs of steps with several processes.** Begun: the guest ends a step by the engine's rule (`Shared::turn_over`), as a device does.
5. **The rest of what the OS uses**, in Rust: log writes, chronolog files, terminals and job control, watches, exchanges, `/proc` and views.
6. **The TypeScript engine goes.**
7. **Large steps cut by the prover**, and what measuring says about the layout of content.

## On a device

`proofs/system/device` is the engine as one WebAssembly module (1.6 MB), and `packages/materializer/src/job-device.ts` runs each program beside it, in the form that stops. `tools/compare-job-device.ts` compares the runs it names with the runtime's: the shared cases (`proofs/system/cases.json`), or runs that a log recorded.

Measured on 2026-12-29:

- 238 of the 249 cases that have a run name it as the runtime does, also those that load libraries or have threads. The other 11 need `chronolog_proc.spawn`, which isn't built; in a job the OS's shell starts programs with `posix_spawn`.
- Twenty commands of the Chronolog OS image's shell and tools name the same run, among them a shell pipeline, a `for` loop, a script that starts another shell, `python3` (also with threads), `node`, `git`, `make`, `tar`, `jq`, `awk` and `find` with `xargs` (also in parallel), signals and job control.
- The same twenty, run in one piece, are right in the proof system's guest. The largest, `node`, takes 226 million steps of the machine, of the 536 million that a proof has room for.
- The pipeline's programs ran for 8 ms in the engine, and the whole command for 19 ms in the runtime. Handing the engine the job as one request, as a prover is handed it, took another 280 ms: an engine that stays between steps doesn't pay that.

## The saved state

Between two turns the whole job is one byte string: every field of the host's state, the processes and the schedule between them, and what each step's invocation doesn't say again. Content that a program has changed is named by its hash and kept beside it. Programs are not in it: the engine that runs them says how to keep one, a device by its memory, globals and frames.

The types write themselves (`saved!`), and each macro takes a value apart field by field, so a new field doesn't compile until it says whether it is saved.

A device keeps the runtime's linker for a program that can load libraries: what it reads and costs goes through the engine (`link_read`, `link_charge`), and the libraries are saved with the process.

A step's end changes nothing about the job. A process that the step's fuel stops inside of its turn goes on with that turn in the next step: without this a shared mapping was written back where a whole run doesn't, and a turn got longer. What the run pays for once, it has paid in the state (the source directories of `/src`).

The check is every case made in steps of a few thousand units of fuel, each by an engine that has only what the last one saved (`STEP_FUEL`): the run it names is the run of the job made in one piece.

This form replaces `state_format.rs`, which is the TypeScript checkpoint of one process, once the guest and devices read it.

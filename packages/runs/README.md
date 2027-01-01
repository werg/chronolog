# `@chronolog/runs`

How a run may be done, and who can read its input then ([docs/PRIVATE_COMPUTE.md](../../docs/PRIVATE_COMPUTE.md) §3.2 and §12.7). The rules are the crate [`rust/private/runs`](../../rust/private/runs) as WebAssembly (`runs.wasm`, no imports), and what its comparisons mean is proved about that Rust.

| | |
| --- | --- |
| `readRuns`, `readTaskRuns` | the form in a request, and in a standing task, where a trusted run names who stands by |
| `readersOf` | nobody, any `k` of these people, or any `k` of a drawn group or of an epoch's keyholders |
| `noWeaker(a, b)` | nobody can read under `a` who couldn't under `b`. Modes have no order, so it may be no both ways |
| `sealFor(floor, runs, draft)` | the only way to a `SealContext`: null below what the person allows |
| `mayFollow(from, to)` | a redo, a replacement, a resharing or a child |
| `shapeOf`, `meetsMinimum`, `claimCounts` | seats from what is to be withstood, a domain's minimum, a claim's mode |

Build: `node packages/runs/tools/build-runs-wasm.ts`, and `--check` for whether that was done. Proofs: `rust/private/runs/prove.sh`.

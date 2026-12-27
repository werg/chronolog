`con-ron-core` is the crate of that name in https://github.com/leanprover/con-ron at `f8b538b95d748e44b6c0917a527f7088406ec417` (Apache-2.0), with one change:

- `run_records` in `src/kernel/pins_decode.rs` is a loop. It called itself in its last place once for each of the 26,000 lines of a text that is built in, which needs more
  stack than a program has here (`docs/WASM_RULES.md` §3). What it gives is the same.

con-ron's theorem is about the source without that change.

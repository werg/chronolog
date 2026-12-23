/**
 * Every standard Chronolog program, one ordinary ES module source file each.
 *
 * `tools/compile-std-programs.mjs` compiles this list, in order, into
 * `src/std/text/` (one module per program's text), `src/std-programs.generated.ts` (their refs,
 * releases, imports and builtins, without the text) and the exact program refs into
 * `protocol/src/std-program-refs.generated.ts`. Nothing else holds reducer source text.
 *
 * - A file with no relative imports is pinned verbatim, so its audited text is its program, less
 *   whole-line `@type` annotations for the type checker.
 * - Relative imports (`./shared/*.mjs`, dependency-free protocol/authority TypeScript such as
 *   `standard-constants.ts` or `input-schema.ts`) are bundled in: host code and every replica run
 *   the same source, never a hand-kept twin.
 * - `chronolog/*` imports stay runtime imports of the other standard programs, except in a
 *   `closed` program, which inlines its whole closure so `ref` (its CAS hash) pins every line it
 *   executes. Closed programs are compiled after the open ones they inline.
 * - `standard: false` programs are pinned but no `chronolog/*` module a program can import.
 *
 * `release` is the program's number, compiled into the first line of its source with a hash of both. Raise it by one with
 * every change to the program (the generator refuses a change without it): devices move a bound
 * standard program only to a higher number (`standardProgramStanding`). The name of a program that
 * was removed is not used again.
 *
 * `builtins` is the exact host-bridge grant of each program (`chronolog:crypto`, `chronolog:cas`,
 * `chronolog:sqlite`, `chronolog:pages`, `chronolog:prolly`): only the builtins it imports; the
 * sandbox denies every other builtin import.
 */
export const STANDARD_PROGRAMS = [
  { name: 'chronolog/reducer', release: 3, file: 'reducer.mjs', builtins: [] },
  { name: 'chronolog/schema', release: 1, file: 'schema.mjs', builtins: [] },
  { name: 'chronolog/publications', release: 3, file: 'publications.mjs', builtins: ['chronolog:crypto', 'chronolog:cas'] },
  { name: 'chronolog/rls', release: 2, file: 'rls.mjs', builtins: [] },
  { name: 'chronolog/sql', release: 3, file: 'sql.mjs', builtins: ['chronolog:sqlite'] },
  { name: 'chronolog/sqlite-helpers', release: 2, file: 'sqlite-helpers.mjs', builtins: ['chronolog:sqlite'] },
  { name: 'chronolog/crdt', release: 2, file: 'crdt.mjs', builtins: [] },
  { name: 'chronolog/text', release: 2, file: 'text.mjs', builtins: [] },
  { name: 'chronolog/accounts', release: 2, file: 'accounts.mjs', builtins: [] },
  { name: 'chronolog/workflow', release: 2, file: 'workflow.mjs', builtins: [] },
  { name: 'chronolog/vfs', release: 3, file: 'vfs.mjs', builtins: ['chronolog:pages', 'chronolog:prolly', 'chronolog:crypto', 'chronolog:blob'] },
  { name: 'chronolog/proc', release: 2, file: 'proc.mjs', builtins: ['chronolog:crypto'] },
  { name: 'chronolog/proc-tree', release: 4, file: 'proc-tree.mjs', builtins: ['chronolog:crypto', 'chronolog:derive'] },
  { name: 'chronolog/source', release: 3, file: 'source.mjs', builtins: ['chronolog:sqlite', 'chronolog:crypto'] },
  { name: 'chronolog/builders', release: 4, file: 'builders.mjs', builtins: ['chronolog:crypto', 'chronolog:cas'] },
  { name: 'chronolog/registry', release: 1, file: 'registry.mjs', builtins: ['chronolog:sqlite', 'chronolog:crypto'] },
  { name: 'chronolog/release-channel', release: 1, file: 'release-channel.mjs', builtins: ['chronolog:crypto'] },
  { name: 'chronolog/private-track', release: 1, file: 'private-track.mjs', builtins: [] },
  { name: 'chronolog/upgrade-planner', release: 1, file: 'upgrade-planner.mjs', builtins: [] },
  { name: 'chronolog/quotas', release: 2, file: 'quotas.mjs', builtins: [] },
  { name: 'chronolog/effects', file: 'effects.mjs', builtins: ['chronolog:sqlite', 'chronolog:crypto'], closed: true, ref: 'EFFECTS_PROGRAM_REF', standard: false },
]

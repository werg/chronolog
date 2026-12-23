/**
 * Every standard Chronolog program, one ordinary ES module source file each.
 *
 * `tools/compile-std-programs.mjs` compiles this list, in order, into
 * `src/std-programs.generated.ts` (sources and granted builtins) and the exact program refs into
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
 * - `standard: false` programs are pinned and exported but not seeded as `chronolog/*` modules.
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
  { name: 'chronolog/reducer', release: 1, file: 'reducer.mjs', builtins: [] },
  { name: 'chronolog/schema', release: 1, file: 'schema.mjs', builtins: [] },
  { name: 'chronolog/groups', release: 1, file: 'groups.mjs', builtins: ['chronolog:cas', 'chronolog:crypto'] },
  { name: 'chronolog/keybox', release: 1, file: 'keybox.mjs', builtins: [] },
  { name: 'chronolog/publications', release: 1, file: 'publications.mjs', builtins: ['chronolog:crypto', 'chronolog:cas'] },
  { name: 'chronolog/retention', release: 1, file: 'retention.mjs', builtins: ['chronolog:crypto'] },
  { name: 'chronolog/rls', release: 1, file: 'rls.mjs', builtins: [] },
  { name: 'chronolog/sql', release: 1, file: 'sql.mjs', builtins: ['chronolog:sqlite'] },
  { name: 'chronolog/sqlite-helpers', release: 1, file: 'sqlite-helpers.mjs', builtins: ['chronolog:sqlite'] },
  { name: 'chronolog/crdt', release: 1, file: 'crdt.mjs', builtins: [] },
  { name: 'chronolog/text', release: 1, file: 'text.mjs', builtins: [] },
  { name: 'chronolog/accounts', release: 1, file: 'accounts.mjs', builtins: [] },
  { name: 'chronolog/workflow', release: 1, file: 'workflow.mjs', builtins: [] },
  { name: 'chronolog/vfs', release: 1, file: 'vfs.mjs', builtins: ['chronolog:pages', 'chronolog:prolly', 'chronolog:crypto', 'chronolog:blob'] },
  { name: 'chronolog/proc', release: 1, file: 'proc.mjs', builtins: ['chronolog:crypto'] },
  { name: 'chronolog/proc-tree', release: 1, file: 'proc-tree.mjs', builtins: ['chronolog:crypto', 'chronolog:derive'] },
  { name: 'chronolog/source', release: 1, file: 'source.mjs', builtins: ['chronolog:sqlite', 'chronolog:crypto'] },
  { name: 'chronolog/observations', release: 1, file: 'observations.mjs', builtins: [] },
  { name: 'chronolog/exports', release: 1, file: 'exports.mjs', builtins: [] },
  { name: 'chronolog/builders', release: 1, file: 'builders.mjs', builtins: ['chronolog:crypto', 'chronolog:cas'] },
  { name: 'chronolog/registry', release: 1, file: 'registry.mjs', builtins: ['chronolog:sqlite', 'chronolog:crypto'] },
  { name: 'chronolog/release-channel', release: 1, file: 'release-channel.mjs', builtins: ['chronolog:crypto'] },
  { name: 'chronolog/private-track', release: 1, file: 'private-track.mjs', builtins: [] },
  { name: 'chronolog/upgrade-planner', release: 1, file: 'upgrade-planner.mjs', builtins: [] },
  { name: 'chronolog/quotas', release: 1, file: 'quotas.mjs', builtins: [] },
  { name: 'chronolog/effects', file: 'effects.mjs', builtins: ['chronolog:sqlite', 'chronolog:crypto'], closed: true, ref: 'EFFECTS_PROGRAM_REF', standard: false },
]

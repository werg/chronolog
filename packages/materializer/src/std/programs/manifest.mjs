/**
 * Every standard Chronolog program, one ordinary ES module source file each.
 *
 * `tools/compile-std-programs.mjs` compiles this list, in order, into
 * `src/std-programs.generated.ts` (sources and granted builtins) and the exact program refs into
 * `protocol/src/std-program-refs.generated.ts`. Nothing else holds reducer source text.
 *
 * - A file with no relative imports is pinned verbatim, so its audited text is its program.
 * - Relative imports (`./shared/*.mjs`, dependency-free protocol/authority TypeScript such as
 *   `standard-constants.ts` or `input-schema.ts`) are bundled in: host code and every replica run
 *   the same source, never a hand-kept twin.
 * - `chronolog/*` imports stay runtime imports of the other standard programs, except in a
 *   `closed` program, which inlines its whole closure so `ref` (its CAS hash) pins every line it
 *   executes. Closed programs are compiled after the open ones they inline.
 * - `standard: false` programs are pinned and exported but not seeded as `chronolog/*` modules.
 *
 * `builtins` is the exact host-bridge grant of each program (`chronolog:crypto`, `chronolog:cas`,
 * `chronolog:sqlite`, `chronolog:pages`, `chronolog:prolly`): only the builtins it imports; the
 * sandbox denies every other builtin import.
 */
export const STANDARD_PROGRAMS = [
  { name: 'chronolog/reducer', file: 'reducer.mjs', builtins: [] },
  { name: 'chronolog/schema', file: 'schema.mjs', builtins: [] },
  { name: 'chronolog/admission', file: 'admission.mjs', builtins: ['chronolog:crypto'] },
  { name: 'chronolog/forks', file: 'forks.mjs', builtins: [] },
  { name: 'chronolog/groups', file: 'groups.mjs', builtins: ['chronolog:cas', 'chronolog:crypto'] },
  { name: 'chronolog/keybox', file: 'keybox.mjs', builtins: [] },
  { name: 'chronolog/publications', file: 'publications.mjs', builtins: ['chronolog:crypto', 'chronolog:cas'] },
  { name: 'chronolog/retention', file: 'retention.mjs', builtins: ['chronolog:crypto'] },
  { name: 'chronolog/seals', file: 'seals.mjs', builtins: [] },
  { name: 'chronolog/rls', file: 'rls.mjs', builtins: [] },
  { name: 'chronolog/sql', file: 'sql.mjs', builtins: ['chronolog:sqlite'] },
  { name: 'chronolog/sqlite-helpers', file: 'sqlite-helpers.mjs', builtins: ['chronolog:sqlite'] },
  { name: 'chronolog/crdt', file: 'crdt.mjs', builtins: [] },
  { name: 'chronolog/text', file: 'text.mjs', builtins: [] },
  { name: 'chronolog/ledger', file: 'ledger.mjs', builtins: [] },
  { name: 'chronolog/workflow', file: 'workflow.mjs', builtins: [] },
  { name: 'chronolog/fs', file: 'fs.mjs', builtins: [] },
  { name: 'chronolog/vfs', file: 'vfs.mjs', builtins: ['chronolog:pages', 'chronolog:prolly', 'chronolog:crypto'] },
  { name: 'chronolog/proc', file: 'proc.mjs', builtins: ['chronolog:crypto'] },
  { name: 'chronolog/proc-quantum', file: 'proc-quantum.mjs', builtins: ['chronolog:crypto', 'chronolog:derive'] },
  { name: 'chronolog/proc-tree', file: 'proc-tree.mjs', builtins: ['chronolog:crypto', 'chronolog:derive'] },
  { name: 'chronolog/source', file: 'source.mjs', builtins: ['chronolog:sqlite'] },
  { name: 'chronolog/mounts', file: 'mounts.mjs', builtins: ['chronolog:crypto'] },
  { name: 'chronolog/observations', file: 'observations.mjs', builtins: [] },
  { name: 'chronolog/exports', file: 'exports.mjs', builtins: [] },
  { name: 'chronolog/builders', file: 'builders.mjs', builtins: ['chronolog:crypto', 'chronolog:cas'] },
  { name: 'chronolog/registry', file: 'registry.mjs', builtins: ['chronolog:sqlite', 'chronolog:crypto'] },
  { name: 'chronolog/guards', file: 'guards.mjs', builtins: [] },
  { name: 'chronolog/quotas', file: 'quotas.mjs', builtins: [] },
  { name: 'chronolog/queue', file: 'queue.mjs', builtins: [] },
  { name: 'chronolog/votes', file: 'votes.mjs', builtins: [] },
  { name: 'chronolog/audit', file: 'audit.mjs', builtins: ['chronolog:crypto'] },
  { name: 'chronolog/authority', file: 'authority.mjs', builtins: ['chronolog:crypto'], closed: true, ref: 'AUTHORITY_PROGRAM_REF' },
  { name: 'chronolog/interpretation', file: 'interpretation.mjs', builtins: ['chronolog:crypto'], closed: true, ref: 'AUTHORITY_INTERPRETATION_REF' },
  { name: 'chronolog/outbox', file: 'outbox.mjs', builtins: ['chronolog:crypto', 'chronolog:cas', 'chronolog:sqlite'], closed: true, ref: 'OUTBOX_PROGRAM_REF' },
  { name: 'chronolog/effects', file: 'effects.mjs', builtins: ['chronolog:sqlite', 'chronolog:crypto'], closed: true, ref: 'EFFECTS_PROGRAM_REF', standard: false },
  { name: 'chronolog/sequence-records', file: 'sequence-records.mjs', builtins: [], standard: false },
]

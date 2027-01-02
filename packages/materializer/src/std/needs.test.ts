import { expect, it } from 'vitest'
import { checkedApplicationInputSchema, type ApplicationInputSchema } from '@chronolog/authority'
import { PHASES } from '@chronolog/kernel'
import { isWord, type JsonValue } from '@chronolog/protocol'
import { STANDARD_PROGRAMS } from '../std-modules.js'
import { oneProgram } from './one-program.fixture.js'

/** What is no program of a topic: other programs import it. */
const LIBRARIES = ['chronolog/reducer', 'chronolog/schema', 'chronolog/rls', 'chronolog/sqlite-helpers']
/** It keeps a state and takes no commands. */
const SILENT = 'chronolog/upgrade-planner'
/** Every command of every standard program, and the word that it needs besides `write`. Where that depends on what the command is given, the program asks itself. */
const NEEDS: Readonly<Record<string, Readonly<Record<string, string | null>>>> = {
  'chronolog/publications signedReleases': { publish: null, rollback: null, configureBranch: null, deleteBranch: 'bind', setDefaultBranch: 'bind', setRoute: 'bind', deleteRoute: 'bind' },
  'chronolog/sql sqlDatabase': { exec: null, migrate: 'bind', setRls: 'bind', setPolicies: 'bind', setConfig: 'bind', resolveConflict: null, applyFrom: null },
  'chronolog/sql sqlDatabaseComponent': { exec: null, migrate: 'bind', setRls: 'bind', setPolicies: 'bind', setConfig: 'bind', resolveConflict: null, applyFrom: null },
  'chronolog/crdt lwwMap': { set: null, delete: null, merge: null },
  'chronolog/crdt orSet': { add: null, remove: null },
  'chronolog/crdt pnCounter': { increment: null, decrement: null },
  'chronolog/crdt orderedList': { insert: null, update: null, move: null, delete: null },
  'chronolog/text collaborativeText': { insert: null, delete: null, insertAt: null, deleteRange: null, setAnchor: null },
  'chronolog/accounts doubleEntryAccounts': { createAccount: null, post: null, hold: null, captureHold: null, releaseHold: null, grantAllowance: 'bind', spendFromAllowance: null, reclaimAllowance: 'bind' },
  'chronolog/workflow stateMachine': { configure: 'bind', create: null, transition: null, expire: null },
  'chronolog/vfs default': { assertReads: null, mkdir: null, writeFile: null, writeRange: null, append: null, truncate: null, writeTree: null, symlink: null, chmod: null, utimes: null, move: null, delete: null, resolveConflict: null, applyFrom: null },
  'chronolog/proc-tree default': { spawn: null, step: null, deliver: null, resize: null, signal: null, fork: null, setPermissions: null },
  'chronolog/source sourceRepo': { push: null, deleteRef: null, setDefaultBranch: 'bind', setMirror: null, applyFrom: null },
  'chronolog/builders attestedBuilders': { configure: 'bind', addBuilder: 'bind', removeBuilder: 'bind', claim: null, challenge: null, vote: null, reopen: null, fault: 'bind', pardon: 'bind', serve: null, request: null, refuse: null, open: null, missing: null, show: null },
  'chronolog/registry packageRegistry': { publish: null, attest: null, revoke: null, applyFrom: null },
  'chronolog/registry packageRegistryComponent': { publish: null, attest: null, revoke: null, applyFrom: null },
  'chronolog/release-channel releaseChannel': { configure: null, recordBuild: null, recordAudit: null, stage: 'bind', approve: 'bind', publishAdvisory: 'bind', yank: 'bind' },
  'chronolog/votes default': { voice: null, count: null },
  'chronolog/private-state default': { advance: null, spend: null, keep: null, vouch: null, add: null },
  'chronolog/quotas tokenBucketQuotas': { consume: null },
  'chronolog/effects effects': { release: null },
  'chronolog/roll default': { admit_member: 'bind', renew: 'bind', set_standing: 'bind', add_device: 'bind', reinstate: 'bind', queue_rotation: 'bind', queue_revoke: 'bind', commit_batch: 'bind', publish_season: 'bind' },
}
const programOf = (key: string): readonly [string, string] => key.split(' ') as [string, string]

it('no standard program is left out of the table', () => {
  expect([...new Set([...Object.keys(NEEDS).map(key => programOf(key)[0]), ...LIBRARIES, SILENT])].sort()).toEqual(Object.keys(STANDARD_PROGRAMS).sort())
})

it.each(Object.keys(NEEDS))('%s says what each of its commands needs', async key => {
  const program = await oneProgram(...programOf(key))
  try {
    const { commands } = await program.describe()
    expect(Object.fromEntries(commands.map(({ name, needs }) => [name, needs ?? null]))).toEqual(NEEDS[key])
    expect(new Set(commands.map(({ name }) => name)).size).toBe(commands.length)
    for (const { name, needs } of commands) if (needs !== undefined) {
      expect(isWord(needs)).toBe(true)
      expect(PHASES.some(phase => phase === name)).toBe(false)
    }
  } finally { program.dispose() }
})

it.each(['publications signedReleases', 'source sourceRepo', 'builders attestedBuilders', 'release-channel releaseChannel', 'quotas tokenBucketQuotas', 'roll default'])('chronolog/%s describes what its commands take', async key => {
  const program = await oneProgram(...programOf(`chronolog/${key}`))
  try {
    for (const { name, input } of (await program.describe()).commands) expect(() => checkedApplicationInputSchema(input as ApplicationInputSchema), name).not.toThrow()
  } finally { program.dispose() }
})

it('the upgrade planner describes nothing, since it takes no commands', async () => {
  const program = await oneProgram(SILENT)
  try { await expect(program.describe()).rejects.toThrow('vm:missing_method:describe') } finally { program.dispose() }
})

const reducerWith = (entry: string) => `import { defineReducer } from 'chronolog/reducer'; export default defineReducer({ commands: { retire: { ${entry} run: state => state }, add: state => state } });`
const sqlWith = (entry: string) => `import { defineSqlReducer } from 'chronolog/sqlite-helpers'; export default defineSqlReducer({ commands: { retire: { ${entry} run: () => undefined }, add: () => undefined } });`
it.each([['defineReducer', reducerWith], ['defineSqlReducer', sqlWith]] as const)('%s gives a need on as it was written, and takes no condition that it doesn\'t know', async (_name, source) => {
  for (const [entry, needs] of [[`needs: 'bind',`, 'bind'], [`needs: ['bind'],`, ['bind']], ['', undefined]] as const) {
    const program = await oneProgram(source(entry))
    // What is no word goes on too, so that the host refuses it: left out it would be a command for everybody
    try { expect((await program.describe()).commands.map(({ name, needs: said }) => [name, said])).toEqual([['retire', needs], ['add', undefined]]) } finally { program.dispose() }
  }
  const program = await oneProgram(source(`onlyFor: 'bind',`))
  try { await expect(program.describe()).rejects.toThrow(/INVALID: retire\.onlyFor/u) } finally { program.dispose() }
})

it.each([['defineReducer', reducerWith], ['defineSqlReducer', sqlWith]] as const)('%s says which kinds of narrowings a command reads', async (_name, source) => {
  const program = await oneProgram(source(`reads: ['path'],`))
  try { expect((await program.describe()).commands.map(({ name, reads }) => [name, reads])).toEqual([['retire', ['path']], ['add', undefined]]) } finally { program.dispose() }
})

const BINDER = 'a'.repeat(64), KEEPER = 'b'.repeat(64), WORD = 'app.keeper'
/** The programs whose config can name a word in place of `bind`, each with one of its commands. */
const TAKES_A_WORD: readonly (readonly [string, string, JsonValue])[] = [
  ['accounts doubleEntryAccounts', 'createAccount', { command: 'createAccount', arguments: { id: 'a' } }],
  ['accounts doubleEntryAccountsComponent', 'createAccount', { action: 'createAccount', id: 'a' }],
  ['sql sqlDatabase', 'setConfig', { command: 'setConfig', arguments: {} }],
  ['sql sqlDatabaseComponent', 'setConfig', { action: 'setConfig' }],
  ['workflow stateMachine', 'create', { command: 'create', arguments: {} }],
  ['workflow stateMachineComponent', 'create', { action: 'create' }],
  ['builders attestedBuilders', 'claim', { action: 'claim' }],
  ['publications signedReleases', 'publish', { action: 'publish' }],
  ['release-channel releaseChannel', 'stage', { action: 'stage' }],
  ['source sourceRepo', 'push', { action: 'push' }],
  ['roll default', 'admit_member', {}],
]

it.each(TAKES_A_WORD)('chronolog/%s needs the word of `policy.word` wherever it needs `bind`', async (key, command, payload) => {
  const program = await oneProgram(...programOf(`chronolog/${key}`))
  const needs = async (config?: JsonValue) => Object.fromEntries((await program.describe(config)).commands.map(({ name, needs: said }) => [name, said ?? null]))
  try {
    const plain = await needs()
    expect(Object.values(plain)).toContain('bind')
    expect(await needs({ policy: {} })).toEqual(plain)
    expect(await needs({ policy: { word: WORD } })).toEqual(Object.fromEntries(Object.entries(plain).map(([name, said]) => [name, said === 'bind' ? WORD : said])))
    // What no command can need is refused, whatever the command
    for (const policy of [{ word: 'administrator' }, { word: 'do:publish' }, { word: 'agent' }, { word: 1 }, { word: null }, 'app.keeper']) {
      expect(await needs({ policy })).toEqual(plain)
      expect(await program.reduce(BINDER, command, payload, { config: { policy } })).toMatchObject({ ok: false, code: expect.stringMatching(/invalid_(\w+_)?policy$/u) as string })
    }
  } finally { program.dispose() }
})

it('chronolog/sql: with `policy.word`, that word and not `bind` changes the settings and runs admin statements', async () => {
  const program = await oneProgram('chronolog/sql', 'sqlDatabase', { [BINDER]: ['bind', 'write'], [KEEPER]: ['write', WORD] }), config = { policy: { word: WORD } }
  const refused = { ok: false, code: `AUTHORITY_ASK:${WORD}@topic:t` }
  const set = (who: string) => program.asked(who, 'setConfig', { command: 'setConfig', arguments: { allowUserDdl: false } }, { config })
  // The program asks for this one itself
  const admin = (who: string) => program.asked(who, 'exec', { command: 'exec', arguments: { sql: 'SELECT 1', mode: 'admin' } }, { config })
  try {
    expect(await set(BINDER)).toMatchObject(refused)
    expect(await set(KEEPER)).toMatchObject({ ok: true })
    expect(await admin(BINDER)).toMatchObject(refused)
    await expect(admin(KEEPER)).rejects.toThrow('NO_DATABASE')
  } finally { program.dispose() }
})

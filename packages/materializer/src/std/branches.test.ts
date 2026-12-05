import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { CRYPTO_BUILTIN_ID, QuickJsSandbox } from '../quickjs-sandbox.js'
import { seedStandardModules } from '../std-modules.js'

const DESTINATION = '10'.repeat(32)
const SOURCE = '20'.repeat(32)
const OWNER = '30'.repeat(1952)
const MEMBER = '40'.repeat(1952)
const STRANGER = '50'.repeat(1952)
const OP_ID = '60'.repeat(32)
const OTHER_OP_ID = '70'.repeat(32)
const ORIGIN = '80'.repeat(32)

const admission = {
  members: {
    [OWNER]: { publicKey: OWNER, reader: true, writer: true, administrator: true },
    [MEMBER]: { publicKey: MEMBER, reader: true, writer: false, administrator: false },
  },
}
const localTx = { logId: DESTINATION, opId: OP_ID, author: OWNER, authorTimestampMs: 200, operationId: 'local' }
const sourceTx = {
  logId: SOURCE, opId: OP_ID, author: OWNER, authorTimestampMs: 100, operationId: 'source',
  visibility: 'public', updates: [{ topic: 'notes', input: { add: 'hello' } }],
}
const registered = {
  logId: SOURCE, parentLogId: DESTINATION, originHash: ORIGIN,
  registeredBy: MEMBER, registeredAtMs: 20, status: 'registered', selectedOpIds: [],
}

interface Decision {
  readonly ok: boolean
  readonly code?: string
  readonly state?: Record<string, JsonValue>
  readonly events?: JsonValue[]
}

async function setup() {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const imports = await seedStandardModules(cas)
  const probe = await cas.put(utf8(`
    import { authorizeLogTarget, createAdmission } from 'chronolog/admission';
    const custom = createAdmission({ authorizeLogTarget() { return { ok: true }; } });
    export default {
      query(state, input, ctx) {
        if (input.custom) return {
          target: custom.authorizeLogTarget(state, input.tx, ctx),
          roles: custom.authorize(state, input.tx, ctx),
        };
        return authorizeLogTarget(state, input, ctx);
      },
    };
  `), [], 'public')
  imports['test/target'] = `cas:sha256-${probe}`
  const sandbox = new QuickJsSandbox()
  const bindings = {
    $admission: { module: 'chronolog/admission', export: 'attestedAdmission' },
    $branches: { module: 'chronolog/branches', export: 'registeredBranches' },
  }
  async function invoke(
    moduleSpecifier: string,
    exportName: string,
    method: 'query' | 'reduce' | 'authorize',
    state: JsonValue,
    payload: JsonValue,
    options: { readonly tx?: typeof localTx & { readonly importedFrom?: JsonValue; readonly historyInclusion?: JsonValue; readonly updates?: JsonValue }; readonly topics?: Record<string, JsonValue> } = {},
  ): Promise<JsonValue> {
    const result = await sandbox.invoke({
      imports, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID }, topicBindings: bindings,
      moduleSpecifier, exportName, method, state, payload, logId: DESTINATION,
      tx: options.tx ?? localTx,
      topics: { $admission: admission, ...(options.topics ?? {}) },
      cas, casPartition: 'public', readOnly: method !== 'reduce', executionState: null, publicOnly: false, maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 400_000,
    })
    if (!result.ok) throw new Error(`${result.code}:${result.detail ?? ''}`)
    return result.value
  }
  const target = (state: JsonValue, tx: JsonValue, registry?: JsonValue) => invoke(
    'test/target', 'default', 'query', state, tx,
    registry === undefined ? {} : { topics: { $branches: registry } },
  )
  const mutate = async (state: JsonValue, input: JsonValue, tx = localTx): Promise<Decision> => {
    const { action, ...args } = input as Readonly<Record<string, JsonValue>>
    return await invoke('chronolog/branches', 'registeredBranches', 'reduce', state, { command: action!, arguments: args }, { tx }) as unknown as Decision
  }
  return { invoke, target, mutate }
}

describe('standard log-target admission', () => {
  it('defaults to exact targeting and never grants roles when a custom hook admits another source', async () => {
    const h = await setup()
    expect(await h.target({}, { ...sourceTx, logId: DESTINATION })).toEqual({ ok: true })
    expect(await h.target({}, sourceTx)).toEqual({ ok: false, code: 'log_target_denied' })
    expect(await h.target({}, { ...localTx, importedFrom: sourceTx })).toEqual({ ok: false, code: 'log_target_denied' })
    expect(await h.target(admission, { custom: true, tx: { ...sourceTx, author: STRANGER } })).toEqual({
      target: { ok: true }, roles: { ok: false, code: 'writer_required' },
    })
  })

  it('checks complete topic sets and the original source timestamp for raw operations and cherry-picks', async () => {
    const h = await setup()
    const policy = { logTargets: { sources: [{ logId: SOURCE, topics: ['notes'], fromTimestampMs: 100, throughTimestampMs: 120 }] } }
    expect(await h.target(policy, sourceTx)).toEqual({ ok: true })
    expect(await h.target(policy, { ...localTx, importedFrom: sourceTx })).toEqual({ ok: true })
    expect(await h.target(policy, { ...sourceTx, authorTimestampMs: 99 })).toMatchObject({ ok: false })
    expect(await h.target(policy, { ...sourceTx, authorTimestampMs: 121 })).toMatchObject({ ok: false })
    expect(await h.target(policy, { ...sourceTx, updates: [...sourceTx.updates, { topic: 'other', input: {} }] })).toMatchObject({ ok: false })
    expect(await h.target(policy, { ...sourceTx, importedFrom: { ...sourceTx, logId: 'aa'.repeat(32) } })).toEqual({ ok: true })
  })

  it('keeps control changes out of broad source/branch permissions and fails closed on malformed policies', async () => {
    const h = await setup()
    const control = { ...sourceTx, updates: [{ topic: '$admission', input: { action: 'setMode', mode: 'attested' } }] }
    expect(await h.target({ logTargets: { sources: [{ logId: SOURCE }] } }, sourceTx)).toEqual({ ok: true })
    expect(await h.target({ logTargets: { sources: [{ logId: SOURCE }] } }, control)).toMatchObject({ ok: false })
    expect(await h.target({ logTargets: { sources: [{ logId: SOURCE, topics: ['$admission'] }] } }, control)).toEqual({ ok: true })
    expect(await h.target({ logTargets: { sources: [{ logId: SOURCE, topics: '*' }] } }, sourceTx)).toEqual({ ok: false, code: 'invalid_log_targets' })
    // Local policy repair remains possible, including admission-only operations.
    expect(await h.target({ logTargets: null }, { ...control, logId: DESTINATION })).toEqual({ ok: true })
  })

  it('allows exact historical cherry-picks from a parent without enabling direct parent operations', async () => {
    const h = await setup()
    const policy = { logTargets: { sources: [{ logId: SOURCE, importsOnly: true, opIds: [OP_ID] }] } }
    expect(await h.target(policy, sourceTx)).toMatchObject({ ok: false })
    expect(await h.target(policy, { ...sourceTx, importedFrom: { ...sourceTx, logId: 'aa'.repeat(32) } })).toMatchObject({ ok: false })
    expect(await h.target(policy, { ...localTx, importedFrom: sourceTx })).toEqual({ ok: true })
    expect(await h.target(policy, { ...localTx, importedFrom: { ...sourceTx, opId: OTHER_OP_ID } })).toMatchObject({ ok: false })
    expect(await h.target({ logTargets: { sources: [{ logId: SOURCE, opIds: ['bad'] }] } }, sourceTx)).toEqual({ ok: false, code: 'invalid_log_targets' })
  })

  it('lets administrators configure normalized policy and rejects nonadministrators or malformed inputs', async () => {
    const h = await setup()
    const policy = { sources: [{ logId: SOURCE, topics: ['notes', 'notes'] }], registryTopic: '$branches' }
    const run = (state: JsonValue, payload: JsonValue, tx = localTx) => h.invoke('chronolog/admission', 'attestedAdmission', 'reduce', state, payload, { tx })
    expect(await run(admission, { action: 'setLogTargets', policy }, { ...localTx, author: MEMBER })).toMatchObject({ ok: false, code: 'admin_required' })
    const result = await run(admission, { action: 'setLogTargets', policy }) as unknown as Decision
    expect(result).toMatchObject({ ok: true, state: { logTargets: { sources: [{ logId: SOURCE, topics: ['notes'] }], registryTopic: '$branches' } } })
    expect(await h.invoke('chronolog/admission', 'attestedAdmission', 'query', result.state!, { kind: 'logTargets' })).toEqual(result.state!.logTargets)
    expect(await run(admission, { action: 'setLogTargets', policy: { registryTopic: '$branches' } })).toMatchObject({ ok: true, state: { logTargets: { sources: [], registryTopic: '$branches' } } })
    expect(await run(admission, { action: 'setLogTargets', policy: { sources: [{ logId: SOURCE, fromTimestampMs: 9, throughTimestampMs: 1 }] } })).toMatchObject({ ok: false, code: 'invalid_log_targets' })
  })

  it('preserves configured targets through open and multisig normalization and unrelated policy changes', async () => {
    const h = await setup()
    const logTargets = { sources: [{ logId: SOURCE }], registryTopic: '$branches' }
    for (const [preset, initial] of [
      ['openAdmission', { admins: [OWNER] }],
      ['multisigAdmission', { signers: [OWNER], threshold: 1 }],
    ] as const) {
      const state = { ...initial, logTargets }
      expect(await h.invoke('chronolog/admission', preset, 'query', state, { kind: 'logTargets' })).toEqual(logTargets)
      expect(await h.invoke('chronolog/admission', preset, 'reduce', state, { action: 'setSignalPolicy', rules: [] }))
        .toMatchObject({ ok: true, state: { logTargets } })
    }
  })
})

describe('atomic history inclusion authorization', () => {
  it('requires a writer for the outer empty-update operation and ordinary topic permissions for each expanded source', async () => {
    const h = await setup()
    const historyInclusion = { historyRef: `cas:sha256-${ORIGIN}`, opIds: [OP_ID] }
    const outer = { ...localTx, historyInclusion, updates: [] }
    const authorize = (state: JsonValue, tx: typeof outer) => h.invoke('chronolog/admission', 'attestedAdmission', 'authorize', state, {}, { tx })
    expect(await authorize(admission, outer)).toEqual({ ok: true })
    expect(await authorize(admission, { ...outer, author: MEMBER })).toEqual({ ok: false, code: 'writer_required' })
    const writers = { members: { ...admission.members, [MEMBER]: { ...admission.members[MEMBER], writer: true } } }
    expect(await authorize(writers, { ...outer, author: MEMBER })).toEqual({ ok: true })
    expect(await authorize(admission, { ...outer, historyInclusion: { ...historyInclusion, historyRef: 'not-cas' } }))
      .toEqual({ ok: false, code: 'invalid_history_inclusion' })
    expect(await h.target({}, outer)).toEqual({ ok: true })
    expect(await h.target({ logTargets: { sources: [{ logId: SOURCE }] } }, { ...outer, logId: SOURCE })).toEqual({ ok: true })
    expect(await authorize(admission, { ...outer, historyInclusion: { ...historyInclusion, opIds: Array<string>(10_001).fill(OP_ID) } }))
      .toEqual({ ok: false, code: 'invalid_history_inclusion' })
    // Expansions have updates and retain the existing per-topic authorization; the marker grants no roles.
    expect(await h.invoke('chronolog/admission', 'attestedAdmission', 'authorize', writers, {}, {
      tx: { ...outer, author: MEMBER, importedFrom: sourceTx, updates: [{ topic: '$seals', input: {} }] },
    })).toEqual({ ok: false, code: 'admin_required' })
    const policy = { logTargets: { sources: [], registryTopic: '$branches' } }
    const registry = { branches: { [SOURCE]: { ...registered, selectedOpIds: [OP_ID] } } }
    expect(await h.target(policy, { ...outer, importedFrom: sourceTx }, registry)).toEqual({ ok: true })
    expect(await h.target(policy, { ...outer, importedFrom: { ...sourceTx, opId: OTHER_OP_ID } }, registry)).toMatchObject({ ok: false })
    expect(await h.target(policy, { ...outer, importedFrom: { ...sourceTx, opId: OTHER_OP_ID } }, {
      branches: { [SOURCE]: { ...registered, status: 'included' } },
    })).toEqual({ ok: true })
    const sourceContainer = { ...sourceTx, updates: [], historyInclusion }
    expect(await h.target(policy, { ...outer, importedFrom: sourceContainer }, registry)).toEqual({ ok: true })
    expect(await h.target(policy, { ...outer, importedFrom: { ...sourceContainer, opId: OTHER_OP_ID } }, registry)).toMatchObject({ ok: false })
    // A container can pass its source gate, but every expanded leaf still needs its own exact
    // source and topic permission. No control authority follows from an empty topic list.
    expect(await h.target(policy, { ...outer, importedFrom: { ...sourceTx, updates: [{ topic: '$admission', input: {} }] } }, registry)).toMatchObject({ ok: false })
  })

  it('keeps pre-inclusion authority through importer removal while enforcing the next ordinary operation against new state', async () => {
    const h = await setup()
    const before = { members: { ...admission.members, [STRANGER]: { publicKey: STRANGER, reader: true, writer: true, administrator: true } } }
    const tx = { ...localTx, historyInclusion: { historyRef: `cas:sha256-${ORIGIN}` }, importedFrom: sourceTx }
    const removed = await h.invoke('chronolog/admission', 'attestedAdmission', 'reduce', before,
      { action: 'removeMember', publicKey: OWNER }, { tx, topics: { $admission: before } }) as unknown as Decision
    expect(removed).toMatchObject({ ok: true })
    const policy = { sources: [{ logId: SOURCE }], registryTopic: '$branches' }
    expect(await h.invoke('chronolog/admission', 'attestedAdmission', 'reduce', removed.state!,
      { action: 'setLogTargets', policy }, { tx, topics: { $admission: before } })).toMatchObject({ ok: true, state: { logTargets: policy } })
    expect(await h.invoke('chronolog/admission', 'attestedAdmission', 'reduce', removed.state!,
      { action: 'setLogTargets', policy }, { tx: localTx, topics: { $admission: removed.state! } })).toEqual({ ok: false, code: 'admin_required' })
    // A preceding state mutation cannot promote a previously ordinary member inside the same inclusion.
    expect(await h.invoke('chronolog/admission', 'attestedAdmission', 'reduce', {
      members: { ...before.members, [MEMBER]: { ...before.members[MEMBER], administrator: true } },
    }, { action: 'setLogTargets', policy }, { tx: { ...tx, author: MEMBER }, topics: { $admission: before } }))
      .toEqual({ ok: false, code: 'admin_required' })
  })
})

describe('cooperative branch registry', () => {
  it('preserves bootstrap metadata, registers member notices without granting inclusion, and protects management', async () => {
    const h = await setup()
    const bootstrap = { groups: { default: { hash: ORIGIN } } }
    const input = { action: 'register', logId: SOURCE, parentLogId: DESTINATION, originHash: ORIGIN, label: 'Experiment' }
    expect(await h.mutate({}, input, { ...localTx, author: STRANGER })).toMatchObject({ ok: false, code: 'member_required' })
    expect(await h.mutate({}, { ...input, parentLogId: SOURCE })).toMatchObject({ ok: false, code: 'invalid_branch' })
    const notice = await h.mutate({ bootstrap }, input, { ...localTx, author: MEMBER })
    expect(notice).toMatchObject({ ok: true, state: { bootstrap, branches: { [SOURCE]: { status: 'registered', selectedOpIds: [], registeredBy: MEMBER } } } })
    const state = notice.state!
    expect(await h.target({ logTargets: { sources: [], registryTopic: '$branches' } }, sourceTx, state)).toMatchObject({ ok: false })
    expect(await h.mutate(state, input)).toMatchObject({ ok: false, code: 'branch_exists' })
    expect(await h.mutate(state, { action: 'include', logId: SOURCE }, { ...localTx, author: MEMBER })).toMatchObject({ ok: false, code: 'admin_required' })
    expect(await h.mutate(state, { action: 'include', logId: SOURCE }, { ...localTx, logId: SOURCE })).toMatchObject({ ok: false, code: 'branch_management_local_only' })
    expect(await h.invoke('chronolog/branches', 'registeredBranches', 'reduce', state, { command: 'include', arguments: { logId: SOURCE } }, { tx: { ...localTx, importedFrom: sourceTx } })).toMatchObject({ ok: false, code: 'branch_management_local_only' })
    expect(await h.invoke('chronolog/branches', 'registeredBranches', 'query', state, { query: 'list', arguments: {} })).toHaveLength(1)
  })

  it('changes selective and whole-branch permissions only at explicit destination management steps', async () => {
    const h = await setup()
    const policy = { logTargets: { sources: [], registryTopic: '$branches' } }
    const bootstrap = { commitment: ORIGIN }
    let state: Record<string, JsonValue> = { bootstrap, branches: { [SOURCE]: registered } }
    const select = await h.mutate(state, { action: 'select', logId: SOURCE, opIds: [OP_ID, OP_ID] })
    expect(select).toMatchObject({ ok: true, state: { bootstrap, branches: { [SOURCE]: { selectedOpIds: [OP_ID] } } } })
    state = select.state!
    expect(await h.target(policy, sourceTx, state)).toEqual({ ok: true })
    expect(await h.target(policy, { ...localTx, importedFrom: sourceTx }, state)).toEqual({ ok: true })
    expect(await h.target(policy, { ...sourceTx, opId: OTHER_OP_ID }, state)).toMatchObject({ ok: false })
    state = (await h.mutate(state, { action: 'include', logId: SOURCE })).state!
    expect(await h.target(policy, { ...sourceTx, opId: OTHER_OP_ID }, state)).toEqual({ ok: true })
    expect(await h.target(policy, { ...sourceTx, updates: [{ topic: '$reducers', input: {} }] }, state)).toMatchObject({ ok: false })
    state = (await h.mutate(state, { action: 'close', logId: SOURCE })).state!
    expect(state.bootstrap).toEqual(bootstrap)
    expect(await h.target(policy, sourceTx, state)).toMatchObject({ ok: false })
    expect(await h.mutate(state, { action: 'select', logId: SOURCE, opIds: [OTHER_OP_ID] })).toMatchObject({ ok: false, code: 'branch_closed' })
    state = (await h.mutate(state, { action: 'include', logId: SOURCE })).state!
    expect(await h.target(policy, sourceTx, state)).toEqual({ ok: true })
  })
})

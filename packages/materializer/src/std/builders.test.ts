import { afterAll, describe, expect, it } from 'vitest'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { CAS_BUILTIN_ID, CRYPTO_BUILTIN_ID, QuickJsSandbox } from '../quickjs-sandbox.js'
import type { ReducerOutcome } from '../reducer-types.js'
import { seedStandardModules } from '../std-modules.js'
import { mayAll } from '../who-may.fixture.js'
import { oneProgram } from './one-program.fixture.js'

const ref = (c: string) => `cas:sha256-${c.repeat(64)}`
const DAY = 24 * 3600 * 1000, RUNTIME = 'quickjs-ng@0.32.0'
const [admin, ann, bob, cas1, dan, eve] = ['a', 'b', 'c', 'd', 'e', 'f'].map(c => c.repeat(64)) as [string, string, string, string, string, string]
const whoMay = mayAll({ [admin]: ['bind', 'write'], ...Object.fromEntries([ann, bob, cas1, dan, eve].map(id => [id, ['write']])) })
interface State {
  readonly claims: Record<string, { readonly signer: string; readonly kind: string }>
  readonly challenges: Record<string, { readonly status: string }>
  readonly distrusted: Record<string, JsonValue>
  readonly branches: Record<string, { readonly current: { readonly claim?: string } }>
}
const sandbox = new QuickJsSandbox()
afterAll(() => sandbox.dispose())

/** A standard program as a page log binds it, with no kernel in between: what a command needs as the program declares it is not asked here. */
async function bound(moduleSpecifier: string, exportName: string, start: JsonValue = null) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), imports = await seedStandardModules(cas)
  let state = start, seq = 0
  return {
    state: () => state as unknown as State,
    async reduce(author: string, payload: JsonValue, { topics = {}, atMs = 10 * ++seq, guest = false, config }: { readonly topics?: Record<string, JsonValue>; readonly atMs?: number; readonly guest?: boolean; readonly config?: JsonValue } = {}): Promise<ReducerOutcome> {
      const result = await sandbox.invoke({
        imports, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID },
        moduleSpecifier, exportName, method: 'reduce', logId: 'ab'.repeat(32), state, payload, topics, topic: 't', whoMay, ...(config === undefined ? {} : { config }),
        tx: { opId: (++seq).toString(16).padStart(64, '0'), author, authorTimestampMs: atMs, operationId: `op-${seq}`, ...(guest ? { guest: { account: null } } : {}) },
        cas, casPartition: 'public', readOnly: false, maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 5_000_000,
      })
      if (!result.ok) throw new Error(`${result.code}: ${result.detail ?? ''}`)
      const outcome = result.value as ReducerOutcome
      if (outcome.ok && outcome.keep !== true) state = outcome.state
      return outcome
    },
  }
}
const builders = (start?: JsonValue) => bound('chronolog/builders', 'attestedBuilders', start)
const no = (code: string) => ({ ok: false, code })
const says = (output: string) => ({ action: 'claim', kind: 'build', drvRef: ref('1'), outputRef: ref(output), runtime: RUNTIME })
/** Ann claims that recipe 1 gives 2, and Bob got 3. */
async function disputed() {
  const vm = await builders()
  expect(await vm.reduce(admin, { action: 'configure', builders: [ann], verifiers: [cas1, dan] })).toMatchObject({ ok: true })
  expect(await vm.reduce(ann, says('2'))).toMatchObject({ ok: true })
  const [claim] = Object.keys(vm.state().claims) as [string]
  expect(await vm.reduce(bob, { action: 'challenge', claim, recomputedOutput: ref('3') })).toMatchObject({ ok: true })
  return { vm, claim, vote: (who: string, output: string) => vm.reduce(who, { action: 'vote', challenge: claim, outputRef: ref(output), runtime: RUNTIME }) }
}

describe('chronolog/builders on a page log', () => {
  it('a claim is of whoever wrote the command, and the same words of two people are two claims', async () => {
    const vm = await builders()
    for (const who of [ann, ann, bob]) expect(await vm.reduce(who, { ...says('2'), signer: eve })).toMatchObject({ ok: true })
    expect(Object.values(vm.state().claims).map(c => c.signer).sort()).toEqual([ann, bob])
    expect(await vm.reduce('9'.repeat(64), says('2'), { guest: true })).toMatchObject(no('guests'))
    expect(await vm.reduce('9'.repeat(64), says('2'), { guest: true, config: { guests: true } })).toMatchObject({ ok: true })
    for (const bad of [{ kind: 'audit' }, { drvRef: 'x' }, { outputRef: null }, { runtime: '' }]) expect(await vm.reduce(ann, { ...says('2'), ...bad })).toMatchObject(no('invalid_claim'))
  })

  it('takes no write without an action: the log couldn\'t tell what it needs', async () => {
    const vm = await builders()
    for (const who of [admin, ann]) expect(await vm.reduce(who, { builders: [ann] })).toMatchObject(no('unknown_builders_action'))
  })

  it('two verifiers who agree settle a challenge, and nobody else has a voice in it', async () => {
    const { vm, claim, vote } = await disputed()
    expect(await vote(ann, '2')).toMatchObject(no('party_cannot_verify'))
    expect(await vote(bob, '3')).toMatchObject(no('party_cannot_verify'))
    expect(await vote(eve, '3')).toMatchObject(no('verifier_not_eligible'))
    expect(await vote(cas1, '3')).toMatchObject({ ok: true })
    expect(await vote(cas1, '3')).toMatchObject(no('voted_already'))
    expect(vm.state().challenges[claim]!.status).toBe('open')
    expect(vm.state().distrusted).toEqual({})
    expect(await vote(dan, '3')).toMatchObject({ ok: true })
    expect(vm.state().challenges[claim]).toMatchObject({ status: 'claim-refuted', resolvedOutput: ref('3'), signer: ann, challenger: bob })
    expect(Object.keys(vm.state().distrusted)).toEqual([ann])
    expect(await vm.reduce(ann, says('4'))).toMatchObject(no('signer_distrusted'))
    expect(await vote(admin, '2')).toMatchObject(no('challenge_resolved'))
  })

  it('whoever challenges a true claim is the one who loses', async () => {
    const { vm, vote } = await disputed()
    await vote(cas1, '2')
    await vote(dan, '2')
    expect(Object.keys(vm.state().distrusted)).toEqual([bob])
  })

  it('a challenge names a claim that stands, of somebody else, and says something else', async () => {
    const { vm, claim } = await disputed()
    const challenge = (who: string, input: Record<string, JsonValue>) => vm.reduce(who, { action: 'challenge', claim, recomputedOutput: ref('3'), ...input })
    expect(await challenge(bob, { claim: 'f'.repeat(64) })).toMatchObject(no('claim_not_found'))
    expect(await challenge(bob, { claim: 'constructor' })).toMatchObject(no('claim_not_found'))
    expect(await challenge(bob, { recomputedOutput: ref('2') })).toMatchObject(no('invalid_recomputed_output'))
    expect(await challenge(ann, {})).toMatchObject(no('self_challenge'))
    expect(await challenge(eve, {})).toMatchObject(no('challenge_exists'))
    // A verdict that a writer brings along is none
    expect(await vm.reduce(bob, { action: 'prove', claim, verified: { status: 'step-invalid' } })).toMatchObject(no('unknown_builders_action'))
  })

  it('a settled one opens again only for something new, and then takes back what it did', async () => {
    const { vm, claim, vote } = await disputed()
    await vote(cas1, '3')
    await vote(dan, '3')
    const reopen = (who: string, input: Record<string, JsonValue> = {}) => vm.reduce(who, { action: 'reopen', challenge: claim, ...input })
    expect(await reopen(eve)).toMatchObject(no('reopen_not_new'))
    expect(await reopen(cas1, { outputRef: ref('2'), runtime: RUNTIME })).toMatchObject(no('reopen_not_new'))
    expect(await reopen(eve, { outputRef: ref('2'), runtime: RUNTIME })).toMatchObject(no('verifier_not_eligible'))
    // Whoever may bind is a verifier, and hasn't voted on it before
    expect(await reopen(admin, { outputRef: ref('2'), runtime: RUNTIME })).toMatchObject({ ok: true })
    expect(vm.state().challenges[claim]).toMatchObject({ status: 'open', votes: { [admin]: ref('2') } })
    expect(Object.keys(vm.state().distrusted)).toEqual([ann])
    await vote(cas1, '2')
    expect(vm.state().challenges[claim]!.status).toBe('claim-upheld')
    // Dan alone still says otherwise
    expect(Object.keys(vm.state().distrusted).sort()).toEqual([bob, dan])
  })

  it('a log says how many verifiers settle it, also by kind, and never fewer than two', async () => {
    const { vm, claim, vote } = await disputed()
    const configure = (input: Record<string, JsonValue>) => vm.reduce(admin, { action: 'configure', ...input })
    for (const verdict of [
      { need: 1 }, { need: 65 }, { need: 2, kinds: { execution: { need: 1 } } }, { need: 3, kinds: { build: { need: 1 } } }, { need: 2, kinds: { audit: { need: 2 } } },
      // One of the three who are named would do
      { need: [1, 4] }, { need: 2, kinds: { publication: { need: [1, 4] } } }, { need: 2, voteMs: 60_000 }, { need: [1, 2], of: 'voices', voteMs: 60_000 }, { need: 2, kinds: [] }, {}, null, 2,
    ] as JsonValue[]) expect(await configure({ verdict }), JSON.stringify(verdict)).toMatchObject(no('invalid_builders_input'))
    expect(await configure({ verdict: { need: 2, kinds: { build: { need: 3 } } } })).toMatchObject({ ok: true, events: [{ payload: { verdict: { need: 2, kinds: { build: { need: 3 } } } } }] })
    for (const who of [cas1, dan]) await vote(who, '3')
    expect(vm.state().challenges[claim]!.status).toBe('open')
    await vote(admin, '3')
    expect(vm.state().challenges[claim]!.status).toBe('claim-refuted')
  })

  it('a part of those who are named is never one voice, however few are left of them', async () => {
    const { vm, claim, vote } = await disputed()
    // Cas and Dan, without the two parties. More than a third of them is one
    expect(await vm.reduce(admin, { action: 'configure', verifiers: [cas1, dan, eve], verdict: { need: [1, 3] } })).toMatchObject({ ok: true })
    expect(await vm.reduce(admin, { action: 'configure', verifiers: [cas1, dan] })).toMatchObject({ ok: true })
    await vote(cas1, '3')
    expect(vm.state().challenges[claim]!.status).toBe('open')
    await vote(dan, '3')
    expect(vm.state().challenges[claim]!.status).toBe('claim-refuted')
  })

  it('nobody gets rid of a claim by making many: a new one takes the place of one of theirs that is a month old', async () => {
    const claims = Object.fromEntries(Array.from({ length: 256 }, (_, i) => [i.toString(16).padStart(64, '0'), { signer: ann, kind: 'build', drvRef: ref('1'), outputRef: ref('5'), runtime: `${i}`, atMs: i, opId: 'x' }]))
    const vm = await builders({ claims })
    expect(await vm.reduce(ann, says('2'), { atMs: 30 * DAY - 1 })).toMatchObject(no('claim_limit'))
    expect(await vm.reduce(bob, says('2'), { atMs: 30 * DAY - 1 })).toMatchObject({ ok: true })
    expect(await vm.reduce(ann, says('2'), { atMs: 30 * DAY })).toMatchObject({ ok: true })
    expect(Object.keys(vm.state().claims)).toHaveLength(257)
    expect(vm.state().claims['0'.repeat(64)]).toBeUndefined()
  })

  it('a claim that its author dated back stands as long as any other', async () => {
    const vm = await builders(), now = 100 * DAY
    expect(await vm.reduce(bob, says('3'), { atMs: now })).toMatchObject({ ok: true })
    expect(await vm.reduce(ann, says('2'), { atMs: 0 })).toMatchObject({ ok: true })
    const [lie] = Object.entries(vm.state().claims).find(([, c]) => c.signer === ann)!
    for (let i = 0; i < 255; i++) expect(await vm.reduce(ann, { ...says('5'), runtime: `${i}` }, { atMs: now })).toMatchObject({ ok: true })
    expect(await vm.reduce(ann, says('6'), { atMs: now })).toMatchObject(no('claim_limit'))
    expect(await vm.reduce(bob, { action: 'challenge', claim: lie, recomputedOutput: ref('3') }, { atMs: now })).toMatchObject({ ok: true })
  })
})

describe('chronolog/publications and a claim', () => {
  const publish = (more: Record<string, JsonValue> = {}) => ({
    action: 'publish', entry: 'index.html', treeRoot: ref('2'), derivation: ref('1'), files: [{ path: 'index.html', hash: '7'.repeat(64), size: 1, type: 'text/html' }], ...more,
  })
  it('takes a release from source with a claim that stands in $builders, or by the publisher\'s own word where there are no builders', async () => {
    const vm = await builders()
    await vm.reduce(admin, { action: 'configure', builders: [ann] })
    for (const who of [ann, eve]) await vm.reduce(who, { ...says('2'), kind: 'publication' })
    await vm.reduce(ann, says('2'))
    const claims = Object.entries(vm.state().claims)
    const by = (who: string, kind = 'publication') => claims.find(([, c]) => c.signer === who && c.kind === kind)![0]
    const topics = { $builders: vm.state() as unknown as JsonValue }, page = await bound('chronolog/publications', 'signedReleases')
    const tries = (more: Record<string, JsonValue>, given: Record<string, JsonValue> = topics) => page.reduce(admin, publish(more), { topics: given })
    expect(await tries({})).toMatchObject(no('publication_claim_required'))
    expect(await tries({ claim: 'f'.repeat(64) })).toMatchObject(no('publication_claim_not_found'))
    expect(await tries({ claim: by(ann, 'build') })).toMatchObject(no('publication_claim_mismatch'))
    expect(await tries({ claim: by(ann), treeRoot: ref('3') })).toMatchObject(no('publication_claim_mismatch'))
    expect(await tries({ claim: by(eve) })).toMatchObject(no('publication_claim_signer'))
    expect(await tries({ claim: by(ann) }, { $builders: { ...topics.$builders as object, distrusted: { [ann]: {} } } })).toMatchObject(no('publication_claim_signer_distrusted'))
    expect(await tries({ claim: by(ann) })).toMatchObject({ ok: true })
    expect(page.state().branches['main']!.current).toMatchObject({ derivation: ref('1'), claim: by(ann) })
    expect(await tries({ claim: by(ann) }, {})).toMatchObject(no('publication_claim_not_found'))
    expect(await tries({}, {})).toMatchObject({ ok: true })
    expect(page.state().branches['main']!.current.claim).toBeUndefined()
  })
})

it('with `policy.word`, that word and not `bind` says who builds, and verifies without being listed', async () => {
  const KIM = '1'.repeat(64), config = { policy: { word: 'app.keeper' } }
  const table = { [admin]: ['bind', 'write'], [KIM]: ['write', 'app.keeper'], [ann]: ['write'], [bob]: ['write'] }
  const program = await oneProgram('chronolog/builders', 'attestedBuilders', table)
  try {
    const send = (who: string, payload: { readonly action: string } & Record<string, JsonValue>, state: JsonValue = null) =>
      program.asked(who, payload.action, payload, { state, config })
    const configure = (who: string) => send(who, { action: 'configure', builders: [ann] })
    expect(await configure(admin)).toMatchObject(no('AUTHORITY_ASK:app.keeper@topic:t'))
    expect(await configure(KIM)).toMatchObject({ ok: true })
    const claimed = (await send(ann, says('2'))).state!
    const [claim] = Object.keys((claimed as unknown as State).claims) as [string]
    const challenged = (await send(bob, { action: 'challenge', claim, recomputedOutput: ref('3') }, claimed)).state!
    const vote = (who: string) => send(who, { action: 'vote', challenge: claim, outputRef: ref('3'), runtime: RUNTIME }, challenged)
    expect(await vote(admin)).toMatchObject(no('verifier_not_eligible'))
    expect(await vote(KIM)).toMatchObject({ ok: true })
  } finally { program.dispose() }
})

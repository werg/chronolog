/** Runs that somebody else makes, in `chronolog/builders` (docs/DERIVATIONS.md "Runs that somebody else makes"). In every order of entries: packages/verify/src/run-requests.property.test.ts. */
import { afterAll, describe, expect, it } from 'vitest'
import type { JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { runRequestId, saidUndelivered, type RunRequest } from '../../../derivations/src/runs.js'
import { CAS_BUILTIN_ID, CRYPTO_BUILTIN_ID, QuickJsSandbox } from '../quickjs-sandbox.js'
import type { ReducerOutcome } from '../reducer-types.js'
import { seedStandardModules } from '../std-modules.js'
import { mayAll } from '../who-may.fixture.js'

const MINUTE = 60_000, DAY = 24 * 60 * MINUTE, NOW = 1_000 * DAY, RUNTIME = 'wasm-os@1'
const ref = (c: string) => `cas:sha256-${c.repeat(64)}`
const [admin, ann, bob, cas1, dan, eve] = ['a', 'b', 'c', 'd', 'e', 'f'].map(c => c.repeat(64)) as [string, string, string, string, string, string]
const whoMay = mayAll({ [admin]: ['bind', 'write'], ...Object.fromEntries([ann, bob, cas1, dan, eve].map(id => [id, ['write']])) })
const KEY = Buffer.alloc(1_184, 7).toString('base64')
/** What is claimed: a result of one digit, and its units. */
const gave = (c: string, units = 5) => c.repeat(64) + units.toString(16).padStart(16, '0')
const UNDELIVERED = Buffer.from(saidUndelivered()).toString('hex')
const no = (code: string) => ({ ok: false, code }), ok = { ok: true }
interface Claim { readonly signer: string; readonly kind: string; readonly atMs: number; readonly untilMs: number; readonly output: string }
interface State {
  readonly claims: Record<string, Claim>
  readonly requests: Record<string, { readonly phase: string; readonly claim?: string }>
  readonly challenges: Record<string, { readonly status: string }>
  readonly distrusted: Record<string, JsonValue>
  readonly executors: Record<string, JsonValue>
}
const sandbox = new QuickJsSandbox()
afterAll(() => sandbox.dispose())

/** Ann asks, and Eve runs things. The verifiers are Cas and Dan, and Admin may bind. */
async function builders({ start = null, served = true }: { readonly start?: JsonValue; readonly served?: boolean } = {}) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), imports = await seedStandardModules(cas)
  let state = start, seq = 0
  const call = async (method: 'reduce' | 'query', author: string, payload: JsonValue, atMs: number, guest: boolean) => {
    const result = await sandbox.invoke({
      imports, builtins: { 'chronolog:crypto': CRYPTO_BUILTIN_ID, 'chronolog:cas': CAS_BUILTIN_ID }, moduleSpecifier: 'chronolog/builders', exportName: 'attestedBuilders', method,
      logId: 'ab'.repeat(32), state, payload, topics: {}, topic: 't', whoMay,
      ...(method === 'query' ? {} : { tx: { opId: (++seq).toString(16).padStart(64, '0'), author, authorTimestampMs: atMs, operationId: `op-${seq}`, ...(guest ? { guest: { account: null } } : {}) } }),
      cas, casPartition: 'public', readOnly: method === 'query', maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 20_000_000,
    })
    if (!result.ok) throw new Error(`${result.code}: ${result.detail ?? ''}`)
    return result
  }
  const vm = {
    state: () => state as unknown as State,
    async send(author: string, action: string, input: Record<string, JsonValue>, atMs = NOW, guest = false): Promise<ReducerOutcome> {
      const { value } = await call('reduce', author, { action, ...input }, atMs, guest), outcome = value as ReducerOutcome
      if (outcome.ok && outcome.keep !== true) state = outcome.state
      return outcome
    },
    ask: async (input: JsonValue): Promise<unknown> => (await call('query', ann, input, 0, false)).value,
    request: (n = 0, more: Record<string, JsonValue> = {}): RunRequest => ({
      format: 'chronolog-run-request/v1', run: n.toString(16).padStart(64, '0'), work: ref('1'), sealed: true, maxFuel: 100, runs: { mode: 'trusted', executor: eve }, ...more,
    }) as unknown as RunRequest,
    async asks(n = 0, atMs = NOW, deadlineMs = atMs + DAY, by = ann): Promise<string> {
      const request = vm.request(n)
      expect(await vm.send(by, 'request', { request: request as unknown as JsonValue, deadlineMs }, atMs)).toMatchObject(ok)
      return runRequestId(request)
    },
    claim: (id: string, more: Record<string, JsonValue> = {}, atMs = NOW, by = eve): Promise<ReducerOutcome> =>
      vm.send(by, 'claim', { kind: 'execution', drvRef: id, outputRef: gave('2'), mode: 'trusted', output: ref('3'), runtime: RUNTIME, ...more }, atMs),
    stateOf: async (id: string, atMs?: number): Promise<string | undefined> => (await vm.ask({ kind: 'request', id, ...(atMs === undefined ? {} : { atMs }) }) as { state: string } | null)?.state,
    claimOf: (id: string): string => vm.state().requests[id]!.claim!,
  }
  if (served) {
    expect(await vm.send(admin, 'configure', { verifiers: [cas1, dan] })).toMatchObject(ok)
    expect(await vm.send(eve, 'serve', { key: KEY, maxFuel: 100 })).toMatchObject(ok)
  }
  return vm
}
type Vm = Awaited<ReturnType<typeof builders>>

describe('asking', () => {
  it('names a request as everybody else does (`runRequestId`), and nobody else\'s form of it', async () => {
    const vm = await builders(), id = await vm.asks()
    expect(Object.keys(vm.state().requests)).toEqual([id])
    for (const more of [{ run: 'x' }, { work: 'x' }, { sealed: 1 }, { maxFuel: 0 }, { maxFuel: 1.5 }, { runs: { mode: 'split', executor: eve } }, { runs: { mode: 'trusted', executor: eve, price: 1 } }, { format: 'v2' }, { more: 1 }]) {
      expect(await vm.send(ann, 'request', { request: vm.request(1, more) as unknown as JsonValue, deadlineMs: NOW + DAY }), JSON.stringify(more)).toMatchObject(no('invalid_request'))
    }
    for (const deadlineMs of [null, '1', 1.5, NOW + 30 * DAY + 1]) expect(await vm.send(ann, 'request', { request: vm.request(1) as unknown as JsonValue, deadlineMs })).toMatchObject(no('invalid_request'))
  })

  it('is refused where the executor doesn\'t offer it, or it stands already', async () => {
    const vm = await builders(), id = await vm.asks()
    const ask = (more: Record<string, JsonValue> = {}, atMs = NOW, deadlineMs = NOW + DAY, by = ann) => vm.send(by, 'request', { request: vm.request(0, more) as unknown as JsonValue, deadlineMs }, atMs)
    expect(await ask({ runs: { mode: 'trusted', executor: bob } })).toMatchObject(no('executor_unknown'))
    expect(await ask({ maxFuel: 101 })).toMatchObject(no('fuel_over'))
    expect(await ask({ run: '9'.repeat(64) }, NOW + DAY)).toMatchObject(no('deadline_passed'))
    expect(await ask({}, NOW, NOW + 2 * DAY, bob)).toMatchObject(no('request_exists'))
    // Once it is late it can be asked again
    expect(await ask({}, NOW + DAY, NOW + 2 * DAY)).toMatchObject(ok)
    expect(await vm.claim(id, {}, NOW + DAY)).toMatchObject(ok)
    expect(await ask({}, NOW + 9 * DAY, NOW + 10 * DAY)).toMatchObject(no('request_exists'))
  })

  it('an asker has 64 open at a time, and all together 1,024 without a claim, of which ended ones make room', async () => {
    const vm = await builders(), ids: string[] = []
    for (let n = 0; n < 64; n++) ids.push(await vm.asks(n))
    const one = (by: string, atMs = NOW) => vm.send(by, 'request', { request: vm.request(99) as unknown as JsonValue, deadlineMs: atMs + DAY }, atMs)
    expect(await one(ann)).toMatchObject(no('request_limit'))
    expect(await vm.send(eve, 'refuse', { request: ids[0]!, code: 'busy' })).toMatchObject(ok)
    expect(await one(ann)).toMatchObject(ok)
    // A full house: all open, and then over
    const row = { request: vm.request(0) as unknown as JsonValue, deadlineMs: NOW + DAY, opId: 'x', openings: {}, phase: 'open' }
    const requests = Object.fromEntries(Array.from({ length: 1_024 }, (_, n) => [n.toString(16).padStart(64, '0'), { ...row, asker: n.toString(16).padStart(64, '0'), askedAtMs: n }]))
    const full = await builders({ start: { requests }, served: false })
    expect(await full.send(eve, 'serve', { key: KEY, maxFuel: 100 })).toMatchObject(ok)
    const fresh = (atMs: number) => full.send(ann, 'request', { request: full.request(5_000) as unknown as JsonValue, deadlineMs: atMs + DAY }, atMs)
    expect(await fresh(NOW)).toMatchObject(no('request_limit'))
    expect(await fresh(NOW + DAY)).toMatchObject(ok)
    expect(Object.keys(full.state().requests)).toHaveLength(1_024)
    expect(full.state().requests['0'.repeat(64)]).toBeUndefined()
  }, 120_000)

  it('serving: a key of the right size, up to 256 executors, and an end to it', async () => {
    const vm = await builders()
    for (const input of [{ key: KEY.slice(4), maxFuel: 1 }, { key: `${KEY.slice(0, -2)}B=`, maxFuel: 1 }, { key: 7, maxFuel: 1 }, { maxFuel: 1 }, { key: KEY, maxFuel: 0 }, { key: KEY }]) expect(await vm.send(bob, 'serve', input as Record<string, JsonValue>)).toMatchObject(no('invalid_executor'))
    expect(await vm.ask({ kind: 'executors' })).toMatchObject({ [eve]: { key: KEY, maxFuel: 100 } })
    expect(await vm.send(eve, 'serve', { key: null })).toMatchObject(ok)
    expect(await vm.ask({ kind: 'executors' })).toEqual({})
    const ids = Array.from({ length: 256 }, (_, n) => n.toString(16).padStart(64, '0')), executors = Object.fromEntries(ids.map(id => [id, { key: KEY, maxFuel: 1, atMs: 0, opId: 'x' }]))
    const full = await builders({ start: { executors }, served: false })
    expect(await full.send(eve, 'serve', { key: KEY, maxFuel: 100 })).toMatchObject(no('executor_limit'))
    const bad = await builders({ start: { executors, distrusted: { [ids[3]!]: { by: [], revokedRoles: [] } } }, served: false })
    expect(await bad.send(eve, 'serve', { key: KEY, maxFuel: 100 })).toMatchObject(ok)
    expect(bad.state().executors[ids[3]!]).toBeUndefined()
  })

  it('guests and the distrusted have no part in it', async () => {
    const vm = await builders(), guest = '9'.repeat(64)
    for (const action of ['serve', 'request', 'refuse', 'open', 'missing', 'show']) expect(await vm.send(guest, action, {}, NOW, true)).toMatchObject(no('guests'))
    const marked = await builders({ start: { distrusted: { [eve]: { by: [], revokedRoles: [] } }, executors: { [eve]: { key: KEY, maxFuel: 100, atMs: 0, opId: 'x' } } }, served: false })
    for (const action of ['serve', 'request']) expect(await marked.send(eve, action, {})).toMatchObject(no('signer_distrusted'))
    expect(await marked.send(ann, 'request', { request: marked.request() as unknown as JsonValue, deadlineMs: NOW + DAY })).toMatchObject(no('executor_distrusted'))
    expect(await marked.ask({ kind: 'executors' })).toEqual({})
  })
})

describe('claiming', () => {
  it('counts from the executor, as it was asked, once', async () => {
    const vm = await builders(), id = await vm.asks()
    for (const more of [{ outputRef: ref('2') }, { outputRef: UNDELIVERED }, { output: null }, { mode: 1 }, { runtime: '' }, { drvRef: ref('1') }]) expect(await vm.claim(id, more as Record<string, JsonValue>), JSON.stringify(more)).toMatchObject(no('invalid_claim'))
    expect(await vm.claim('9'.repeat(64))).toMatchObject(no('request_not_found'))
    expect(await vm.claim(id, {}, NOW, bob)).toMatchObject(no('not_the_executor'))
    expect(await vm.claim(id, { mode: 'split' })).toMatchObject(no('other_mode'))
    for (const units of [gave('2', 101), `${'2'.repeat(64)}8000000000000000`]) expect(await vm.claim(id, { outputRef: units })).toMatchObject(no('units_over'))
    const claimed = await vm.claim(id, { outputRef: gave('2', 100) })
    expect(claimed).toMatchObject({ ok: true, events: [{ topic: '$builders.claimed', payload: { kind: 'execution', signer: eve, drvRef: id, output: ref('3') } }] })
    const before = vm.state()
    expect(await vm.claim(id, { outputRef: gave('2', 100) })).toMatchObject(ok)
    expect(vm.state()).toEqual(before)
    for (const more of [{ outputRef: gave('3') }, { outputRef: gave('2', 100), output: ref('4') }]) expect(await vm.claim(id, more)).toMatchObject(no('claimed_already'))
    expect(await vm.send(eve, 'refuse', { request: id, code: 'busy' })).toMatchObject(no('claimed_already'))
  })

  it('counts in the last moment before the deadline, and not at it', async () => {
    const vm = await builders(), id = await vm.asks(), end = NOW + DAY
    expect(await vm.claim(id, {}, end)).toMatchObject(no('late'))
    expect(await vm.send(eve, 'refuse', { request: id, code: 'busy' }, end)).toMatchObject(no('late'))
    expect([await vm.stateOf(id), await vm.stateOf(id, end - 1), await vm.stateOf(id, end)]).toEqual(['open', 'open', 'late'])
    expect(await vm.ask({ kind: 'requests', state: 'late', atMs: end })).toMatchObject([{ id, asker: ann, executor: eve }])
    // Without a time nobody can say so
    expect(await vm.ask({ kind: 'requests', state: 'late' })).toBeNull()
    expect(await vm.claim(id, {}, end - 1)).toMatchObject(ok)
  })

  it('a refusal ends it', async () => {
    const vm = await builders(), id = await vm.asks()
    expect(await vm.send(eve, 'refuse', { request: '9'.repeat(64), code: 'busy' })).toMatchObject(no('request_not_found'))
    expect(await vm.send(bob, 'refuse', { request: id, code: 'busy' })).toMatchObject(no('not_the_executor'))
    expect(await vm.send(eve, 'refuse', { request: id, code: 'tired' })).toMatchObject(no('invalid_refusal'))
    expect(await vm.send(eve, 'refuse', { request: id, code: 'too_much' })).toMatchObject(ok)
    expect(await vm.ask({ kind: 'request', id })).toMatchObject({ state: 'refused', code: 'too_much' })
    expect(await vm.claim(id)).toMatchObject(no('request_refused'))
    expect(await vm.send(eve, 'refuse', { request: id, code: 'busy' })).toMatchObject(no('request_refused'))
  })

  it('256 claims, and the oldest whose time is over makes room with its request, but never one in dispute', async () => {
    const rows = Array.from({ length: 256 }, (_, n) => n.toString(16).padStart(64, '0'))
    const claims = Object.fromEntries(rows.map((id, n) => [id, { signer: eve, kind: 'execution', drvRef: id, outputRef: gave('2'), runtime: RUNTIME, mode: 'trusted', output: ref('3'), atMs: NOW - DAY + n, untilMs: NOW + n, asked: 'no', opId: 'x' }]))
    const vm = await builders(), requests = Object.fromEntries(rows.map(id => [id, { request: vm.request(0) as unknown as JsonValue, asker: ann, deadlineMs: NOW, askedAtMs: 0, opId: 'x', openings: {}, phase: 'claimed', claim: id }]))
    const full = await builders({ start: { claims, requests, challenges: { [rows[0]!]: { status: 'open', challenger: bob } }, executors: { [eve]: { key: KEY, maxFuel: 100, atMs: 0, opId: 'x' } } }, served: false })
    const id = await full.asks(1, NOW - MINUTE)
    expect(await full.claim(id, {}, NOW)).toMatchObject(no('claim_limit'))
    // What they claim otherwise has room of its own
    expect(await full.send(eve, 'claim', { kind: 'build', drvRef: ref('1'), outputRef: ref('2'), runtime: RUNTIME })).toMatchObject(ok)
    expect(await full.claim(id, {}, NOW + 1)).toMatchObject(ok)
    expect([full.state().claims[rows[0]!] !== undefined, full.state().claims[rows[1]!], full.state().requests[rows[1]!]]).toEqual([true, undefined, undefined])
    expect(Object.values(full.state().claims).filter(c => c.kind === 'execution')).toHaveLength(256)
  })
})

describe('what comes of a claim', () => {
  it('is accepted when its window is over, by whoever brings the time', async () => {
    const vm = await builders(), id = await vm.asks()
    await vm.claim(id)
    expect([await vm.stateOf(id), await vm.stateOf(id, NOW + DAY - 1), await vm.stateOf(id, NOW + DAY)]).toEqual(['claimed', 'claimed', 'accepted'])
    expect(await vm.send(admin, 'configure', { executionWindowMs: MINUTE })).toMatchObject(ok)
    for (const executionWindowMs of [MINUTE - 1, 30 * DAY + 1, 1.5, '1']) expect(await vm.send(admin, 'configure', { executionWindowMs })).toMatchObject(no('invalid_builders_input'))
    const next = await vm.asks(1)
    await vm.claim(next)
    expect([await vm.stateOf(next, NOW + MINUTE), await vm.stateOf(id, NOW + MINUTE)]).toEqual(['accepted', 'claimed'])
  })

  it('a claim dated back has its whole window from the last one before it', async () => {
    const vm = await builders(), [a, b] = [await vm.asks(1), await vm.asks(2)]
    await vm.claim(a, {}, NOW + MINUTE)
    await vm.claim(b, {}, NOW)
    expect(vm.state().claims[vm.claimOf(b)]!.untilMs).toBe(NOW + MINUTE + DAY)
  })

  /** Bob says it gives 4, and the verifiers say what they got. */
  const settled = async (vm: Vm, id: string, votes: readonly string[], recomputedOutput = gave('4')) => {
    const claim = vm.claimOf(id)
    expect(await vm.send(bob, 'challenge', { claim, recomputedOutput })).toMatchObject(ok)
    expect(await vm.stateOf(id, NOW + 9 * DAY)).toBe('disputed')
    for (const [i, outputRef] of votes.entries()) expect(await vm.send([cas1, dan][i]!, 'vote', { challenge: claim, outputRef, runtime: RUNTIME })).toMatchObject(ok)
    return vm.state().challenges[claim]
  }
  it.each([
    ['refuted', ['4', '4'], 'claim-refuted', 'refuted', [eve]],
    ['upheld', ['2', '2'], 'claim-upheld', 'accepted', [bob]],
    ['both wrong', ['7', '7'], 'both-refuted', 'refuted', [bob, eve]],
    ['one voice alone', ['4'], 'open', 'disputed', []],
  ] as const)('a dispute: %s', async (_, votes, status, state, distrusted) => {
    const vm = await builders(), id = await vm.asks()
    await vm.claim(id)
    // It is the verifiers' word, and says so
    expect(await settled(vm, id, votes.map(v => gave(v)))).toMatchObject({ status, kind: 'execution', ...(status === 'open' ? {} : { basis: 'claimed' }) })
    expect([await vm.stateOf(id, NOW + 9 * DAY), Object.keys(vm.state().distrusted).sort()]).toEqual([state, distrusted])
  })

  it('whoever was shown wrong once has no other claim accepted, until pardoned', async () => {
    const vm = await builders(), [a, b] = [await vm.asks(1), await vm.asks(2)]
    await vm.claim(a)
    await vm.claim(b, { outputRef: gave('5') })
    await settled(vm, a, [gave('4'), gave('4')])
    expect(await vm.stateOf(b, NOW + 9 * DAY)).toBe('doubted')
    expect(await vm.send(admin, 'pardon', { signer: eve })).toMatchObject(ok)
    expect([await vm.stateOf(a, NOW + 9 * DAY), await vm.stateOf(b, NOW + 9 * DAY)]).toEqual(['refuted', 'accepted'])
  })

  it('neither party votes, outputs have the form of their kind, and `ff` says that the output can\'t be had', async () => {
    const vm = await builders(), id = await vm.asks()
    await vm.claim(id)
    const claim = vm.claimOf(id)
    expect(await vm.send(bob, 'challenge', { claim, recomputedOutput: ref('4') })).toMatchObject(no('invalid_recomputed_output'))
    expect(await settled(vm, id, [], UNDELIVERED)).toMatchObject({ status: 'open' })
    for (const who of [eve, bob]) expect(await vm.send(who, 'vote', { challenge: claim, outputRef: gave('2'), runtime: RUNTIME })).toMatchObject(no('party_cannot_verify'))
    expect(await vm.send(cas1, 'vote', { challenge: claim, outputRef: ref('2'), runtime: RUNTIME })).toMatchObject(no('invalid_vote'))
    for (const who of [cas1, dan]) expect(await vm.send(who, 'vote', { challenge: claim, outputRef: UNDELIVERED, runtime: RUNTIME })).toMatchObject(ok)
    expect(await vm.stateOf(id)).toBe('refuted')
  })

  it('execution can take more voices than builds', async () => {
    const vm = await builders(), id = await vm.asks()
    expect(await vm.send(admin, 'configure', { verdict: { need: 2, kinds: { execution: { need: 3 } } } })).toMatchObject(ok)
    await vm.claim(id)
    expect(await settled(vm, id, [gave('4'), gave('4')])).toMatchObject({ status: 'open' })
    expect(await vm.send(admin, 'vote', { challenge: vm.claimOf(id), outputRef: gave('4'), runtime: RUNTIME })).toMatchObject(ok)
    expect(await vm.stateOf(id)).toBe('refuted')
    await vm.send(ann, 'claim', { kind: 'build', drvRef: ref('1'), outputRef: ref('2'), runtime: RUNTIME })
    const [build] = Object.entries(vm.state().claims).find(([, c]) => c.kind === 'build')!
    expect(await vm.send(admin, 'challenge', { claim: build, recomputedOutput: ref('3') })).toMatchObject(ok)
    for (const who of [cas1, dan]) expect(await vm.send(who, 'vote', { challenge: build, outputRef: ref('3'), runtime: RUNTIME })).toMatchObject(ok)
    expect(vm.state().challenges[build]!.status).toBe('claim-refuted')
  })

  it('a refuted claim goes when its challenge leaves the history, and never looks accepted', async () => {
    const vm = await builders(), id = await vm.asks()
    await vm.claim(id)
    const claim = vm.claimOf(id), old = Object.fromEntries(Array.from({ length: 256 }, (_, n) => [n.toString(16).padStart(64, '0'), { id: 'x', kind: 'build', status: 'claim-upheld', resolvedAtMs: NOW + 1, votes: {} }]))
    await settled(vm, id, [gave('4'), gave('4')])
    const full = await builders({ start: { ...vm.state(), challenges: { ...vm.state().challenges, ...old } } as unknown as JsonValue, served: false })
    await full.send(ann, 'claim', { kind: 'build', drvRef: ref('1'), outputRef: ref('2'), runtime: RUNTIME })
    const [build] = Object.entries(full.state().claims).find(([, c]) => c.kind === 'build')!
    await full.send(admin, 'challenge', { claim: build, recomputedOutput: ref('3') }, NOW + 2)
    for (const who of [cas1, dan]) expect(await full.send(who, 'vote', { challenge: build, outputRef: ref('3'), runtime: RUNTIME }, NOW + 2)).toMatchObject(ok)
    expect([full.state().challenges[claim], full.state().claims[claim], full.state().requests[id]]).toEqual([undefined, undefined, undefined])
  })
})

describe('the output that nobody gets', () => {
  it('is asked for by the asker, once, and silence loses', async () => {
    const vm = await builders(), id = await vm.asks(), missing = (by = ann, atMs = NOW) => vm.send(by, 'missing', { request: id }, atMs)
    expect(await vm.send(ann, 'missing', { request: '9'.repeat(64) })).toMatchObject(no('request_not_found'))
    expect(await missing()).toMatchObject(no('not_claimed'))
    await vm.claim(id)
    expect(await missing(bob)).toMatchObject(no('not_a_party'))
    expect(await missing(ann, NOW + DAY)).toMatchObject(no('late'))
    expect(await missing(ann, NOW + DAY - 1)).toMatchObject(ok)
    expect(await missing()).toMatchObject(no('asked_already'))
    const end = NOW + 2 * DAY - 1
    expect([await vm.stateOf(id, end - 1), await vm.stateOf(id, end)]).toEqual(['claimed', 'withheld'])
    expect(await vm.send(eve, 'show', { request: id, output: ref('3') }, end)).toMatchObject(no('late'))
  })

  it('shown in time, it stands again with a whole window', async () => {
    const vm = await builders(), id = await vm.asks(), show = (by = eve, output: JsonValue = ref('5'), atMs = NOW) => vm.send(by, 'show', { request: id, output }, atMs)
    expect(await show()).toMatchObject(no('not_asked'))
    await vm.claim(id)
    expect(await show()).toMatchObject(no('not_asked'))
    await vm.send(ann, 'missing', { request: id })
    expect(await show(ann)).toMatchObject(no('not_the_executor'))
    expect(await show(eve, 'x')).toMatchObject(no('invalid_output'))
    expect(await show(eve, ref('5'), NOW + MINUTE)).toMatchObject(ok)
    expect(vm.state().claims[vm.claimOf(id)]).toMatchObject({ output: ref('5'), untilMs: NOW + MINUTE + DAY })
    expect([await vm.stateOf(id, NOW + DAY), await vm.stateOf(id, NOW + MINUTE + DAY)]).toEqual(['claimed', 'accepted'])
    // Who got garbage has it judged
    expect(await vm.send(ann, 'missing', { request: id })).toMatchObject(no('asked_already'))
    expect(await vm.send(ann, 'challenge', { claim: vm.claimOf(id), recomputedOutput: UNDELIVERED })).toMatchObject(ok)
  })

  it('asker and executor can show a sealed request to checkers', async () => {
    const vm = await builders(), id = await vm.asks()
    expect(await vm.send(ann, 'open', { request: '9'.repeat(64), opening: ref('6') })).toMatchObject(no('request_not_found'))
    expect(await vm.send(bob, 'open', { request: id, opening: ref('6') })).toMatchObject(no('not_a_party'))
    expect(await vm.send(ann, 'open', { request: id, opening: 'x' })).toMatchObject(no('invalid_opening'))
    expect(await vm.send(ann, 'open', { request: id, opening: ref('6') })).toMatchObject(ok)
    expect(await vm.send(eve, 'open', { request: id, opening: ref('7') })).toMatchObject(ok)
    expect(await vm.ask({ kind: 'request', id })).toMatchObject({ openings: { asker: ref('6'), executor: ref('7') } })
    const open = vm.request(1, { sealed: false })
    await vm.send(ann, 'request', { request: open as unknown as JsonValue, deadlineMs: NOW + DAY })
    expect(await vm.send(ann, 'open', { request: runRequestId(open), opening: ref('6') })).toMatchObject(no('invalid_opening'))
  })
})

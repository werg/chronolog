/**
 * A state that the log knows only as commitments (docs/PRIVATE_STATE.md): the programs that are proved, in sealed runs, and the program that keeps the state.
 * The one thing that is stood in for is the check of the receipt: `checker` checks all else that `zk verify` does.
 */
import { readFileSync } from 'node:fs'
import { bytesToBase64, bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { JsonValue } from '@chronolog/protocol'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import type { DeriveHost } from '../../materializer/src/derive-bridge.js'
import { QuickJsSandbox } from '../../materializer/src/quickjs-sandbox.js'
import { DEFAULT_RUNTIME_MANIFEST } from '../../protocol/src/reducers.js'
import { seedStandardModules } from '../../materializer/src/std-modules.js'
import { WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '../../materializer/src/wasi-proc-v3.js'
import { openWasiProcessFields, parseWasiProcessSealedJournal, readWasiProcessOpenings, runWasiProcessForProof, type WasiProcessOpening } from '../../materializer/src/wasi-process-proof.js'
import { advanceInput, privateHead, privateNote, privateNoteMark, privateNoteOwner, privateStateRun, spendInput } from './private-state.js'
import { PRIVATE_BALANCE_REF, PRIVATE_NOTES_REF } from './sealed-programs.generated.js'

const LOG = '12'.repeat(32), ANN = 'aa'.repeat(32), BEN = 'bb'.repeat(32), CHECKER = `cas:sha256-${'c'.repeat(64)}`
const BUILTINS = Object.fromEntries(['crypto', 'blob', 'prolly'].map(name => [`chronolog:${name}`, DEFAULT_RUNTIME_MANIFEST.builtins[`chronolog:${name}`]]))
const h = (n: number) => n.toString(16).padStart(64, '0')
const amount = (n: bigint) => { const out = new Uint8Array(8); new DataView(out.buffer).setBigUint64(0, n, true); return out }

const checker: DeriveHost = {
  answer({ fn, inputs }) {
    const { args, stdin } = inputs as { args: string[]; stdin: string }, { journal, openings } = JSON.parse(stdin) as { journal: string; openings: WasiProcessOpening[] }
    expect([fn, ...args.slice(0, 5)]).toEqual([CHECKER, 'zk', 'verify', '-', '--json', '--purpose'])
    const statement = parseWasiProcessSealedJournal(journal)
    const refused = statement.purpose !== args[5]
    const opened = Object.fromEntries(Object.entries(readWasiProcessOpenings(statement, openings)).map(([field, value]) => [field, new TextDecoder().decode(value)]))
    return { output: refused ? { exitCode: 1, stdout: '', stderr: 'zk: the proof is for something else (--purpose)\n' } : { exitCode: 0, stdout: `${JSON.stringify({ purpose: statement.purpose, opened })}\n`, stderr: '' } }
  },
  resolve: () => Promise.reject(new Error('it answers at once')),
}

/** A topic with the module, and whoever proves for it. */
async function topicOf(name: 'private-balance' | 'private-notes', state: JsonValue, topic = 'purse', counts = name === 'private-notes' ? PRIVATE_NOTES_REF : PRIVATE_BALANCE_REF, by: JsonValue = { checker: CHECKER }) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), imports = await seedStandardModules(cas), sandbox = new QuickJsSandbox()
  const program = casRef((await putBlobDag(cas, new Uint8Array(readFileSync(new URL(`../wasm/${name}.wasm`, import.meta.url))), 'public')).hash)
  let now = state, seq = 0
  const invoke = async (method: 'reduce' | 'query', author: string, intent: string, payload: JsonValue) => {
    const opId = h(++seq)
    const res = await sandbox.invoke({
      imports, builtins: BUILTINS, moduleSpecifier: 'chronolog/private-state', exportName: 'default', method, logId: LOG, state: now, payload, topics: { [topic]: now }, derive: checker,
      config: { program: counts, ...by as object, adds: 'publisher' },
      tx: { logId: LOG, author, authorTimestampMs: 1, operationId: opId, opId, intent, updates: [{ topic, input: payload, intent }], updateIndex: 0, visibility: 'public' },
      authorityGrants: { [ANN]: ['publisher'] }, cas, casPartition: 'public', readOnly: false, maxMemoryBytes: 32 * 1024 * 1024, maxFuel: 50_000_000,
    } as unknown as Parameters<QuickJsSandbox['invoke']>[0])
    if (!res.ok) throw new Error(JSON.stringify(res))
    return res.value
  }
  /** Runs the program sealed and gives its proof but for the receipt, or why it refused. */
  const prove = async (stdin: Uint8Array, { author = ANN, says, at = topic, opens }: { author?: string; says?: JsonValue; at?: string; opens?: readonly string[] } = {}) => {
    const to = privateStateRun({ log: LOG, topic: at, author, ...(says === undefined ? {} : { says }) }), salt = new Uint8Array(32).fill(7 + seq)
    const run = await runWasiProcessForProof({
      cas, descriptor: { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxFuel: 100_000_000, maxMemoryBytes: 16 * 65536 },
      inputs: { args: [...to.args], timeMs: 0, intentId: 'x', stdinBase64: bytesToBase64(stdin) }, context: {}, partition: 'public', salt, purpose: to.purpose,
    })
    const { exitCode, stderr } = run.output as { exitCode: number; stderr: string }
    const openings = openWasiProcessFields(salt, run.sealed!.values, (opens ?? to.opens) as typeof to.opens)
    return { why: exitCode === 0 ? null : stderr, fuel: run.statement.fuel.used, id: bytesToHex(sha256Sync(utf8(run.journal))), proof: casRef((await putBlobDag(cas, utf8(JSON.stringify({ journal: run.journal, openings })), 'public')).hash) }
  }
  const send = async (intent: string, payload: JsonValue, author = ANN): Promise<string> => {
    const out = await invoke('reduce', author, intent, payload) as { ok: boolean; code: string; state: JsonValue }
    if (out.ok) now = out.state
    return out.ok ? 'ok' : out.code
  }
  return { send, prove, state: () => now as Record<string, JsonValue>, query: (payload: JsonValue) => invoke('query', ANN, 'query', payload) }
}

describe('a private state with one head', () => {
  const first = { key: h(1), state: amount(100n) }, takes = (n: bigint, nextKey = h(2)) => advanceInput({ ...first, nextKey, asks: amount(n) })
  const purse = () => topicOf('private-balance', { head: privateHead(first.key, first.state) })

  it('moves on by a proven run, and shows what was taken and not what is left', async () => {
    const t = await purse(), { proof, fuel } = await t.prove(takes(30n), { says: { to: 'ben' } })
    expect(fuel).toBeLessThan(1_000_000)
    expect(await t.send('advance', { proof, says: { to: 'ben' } })).toBe('ok')
    expect(t.state()).toEqual({ head: privateHead(h(2), amount(70n)), steps: 1, says: { taken: '30' } })
    // Once: the head is another one now
    expect(await t.send('advance', { proof, says: { to: 'ben' } })).toBe('private-state:stale')
    const next = await t.prove(advanceInput({ key: h(2), state: amount(70n), nextKey: h(3), asks: amount(70n) }))
    expect(await t.send('advance', { proof: next.proof })).toBe('ok')
    expect(t.state()).toMatchObject({ head: privateHead(h(3), amount(0n)), steps: 2 })
  }, 60_000)

  it('refuses more than there is, another start, another person, topic or words, and a proof that hides what counts', async () => {
    const t = await purse(), too = await t.prove(takes(101n)), says = { to: 'ben' }
    expect(too.why).toBe('private-balance:too_little')
    expect(await t.send('advance', { proof: too.proof })).toBe('private-state:refused')
    const richer = await t.prove(advanceInput({ key: h(1), state: amount(1000n), nextKey: h(2), asks: amount(1n) }))
    expect(await t.send('advance', { proof: richer.proof })).toBe('private-state:stale')
    const { proof } = await t.prove(takes(30n), { says })
    expect(await t.send('advance', { proof, says }, BEN)).toBe('private-state:args')
    expect(await t.send('advance', { proof, says: { to: 'cleo' } })).toBe('private-state:args')
    expect(await t.send('advance', { proof: (await t.prove(takes(30n), { at: 'other' })).proof })).toBe('private-state:proof')
    expect(await t.send('advance', { proof: (await t.prove(takes(30n), { opens: ['args', 'limits', 'outcome', 'stdout'] })).proof })).toBe('private-state:program')
    expect(await t.send('advance', { proof: (await t.prove(takes(30n), { opens: ['args', 'limits', 'module', 'stdout'] })).proof })).toBe('private-state:refused')
    // Another program that keeps private states by other rules
    const strict = await topicOf('private-balance', { head: privateHead(first.key, first.state) }, 'purse', PRIVATE_NOTES_REF)
    expect(await strict.send('advance', { proof: (await strict.prove(takes(30n))).proof })).toBe('private-state:program')
    // The run says nothing of notes
    expect(await t.send('spend', { proof: (await t.prove(takes(30n))).proof })).toBe('private-state:program')
    expect(t.state()).toEqual({ head: privateHead(first.key, first.state) })
  }, 60_000)

  it('goes by its members only where the topic says so: each vouches with a command of their own, once, for the run that waits', async () => {
    const [x, y, z] = [h(101), h(102), h(103)], by = { members: [x, y], needs: 2 }, start = { head: privateHead(first.key, first.state) }, says = { to: 'Zoë' }
    const t = await topicOf('private-balance', start, 'purse', PRIVATE_BALANCE_REF, by), { proof: run, id } = await t.prove(takes(30n), { says })
    expect(await t.send('advance', { run, says }, BEN)).toBe('private-state:args')
    expect(await t.send('advance', { run: (await t.prove(takes(30n), { at: 'other' })).proof })).toBe('private-state:run')
    expect(await t.send('advance', { run, says })).toBe('ok')
    expect(t.state()).toMatchObject(start)
    expect(await t.send('vouch', { author: ANN, run: id }, z)).toBe('private-state:not_allowed')
    expect(await t.send('vouch', { author: ANN, run: h(9) }, x)).toBe('private-state:run')
    for (const twice of [1, 2]) expect([twice, await t.send('vouch', { author: ANN, run: id }, x), t.state().head]).toEqual([twice, 'ok', start.head])
    // Another run takes its place, and what was said of the first doesn't count for it
    const other = await t.prove(takes(40n))
    expect(await t.send('advance', { run: other.proof })).toBe('ok')
    expect(await t.send('vouch', { author: ANN, run: id }, y)).toBe('private-state:run')
    expect([await t.send('vouch', { author: ANN, run: other.id }, y), t.state().head]).toEqual(['ok', start.head])
    expect(await t.send('vouch', { author: ANN, run: other.id }, x)).toBe('ok')
    expect(t.state()).toEqual({ head: privateHead(h(2), amount(60n)), steps: 1, says: { taken: '40' }, waits: {}, by: [x, y] })
  }, 60_000)

  it('never takes a word where it wants proofs', async () => {
    const start = { head: privateHead(first.key, first.state) }, t = await purse(), { proof, id } = await t.prove(takes(30n))
    expect(await t.send('advance', { run: proof })).toBe('private-state:proof')
    expect(await t.send('vouch', { author: ANN, run: id })).toBe('private-state:unknown_command')
    for (const config of [{ members: [ANN], needs: 1, checker: CHECKER }, { members: [ANN, ANN], needs: 2 }, { members: [ANN], needs: 0 }, {}]) {
      const open = await topicOf('private-balance', start, 'purse', PRIVATE_BALANCE_REF, config)
      expect(await open.send('advance', { run: proof, proof })).toBe('private-state:config')
    }
  }, 60_000)
})

describe('private notes', () => {
  const ann = h(0xa1), ben = h(0xb1), first = { key: h(1), owner: privateNoteOwner(ann), value: amount(100n) }, notes = [h(0xf1), privateNote(first), h(0xf2)]
  const mine = { secret: ann, key: first.key, value: first.value, place: 1 }

  it('change hands without a trace of which, how much, or to whom, and only once', async () => {
    const t = await topicOf('private-notes', {})
    expect(await t.send('add', { notes }, BEN)).toBe('private-state:not_allowed')
    expect(await t.send('add', { notes })).toBe('ok')
    expect(await t.query({ notes: 0 })).toEqual(notes)
    const toBen = { key: h(2), owner: privateNoteOwner(ben), value: amount(60n) }, back = { key: h(3), owner: privateNoteOwner(ann), value: amount(35n) }
    const { proof, fuel } = await t.prove(spendInput({ notes, spends: [mine], makes: [toBen, back], asks: amount(5n) }))
    expect(fuel).toBeLessThan(2_000_000)
    // Others add notes while the proof is made
    expect(await t.send('add', { notes: [h(0xf3)] })).toBe('ok')
    expect(await t.send('spend', { proof })).toBe('ok')
    expect(t.state().says).toEqual({ leaves: '5' })
    const all = await t.query({ notes: 0 }) as string[]
    expect(all).toEqual([...notes, h(0xf3), privateNote(toBen), privateNote(back)])
    expect(await t.send('spend', { proof })).toBe('private-state:spent')
    // The same note once more, under the newest root and with other notes made
    const again = await t.prove(spendInput({ notes: all, spends: [mine], makes: [{ ...back, key: h(4), value: amount(100n) }], asks: amount(0n) }))
    expect(await t.send('spend', { proof: again.proof })).toBe('private-state:spent')
    // Ben spends theirs
    const ofBen = await t.prove(spendInput({ notes: all, spends: [{ secret: ben, key: toBen.key, value: toBen.value, place: 4 }], makes: [], asks: amount(60n) }), { author: BEN })
    expect(await t.send('spend', { proof: ofBen.proof }, BEN)).toBe('ok')
    expect(privateNoteMark(ben, 4)).not.toBe(privateNoteMark(ben, 3))
  }, 60_000)

  it('are not made from nothing, taken from others, or spent twice in one run', async () => {
    const t = await topicOf('private-notes', {})
    await t.send('add', { notes })
    const make = (value: bigint) => ({ key: h(2), owner: privateNoteOwner(ann), value: amount(value) })
    const why = async (o: Partial<Parameters<typeof spendInput>[0]>) => (await t.prove(spendInput({ notes, spends: [mine], makes: [], asks: amount(0n), ...o }))).why
    expect(await why({ makes: [make(101n)] })).toBe('private-notes:sum')
    expect(await why({ spends: [], makes: [make(0n)] })).toBe('private-notes:sum')
    // 100 = 2^64 - 1 + 101, if sums went round
    expect(await why({ makes: [make(2n ** 64n - 1n), make(101n)] })).toBe('private-notes:amount')
    expect(await why({ spends: [mine, mine], makes: [make(200n)] })).toBe('private-state:twice')
    expect(() => spendInput({ notes, spends: [{ ...mine, secret: ben }], makes: [], asks: amount(100n) })).toThrow('PRIVATE_STATE_NOTE')
    // Another's note with one's own secret: the way up ends elsewhere
    const input = spendInput({ notes, spends: [mine], makes: [], asks: amount(100n) })
    input[36 + 31]! ^= 1
    expect((await t.prove(input)).why).toBe('private-state:note')
    // Notes that the topic never had
    const forged = await t.prove(spendInput({ notes: [privateNote(first)], spends: [{ ...mine, place: 0 }], makes: [], asks: amount(100n) }))
    expect(forged.why).toBeNull()
    expect(await t.send('spend', { proof: forged.proof })).toBe('private-state:root')
    expect(bytesToHex(input.subarray(0, 32))).toHaveLength(64)
  }, 60_000)
})

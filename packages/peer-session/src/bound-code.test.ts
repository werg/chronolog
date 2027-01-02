/** What `bound-code` says of a program that a log runs (docs/HIDDEN_CODE.md), by the module that is proved, in a sealed run. */
import { readFileSync } from 'node:fs'
import { bytesToBase64, bytesToHex, hexToBytes, PROCESS_RULES, runKey, runOutcome, SLICE_RULES, stateRun, utf8 } from '@chronolog/canonical'
import { casRef, ContentAddressedStore, MemoryBytesStore, putBlobDag } from '@chronolog/records'
import { afterEach, describe, expect, it } from 'vitest'
import { WASI_PROC_V3_DESCRIPTOR_FORMAT, WASI_PROC_V3_PROFILE } from '../../materializer/src/wasi-proc-v3.js'
import { runWasiProcessForProof } from '../../materializer/src/wasi-process-proof.js'
import { boundCodeAsk, type BoundCodeAsk, readBoundCode } from './bound-code.js'
import { BOUND_CODE_REF } from './sealed-programs.generated.js'
import { notaryPolicy } from './log-anchors.js'
import { LogApplicationSession } from './log-application.js'
import { createLog, createLogIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { checkBinding, type ShownBinding } from './shown-binding.js'
import { SLICE_OUTCOMES } from './slice-stand-in.js'

const open: LogApplicationSession[] = []
afterEach(async () => { for (const app of open.splice(0)) await app.close() })
const salt = (n: number) => new Uint8Array(32).fill(n)

/** Runs a module sealed, as a proof of it would, and gives its output and the run. */
async function run(module: Uint8Array, stdin: Uint8Array, seal: number) {
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
  const program = casRef((await putBlobDag(cas, module, 'public')).hash)
  const descriptor = { format: WASI_PROC_V3_DESCRIPTOR_FORMAT, profile: WASI_PROC_V3_PROFILE, program, maxFuel: 2_000_000_000, maxMemoryBytes: 64 * 65536 } as const
  return runWasiProcessForProof({
    cas, descriptor, inputs: { args: [], timeMs: 0, intentId: 'bound-code', stdinBase64: bytesToBase64(stdin) }, context: {}, partition: 'public', salt: salt(seal), place: salt(9),
  })
}
const wasm = (name: string) => new Uint8Array(readFileSync(new URL(`../wasm/${name}.wasm`, import.meta.url)))
const says = async (ask: BoundCodeAsk, name = 'bound-code') => {
  const { fields, output } = await run(wasm(name), boundCodeAsk(ask), 1), { exitCode, stdout, stderr } = output as { exitCode: number; stdout: string; stderr: string }
  if (typeof exitCode !== 'number') throw new Error(JSON.stringify(output))
  const { program, rules, outcome, stdout: printed } = fields, opened = { program, rules, outcome, stdout: printed }
  if (exitCode === 0) return readBoundCode(opened)
  expect(stdout).toBe('')
  expect(() => readBoundCode(opened)).toThrow('BOUND_CODE_REFUSED')
  return stderr.trim()
}

/** A log that runs `module` at `topic`, and what it shows of it. `sealAt`: where a rule seals that. */
async function bound(module: Uint8Array, topic = 'notes', sealAt?: string): Promise<{ readonly log: string; readonly binding: ShownBinding }> {
  const owner = createLogIdentity(), service = createLogIdentity(), host = new LogService({ identity: service, store: new MemoryBytesStore() })
  const genesis = await createLog(host, {
    finality: notaryPolicy(host.info().voterId, { quietMs: 100, intervalMs: 0 }), creator: owner, trustedIssuers: [service.publicKeyHex],
  })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  open.push(app)
  await app.sync()
  const ref = casRef((await putBlobDag(app.cas, module, 'public')).hash)
  expect(await app.session.bindTopic({ topic, module: ref, initialState: {}, config: { secret: 7 } })).toMatchObject({ ok: true })
  if (sealAt !== undefined) expect(await app.session.submitAuthority([{ relation: 'rule', at: sealAt, may: ['bind'], ways: [] }])).toMatchObject({ ok: true })
  for (let i = 0; i < 100; i++) {
    await app.sync()
    const binding = await app.showBinding(topic)
    if (binding !== null && (sealAt === undefined || checkBinding(binding, { log: genesis.logId, topic }).sealed)) return { log: genesis.logId, binding }
    await new Promise(resolve => setTimeout(resolve, 50))
  }
  throw new Error('it was not shown in time')
}
const code = utf8('export default { reduce(state) { return { ok: true, state } } }')

describe('what is said of a program that stays hidden', () => {
  it('says under which root it is bound, since when, and that a sealed run is of it, and neither the program nor its configuration', async () => {
    const { log, binding } = await bound(code), { program, sinceMs } = checkBinding(binding, { log, topic: 'notes' }), root = bytesToHex(binding.shown.rows[0]!.root)
    // A run whose module is the bound one, and one of another module
    const own = hexToBytes(program.module.slice(-64)), ours = stateRun(salt(3), { program: own }).leaves[0]!
    const answer = await says({ binding, among: null, topic: false, unchangedSinceMs: sinceMs, runs: [runKey(salt(3), 'program')], claims: [['builtins-within', []], ['imports-within', ['chronolog:x']]] })
    expect(answer).toMatchObject({ under: { root }, topic: null, unchangedSinceMs: sinceMs, sealed: false, claims: [['builtins-within', []], ['imports-within', ['chronolog:x']]] })
    expect((answer as { programs: readonly string[] }).programs).toEqual([bytesToHex(ours)])
    for (const secret of [program.module, 'secret', 'notes', log]) expect(JSON.stringify(answer)).not.toContain(secret)
    // The same words by another program are worth nothing
    const as = (module: string, outcome = runOutcome('exit'), rules = PROCESS_RULES) => readBoundCode({ program: hexToBytes(module.slice(-64)), rules: utf8(rules), outcome, stdout: utf8(JSON.stringify(answer)) })
    expect(as(BOUND_CODE_REF)).toEqual(answer)
    expect(() => as(program.module)).toThrow('BOUND_CODE_PROGRAM')
    for (const outcome of SLICE_OUTCOMES) expect(() => as(BOUND_CODE_REF, outcome)).toThrow('BOUND_CODE_REFUSED')
    expect(() => as(BOUND_CODE_REF, SLICE_OUTCOMES[0], SLICE_RULES)).toThrow('BOUND_CODE_RULES')
    expect(() => readBoundCode({ stdout: utf8(JSON.stringify(answer)) })).toThrow('BOUND_CODE_HIDDEN')
    expect(await says({ binding, among: null, topic: true })).toMatchObject({ topic: 'notes', unchangedSinceMs: null, programs: [] })
  }, 60_000)

  it('says nothing of a proof, topic, program, time or claim that is not so', async () => {
    const { log, binding } = await bound(code), { sinceMs } = checkBinding(binding, { log, topic: 'notes' }), part = binding.shown.rows[0]!
    const ask = { binding, among: null, topic: false }, other = binding.program.slice()
    other[other.length - 1]! ^= 1
    expect(await says({ ...ask, binding: { ...binding, shown: { ...binding.shown, rows: [{ ...part, root: part.root.map(b => b ^ 1) }] } } })).toBe('bound-code:proof')
    expect(await says({ ...ask, binding: { ...binding, topic: 'tasks' } })).toBe('bound-code:topic')
    expect(await says({ ...ask, binding: { ...binding, program: other } })).toBe('bound-code:program')
    expect(await says({ ...ask, unchangedSinceMs: sinceMs - 1 })).toBe('bound-code:changed')
    expect(await says({ ...ask, claims: [['interpreter', 'another']] })).toBe('bound-code:claim')
    // No rule on the way can be kept quiet, and none be taken from another log
    for (let gone = 5; gone < part.rows.length; gone++) {
      expect(await says({ ...ask, binding: { ...binding, shown: { ...binding.shown, rows: [{ ...part, rows: part.rows.filter((_, i) => i !== gone) }] } } })).toBe('bound-code:topic')
    }
    const [their] = (await bound(code)).binding.shown.rows
    expect(await says({ ...ask, binding: { ...binding, shown: { ...binding.shown, rows: [{ ...part, proof: their!.proof }] } } })).toBe('bound-code:proof')
    // Claims of the module's bytes: without them, with another's, and with bytes that are no WebAssembly
    const claims = [['wasm-memory-pages', 1000]] as const
    expect(await says({ ...ask, claims })).toBe('bound-code:claim')
    expect(await says({ ...ask, claims, module: utf8('x') })).toBe('bound-code:claim')
    expect(await says({ ...ask, claims, module: code })).toBe('bound-code:claim')
    // The small build reads no signatures
    expect(await says({ ...ask, among: [log] })).toBe('bound-code:proof')
  }, 60_000)

  it.each(['/', 'money/*/*', 'money/a/b'])('sees a seal at %s, as `checkBinding` does', async at => {
    const { binding } = await bound(code, 'money/a/b', at)
    expect(await says({ binding, among: null, topic: true })).toMatchObject({ topic: 'money/a/b', sealed: true })
  }, 60_000)

  it('reads what a module can call and how much memory it can have', async () => {
    // Imports env.f and has one memory of 1 to 3 pages
    const module = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0, 1, 4, 1, 96, 0, 0, 2, 9, 1, 3, 101, 110, 118, 1, 102, 0, 0, 5, 4, 1, 1, 1, 3])
    expect(WebAssembly.validate(module)).toBe(true)
    const { binding } = await bound(module), ask = { binding, among: null, topic: false, module }
    expect(await says({ ...ask, claims: [['wasm-imports-within', ['env.f', 'env.g']], ['wasm-memory-pages', 3]] })).toMatchObject({ claims: [['wasm-imports-within', ['env.f', 'env.g']], ['wasm-memory-pages', 3]] })
    expect(await says({ ...ask, claims: [['wasm-imports-within', ['env.g']]] })).toBe('bound-code:claim')
    expect(await says({ ...ask, claims: [['wasm-memory-pages', 2]] })).toBe('bound-code:claim')
    // One of several content nodes, and one that has no limit
    const large = new Uint8Array([...module.slice(0, 8), 0, 0x80, 0x80, 0x08, 0, ...new Uint8Array(0x20000 - 1), ...module.slice(8)])
    expect(WebAssembly.validate(large)).toBe(true)
    expect(await says({ binding: (await bound(large)).binding, among: null, topic: false, module: large, claims: [['wasm-memory-pages', 3]] })).toMatchObject({ claims: [['wasm-memory-pages', 3]] })
    const grows = new Uint8Array([...module.slice(0, -5), 3, 1, 0, 1])
    expect(WebAssembly.validate(grows)).toBe(true)
    expect(await says({ binding: (await bound(grows)).binding, among: null, topic: false, module: grows, claims: [['wasm-memory-pages', 65536]] })).toBe('bound-code:claim')
  }, 60_000)

  it('checks the signers itself, and says only that the log is one of several', async () => {
    const { log, binding } = await bound(code), among = ['ab'.repeat(32), log], answer = await says({ binding, among, topic: false }, 'bound-code-signatures')
    expect(answer).toMatchObject({ under: { logs: among, throughMs: checkBinding(binding, { log, topic: 'notes' }).throughMs }, topic: null })
    expect(await says({ binding, among: ['ab'.repeat(32)], topic: false }, 'bound-code-signatures')).toBe('bound-code:log')
    const keys = binding.shown.keys.map(([scheme, key]) => [scheme, key.map((b, i) => (i === 40 ? b ^ 1 : b))] as const)
    expect(await says({ binding: { ...binding, shown: { ...binding.shown, keys } }, among, topic: false }, 'bound-code-signatures')).toBe('bound-code:proof')
  }, 60_000)
})

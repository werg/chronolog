/**
 * Per-call cost of the `$admission` module during a cold merge of N attested admissions, replayed
 * in isolation (dev only; nothing here runs in a consensus path).
 *
 *   pnpm tsx bench/admission-calls.bench.ts --n 60 --reps 5
 *   pnpm tsx bench/admission-calls.bench.ts --n 60 --reps 15 --only 'attestedAdmission\.(reduce|authorize|authorizeLogTarget|query)' --ab -,variant.js
 *
 * Captures every top-level reducer invocation of a fresh device merging N admissions (as
 * `admission.bench.ts --attested` does), adds the `$keys` reducer's nested `$admission` queries as
 * top-level `query` calls, then replays the calls on one sandbox:
 * - default: `--reps` times; wall ms, calls and exact fuel per module export and method.
 * - `--ab a.js,b.js,...`: interleaved rounds, one per variant source of `chronolog/admission`
 *   (`-` is the shipped module), median us per call. Per-label times include the image restore
 *   left by the previous call, so compare `total` (per op) across variants.
 * - `--marks`: timeline of the bridge events (host builtin `h`, ctx member `m`, view fill `v`) of the
 *   most common call shape; add `sha256('mark')` calls to a `--variant` source as markers.
 * - `--save calls.json`, then `node --jitless` with `--native --load calls.json [--profile f]
 *   [--count-regex]`: the module run natively in V8 against the captured inputs (a CPU-profile
 *   proxy that names functions; host bridges are absent there).
 * `--only <regex>` keeps the calls whose `<export>.<method>` matches; `--variant <file>` swaps the
 * module source for the default mode; `--devices K` adds K admissions by a non-administrator
 * device of an account outside `accounts` (the `accountDeviceGrant` path).
 */
import { performance } from 'node:perf_hooks'
import { readFile, writeFile } from 'node:fs/promises'
import { Session as InspectorSession } from 'node:inspector/promises'
import { MemoryBytesStore } from '@chronolog/records'
import { createSigningIdentity, signHostAttestationV2 } from '@chronolog/authority'
import { bytesToHex, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { createLogGenesis } from '../packages/peer-session/src/genesis.js'
import { openApplicationDevice } from '../packages/peer-session/src/device.js'
import { createApplicationSession } from '../packages/peer-session/src/runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from '../packages/peer-session/src/wrap-keys.js'
import { perfCounters, resetPerfCounters } from '../packages/canonical/src/perf.js'
import { QuickJsSandbox, clearVerifyMemo, type ReducerInvocationInput } from '../packages/materializer/src/quickjs-sandbox.js'
import { STANDARD_MODULE_IMPORTS, STANDARD_MODULE_SOURCES } from '../packages/materializer/src/std-modules.js'
import { verifyMLDSA65Sync } from '@chronolog/crypto'
import { canonicalEventPayload, normalizeJsonValue, type JsonValue } from '@chronolog/protocol'

function arg(name: string, fallback: string): string {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 && process.argv[i + 1] !== undefined ? process.argv[i + 1]! : fallback
}
const n = Number(arg('n', '60'))
const reps = Number(arg('reps', '5'))
const variantFile = process.argv.includes('--variant') ? arg('variant', '') : undefined
const ACCOUNT = 'acct:bench'
const STD_REF = STANDARD_MODULE_IMPORTS['chronolog/admission']!

async function member() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  return { identity, wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) } }
}

const loadFile = process.argv.includes('--load') ? arg('load', '') : undefined
if (process.argv.includes('--native') && loadFile !== undefined) {
  await nativeProxy(JSON.parse(await readFile(loadFile, 'utf8')) as ReducerInvocationInput[])
  process.exit(0)
}
const host = await createSigningIdentity()
const creator = await member()
const created = await createLogGenesis({
  creator: { publicKey: creator.identity.publicKey, wrapKey: creator.wrap.publicKey, reader: true, writer: true, administrator: true },
  privateLog: true,
  topics: { notes: { module: 'chronolog/reducer' } },
  admission: { hostKey: host.publicKey, accounts: [ACCOUNT], grant: { reader: true, writer: true, administrator: false } },
})
const epochKeys = new Map([[0, created.epoch0Key!]])
const author = await createApplicationSession({
  device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: creator.identity, managedWrapKey: creator.wrap }),
  genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys,
})
for (let i = 0; i < n; i++) {
  const m = await member()
  const admitted = await author.admitMember({
    publicKey: m.identity.publicKey, wrapKey: m.wrap.publicKey, writer: true, authorTimestampMs: BigInt(1_000 + i),
    attestation: await signHostAttestationV2({
      logId: created.logId, publicKey: m.identity.publicKey, wrapKey: m.wrap.publicKey,
      accountId: ACCOUNT, issuedAt: 1_000 + i, expiresAtMs: 1_000 + i + 600_000,
    }, host),
  })
  if ((await admitted.materialized()).outcome !== 'accepted') throw new Error('admission rejected')
}
// `--devices K`: an administrator admits device D0 of an account outside `accounts`, then D0 (a
// non-administrator reader) admits K further devices of that account, each at the role of the
// account's existing devices (the `accountDeviceGrant` path).
const devices = Number(arg('devices', '0'))
let facts = await author.exportFacts()
if (devices > 0) {
  const DEV_ACCOUNT = 'acct:devices'
  const attestFor = async (m: Awaited<ReturnType<typeof member>>, at: number) => signHostAttestationV2({
    logId: created.logId, publicKey: m.identity.publicKey, wrapKey: m.wrap.publicKey, accountId: DEV_ACCOUNT, issuedAt: at, expiresAtMs: at + 600_000,
  }, host)
  const d0 = await member()
  const at0 = 1_000 + n
  const first = await author.admitMember({ publicKey: d0.identity.publicKey, wrapKey: d0.wrap.publicKey, writer: true, authorTimestampMs: BigInt(at0), attestation: await attestFor(d0, at0) })
  if ((await first.materialized()).outcome !== 'accepted') throw new Error('device 0 rejected')
  facts = await author.exportFacts()
  const d0Session = await createApplicationSession({
    device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: d0.identity, managedWrapKey: d0.wrap }),
    genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys,
  })
  await d0Session.mergeFacts(facts)
  for (let i = 1; i <= devices; i++) {
    const m = await member()
    const at = at0 + i
    const admitted = await d0Session.admitMember({ publicKey: m.identity.publicKey, wrapKey: m.wrap.publicKey, writer: true, authorTimestampMs: BigInt(at), attestation: await attestFor(m, at) })
    const outcome = await admitted.materialized()
    if (outcome.outcome !== 'accepted') throw new Error(`device ${i} rejected: ${JSON.stringify(outcome)}`)
  }
  facts = await d0Session.exportFacts()
  await d0Session.close()
}
await author.close()

// Capture the fresh device's top-level invocations.
const captured: ReducerInvocationInput[] = []
const original = QuickJsSandbox.prototype.invoke
QuickJsSandbox.prototype.invoke = function (input: ReducerInvocationInput) {
  if (input.method !== 'describe') captured.push(input)
  return original.call(this, input)
}
const fresh = await member()
const session = await createApplicationSession({
  device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: fresh.identity, managedWrapKey: fresh.wrap }),
  genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys,
})
clearVerifyMemo()
await session.mergeFacts(facts)
QuickJsSandbox.prototype.invoke = original

async function variantRewrite(): Promise<((input: ReducerInvocationInput) => ReducerInvocationInput) | undefined> {
  if (variantFile === undefined) return undefined
  const src = await readFile(variantFile, 'utf8')
  const swap = (rec: Readonly<Record<string, string>>): Record<string, string> =>
    Object.fromEntries(Object.entries(rec).map(([k, v]) => [k, v === STD_REF ? newRef : v]))
  let newRef = ''
  return input => {
    if (newRef === '') newRef = `cas:sha256-${input.cas.putSync(utf8(src), [], 'public')}`
    return {
      ...input,
      imports: swap(input.imports),
      moduleSpecifier: input.moduleSpecifier === STD_REF ? newRef : input.moduleSpecifier,
      ...(input.capabilityView === undefined ? {} : { capabilityView: { ...input.capabilityView, imports: swap(input.capabilityView.imports) } }),
    }
  }
}
const rewrite = await variantRewrite()
// The `$keys` reducer's nested `$admission` queries, as top-level query calls (labelled `.query`).
const admissionCall = captured.find(input => input.exportName === 'attestedAdmission' && input.method === 'reduce')!
for (const input of [...captured]) {
  if (input.exportName !== 'keyGroups' || input.method !== 'reduce') continue
  const payload = input.payload as { readonly member?: string }
  const { tx: _tx, ...rest } = admissionCall
  const base = { ...rest, method: 'query' as const, state: input.topics.$admission ?? null, topics: input.topics, readOnly: true }
  captured.push({ ...base, payload: { kind: 'can', capability: 'administrator', actor: input.tx!.author, atMs: input.tx!.authorTimestampMs } })
  if (typeof payload.member === 'string') captured.push({ ...base, payload: { kind: 'members', publicKeys: [payload.member] } })
}
const only = process.argv.includes('--only') ? arg('only', '') : undefined
const inputs = captured.filter(input => only === undefined || new RegExp(`^(?:${only})$`).test(`${input.exportName}.${input.method}`)).map(input => {
  const labelled = { ...input, perfLabel: `${input.exportName}.${input.method}` } as ReducerInvocationInput
  return rewrite === undefined ? labelled : rewrite(labelled)
})

if (process.argv.includes('--save')) {
  const keep = inputs.filter(c => c.moduleSpecifier === STD_REF || c.imports[c.moduleSpecifier] === STD_REF)
    .map(c => ({ exportName: c.exportName, method: c.method, logId: c.logId, state: c.state, payload: c.payload, tx: c.tx, topics: { $keys: c.topics.$keys ?? null } }))
  await writeFile(arg('save', 'admission-calls.json'), JSON.stringify(keep))
  await session.close()
  process.exit(0)
}

/**
 * V8 proxy (run under `node --jitless` for an interpreter-like profile): the admission module
 * evaluated natively against plain JSON inputs and a host ctx, each captured call repeated.
 */
async function nativeProxy(calls: readonly ReducerInvocationInput[]): Promise<void> {
  const src = variantFile === undefined ? STANDARD_MODULE_SOURCES['chronolog/admission']! : await readFile(variantFile, 'utf8')
  ;(globalThis as Record<string, unknown>).__benchCrypto = {
    sha256: (v: unknown) => bytesToHex(sha256Sync(typeof v === 'string' ? utf8(v) : utf8(JSON.stringify(v)))),
    verifyMLDSA65: (pk: string, msg: string, sig: string) => process.argv.includes('--real-verify') ? verifyMLDSA65Sync(hexToBytes(pk), utf8(msg), hexToBytes(sig)) : typeof pk === 'string' && typeof msg === 'string' && typeof sig === 'string',
    canonicalJson: (v: unknown) => canonicalEventPayload(normalizeJsonValue(v as JsonValue)),
  }
  const shim = src.replace(/import \{ ([^}]+) \} from 'chronolog:crypto';/, (_m, names: string) => `const { ${names} } = globalThis.__benchCrypto;`)
  const mod = await import(`data:text/javascript;base64,${Buffer.from(shim).toString('base64')}`) as Record<string, Record<string, (...a: unknown[]) => unknown>>
  const admissionCalls = calls
  const ctxOf = (c: ReducerInvocationInput) => ({
    logId: c.logId,
    topic: (name: string) => c.topics[name] ?? null,
    can: () => true,
    query: () => null,
    authorLastOpTime: () => null,
  })
  const run = (c: ReducerInvocationInput) => {
    const target = mod[c.exportName]!
    const ctx = ctxOf(c)
    const tx = c.tx === undefined ? undefined : { ...c.tx, payload: c.payload }
    if (c.method === 'query' || c.method === 'admit') return target[c.method]!(c.state, c.payload, ctx)
    if (c.method === 'verify') return undefined
    return target[c.method]!(c.state, tx, ctx)
  }
  for (const c of admissionCalls) run(c)
  if (process.argv.includes('--count-regex')) {
    const origTest = RegExp.prototype.test
    const counts = new Map<string, number>()
    let label = ''
    RegExp.prototype.test = function (this: RegExp, str: string) {
      const k = `${label} ${this.source.slice(0, 40)} len=${String(str).length}`
      counts.set(k, (counts.get(k) ?? 0) + 1)
      return origTest.call(this, str)
    }
    const perMethod = new Map<string, number>()
    for (const c of admissionCalls) { label = `${c.exportName}.${c.method}`; perMethod.set(label, (perMethod.get(label) ?? 0) + 1); run(c) }
    RegExp.prototype.test = origTest
    for (const [k, v] of [...counts].sort((a, b) => b[1] - a[1])) console.log(`${(v / perMethod.get(k.split(' ')[0]!)!).toFixed(2).padStart(7)} per call  ${k}`)
  }
  const profileFile = process.argv.includes('--profile') ? arg('profile', 'admission-native.cpuprofile') : undefined
  const inspector = profileFile === undefined ? undefined : new InspectorSession()
  if (inspector !== undefined) { inspector.connect(); await inspector.post('Profiler.enable'); await inspector.post('Profiler.start') }
  const t0 = performance.now()
  for (let r = 0; r < reps; r++) for (const c of admissionCalls) run(c)
  console.log(`native: ${admissionCalls.length} calls x ${reps}: ${((performance.now() - t0) / reps / admissionCalls.length * 1000).toFixed(1)} us/call`)
  if (inspector !== undefined) {
    const { profile } = await inspector.post('Profiler.stop')
    await writeFile(profileFile!, JSON.stringify(profile))
    inspector.disconnect()
  }
}

if (process.argv.includes('--ab')) {
  // Interleaved A/B: each round replays every input under each variant ('-' = the standard module);
  // reports the median over rounds of the per-call wall time, per variant and label.
  const variants = arg('ab', '-').split(',')
  const sources = await Promise.all(variants.map(v => v === '-' ? STANDARD_MODULE_SOURCES['chronolog/admission']! : readFile(v, 'utf8')))
  const sets = sources.map(src => {
    let ref = ''
    const swap = (rec: Readonly<Record<string, string>>): Record<string, string> =>
      Object.fromEntries(Object.entries(rec).map(([k, v]) => [k, v === STD_REF ? ref : v]))
    return inputs.map(input => {
      if (ref === '') ref = `cas:sha256-${input.cas.putSync(utf8(src), [], 'public')}`
      return {
        ...input,
        imports: swap(input.imports),
        moduleSpecifier: input.moduleSpecifier === STD_REF ? ref : input.moduleSpecifier,
        ...(input.capabilityView === undefined ? {} : { capabilityView: { ...input.capabilityView, imports: swap(input.capabilityView.imports) } }),
      }
    })
  })
  const sandbox = new QuickJsSandbox({ nestedQueryMemo: false })
  for (const set of sets) for (const input of set) await sandbox.invoke(input)
  const samples = sets.map(() => new Map<string, number[]>())
  for (let r = 0; r < reps; r++) {
    for (let v = 0; v < sets.length; v++) {
      const round = new Map<string, number>()
      for (const input of sets[v]!) {
        const t = performance.now()
        await sandbox.invoke(input)
        const label = `${input.exportName}.${input.method}`
        round.set(label, (round.get(label) ?? 0) + performance.now() - t)
        round.set('total', (round.get('total') ?? 0) + performance.now() - t)
      }
      for (const [label, ms] of round) samples[v]!.set(label, [...(samples[v]!.get(label) ?? []), ms])
    }
  }
  const counts = new Map<string, number>()
  for (const input of inputs) counts.set(`${input.exportName}.${input.method}`, (counts.get(`${input.exportName}.${input.method}`) ?? 0) + 1)
  counts.set('total', n)
  const med = (xs: number[]): number => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)]!
  console.log(['label'.padEnd(36), ...variants.map(v => v.split('/').at(-1)!.padStart(12))].join(' ') + '   (median us per call; total = per op)')
  for (const label of [...samples[0]!.keys()].sort()) {
    console.log([label.padEnd(36), ...samples.map(s => (med(s.get(label)!) / counts.get(label)! * 1000).toFixed(1).padStart(12))].join(' '))
  }
  sandbox.dispose()
  await session.close()
  process.exit(0)
}

const sandbox = new QuickJsSandbox({ nestedQueryMemo: false })
// Warm up (module compile caches, images).
for (const input of inputs) await sandbox.invoke(input)
resetPerfCounters()
const profileFile = process.argv.includes('--profile') ? arg('profile', 'admission-calls.cpuprofile') : undefined
const inspector = profileFile === undefined ? undefined : new InspectorSession()
if (inspector !== undefined) { inspector.connect(); await inspector.post('Profiler.enable'); await inspector.post('Profiler.start') }
const t0 = performance.now()
if (process.argv.includes('--marks')) {
  // Timeline of bridge events per call (host builtins `h`, ctx members `m`, view fills `v`), via the
  // perf counter each bridge bumps. Dev only: insert `sha256('mark')` calls in a --variant as markers.
  const origSet = Map.prototype.set
  let events: [string, number][] = []
  Map.prototype.set = function (this: Map<unknown, unknown>, k: unknown, v: unknown) {
    if (k === 'vm.bridge.host') events.push(['h', performance.now()])
    else if (k === 'vm.bridge.member') events.push(['m', performance.now()])
    else if (k === 'vm.bridge.view') events.push(['v', performance.now()])
    return origSet.call(this, k, v) as Map<unknown, unknown>
  }
  const byShape = new Map<string, { sums: number[], count: number }>()
  for (let r = 0; r < reps; r++) for (const input of inputs) {
    events = []
    const t = performance.now()
    await sandbox.invoke(input)
    const end = performance.now()
    const s = events.map(e => e[0]).join('')
    const row = byShape.get(s) ?? { sums: [], count: 0 }
    byShape.set(s, row)
    const times = [t, ...events.map(e => e[1]), end]
    for (let i = 1; i < times.length; i++) row.sums[i - 1] = (row.sums[i - 1] ?? 0) + times[i]! - times[i - 1]!
    row.count++
  }
  const [shape, { sums, count }] = [...byShape].sort((a, b) => b[1].count - a[1].count)[0]!
  Map.prototype.set = origSet
  console.log(`marks over ${count} calls of shape ${shape}`)
  console.log(sums.map((x, i) => `${i === 0 ? 'start' : shape[i - 1]}->${i < shape.length ? shape[i] : 'end'} ${(x / count * 1000).toFixed(0)}us`).join('\n'))
}
for (let r = 0; r < reps; r++) for (const input of inputs) await sandbox.invoke(input)
const total = performance.now() - t0
if (inspector !== undefined) {
  const { profile } = await inspector.post('Profiler.stop')
  await writeFile(profileFile!, JSON.stringify(profile))
  inspector.disconnect()
}
const counters = perfCounters()
const rows = new Map<string, { calls: number, ms: number, fuel: number }>()
for (const [k, v] of Object.entries(counters)) {
  const m = /^reducer\.(?:metered|unmetered)\.(.+)\.(calls|ms|fuel)$/.exec(k)
  if (m === null) continue
  const row = rows.get(m[1]!) ?? { calls: 0, ms: 0, fuel: 0 }
  row[m[2] as 'calls' | 'ms' | 'fuel'] += v
  rows.set(m[1]!, row)
}
console.log(`n=${n} captured=${captured.length} calls, replay ${reps}x: ${(total / reps).toFixed(1)} ms per merge, ${(total / reps / n).toFixed(2)} ms/op`)
for (const [label, row] of [...rows].sort((a, b) => b[1].ms - a[1].ms)) {
  console.log(`${label.padEnd(36)} calls/rep=${String(row.calls / reps).padStart(4)} ms/call=${(row.ms / row.calls).toFixed(3)} fuel/call=${(row.fuel / row.calls).toFixed(1)}`)
}
const other = Object.entries(counters).filter(([k]) => /^vm\./.test(k)).map(([k, v]) => `${k}=${(v / reps).toFixed(0)}`)
console.log(other.join(' '))
sandbox.dispose()
await session.close()

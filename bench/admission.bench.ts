/**
 * Control-op cost as the roster grows: a fresh device merging N members' admission ops.
 *
 *   pnpm tsx bench/admission.bench.ts
 *   pnpm tsx bench/admission.bench.ts --sizes 1,10,30,60 --json bench/results/admission.json --profile .
 *   pnpm tsx bench/admission.bench.ts --pq      # members also carry hybrid PQ X-Wing wrap keys
 *   pnpm tsx bench/admission.bench.ts --attested  # every admission carries a host attestation (verified in $admission)
 *
 * For each N the creator admits N members (`session.admitMember`, which also seals the default
 * group's lockboxes into `$keys`), then a fresh session on a new device merges the exported facts
 * and materializes them. Reports the merge time per control op; an O(change) control plane keeps
 * it flat in N.
 */
import { performance } from 'node:perf_hooks'
import { writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { loadavg } from 'node:os'
import { Session as InspectorSession } from 'node:inspector/promises'
import { MemoryBytesStore } from '@chronolog/records'
import { createSigningIdentity, signHostAttestationV2 } from '@chronolog/authority'
import { bytesToHex } from '@chronolog/protocol'
import { generateXWingKeyPair } from '../packages/crypto/src/xwing.js'
import { createLogGenesis } from '../packages/peer-session/src/genesis.js'
import { openApplicationDevice } from '../packages/peer-session/src/device.js'
import { createApplicationSession } from '../packages/peer-session/src/runtime.js'
import { createWrapKeyPair, importWrapPrivateKey } from '../packages/peer-session/src/wrap-keys.js'
import { perfCounters, resetPerfCounters } from '../packages/canonical/src/perf.js'
import * as sandboxModule from '../packages/materializer/src/quickjs-sandbox.js'

/** A fresh device has verified nothing yet (absent before the verify memo existed). */
const clearVerifyMemo = (sandboxModule as { clearVerifyMemo?: () => void }).clearVerifyMemo

function arg(name: string, fallback: string): string {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 && process.argv[i + 1] !== undefined ? process.argv[i + 1]! : fallback
}
const sizes = arg('sizes', '1,10,30,60').split(',').map(Number)
// `--fuel trusted`: std control code unmetered (native jets) and the page's own code allowlisted.
if (process.argv.includes('--fuel')) process.env.CHRONOLOG_GENESIS_FUEL = arg('fuel', 'trusted')
const jsonOut = process.argv.includes('--json') ? arg('json', 'admission-results.json') : undefined
const profileDir = process.argv.includes('--profile') ? arg('profile', '.') : undefined
const reps = Number(arg('reps', '3'))
const pq = process.argv.includes('--pq')
const attested = process.argv.includes('--attested')
const ACCOUNT = 'acct:bench'

async function member() {
  const identity = await createSigningIdentity()
  const pair = await createWrapKeyPair()
  const xwing = pq ? generateXWingKeyPair() : undefined
  return {
    identity,
    wrap: { publicKey: pair.publicKey, privateKey: await importWrapPrivateKey(pair.privateKey) },
    pqWrapKey: xwing === undefined ? undefined : { publicKey: bytesToHex(xwing.publicKey), secretKey: xwing.secretKey },
  }
}

async function profiled<T>(label: string, fn: () => Promise<T>): Promise<T> {
  if (profileDir === undefined) return fn()
  const inspector = new InspectorSession()
  inspector.connect()
  await inspector.post('Profiler.enable')
  await inspector.post('Profiler.start')
  try { return await fn() } finally {
    const { profile } = await inspector.post('Profiler.stop')
    await writeFile(join(profileDir, `${label}.cpuprofile`), JSON.stringify(profile))
    inspector.disconnect()
  }
}
const median = (values: number[]): number => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)]!

const results: unknown[] = []
console.log(`load average ${loadavg().map(x => x.toFixed(1)).join(' ')}`)
const host = await createSigningIdentity()
for (const n of sizes) {
  const creator = await member()
  const created = await createLogGenesis({
    creator: {
      publicKey: creator.identity.publicKey, wrapKey: creator.wrap.publicKey, reader: true, writer: true, administrator: true,
      ...(creator.pqWrapKey === undefined ? {} : { pqWrapKey: creator.pqWrapKey.publicKey }),
    },
    privateLog: true,
    topics: { notes: { module: 'chronolog/reducer' } },
    ...(attested ? { admission: { hostKey: host.publicKey, accounts: [ACCOUNT], grant: { reader: true, writer: true, administrator: false } } } : {}),
  })
  const epochKeys = new Map([[0, created.epoch0Key!]])
  const author = await createApplicationSession({
    device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: creator.identity, managedWrapKey: creator.wrap, ...(creator.pqWrapKey === undefined ? {} : { managedPqWrapKey: creator.pqWrapKey }) }),
    genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys,
  })
  const tb = performance.now()
  for (let i = 0; i < n; i++) {
    const m = await member()
    const admitted = await author.admitMember({
      publicKey: m.identity.publicKey, wrapKey: m.wrap.publicKey, writer: true, authorTimestampMs: BigInt(1_000 + i),
      ...(m.pqWrapKey === undefined ? {} : { pqWrapKey: m.pqWrapKey.publicKey }),
      ...(attested ? { attestation: await signHostAttestationV2({
        logId: created.logId, publicKey: m.identity.publicKey, wrapKey: m.wrap.publicKey,
        ...(m.pqWrapKey === undefined ? {} : { pqWrapKey: m.pqWrapKey.publicKey }),
        accountId: ACCOUNT, issuedAt: 1_000 + i, expiresAtMs: 1_000 + i + 600_000,
      }, host) } : {}),
    })
    if ((await admitted.materialized()).outcome !== 'accepted') throw new Error('admission rejected')
  }
  const buildMs = performance.now() - tb
  const facts = await author.exportFacts()
  const digest = author.revision().digest
  const ops = facts.publicOps.length
  await author.close()

  const times: number[] = []
  let counters: Record<string, number> = {}
  for (let r = 0; r < reps; r++) {
    const fresh = await member()
    const session = await createApplicationSession({
      device: await openApplicationDevice({ store: new MemoryBytesStore(), create: true, managedSigner: fresh.identity, managedWrapKey: fresh.wrap, ...(fresh.pqWrapKey === undefined ? {} : { managedPqWrapKey: fresh.pqWrapKey }) }),
      genesis: created.genesisBytes, casNodes: created.casNodes, epochKeys,
    })
    resetPerfCounters()
    clearVerifyMemo?.()
    const t = performance.now()
    await profiled(`admission-merge-${n}-${r}`, () => session.mergeFacts(facts))
    times.push(performance.now() - t)
    counters = perfCounters()
    if (session.revision().digest !== digest) throw new Error('merge digest mismatch')
    await session.close()
  }
  const ms = median(times)
  const row = { n, ops, buildMs: Math.round(buildMs), mergeMs: Math.round(ms), perOpMs: Number((ms / ops).toFixed(2)), counters }
  results.push(row)
  console.log(`N=${n} ops=${ops} merge=${ms.toFixed(0)}ms per-op=${(ms / ops).toFixed(2)}ms (build ${buildMs.toFixed(0)}ms)`)
}
if (jsonOut !== undefined) await writeFile(jsonOut, JSON.stringify({ loadavg: loadavg()[0], results }, null, 2))

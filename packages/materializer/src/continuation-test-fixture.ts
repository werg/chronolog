import { readFileSync } from 'node:fs'
import { utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, contentResourceHashes } from '@chronolog/records'
import { QuickJsSandbox } from './quickjs-sandbox.js'
import { DerivationTable, type DerivationClaim, type DerivePolicy } from './derivation-table.js'
import { MACHINE_BUILTIN_ID } from './machine-bridge.js'
import { putMachineDescriptor, MACHINE_DESCRIPTOR_FORMAT, MACHINE_PROFILE } from './machine-derivation.js'
import { ContinuationChain, CONTINUATION_DEFINITION_FORMAT, CONTINUATION_SEED_FORMAT,
  putContinuationDefinition, putContinuationSeed, type ContinuationDefinition } from './continuation-chain.js'
import type { ContinuationSeed } from './continuation-chain.js'

export async function continuationFixture(options: { stopAt?: number; finish?: 'waiting' | 'terminated'; sequence?: number; failAt?: number } = {}) {
  const store = new MemoryBytesStore()
  const cas = new ContentAddressedStore({ store })
  const put = async (value: JsonValue) => `cas:sha256-${await cas.put(utf8(canonicalJson(value)), contentResourceHashes([value]), 'public')}`
  const emulator = `cas:sha256-${await cas.put(new Uint8Array(readFileSync(new URL('../assets/machine/riscv-reactor.wasm', import.meta.url))), [], 'public')}`
  const host = `cas:sha256-${await cas.put(new Uint8Array(readFileSync(new URL('./fixtures/continuation-counter.mjs', import.meta.url))), [], 'public')}`
  const fn = await putMachineDescriptor(cas, { format: MACHINE_DESCRIPTOR_FORMAT, profile: MACHINE_PROFILE, emulator,
    builtin: MACHINE_BUILTIN_ID, host: { module: host, imports: {} }, maxRamBytes: 1 << 20, maxFuel: 1_000_000 })
  const revision = await put({ revision: 1 }), authorityRef = await put({ authorized: true })
  const definition: ContinuationDefinition = { format: CONTINUATION_DEFINITION_FORMAT, logId: 'a'.repeat(64), topic: 'vm/test',
    incarnation: 'b'.repeat(64), revision, fn, inputs: [], quantumWork: 100,
    clock: { epochNanoseconds: '1000', nanosecondsPerWorkUnit: '3' } }
  const definitionRef = await putContinuationDefinition(cas, definition)
  const stateRef = await put({ count: 0, time: '0', stopAt: options.stopAt ?? 1_000_000,
    finish: options.finish ?? 'terminated', failAt: options.failAt ?? null })
  const seed: ContinuationSeed = { format: CONTINUATION_SEED_FORMAT, definition: definitionRef, sequence: options.sequence ?? 0,
    stateRef, status: 'runnable' as const, authorityRef }
  const seedRef = await putContinuationSeed(cas, seed)
  const sandboxes: QuickJsSandbox[] = []
  const createTable = (policy: DerivePolicy = { mode: 'execute' }, claims: (key: string) => readonly DerivationClaim[] = () => [], replicaCas = cas) => {
    const sandbox = new QuickJsSandbox(); sandboxes.push(sandbox)
    const counts = { runs: 0 }
    const table = new DerivationTable({ cas: replicaCas, allowed: new Set([fn]), policy, claims,
      sandbox: { invoke: input => { if (input.method === 'derive') counts.runs++; return sandbox.invoke(input) } } })
    return { table, counts }
  }
  const open = async (table = createTable().table, suppliedDefinition = definition, suppliedSeed = seedRef) =>
    ContinuationChain.open({ cas, table, definition: suppliedDefinition, seedRef: suppliedSeed,
      acceptSeed: async saved => saved.authorityRef === authorityRef && suppliedSeed === seedRef })
  return { store, cas, put, definition, definitionRef, seed, seedRef, stateRef, authorityRef, createTable, open,
    dispose: () => { for (const sandbox of sandboxes) sandbox.dispose() } }
}

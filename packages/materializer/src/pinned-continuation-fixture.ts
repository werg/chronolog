import { utf8 } from '@chronolog/canonical'
import { canonicalJson, type JsonValue } from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore, casRef, contentResourceHashes, parseCasRef } from '@chronolog/records'
import { CONTINUATION_DESCRIPTOR_FORMAT, CONTINUATION_PROFILE, putContinuationDescriptor,
  type ContinuationDescriptor, type ContinuationRunner } from './continuation-descriptor.js'
import { CONTINUATION_DEFINITION_FORMAT, CONTINUATION_OUTPUT_FORMAT, CONTINUATION_SEED_FORMAT, CONTINUATION_STEP_FORMAT,
  ContinuationChain, continuationRequest, putContinuationDefinition, putContinuationSeed,
  type ContinuationDefinition, type ContinuationSeed } from './continuation-chain.js'
import { DerivationTable, type DerivationTableOptions } from './derivation-table.js'
import { MissingDependencyError } from './sandbox-errors.js'

// A closed, finite Wasm program with one exported function, tick(n) = n + 1.
const PROGRAM = Uint8Array.from([
  0, 97, 115, 109, 1, 0, 0, 0, 1, 6, 1, 96, 1, 127, 1, 127, 3, 2, 1, 0,
  7, 8, 1, 4, 116, 105, 99, 107, 0, 0, 10, 9, 1, 7, 0, 32, 0, 65, 1, 106, 11,
])
const sandbox = { invoke: async (): Promise<never> => { throw new Error('UNEXPECTED_MACHINE_DISPATCH') } }

export async function pinnedFixture(logId = 'a'.repeat(64)) {
  const store = new MemoryBytesStore(), cas = new ContentAddressedStore({ store })
  const put = async (value: JsonValue) => casRef(await cas.put(utf8(canonicalJson(value)), contentResourceHashes([value]), 'public'))
  const program = casRef(await cas.put(PROGRAM, [], 'public'))
  const descriptor: ContinuationDescriptor = { format: CONTINUATION_DESCRIPTOR_FORMAT, profile: CONTINUATION_PROFILE,
    program, maxMemoryBytes: 65_536, maxFuel: 100 }
  const fn = await putContinuationDescriptor(cas, descriptor)
  const definition: ContinuationDefinition = { format: CONTINUATION_DEFINITION_FORMAT, logId, topic: 'counter',
    incarnation: 'b'.repeat(64), revision: await put({ revision: 7 }), fn,
    inputs: [{ name: 'tape', ref: await put({ input: 1 }) }], quantumWork: 10,
    clock: { epochNanoseconds: '1000', nanosecondsPerWorkUnit: '2' } }
  const definitionRef = await putContinuationDefinition(cas, definition)
  const seed: ContinuationSeed = { format: CONTINUATION_SEED_FORMAT, definition: definitionRef,
    sequence: 0, status: 'runnable', stateRef: await put(0), authorityRef: await put({ accepted: true }) }
  const seedRef = await putContinuationSeed(cas, seed)
  const request = continuationRequest(definition, { ...seed, ref: seedRef })
  const executed: JsonValue[] = []
  const runner: ContinuationRunner = async (scope, d, data) => {
    const input = data as { definition: string; predecessor: string; sequence: number; stateRef: string }
    if (d.program !== program || d.maxFuel !== 100 || d.maxMemoryBytes !== 65_536 ||
        input.definition !== definitionRef) throw new Error('FIXTURE_UNAUTHORIZED')
    const load = async (ref: string) => {
      const hash = parseCasRef(ref), node = await scope.get(hash, 'public')
      if (node === null) throw new MissingDependencyError(hash)
      return node.bytes
    }
    // Seeds may start at any sequence. Only the configured seed and the table's locally
    // executed step predecessors can resume this fixture.
    if (input.predecessor !== seedRef) {
      const parent = JSON.parse(new TextDecoder().decode(await load(input.predecessor))) as { format: string }
      if (parent.format !== CONTINUATION_STEP_FORMAT) throw new Error('FIXTURE_UNAUTHORIZED')
    }
    const guest = new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array(await load(program))), {})
    const tick = guest.exports.tick as (n: number) => number
    const n = Number(new TextDecoder().decode(await load(input.stateRef)))
    executed.push(data)
    return { format: CONTINUATION_OUTPUT_FORMAT, definition: input.definition, predecessor: input.predecessor,
      sequence: input.sequence, status: 'runnable', stateRef: casRef(await scope.put(utf8(String(tick(n))), [], 'public')),
      intentionsRef: null }
  }
  const table = (options: Partial<DerivationTableOptions> = {}) => new DerivationTable({
    cas, sandbox, policy: { mode: 'execute' }, allowed: new Set([fn]), continuationRunners: { [fn]: runner }, logId, ...options,
  })
  const open = (t = table()) => ContinuationChain.open({ cas: t.cas, table: t, definition, seedRef,
    acceptSeed: async accepted => accepted.authorityRef === seed.authorityRef })
  return { store, cas, put, fn, descriptor, definition, definitionRef, seed, seedRef, request, executed, runner, table, open }
}

import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { bytesToHex, utf8 } from '../packages/canonical/src/index.js'
import { DEFAULT_RUNTIME_MANIFEST, genesisLogId, signOperationCore, type DecisionConfiguration, type JsonValue, type LogGenesis, type SignedOperation, type SignedProtocolMessage } from '@chronolog/protocol'
import { ContentAddressedStore } from '@chronolog/records'
import { NativeBytesStore } from '@chronolog/records/native'
import { PreparedInterpretation } from '../packages/materializer/src/interpretation-host.js'
import type { OpenNativeProtocolOptions } from '../packages/materializer/src/native-protocol.js'
import { STD_INTERPRETATION_SOURCE } from '../packages/materializer/src/std/interpretation.js'
import { ref, testSigningKeys } from './interpretation-fixtures.js'

interface NativeProtocolTransport {
  close(): void
  outbound(): Promise<readonly SignedProtocolMessage[]>
  receive(wire: SignedProtocolMessage): Promise<unknown>
  acknowledge(sequence: number): Promise<void>
}

export async function nativeProtocolFixture<Replica extends NativeProtocolTransport>(setup: {
  readonly members: number
  readonly profile: 'raft-cft' | 'tendermint-bft'
  readonly binary: string
  readonly protocol: (binary: string) => Promise<{ readonly id: string }>
  readonly open: (options: OpenNativeProtocolOptions) => Promise<Replica>
  readonly cleanup: (cleanup: () => Promise<void>) => void
}) {
  const directory = await mkdtemp(join(tmpdir(), 'chronolog-native-protocol-'))
  const keys = await testSigningKeys(setup.members), stores: NativeBytesStore[] = [], replicas: Replica[] = []
  setup.cleanup(async () => { for (const replica of replicas) replica.close(); for (const store of stores) await store.close(); await rm(directory, { recursive: true, force: true }) })
  const artifact = await setup.protocol(setup.binary)
  const app = utf8('export default { reduce(state, tx) { return { ok: true, state: [...(state || []), tx.payload.value] }; }, query(state) { return state; } };')
  const cas: ContentAddressedStore[] = []
  let genesis: LogGenesis | undefined
  for (let index = 0; index < setup.members; index++) {
    const store = await NativeBytesStore.open(join(directory, 'replica-' + index + '.sqlite'))
    stores.push(store)
    const publicCas = new ContentAddressedStore({ store })
    const appHash = await publicCas.put(app, [], 'public'), interpreter = await publicCas.put(utf8(STD_INTERPRETATION_SOURCE), [], 'public')
    genesis ??= { version: 1, privateLog: false,
      interpretation: { module: 'cas:sha256-' + interpreter, export: 'chronological' },
      initialTopics: { $reducers: { runtime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue, imports: { app: 'cas:sha256-' + appHash }, topics: { values: { module: 'app' } } }, values: [] },
      limits: { maxFuel: 2_000_000, maxMemoryBytes: 32 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp: 16 }, salt: new Uint8Array(16).fill(83) }
    cas.push(new ContentAddressedStore({ store, scope: bytesToHex(genesisLogId(genesis)) }))
  }
  const log = genesis!, logId = bytesToHex(genesisLogId(log)), kernel = { genesis: log, cas: cas[0]! }
  const baseline = await PreparedInterpretation.prepare({ kernel, facts: [] })
  if (baseline.kind !== 'prepared') throw new Error(JSON.stringify(baseline))
  const definition = baseline.candidate.revision.definition
  baseline.candidate.dispose()
  const configuration: DecisionConfiguration = { format: 'chronolog-decision-configuration/v1', logId, topic: 'application', profile: setup.profile,
    protocol: artifact.id, definition, epoch: ref(800), members: keys.map(key => bytesToHex(key.publicKey())), faults: 1, closureQuorum: null,
    claims: ['agreement', 'execution', 'interpretation'] }
  const options = (index: number, expectedFence = 0): OpenNativeProtocolOptions => ({ binary: setup.binary, configuration, signingKey: keys[index]!, trustAnchor: logId,
    store: stores[index]!, kernel: { genesis: log, cas: cas[index]! }, owner: 'node-' + index, expectedFence })
  for (let index = 0; index < setup.members; index++) replicas.push(await setup.open({ ...options(index), create: true }))
  const fact = (index: number): Promise<SignedOperation> => signOperationCore({ version: 1, logId: genesisLogId(log), author: keys[0]!.publicKey(),
    authorTimestampMs: BigInt(index), operationId: 'native-request-' + index, nonce: new Uint8Array(16).fill(index), visibility: 'public', updates: [{ topic: 'values', input: { value: index } }] }, keys[0]!)
  const prepare = async (facts: readonly SignedOperation[]) => {
    const result = await PreparedInterpretation.prepare({ kernel: { genesis: log, cas: cas[0]! }, facts })
    if (result.kind !== 'prepared') throw new Error(JSON.stringify(result))
    return result.candidate
  }
  const copy = async (root: string, from: number, to: number) => {
    const pending = [root], visited = new Set<string>(), publication = await cas[to]!.beginPublication()
    while (pending.length > 0) {
      const hash = pending.pop()!
      if (visited.has(hash)) continue
      visited.add(hash)
      const node = await cas[from]!.get(hash), raw = await cas[from]!.getRaw(hash)
      if (node === null || raw === null) throw new Error('test:missing-publication:' + hash)
      // This test explicitly authorizes each committee replica for the complete private scope.
      await publication.cas.putRaw(hash, raw, 'private')
      pending.push(...node.links)
    }
    await cas[to]!.pin(root)
    await publication.finish()
  }
  const pump = async (online = Array.from({ length: setup.members }, (_, index) => index)) => {
    for (let rounds = 0; rounds < 128; rounds++) {
      let delivered = 0
      for (const index of online) for (const wire of await replicas[index]!.outbound()) {
        const recipient = configuration.members.indexOf(wire.message.recipient)
        if (!online.includes(recipient)) continue
        const received = await replicas[recipient]!.receive(wire)
        if (received !== null && typeof received === 'object' && 'kind' in received && received.kind === 'deferred') continue
        await replicas[index]!.acknowledge(wire.message.sequence)
        delivered++
      }
      if (delivered === 0) return
    }
    throw new Error('test:network-did-not-quiesce')
  }
  return { directory, stores, replicas, cas, configuration, keys, options, fact, prepare, copy, pump }
}

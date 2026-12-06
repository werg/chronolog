import { beforeAll, describe, expect, it } from 'vitest'
import { bytesToHex, utf8 } from '@chronolog/canonical'
import {
  DEFAULT_RUNTIME_MANIFEST, encodeSignedOperation, generateSigningKeyPair, genesisLogId,
  signOperationCore, type JsonValue, type LogGenesis, type OperationCore, type SignedOperation,
} from '@chronolog/protocol'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver } from '../../sqlite-cas/src/driver.js'
import {
  createExecutionWitness, verifyExecutionWitness,
  type CreateExecutionWitnessResult, type ExecutionWitness, type ExecutionWitnessQuery,
} from '../../materializer/src/execution-witness.js'
import { PreparedInterpretation, preparePublishedInterpretationProposal } from '../../materializer/src/interpretation-host.js'
import { standardProgramSource } from '../../materializer/src/std-modules.js'

let signer: Awaited<ReturnType<typeof generateSigningKeyPair>>
beforeAll(async () => { signer = await generateSigningKeyPair() })
const ref = (n: number) => n.toString(16).padStart(64, '0')
const application = `export default {
  reduce(state, tx) {
    const {command, arguments: args} = tx.payload;
    if (command !== 'put') return {ok:false,code:'unknown_command'};
    return {ok:true,state:{...state,[args.key]:args.value}};
  },
  query(state, request, ctx) {
    const {query, arguments: args} = request;
    if (query === 'reject') ctx.reject('NO_RANGE','range unavailable');
    if (query === 'get') return state[args.key] ?? null;
    if (query === 'range') return Object.entries(state).filter(([key]) => key >= args.from && key < args.to).sort(([a],[b]) => a < b ? -1 : a > b ? 1 : 0);
    if (query === 'sum') return Object.values(state).reduce((a,b) => a+b,0);
    return state;
  }
};`
async function fixture(options: { private?: boolean; sqlite?: boolean; interpreter?: string } = {}) {
  const store = new MemoryBytesStore(), setup = new ContentAddressedStore({ store })
  const source = options.sqlite ? `import { openDb } from 'chronolog:sqlite'; export default {
    reduce(state, tx) { const db=openDb(state); try {
      db.exec('CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY, value INTEGER NOT NULL)');
      db.exec('INSERT OR REPLACE INTO items VALUES (?, ?)', [tx.payload.arguments.key,tx.payload.arguments.value]);
      return {ok:true,state:db.commit()}; } finally {db.close();} },
    query(state, request) { const db=openDb(state); try {
      return db.query('SELECT id, value FROM items WHERE value >= ? ORDER BY id',[request.arguments.minimum]).rows;
    } finally {db.close();} }
  };` : application
  const app = await setup.put(utf8(source), [], 'public'), program = await setup.put(utf8(options.interpreter ?? standardProgramSource('chronolog/interpretation')), [], 'public')
  const group = ref(932)
  const genesis: LogGenesis = {
    version: 1, privateLog: options.private === true,
    interpretation: { module: `cas:sha256-${program}`, export: options.interpreter === undefined ? 'chronological' : 'default' },
    initialTopics: { $reducers: { runtime: DEFAULT_RUNTIME_MANIFEST as unknown as JsonValue,
      imports: { app: `cas:sha256-${app}` }, topics: { values: { module: 'app', ...(options.private ? { group } : {}) } } },
      values: options.sqlite ? null : {}, ...(options.private ? { $keys: { groups: { [group]: { policy: { maxOpsPerEpoch: 100 } } } } } : {}) },
    limits: { maxFuel: 2_000_000, maxMemoryBytes: 32 * 1024 * 1024, maxTopicStateBytes: 65_536, maxUpdatesPerOp: 16 },
    salt: new Uint8Array(16).fill(117),
  }
  const logId = bytesToHex(genesisLogId(genesis)), cas = new ContentAddressedStore({ store, scope: logId })
  const kernel = { genesis, cas, ...(options.sqlite ? { sqliteDriver: await createSqliteCasDriver() } : {}) }
  const operation = async (index: number, key: string, value: number, extra: Partial<OperationCore> = {}): Promise<SignedOperation> => signOperationCore({
    version: 1, logId: genesisLogId(genesis), author: signer.publicKeyBytes, operationId: `request-${index}`,
    authorTimestampMs: BigInt(index), nonce: new Uint8Array(16).fill(index), visibility: options.private ? 'encrypted' : 'public',
    ...(options.private ? { encryptionContext: { group, epoch: 0 } } : {}),
    updates: [{ topic: 'values', input: { command: 'put', arguments: { key, value } } }], ...extra,
  }, signer.privateKey)
  return { store, cas, kernel, logId, app, group, operation }
}
function created(result: CreateExecutionWitnessResult): ExecutionWitness {
  expect(result.kind, JSON.stringify(result)).toBe('created')
  if (result.kind !== 'created') throw new Error(JSON.stringify(result))
  return result.witness
}
const request = (query: string, args: JsonValue = {}): ExecutionWitnessQuery => ({ topic: 'values', input: { query, arguments: args } })
async function verify(f: Awaited<ReturnType<typeof fixture>>, witness: ExecutionWitness, queries: readonly ExecutionWitnessQuery[]) {
  return verifyExecutionWitness({ kernel: f.kernel, witness, expected: { revision: witness.proposal.revision, queries } })
}

describe('opt-in authenticated production execution witnesses', () => {
  it('proves complete named range/absence/aggregate queries by the same executor without modifying source storage', async () => {
    const f = await fixture(), facts = await Promise.all([f.operation(3, 'z', 9), f.operation(1, 'a', 2), f.operation(2, 'b', 5)])
    const queries = [request('range', { from: 'a', to: 'z' }), request('get', { key: 'absent' }), request('sum'), request('reject')]
    const before = await f.store.entries(), witness = created(await createExecutionWitness({ kernel: f.kernel, facts, queries }))
    expect(await f.store.entries()).toEqual(before)
    expect(witness.queries.map(q => q.outcome)).toEqual([
      { kind: 'value', value: [['a', 2], ['b', 5]] }, { kind: 'value', value: null },
      { kind: 'value', value: 16 }, { kind: 'rejected', code: 'NO_RANGE', detail: 'range unavailable' },
    ])
    const result = await verify(f, witness, queries)
    expect(result.kind, JSON.stringify(result)).toBe('verified')
    if (result.kind !== 'verified') throw new Error(result.kind)
    try {
      expect(result.accepted.method).toBe('replay')
      expect(await result.candidate.query('values', request('sum').input)).toBe(16)
      expect(result.statement.revision).toBe(result.accepted.id)
    } finally { result.candidate.dispose() }
    expect(await f.store.entries()).toEqual(before)
  })

  it('rejects omitted range rows, changed query predicates, fabricated absence and omitted query statements', async () => {
    const f = await fixture(), queries = [request('range', { from: 'a', to: 'z' }), request('get', { key: 'a' })]
    const witness = created(await createExecutionWitness({ kernel: f.kernel, facts: [await f.operation(1, 'a', 2)], queries }))
    for (const changed of [
      { ...witness, queries: [{ ...witness.queries[0]!, outcome: { kind: 'value' as const, value: [] } }, witness.queries[1]!] },
      { ...witness, queries: [witness.queries[0]!, { ...witness.queries[1]!, outcome: { kind: 'value' as const, value: null } }] },
      { ...witness, queries: witness.queries.slice(0, 1) },
      { ...witness, queries: [{ ...witness.queries[0]!, input: { query: 'range', arguments: { from: 'm', to: 'z' } } }, witness.queries[1]!] },
    ]) expect((await verify(f, changed, queries)).kind).toBe('invalid')
  })

  it('requires every used node even when the receiver already has it, and authenticates canonical bytes and partition access', async () => {
    const f = await fixture(), queries = [request('sum')]
    const witness = created(await createExecutionWitness({ kernel: f.kernel, facts: [await f.operation(1, 'a', 4)], queries }))
    expect(witness.nodes.some(node => node.hash === f.app)).toBe(true)
    expect((await verify(f, { ...witness, nodes: witness.nodes.filter(node => node.hash !== f.app) }, queries)).kind).toBe('missing')
    const corrupted = witness.nodes.map(node => node.hash === f.app ? { ...node, encoded: `00${node.encoded.slice(2)}` } : node)
    expect(await verify(f, { ...witness, nodes: corrupted }, queries)).toEqual({ kind: 'invalid', reason: 'witness-node-hash' })
    expect((await verify(f, { ...witness, nodes: [...witness.nodes, witness.nodes[0]!] }, queries)).kind).toBe('invalid')
    const hidden = witness.nodes.map(node => ({ ...node, partition: 'private' as const }))
    expect((await verify(f, { ...witness, nodes: hidden }, queries)).kind).toBe('missing')
  })

  it('binds original signed request selection, including nonce retries and conflicting intent', async () => {
    const f = await fixture(), queries = [request('sum')], first = await f.operation(1, 'a', 2)
    const retry = await f.operation(1, 'a', 2, { nonce: new Uint8Array(16).fill(88) })
    const conflict = await f.operation(1, 'a', 99, { authorTimestampMs: 2n, nonce: new Uint8Array(16).fill(89) })
    const witness = created(await createExecutionWitness({ kernel: f.kernel, facts: [first, retry, conflict], queries }))
    expect(witness.queries[0]!.outcome).toEqual({ kind: 'value', value: 2 })
    const facts = witness.proposal.facts.filter(fact => fact !== bytesToHex(encodeSignedOperation(conflict)))
    expect((await verify(f, { ...witness, proposal: { ...witness.proposal, facts } }, queries)).kind).toBe('invalid')
    const altered = { ...witness, verified: true }
    expect(await verify(f, altered, queries)).toEqual({ kind: 'invalid', reason: 'witness-envelope' })
  })

  it('preserves private signed inputs and publishes verified continuations only into the matching destination scope', async () => {
    const f = await fixture({ private: true }), queries = [request('sum')]
    const witness = created(await createExecutionWitness({ kernel: f.kernel, facts: [await f.operation(1, 'private', 7)], queries, continuation: true }))
    expect(witness.continuation).not.toBeNull()
    expect(witness.nodes.some(node => node.partition === 'private')).toBe(true)
    const result = await verify(f, witness, queries)
    expect(result.kind, JSON.stringify(result)).toBe('verified')
    if (result.kind !== 'verified') throw new Error(result.kind)
    const destinationStore = new MemoryBytesStore(), destination = new ContentAddressedStore({ store: destinationStore, scope: f.logId })
    try {
      const foreign = new ContentAddressedStore({ store: destinationStore, scope: ref(999) })
      expect(await result.candidate.publishProposal(foreign)).toEqual({ kind: 'invalid', reason: 'destination-scope' })
      const publication = await result.candidate.publishProposal(destination)
      expect(publication.kind).toBe('published')
      if (publication.kind !== 'published') throw new Error(publication.kind)
      expect(await foreign.getRaw(publication.root)).toBeNull()
      expect(await destination.getRaw(publication.root, 'public')).toBeNull()
      await destination.collectGarbage([])
      const coldCas = new ContentAddressedStore({ store: destinationStore, scope: f.logId })
      const restored = await preparePublishedInterpretationProposal({ kernel: { ...f.kernel, cas: coldCas }, root: publication.root })
      expect(restored.kind).toBe('prepared')
      if (restored.kind !== 'prepared') throw new Error(restored.kind)
      try { expect(await restored.candidate.query('values', queries[0]!.input)).toBe(7) }
      finally { restored.candidate.dispose() }
    } finally { result.candidate.dispose() }
    expect(await verify(f, { ...witness, scope: ref(999) }, queries)).toEqual({ kind: 'invalid', reason: 'witness-scope' })
  })

  it('covers actual SQLite query completeness and continuation extension with original request identities', async () => {
    const f = await fixture({ sqlite: true }), first = await f.operation(1, 'a', 8), next = await f.operation(2, 'b', 15)
    const queries = [request('rows', { minimum: 8 }), request('rows', { minimum: 100 })]
    const witness = created(await createExecutionWitness({ kernel: f.kernel, facts: [first], queries, continuation: true }))
    expect(witness.queries.map(q => q.outcome)).toEqual([{ kind: 'value', value: [['a', 8]] }, { kind: 'value', value: [] }])
    const result = await verify(f, witness, queries)
    expect(result.kind, JSON.stringify(result)).toBe('verified')
    if (result.kind !== 'verified') throw new Error(result.kind)
    try {
      const extension = await result.candidate.extend({ facts: [first, next] })
      const full = await PreparedInterpretation.prepare({ kernel: f.kernel, facts: [first, next] })
      expect(extension.kind).toBe('prepared'); expect(full.kind).toBe('prepared')
      if (extension.kind !== 'prepared' || full.kind !== 'prepared') throw new Error('continuation unavailable')
      try {
        expect(extension.candidate.revision).toEqual(full.candidate.revision)
        expect(await extension.candidate.query('values', queries[0]!.input)).toEqual([['a', 8], ['b', 15]])
      } finally { extension.candidate.dispose(); full.candidate.dispose() }
    } finally { result.candidate.dispose() }
  })

  it('reports witness resource exhaustion without converting the original computation into a rejection', async () => {
    const f = await fixture({ interpreter: 'export default { derive(input) { return {commands:input.facts.map(f => f.id),context:{}}; } };' }), facts = [await f.operation(1, 'a', 7)]
    expect(await createExecutionWitness({ kernel: f.kernel, facts, queries: [request('sum')], budget: { maxNodes: 1, maxBytes: 64 * 1024 * 1024, maxQueries: 1 } }))
      .toEqual({ kind: 'unsupported', reason: 'witness-budget' })
    const ordinary = await PreparedInterpretation.prepare({ kernel: f.kernel, facts })
    expect(ordinary.kind).toBe('prepared')
    if (ordinary.kind !== 'prepared') throw new Error(ordinary.kind)
    try { expect(await ordinary.candidate.query('values', request('sum').input)).toBe(7) }
    finally { ordinary.candidate.dispose() }
  })
})

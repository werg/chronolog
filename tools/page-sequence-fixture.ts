/**
 * Fresh page-fact proof fixtures (`proofs/sequence/page/fixtures`): a real page log with a private
 * ballots domain (a key group), a voter who changes their ballot (two signed ballots: each costs
 * about 2.8M guest cycles of ML-DSA verification to prove), and the owner's
 * `observations.proofWitnesses` for a secret-tally export. The expected output is the page's own
 * reducer tally (an independent fold of the same facts). Never run from ordinary builds: every run
 * mints a new log, so every page receipt must be proven again (tools/regenerate-page-proof.mjs).
 *
 * Test-only keys: the seeds are derived from fixed strings and published in page-source.json so the
 * e2e test can reopen a page with the same log id. Never reuse them.
 */
import { mkdir, writeFile } from 'node:fs/promises'
import { bytesToBase64, bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { encodeKernelCbor } from '@chronolog/kernel'
import { QuickJsSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { LogApplicationSession } from '../packages/peer-session/src/log-application.js'
import { LogService, LogSession, admitPrincipal, createLog, createLogIdentity, generateEpochKey, groupEpoch } from '../packages/peer-session/src/log-session.js'

const seed = (name: string) => sha256Sync(utf8(`chronolog/page-proof-fixture/v1/${name}`))
const GROUP = bytesToHex(sha256Sync(utf8('chronolog/page-proof-fixture/v1/ballots-group')))
/** One ballot per voter key, the last in authored order counts. */
export const BALLOTS_PROGRAM = `export default {
  reduce(state, tx) {
    const v = tx.payload
    if (tx.intent !== 'vote' || v === null || typeof v !== 'object' || typeof v.choice !== 'string') return { ok: false, code: 'ballots:invalid' }
    return { ok: true, state: { ballots: { ...((state && state.ballots) || {}), [tx.author]: v.choice } } }
  },
  query(state) {
    const tally = {}
    for (const c of Object.values((state && state.ballots) || {})) tally[c] = (tally[c] || 0) + 1
    return tally
  },
}`
/** Each voter's last ballot, counted per choice: the reducer's tally, proved over the signed ballots. */
export const SECRET_TALLY_PROGRAM = {
  profile: { kind: 'signed-updates' },
  filter: { op: 'and', args: [
    { op: 'eq', left: { op: 'field', path: ['topic'] }, right: { op: 'literal', value: 'ballots' } },
    { op: 'eq', left: { op: 'field', path: ['command'] }, right: { op: 'literal', value: 'vote' } },
  ] },
  distinct: { op: 'field', path: ['author'] },
  output: { kind: 'tally', key: { op: 'field', path: ['input', 'choice'] } },
} as const

const dir = new URL('../proofs/sequence/page/fixtures/', import.meta.url)
await mkdir(dir, { recursive: true })
const service = new LogService({ identity: createLogIdentity({ signingSeed: seed('service') }), store: new MemoryBytesStore() })
const owner = createLogIdentity({ signingSeed: seed('owner') })
const voters = ['a'].map(n => createLogIdentity({ signingSeed: seed(`voter-${n}`) }))
const key = generateEpochKey()
const genesis = await createLog(service, {
  watermarkLagMs: 0, creator: owner,
  domains: [
    { domain: 'app', label: 'public', isDefaultDomain: true, topics: [], order: 'authored' },
    { domain: 'ballots', label: GROUP, isDefaultDomain: false, topics: ['ballots'], order: 'authored' },
  ],
  initialAuthority: [{ relation: 'group_policy', group: GROUP, policy: { roles: ['writer'] } }],
  initialGroups: [groupEpoch(GROUP, key)],
})
const sandbox = new QuickJsSandbox()
const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
const setup = new LogSession({ logId: genesis.logId, identity: owner, host: service, domains: genesis.domains, modules: { cas, sandbox } })
setup.setGroupKey(GROUP, 1, key)
await setup.bootFromHost()
const module = `cas:sha256-${await cas.put(utf8(BALLOTS_PROGRAM), [], 'public')}`
if (!(await setup.bindTopic({ domain: 'ballots', topic: 'ballots', module, initialState: {} })).ok) throw new Error('bind refused')
await setup.flush()
for (const v of voters) await admitPrincipal(service, genesis.logId, { admitter: owner, principalHex: v.publicKeyHex, role: 'writer' })
const open = async (identity: typeof owner) => {
  const app = await LogApplicationSession.open({ genesis, identity, host: service, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  app.session.setGroupKey(GROUP, 1, key)
  await app.sync()
  return app
}
const vote = async (app: LogApplicationSession, choice: string) => {
  const op = await app.submit({ updates: [{ topic: 'ballots', command: 'vote', input: { choice } }] })
  const outcome = await op.materialized()
  if (outcome.outcome !== 'accepted') throw new Error(`vote refused: ${outcome.rejectionCode ?? ''}`)
  await app.sync()
  await new Promise(resolve => setTimeout(resolve, 5))
}
const [a] = await Promise.all(voters.map(open))
// The last ballot counts: the proved tally is { no: 1 } over both signed ballots
await vote(a!, 'yes')
await vote(a!, 'no')
const ownerApp = await open(owner)
await ownerApp.observations.defineExport({ name: 'secret-tally', domain: 'ballots', projection: { kind: 'page-sequence', program: SECRET_TALLY_PROGRAM } })
const witnesses = await ownerApp.observations.proofWitnesses('secret-tally', { salt: new Uint8Array(32).fill(7) })
const expected = await ownerApp.query('ballots', null)
await writeFile(new URL('page-authenticate.json', dir), `${JSON.stringify(witnesses.authenticate)}\n`)
await writeFile(new URL('page-tally.json', dir), `${JSON.stringify(witnesses.project)}\n`)
await writeFile(new URL('page-tally.expected.json', dir), `${JSON.stringify(expected)}\n`)
await writeFile(new URL('page-source.json', dir), `${JSON.stringify({
  note: 'Test-only page: seeds are public. Generated by tools/page-sequence-fixture.ts.',
  genesis: bytesToBase64(encodeKernelCbor(genesis)), logId: genesis.logId, domain: 'ballots', label: GROUP,
  seeds: { service: bytesToHex(seed('service')), owner: bytesToHex(seed('owner')) },
  program: SECRET_TALLY_PROGRAM,
}, null, 2)}\n`)
for (const app of [a, ownerApp]) await app!.close()
await setup.flush()
console.log(`Page ${genesis.logId}: ${(witnesses.project as { batches: { facts: unknown[] }[] }).batches[0]!.facts.length} ballots, tally ${JSON.stringify(expected)}`)

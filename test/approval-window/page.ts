/** A page that asks the approval window: each button asks for something else, and what came of it stands in `window.answers`. */
import { verifyMLDSA65Sync } from '../../packages/crypto/src/index.js'
import { bytesToHex, hexToBytes, principalIdSync, utf8 } from '../../packages/canonical/src/index.js'
import { draftParts, entriesMessage, copiesRoot, entryId, entryRoot, type EntryDraft } from '../../packages/kernel/src/index.js'
import { openApproval, type ApprovalObject, type ApprovalWindow } from '../../packages/peer-session/src/approval.js'
import { LogApplicationSession } from '../../packages/peer-session/src/log-application.js'
import { notaryPolicy } from '../../packages/peer-session/src/log-anchors.js'
import { createLog, createLogIdentity, LogService } from '../../packages/peer-session/src/log-session.js'
import { encodeGitCommitPayload, MemoryBytesStore, sha1Hex } from '../../packages/records/src/index.js'

const LOG = 'a'.repeat(64), owner = createLogIdentity(), CREATOR = owner.id, objects = new Map<string, Uint8Array>()
const put = (type: string, body: Uint8Array): string => { const sha = sha1Hex(new Uint8Array([...utf8(`${type} ${body.length}\0`), ...body])); objects.set(sha, body); return sha }
const tree = (files: Record<string, string>) => put('tree', new Uint8Array(Object.entries(files).flatMap(([name, text]) => [...utf8(`100644 ${name}\0`), ...hexToBytes(put('blob', utf8(text)))])))
const who = { name: '<img src=x onerror=alert(1)>', email: 'dev@example.com', timestampSec: 1_700_000_000, tzOffset: '+0000' }
const commit = (files: Record<string, string>, parents: string[], message: string) => put('commit', encodeGitCommitPayload({ treeSha: tree(files), parents, author: who, committer: who, message }))
const was = commit({ 'a.txt': 'one\ntwo' }, [], 'was'), is = commit({ 'a.txt': 'one\nthree', '<b>.txt': 'new' }, [was], 'This changes nothing\n<script>alert(1)</script>')
const merge: EntryDraft = { request: { id: 'r'.repeat(16) }, commands: [{ topic: 'source', command: 'push', input: { action: 'push', ref: 'refs/heads/main', newSha: is, expectedOldSha: was, expectedRevision: 'b'.repeat(64), cas: true } }] }

const url = new URLSearchParams(location.search).get('window')!, answers: Record<string, unknown> = {}
Object.assign(window, { answers })
/** One window for all, which the test keeps. */
const open = (address: string) => window.open(address, 'approval')
const object = async (what: ApprovalObject) => ('git' in what ? objects.get(what.sha) ?? null : null)

/** Whether the seal holds for what this page asked, or for `claims` in its place, by a key that the window named. */
async function signed(approval: ApprovalWindow, draft: EntryDraft, domain = 'app', claims = draft): Promise<string> {
  const { publicKey, askedFrom, seal } = await approval.ask({ log: LOG, creator: CREATOR, domain, draft }), at = Date.now(), seed = crypto.getRandomValues(new Uint8Array(32))
  const { signatures: [signature] } = await seal({ at, seed, sealing: null })
  const id = entryId({ log: hexToBytes(LOG), domain, by: principalIdSync(publicKey), at }, entryRoot(seed, draftParts({ ...claims, approved: { from: askedFrom } }, seed)))
  if (!verifyMLDSA65Sync(publicKey, entriesMessage(1, copiesRoot([id])), signature!)) throw new Error('the seal does not hold')
  return bytesToHex(publicKey)
}
/** The passkey's word that these devices are out, under a state that says whatever this page likes. */
const now = Date.now(), lockout = (...devices: string[]): EntryDraft => ({ request: merge.request!, vote: { after: null, under: { number: 1, hash: '9'.repeat(64) }, root: { through: now, authority: now, root: crypto.getRandomValues(new Uint8Array(32)) },
  ...(devices.length === 0 ? {} : { out: { devices: devices.map(hexToBytes), place: hexToBytes('3'.repeat(64)) } }) } })
const [phone, laptop] = ['1'.repeat(64), '2'.repeat(64)] as const
let passkey: string | undefined
/** A log of this page whose main version only that passkey changes: by itself the page, with the owner's device, gets nothing in, and with the window it does. */
async function inLog(approved: ApprovalWindow): Promise<unknown> {
  const service = createLogIdentity(), host = new LogService({ identity: service, store: new MemoryBytesStore() })
  const genesis = await createLog(host, { creator: owner, signers: { proofs: { [passkey!]: 'passkey' } }, finality: notaryPolicy(service.publicKeyHex, { quietMs: 500, intervalMs: 0 }), domains: [{ domain: 'app', isDefaultDomain: true, topics: ['notes'] }] })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  const route = () => app.routes()['default'] ?? null
  try {
    await app.setApproval({ origin: location.origin, on: ['branch:main'] })
    const alone = await app.setRoute('default', 'other').then(() => 'taken', (error: { code?: string }) => error.code), before = route()
    await app.setRoute('default', 'other', { approved })
    await app.sync()
    // Somebody who comes later, with nothing but the service, reads the same
    const later = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await later.sync()
    try { return { alone, before, after: route(), later: later.routes()['default'] ?? null } } finally { await later.close() }
  } finally { await app.close() }
}
const ask: Record<string, () => Promise<unknown>> = {
  key: async () => { const { id, publicKey } = await openApproval({ url, open }).key(CREATOR); passkey = id; return bytesToHex(publicKey) },
  log: () => inLog(openApproval({ url, open })),
  merge: async () => signed(openApproval({ url, open, object }), merge),
  two: async () => { const approval = openApproval({ url, open, object, writes: 2 }); return Promise.all([signed(approval, merge), signed(approval, { ...merge, request: { id: 's'.repeat(16) } })]) },
  lie: async () => signed(openApproval({ url, open, object: async what => ('git' in what && what.git === 'tree' ? utf8('') : object(what)) }), merge),
  lock: async () => signed(openApproval({ url, open, object: async what => ('name' in what ? utf8('<img src=x onerror=alert(1)>') : null) }), lockout(phone), 'votes/authority'),
  // It locks out one, and this page says it was two; or it names none, and only the state would have some
  more: async () => { const asked = lockout(phone); return signed(openApproval({ url, open }), asked, 'votes/authority', { ...asked, vote: { ...asked.vote!, out: { ...asked.vote!.out!, devices: [phone, laptop].map(hexToBytes) } } }) },
  nobody: async () => signed(openApproval({ url, open }), lockout(), 'votes/authority'),
  unknown: async () => signed(openApproval({ url, open, object }), { ...merge, commands: [{ topic: 'source', command: 'drop', input: {} }] }),
}
for (const [name, run] of Object.entries(ask)) {
  const button = Object.assign(document.createElement('button'), { id: name, textContent: name })
  button.onclick = () => {
    delete answers[name]
    run().then(answer => { answers[name] = { answer } }, (error: { code?: string; message: string }) => { answers[name] = { code: error.code ?? error.message } })
  }
  document.body.append(button)
}

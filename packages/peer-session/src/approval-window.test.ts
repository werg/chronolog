import { bytesToHex, hexToBytes, principalIdSync, sha256Sync, utf8 } from '@chronolog/canonical'
import { mldsa65PublicKeyFromSeedSync } from '@chronolog/crypto'
import { decodeEntry, draftParts, encodeEntry, encodeKernelCbor, sealHolds } from '@chronolog/kernel'
import { ContentAddressedStore, encodeGitCommitPayload, MemoryBytesStore, putTreeDag, sha1Hex } from '@chronolog/records'
import { expect, it } from 'vitest'
import { NO_SEED, type ApprovalObject } from './approval.js'
import { diffLines, visible, type Shown, type ShownChange } from './approval-view.js'
import { alsoKind, approvalPurpose, entryKind, keyKind, NotShown, readAuthority, readMerge } from './approval-page.js'
import { LogApplicationSession } from './log-application.js'
import { alsoApproved, approvedId, signsAlso, type AlsoSigns, type Approver } from './log-approver.js'
import { receiveApprover, sendApprover } from './approver-port.js'
import { approvedBy, checkedObjects, testApprovalWindow, testPasskey } from './approved-by.js'
import { agreesOf } from '@chronolog/authority'
import { agree } from './log-session-rules.js'
import { createApprovedAuthorityEntry } from './session-approvals.js'
import { writeStatement } from './authority-relations.js'
import type { LogPrincipalIdentity } from './log-session-identity.js'
import { LogSession, createLog, createLogIdentity } from './log-session.js'
import { LogService } from './log-service-runtime.js'
import { notaryPolicy } from './log-anchors.js'
import { handIn } from './entries.fixture.js'
import { createInProcessSandbox } from '@chronolog/materializer'

const ORIGIN = 'https://home.example', LOG = 'a'.repeat(64), CREATOR = 'c'.repeat(64)
const text = (bytes: Uint8Array | null) => (bytes === null ? null : new TextDecoder().decode(bytes))
const kind = entryKind([readMerge, readAuthority])

/** The window without its window: it says yes to all it can show, and tells what that was. */
const windowOf = (object: (what: ApprovalObject) => Promise<Uint8Array | null>, origin = ORIGIN, passkey = 1) => testApprovalWindow({ origin, object, passkey })
const opened = async (changes: readonly ShownChange[] = []) => Object.fromEntries(await Promise.all(changes.map(async c => { const { before, after } = await c.open(); return [c.name, [c.how, text(before), text(after)]] as const })))

/** Git objects by their SHA. */
function repository() {
  const objects = new Map<string, Uint8Array>()
  const put = (type: string, body: Uint8Array) => { const sha = sha1Hex(new Uint8Array([...utf8(`${type} ${body.length}\0`), ...body])); objects.set(sha, body); return sha }
  const tree = (items: Record<string, readonly [mode: string, sha: string]>) => put('tree', new Uint8Array(Object.entries(items).flatMap(([name, [mode, sha]]) => [...utf8(`${mode} ${name}\0`), ...sha.match(/../gu)!.map(b => parseInt(b, 16))])))
  const commit = (treeSha: string, parents: readonly string[], message: string) => {
    const who = { name: 'Dev', email: 'dev@example.com', timestampSec: 1_700_000_000, tzOffset: '+0000' }
    return put('commit', encodeGitCommitPayload({ treeSha, parents, author: who, committer: who, message }))
  }
  return { objects, tree, commit, file: (content: string) => put('blob', utf8(content)), object: async (what: ApprovalObject) => ('git' in what ? objects.get(what.sha) ?? null : null) }
}
const push = (from: string | null, to: string, more: object = {}) => ({ commands: [{ topic: 'source', command: 'push', input: { action: 'push', ref: 'refs/heads/main', newSha: to, expectedOldSha: from, expectedRevision: from === null ? null : 'b'.repeat(64), cas: true, ...more } }] })
const show = (draft: Parameters<typeof draftParts>[0], object: (what: ApprovalObject) => Promise<Uint8Array | null>, domain = '/') =>
  kind.show({ origin: ORIGIN, of: [{ log: LOG, creator: CREATOR, domain, parts: encodeKernelCbor(draftParts(draft, NO_SEED)) }], object: checkedObjects(object) })

it('shows every file that a merge changes, from the commits it names and nothing the page says', async () => {
  const git = repository()
  const was = git.commit(git.tree({ 'a.txt': ['100644', git.file('one\ntwo')], src: ['40000', git.tree({ 'x.mjs': ['100644', git.file('x')], 'same.mjs': ['100644', git.file('same')] })], 'run.sh': ['100644', git.file('run')], z: ['100644', git.file('z')] }), [], 'was')
  const is = git.commit(git.tree({ 'a.txt': ['100644', git.file('one\n2')], lib: ['160000', was], 'run.sh': ['100755', git.file('run')], src: ['40000', git.tree({ 'same.mjs': ['100644', git.file('same')], 'y.mjs': ['120000', git.file('../a')] })], z: ['40000', git.tree({ q: ['100644', git.file('q')] })] }), [was], 'Only a typo\u202e')
  const { shown: { writes: [write], yes } } = await show(push(was, is), git.object)
  expect(yes).toBe('Merge into main')
  expect(await opened(write!.changes)).toEqual({
    'a.txt': ['changed', 'one\ntwo', 'one\n2'], lib: ['added', null, was], 'run.sh': ['changed', 'run', 'run'],
    'src/x.mjs': ['removed', 'x', null], 'src/y.mjs': ['added', null, '../a'], z: ['removed', 'z', null], 'z/q': ['added', null, 'q'],
  })
  expect(write!.changes!.map(c => c.note).filter(note => note !== undefined)).toEqual(['(another repository, by its commit)', '(plain file → can be run)', '(link)'])
  expect(write!.words).toEqual([{ who: 'Dev <dev@example.com> wrote, says the commit', text: 'Only a typo\u202e' }])
  expect(visible('Only a typo\u202e')).toBe('Only a typo⟨U+202E⟩')

  // A first commit has all its files as new
  expect(Object.keys(await opened((await show(push(null, was), git.object)).shown.writes[0]!.changes))).toEqual(['a.txt', 'run.sh', 'src/same.mjs', 'src/x.mjs', 'z'])

  // What the page lacks, or hands over in its place, stops it: a commit or a directory at once, a file for whoever opens it
  for (const lie of [null, utf8('tree 0')]) {
    for (const about of ['commit', 'tree'] as const) await expect(show(push(was, is), async what => ('git' in what && what.git === about ? lie : git.object(what)))).rejects.toThrow(NotShown)
    const { shown } = await show(push(was, is), async what => ('git' in what && what.git === 'blob' ? lie : git.object(what)))
    await expect(shown.writes[0]!.changes![0]!.open()).rejects.toThrow(NotShown)
  }
  // Nor is anything shown that does more than it says
  for (const draft of [
    push(was, is, { force: true }), push(was, is, { cas: false }), push(was, is, { ref: 'main' }), push(was, is, { expectedRevision: null }), push(was, is, { commits: [] }), push(was, is, { surprise: 1 }),
    { commands: [...push(was, is).commands, ...push(was, is).commands] }, { ...push(was, is), notes: [{ relation: 'n', value: 1 }] }, { ...push(was, is), family: 'f'.repeat(64) },
    { commands: [{ topic: 'source', command: 'deleteRef', input: { action: 'deleteRef', ref: 'refs/heads/main' } }] }, { ...push(was, is), approved: { from: 'https://other.example' } },
    { commands: [], says: [{ relation: 'settings', value: { topic: '/', limits: { guests: null } } }] },
  ]) await expect(show(draft, git.object), JSON.stringify(draft)).rejects.toThrow(NotShown)
})

it('signs what it showed, dated now, for the page the browser named, and each once', async () => {
  const git = repository(), was = git.commit(git.tree({ a: ['100644', git.file('a')] }), [], 'was'), is = git.commit(git.tree({ a: ['100644', git.file('b')] }), [was], 'is')
  const parts = encodeKernelCbor(draftParts(push(was, is), NO_SEED)), of = { log: LOG, creator: CREATOR, domain: '/', parts }, object = checkedObjects(git.object), entry = { at: Date.now(), seed: new Uint8Array(32).fill(3), sealing: null }
  const asked = await kind.show({ origin: ORIGIN, of: [of, of], object })
  expect(asked.shown.yes).toBe('Approve all 2')
  // The page changes what it sent once it was shown
  parts.fill(0)
  const { answer, then } = await asked.yes(testPasskey(1))
  expect(answer).toEqual(mldsa65PublicKeyFromSeedSync(sha256Sync(utf8(`1 approve ${CREATOR}`))))
  expect(then!.times).toBe(2)
  for (const wrong of [{ which: 2, ...entry }, { which: 0, ...entry, seed: new Uint8Array(3) }, { which: 1, ...entry, at: entry.at - 3_600_000 }, null]) {
    const fresh = await (await kind.show({ origin: ORIGIN, of: [{ ...of, parts: encodeKernelCbor(draftParts(push(was, is), NO_SEED)) }, { ...of, parts: encodeKernelCbor(draftParts(push(was, is), NO_SEED)) }], object })).yes(testPasskey(1))
    expect(() => fresh.then!.answer(wrong)).toThrow()
  }
  expect(then!.answer({ which: 0, ...entry })).toMatchObject({ signatures: [expect.any(Uint8Array)] })
  expect(() => then!.answer({ which: 0, ...entry })).toThrow(NotShown)
  // Two logs in one window would leave it open which key signs what
  await expect(kind.show({ origin: ORIGIN, of: [{ ...of, parts: encodeKernelCbor(draftParts(push(was, is), NO_SEED)) }, { ...of, log: 'b'.repeat(64), parts: encodeKernelCbor(draftParts(push(was, is), NO_SEED)) }], object })).rejects.toThrow(NotShown)
  // The key a page names on its log is the one that signs there, and there alone
  const { answer: key } = await (await keyKind.show({ origin: ORIGIN, of: { creator: CREATOR }, object })).yes(testPasskey(1))
  expect(key).toEqual(answer)
  expect(approvalPurpose(CREATOR)).toEqual(['approve', CREATOR])
})

it('a page on a log gets a release, a program, a route and a change of who signs approved, as each is, and refused where it lies', async () => {
  const service = createLogIdentity(), owner = createLogIdentity(), object = async (what: ApprovalObject): Promise<Uint8Array | null> => files.get('sha256' in what ? what.sha256 : '') ?? app.approvalObject(what)
  const host = new LogService({ identity: service, store: new MemoryBytesStore() }), files = new Map<string, Uint8Array>()
  // The window names the key before the log is there, so its genesis has it as the owner's
  const { answer } = await (await keyKind.show({ origin: ORIGIN, of: { creator: owner.id }, object: () => Promise.reject(new Error()) })).yes(testPasskey(1))
  const passkey = createLogIdentity({ signingSeed: await testPasskey(1).derive(approvalPurpose(owner.id)) })
  expect(passkey.publicKey).toEqual(answer)
  const genesis = await createLog(host, { creator: owner, signers: { proofs: { [passkey.id]: 'passkey' } }, finality: notaryPolicy(service.publicKeyHex, { quietMs: 500, intervalMs: 0 }) })
  const cas = new ContentAddressedStore({ store: new MemoryBytesStore() }), programs = ['1', '2'].map(n => `export default { reduce: (state, tx) => ({ ok: true, state: ${n} }), query: s => s }`)
  const modules = await Promise.all(programs.map(async source => `cas:sha256-${await cas.put(utf8(source), [], 'public')}`))
  const setup = new LogSession({ logId: genesis.logId, identity: owner, host, genesis, modules: { cas, sandbox: createInProcessSandbox() } })
  await setup.bootFromHost()
  expect((await setup.bindTopic({ topic: 'notes', module: modules[0]!, exportName: 'default' })).ok).toBe(true)
  await setup.publishContent(modules.map(m => m.slice('cas:sha256-'.length)))
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  const release = async (content: Record<string, string>) => {
    const { ref } = await putTreeDag(cas, content)
    return { treeRoot: ref, entry: 'index.html', files: Object.fromEntries(Object.entries(content).map(([path, body]) => { const bytes = utf8(body), hash = bytesToHex(sha256Sync(bytes)); files.set(hash, bytes); return [path, { hash, size: bytes.length, type: 'text/html' }] })) }
  }
  try {
    const { shown, approver } = windowOf(object), last = () => shown.at(-1)!.writes[0]!
    const first = await release({ 'index.html': 'one', 'a.js': 'a' })
    await app.publishRelease(first)
    await app.askFirst(['branch main', 'notes'], { origin: ORIGIN })

    const next = await release({ 'index.html': 'two', 'b.js': 'b' })
    await expect(app.publishRelease(next)).rejects.toMatchObject({ code: 'AUTHORITY_RULE_ASKS' })
    await app.publishRelease({ ...next, approved: approver })
    expect(last().title).toBe('Publish on main?')
    expect(await opened(last().changes)).toEqual({ 'index.html': ['changed', 'one', 'two'], 'a.js': ['removed', 'a', null], 'b.js': ['added', null, 'b'] })
    expect(app.releases()['main']).toMatchObject({ treeRoot: next.treeRoot })
    // Files that a browser gets and others that programs get, a file the page lacks, and one that is another
    const third = await release({ 'index.html': 'three' })
    await expect(app.publishRelease({ ...third, treeRoot: next.treeRoot, approved: approver })).rejects.toThrow(NotShown)
    for (const lie of [null, utf8('harmless')]) {
      await expect(app.publishRelease({ ...third, approved: windowOf(async what => ('sha256' in what && what.sha256 === third.files['index.html']!.hash ? lie : object(what))).approver })).rejects.toThrow(NotShown)
    }
    // Approved for what was there when it was shown
    const stale: Approver = { ask: async ask => { const signer = await approver.ask(ask); await app.publishRelease({ ...first, approved: windowOf(object).approver }); return signer } }
    await expect(app.publishRelease({ ...third, approved: stale })).rejects.toMatchObject({ code: 'AUTHORITY_RELEASE_STALE' })
    // Another page's window, and another passkey
    await expect(app.publishRelease({ ...third, approved: windowOf(object, 'https://other.example').approver })).rejects.toMatchObject({ code: 'AUTHORITY_RULE_ASKS' })
    await expect(app.publishRelease({ ...third, approved: windowOf(object, ORIGIN, 2).approver })).rejects.toMatchObject({ code: expect.any(String) as string })
    expect(app.releases()['main']).toMatchObject({ treeRoot: first.treeRoot })

    await expect(app.setRoute('default', 'other')).rejects.toMatchObject({ code: 'AUTHORITY_RULE_ASKS' })
    await app.setRoute('default', 'other', { approved: approver })
    expect(last()).toMatchObject({ facts: [['Who', 'everybody without a rule of their own'], ['Gets', 'other'], ['Log', genesis.logId]] })

    const program = { topic: 'notes', module: modules[1]!, exportName: 'default' }
    await expect(app.rebindTopic(program)).rejects.toMatchObject({ code: 'AUTHORITY_RULE_ASKS' })
    await expect(app.rebindTopic({ ...program, approved: windowOf(async what => ('module' in what ? utf8(programs[0]!) : object(what))).approver })).rejects.toThrow(NotShown)
    await app.rebindTopic({ ...program, approved: approver })
    expect(await opened(last().changes)).toEqual({ Program: ['changed', ...programs] })

    // Who signs: with the passkey in the window beside this device, both halves of a step
    const laptop = createLogIdentity()
    await app.admit({ key: laptop.id, gives: [{ may: ['role:owner'] }] })
    const { step, ask } = await app.changeSigners([{ admit: laptop.id, lists: { roots: 1 } }], { with: [app.identity, approver] })
    expect(step).not.toBeNull()
    expect(last().title).toBe('Change who signs for this log?')
    expect(last().facts).toContainEqual(['New device that signs', laptop.id])
    expect(ask).toMatch(/^[0-9a-f]{64}$/u)

    // Where a rule asks two and one of them by their passkey, a window shows what was proposed, by its hash
    const second = await LogApplicationSession.open({ genesis, identity: laptop, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
    await second.sync()
    const { id } = await app.rule({ at: 'other', may: ['bind'], ways: [agree({ of: [`pid:${passkey.id}`], need: 1, keys: ['passkey'] })] }), asked = await app.endRule(id)
    expect(asked).toMatchObject({ applied: false })
    await second.sync()
    await expect(second.voice(asked!.proposalId, 'yes')).rejects.toMatchObject({ code: 'AUTHORITY_UNAUTHORIZED' })
    await second.close()
    await expect(app.voice(asked!.proposalId, 'yes', { approved: windowOf(async what => ('sha256' in what ? utf8('something else') : object(what))).approver })).rejects.toThrow(NotShown)
    expect(await app.voice(asked!.proposalId, 'yes', { approved: approver })).toMatchObject({ applied: true })
    // An `end` names a row by its number alone, and that may be a power as well
    expect(last()).toMatchObject({ title: 'End this?', facts: expect.arrayContaining([['Ends the rule, power or invitation', id]]) as unknown })
    expect(last().warnings).toEqual([expect.stringContaining('What a rule asked for'), expect.stringContaining('If it is a power'), expect.stringContaining('More than one has to agree')])
    expect(app.rules('other')).not.toContainEqual(expect.objectContaining({ id }))

    // `decided` opens the window where the rule is met by it, and only then
    let windows = 0
    const how = { approved: () => { windows++; return approver } }
    expect(await app.decided(() => app.give({ who: `pid:${laptop.id}`, may: ['role:reader'], at: 'notes' }), how)).toBeNull()
    expect(windows).toBe(0)
    expect(await app.askFirst(['branch main', 'notes'], null, how)).toBeNull()
    expect(windows).toBe(1)
    expect(last().title).toBe('End this?')
    expect(last().facts.filter(([name]) => name === 'Ends the rule, power or invitation').length).toBeGreaterThan(2)
    expect(app.rules('notes').every(rule => agreesOf(rule).every(({ from }) => from === undefined))).toBe(true)
  } finally { await app.close(); await setup.close() }
}, 120_000)

it('shows whom a vote locks out and who comes in, with the step that does the same as one thing', async () => {
  const [phone, laptop, tablet] = ['1', '2', '3'].map(n => n.repeat(64)) as [string, string, string], under = { number: 1, hash: '9'.repeat(64) }, now = Date.now()
  const vote = { after: null, under, root: { through: now, authority: now, root: new Uint8Array(32).fill(5) } }, out = (devices: readonly string[], place: string | null = null) => ({ ...vote, out: { devices: devices.map(hexToBytes), place: place === null ? null : hexToBytes(place) } })
  const step = (...changes: readonly object[]) => {
    const [relation, value] = writeStatement({ relation: 'signers_ask', step: under, changes } as Parameters<typeof writeStatement>[0])
    return { domain: 'authority', says: [{ relation, value }] }
  }
  const admit = (device: string) => ({ admit: device, lists: { roots: 1 } })
  const asks = (...drafts: readonly (Parameters<typeof draftParts>[0] & { readonly domain?: string })[]) => kind.show({
    origin: ORIGIN, object: checkedObjects(async what => ('name' in what && what.name === phone ? utf8('Olga\u202e') : null)), of: drafts.map(({ domain = 'votes/authority', ...draft }) => ({ log: LOG, creator: CREATOR, domain, parts: encodeKernelCbor(draftParts(draft, NO_SEED)) })),
  })
  const seen = ({ yes, writes }: Shown) => [yes, ...writes.map(w => { const facts = Object.fromEntries(w.facts); return [w.title, facts['Device'] ?? facts['Devices'], facts['Takes its place'], facts['No longer signs'], facts['New device that signs']] })]
  const one = 'Lock out this device, everywhere, now?', changes = 'Change who signs for this log?'

  const { shown: alone } = await asks({ vote: out([phone]) })
  expect(seen(alone)).toEqual(['Lock it out', [one, phone, undefined, undefined, undefined]])
  expect(alone.writes[0]!.words).toEqual([{ who: `The page calls ${phone}`, text: 'Olga\u202e' }])
  const { shown, yes } = await asks({ vote: out([phone], tablet) }, step(admit(tablet), { remove: [phone] }))
  expect(seen(shown)).toEqual(['Lock it out', [one, phone, tablet, phone, tablet]])
  expect((await yes(testPasskey(1))).then!.times).toBe(2)
  expect(seen((await asks({ vote: out([phone, laptop]) }, step({ remove: [laptop] }))).shown)).toEqual(['Lock them out', ['Lock out these 2 devices, everywhere, now?', `${phone}\n${laptop}`, undefined, laptop, undefined]])
  // A step that does more than the vote stands by itself
  for (const more of [step({ remove: [phone, laptop] }), step({ remove: [phone] }, { need: null }), step(admit(laptop), { remove: [phone] })]) {
    const { shown } = await asks({ vote: out([phone], tablet) }, more)
    expect([shown.yes, shown.writes.map(w => w.title)]).toEqual(['Approve all 2', [one, changes]])
  }
  // No button for a vote that names nobody, for a state of another time, or for a vote anywhere else
  const root = { ...vote.root, through: now + 3_600_000, authority: now + 3_600_000 }
  for (const bad of [vote, { ...out([phone]), root }, { ...out([phone]), root: { ...vote.root, authority: now - 1 } }]) await expect(asks({ vote: bad })).rejects.toThrow(NotShown)
  for (const domain of ['votes//', 'authority', '/']) await expect(asks({ vote: out([phone]), domain })).rejects.toThrow(NotShown)
})

it('where two keys are asked for, a window that has one of them gets nothing into the log that the other didn\'t sign', async () => {
  const service = createLogIdentity(), host = new LogService({ identity: service, store: new MemoryBytesStore() }), owner = createLogIdentity()
  const [passkey, second] = await Promise.all([1, 2].map(async n => createLogIdentity({ signingSeed: await testPasskey(n).derive(approvalPurpose(owner.id)) }))) as [LogPrincipalIdentity, LogPrincipalIdentity]
  const genesis = await createLog(host, { creator: owner, signers: { proofs: { [passkey.id]: 'passkey', [second.id]: 'passkey' } }, finality: notaryPolicy(service.publicKeyHex, { quietMs: 500, intervalMs: 0 }) })
  const app = await LogApplicationSession.open({ genesis, identity: owner, host, store: new MemoryBytesStore(), syncIntervalMs: 0 })
  try {
    await app.askFirst('branch main', { origin: ORIGIN, need: 2 })
    const object = async () => null, window = windowOf(object)

    // What the page asks for, this device signs by itself beside the window: nobody does more than before
    await app.setRoute('default', 'one', { approved: window.approver })
    expect(window.shown.at(-1)!.writes[0]!.facts).toContainEqual(['Signs along', owner.id])
    const route = () => app.routes()['default']
    expect(route()).toBe('one')

    // A window that shows this and signs something else. It has the passkey's key, and it saw how this device signed
    const evil = { relation: 'route', key: 'default', branch: 'evil' } as const
    const taken: Uint8Array[] = []
    const lying: Approver = { ask: async ask => {
      const real = await approvedBy(passkey, ORIGIN).ask(ask), false_ = await approvedBy(passkey, ORIGIN).ask({ ...ask, draft: { ...ask.draft, says: [{ relation: evil.relation, value: writeStatement(evil)[1] }] } })
      return { ...real, seal: false_.seal }
    } }
    await expect(app.setRoute('default', 'two', { approved: lying })).rejects.toThrow('APPROVAL_INVALID')
    const params = { logId: genesis.logId, creator: owner.id, now: () => Date.now(), assertions: [evil] }
    const alone = await createApprovedAuthorityEntry({ ...params, approver: approvedBy(passkey, ORIGIN) })
    expect(await handIn(host, genesis.logId, { domain: 'authority', ...alone })).toMatchObject({ ok: false, code: 'AUTHORITY_RULE_ASKS' })
    const device = signsAlso(owner)
    await app.setRoute('default', 'three', { approved: alsoApproved(approvedBy(passkey, ORIGIN), { ...device, sign: async entry => { taken.push(await device.sign(entry)); return taken.at(-1)! } }) })
    await expect(createApprovedAuthorityEntry({ ...params, approver: alsoApproved(approvedBy(passkey, ORIGIN), { publicKey: owner.publicKey, sign: async () => taken[0]! }) })).rejects.toThrow('APPROVAL_INVALID')
    const both = await createApprovedAuthorityEntry({ ...params, approver: alsoApproved(approvedBy(passkey, ORIGIN), device) }), { seal, ...open } = decodeEntry(both.entry)
    const forged = { ...both, entry: encodeEntry({ ...open, seal: { ...seal, signatures: [seal.signatures[0]!, taken[0]!] } }) }
    expect(await handIn(host, genesis.logId, { domain: 'authority', ...forged })).toMatchObject({ ok: false })
    await app.sync()
    expect(route()).toBe('three')

    // The second passkey in another host's window: it shows what the first one signed, whatever the first one said that was
    const other = alsoKind([readMerge, readAuthority]), seen: Shown[] = []
    const inOther = (number: number, change: (of: object) => object = of => of): AlsoSigns => ({ publicKey: second.publicKey, sign: async ({ parts, ...entry }) => {
      const asked = await other.show({ origin: ORIGIN, of: [change({ ...entry, parts: encodeKernelCbor(parts) })], object: checkedObjects(object) })
      seen.push(asked.shown)
      return ((await asked.yes(testPasskey(number))).answer as Uint8Array[])[0]!
    } })
    await app.setRoute('default', 'four', { approved: alsoApproved(window.approver, inOther(2)) })
    expect(route()).toBe('four')
    expect(seen[0]!.writes[0]!.facts).toEqual([['Who', 'everybody without a rule of their own'], ['Gets', 'four'], ['Signs along', second.id], ['Log', genesis.logId], ['Approved already by', passkey.id]])
    // Another passkey than the page named, an entry of another hour, and one that nobody approved
    await expect(app.setRoute('default', 'five', { approved: alsoApproved(window.approver, inOther(3)) })).rejects.toThrow(/another passkey/u)
    await expect(app.setRoute('default', 'five', { approved: alsoApproved(window.approver, inOther(2, of => ({ ...of, at: Date.now() - 3_600_000 }))) })).rejects.toThrow(/too long ago/u)
    await expect(app.setRoute('default', 'five', { approved: alsoApproved(window.approver, inOther(2, of => ({ ...of, parts: encodeKernelCbor(draftParts({ says: [] }, NO_SEED)) }))) })).rejects.toThrow(NotShown)
    // Two windows of one host would be one lock
    expect(() => alsoApproved({ ...window.approver, at: ORIGIN }, { ...inOther(2), at: ORIGIN })).toThrow(/belongs to another host/u)
    expect(route()).toBe('four')
  } finally { await app.close() }
}, 60_000)

it('shows two entries of one call as one, also asked from a Worker, and signs each', async () => {
  const window = testApprovalWindow({ origin: ORIGIN }), owner = createLogIdentity(), log = 'ab'.repeat(32), [sent] = sendApprover([{ approved: window.approver }]).args, [came] = receiveApprover([sent]) as [{ approved: Approver }]
  const route = (branch: string) => ({ log, creator: owner.id, domain: 'authority', draft: { request: { id: 'cd'.repeat(32) }, says: [{ relation: 'route', value: writeStatement({ relation: 'route', key: 'default', branch })[1] }] } })
  const drafts = [route('two'), route('three')], signers = await Promise.all([came.approved.ask({ ...drafts[0]!, more: true }), came.approved.ask(drafts[1]!)])
  expect(window.shown.map(s => s.writes.length)).toEqual([2])
  const at = Date.now(), seed = new Uint8Array(32).fill(7), seals = await Promise.all(signers.map(s => s.seal({ at, seed, sealing: null })))
  for (const [i, seal] of seals.entries()) {
    const by = signers[i]!.publicKey, id = approvedId({ log, creator: owner.id, domain: 'authority', by: principalIdSync(by), at, seed, parts: draftParts({ ...drafts[i]!.draft, approved: { from: ORIGIN } }, seed) })
    expect(sealHolds(seal, { id, copy: id }, by)).toBe(true)
  }
})

it('compares texts line by line, and joined again they are both', () => {
  let n = 7
  const random = (below: number): number => { n = (n * 48_271) % 0x7fffffff; return n % below }
  for (let run = 0; run < 300; run++) {
    const [a, b] = [0, 1].map(() => Array.from({ length: random(12) }, () => 'abc'[random(3)]).join('\n')) as [string, string], parts = diffLines(a, b)
    const side = (gone: string) => parts.filter(p => p.how !== gone).flatMap(p => p.lines).join('\n')
    expect([side('added'), side('removed')]).toEqual([a, b])
  }
  expect(diffLines('a\nb\nc', 'a\nc\nd')).toEqual([{ how: 'same', lines: ['a'] }, { how: 'removed', lines: ['b'] }, { how: 'same', lines: ['c'] }, { how: 'added', lines: ['d'] }])
  // Two long texts with nothing in common are still shown whole
  const long = (of: string) => Array.from({ length: 5_000 }, (_, i) => `${of}${i}`).join('\n')
  expect(diffLines(long('a'), long('b')).map(p => [p.how, p.lines.length])).toEqual([['removed', 5_000], ['added', 5_000]])
})

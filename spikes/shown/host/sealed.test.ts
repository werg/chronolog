// A sealed page on the host's real service (packages/peer-session), with nothing added to it (docs/PROOFS_BY_DESIGN.md §5.4). The authority the host reads
// names one throwaway key for each device and one key that all owners' devices share. Who they are and which rights they have lies in an ordinary encrypted
// domain, in entries signed by their real keys, and is judged by the same authority rules (`LogAuthorityView`), fed from there.
// npx vitest run --config spikes/shown/vitest.config.ts sealed   (at the repository's root)
import { signFact, type SignedFact } from '@chronolog/kernel'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import {
  admitAs,
  authorityPrincipals,
  capable,
  createAuthorityFact,
  deviceSubjectOf,
  type AuthorityAssertion,
} from '../../../packages/peer-session/src/datalog-authority.js'
import {
  buildLogGenesis,
  createBootAuthProof,
  createLog,
  createLogIdentity,
  createPseudonym,
  decryptFactFromGroup,
  encryptFactForGroup,
  generateEpochKey,
  groupEpoch,
  openGroupLockbox,
  restoreLog,
  sealGroupLockbox,
  type GroupLockbox,
  type LogIdentity,
} from '../../../packages/peer-session/src/log-session.js'
import { authorityGenesisOf } from '../../../packages/peer-session/src/log-session-genesis.js'
import { createGuardians, openRecoveryShare, rebuildRecoveryKeyring, sealRecoveryShare } from '../../../packages/peer-session/src/log-recovery.js'
import { LogAuthorityView } from '../../../packages/peer-session/src/log-authority-view.js'
import { openLogServiceHost, signHostRequest, type LogServiceHost } from '../../../packages/peer-session/src/log-service.js'

const GROUP = 'e'.repeat(64)
const REFUSED = { ok: false }, TAKEN = { ok: true }
const hex = (b: Uint8Array): string => Buffer.from(b).toString('hex')
let now = Date.now() - 60_000
const tick = (): number => (now += 10)

interface Person {
  readonly name: string
  readonly role: 'owner' | 'writer' | 'reader' | 'helper'
  readonly device: LogIdentity
  readonly gate: LogIdentity
}

interface SealedPage {
  readonly host: LogServiceHost
  readonly store: MemoryBytesStore
  readonly logId: string
  readonly people: readonly Person[]
  readonly owners: LogIdentity
  readonly creator: LogIdentity
  readonly known: Map<string, Person>
  epoch: number
}

/** A person's device: its real key, and one it made for the gate of this page alone. */
const person = (name: string, role: Person['role']): Person => ({ name, role, device: createLogIdentity(), gate: createLogIdentity() })
const atGate = (people: readonly Person[]): AuthorityAssertion[] =>
  people.flatMap(p => admitAs(p.gate.publicKeyHex, p.role === 'reader' ? 'reader' : 'writer'))

/** A new key for the page: its declaration, with a pseudonym for each who may write, and a box for each device. */
async function newKey(logId: string, people: readonly Person[], epoch: number) {
  const key = generateEpochKey()
  const writes = new Map(people.filter(p => p.role !== 'reader').map(p => [p, createPseudonym()]))
  return {
    key,
    declared: { relation: 'group_epoch' as const, ...groupEpoch(GROUP, key, epoch, [...writes.values()].map(w => w.publicKey)) },
    lockboxes: await Promise.all(people.map(p => {
      const pseudo = writes.get(p)
      return sealGroupLockbox({
        logId,
        group: GROUP,
        epoch,
        epochKey: key,
        recipientPublicKeyHex: p.gate.publicKeyHex,
        recipientWrapPublicKey: p.gate.wrapPublicKey,
        ...(pseudo ? { pseudonymSeed: pseudo.seed } : {}),
      })
    })),
  }
}

async function sealedPage(): Promise<SealedPage> {
  const store = new MemoryBytesStore()
  const host = openLogServiceHost({ identity: createLogIdentity(), store })
  const people = [person('ada', 'owner'), person('ben', 'owner'), person('cleo', 'writer'), person('dan', 'reader')]
  const owners = createLogIdentity(), creator = createLogIdentity()
  // nobody but the creator can remove the creator. So a key made for this moment gives the page to the owners' key and goes
  const { logId } = await createLog(host, {
    creator,
    createdAtMs: tick(),
    grants: [],
    initialAuthority: [...atGate(people), ...admitAs(owners.publicKeyHex, 'owner'), { relation: 'revoke_device', principalHex: creator.publicKeyHex }],
    domains: [{ domain: 'inside', isDefaultDomain: true, topics: ['rights'], privacy: { content: { group: GROUP }, authorTime: 'sealed', author: 'pseudonym' } }],
  })
  // `known`: which throwaway key belongs to which device. That comes to stand in `admit`, a field it does not have yet
  const page: SealedPage = { host, store, logId, people, owners, creator, known: new Map(people.map(p => [p.device.publicKeyHex, p])), epoch: 0 }
  const first = await change(page)
  expect(first.taken).toMatchObject(TAKEN)
  // the first entry inside: the same moment's key gives the page to the people with their real keys, and goes there too
  const begin = rightsFact(logId, creator, [...people.flatMap(p => admitAs(p.device.publicKeyHex, p.role as 'owner' | 'writer' | 'reader', p.name)), { relation: 'revoke_device', principalHex: creator.publicKeyHex }])
  expect(await sealed(first.page, people[0]!, begin)).toMatchObject(TAKEN)
  return first.page
}

/** Whoever has the owners' key: takes somebody out, lets somebody in, and gives the page a new key. One fact with its boxes. */
async function change(
  page: SealedPage,
  { out = [], add = [], by = page.owners, boxes, ownersToo = false }: {
    out?: readonly string[]
    add?: readonly Person[]
    by?: LogIdentity
    boxes?: GroupLockbox[]
    ownersToo?: boolean
  } = {},
) {
  const gone = page.people.filter(p => out.includes(p.name))
  const people = [...page.people.filter(p => !gone.includes(p)), ...add]
  const epoch = page.epoch + 1
  const next = await newKey(page.logId, people, epoch)
  const owners = ownersToo ? createLogIdentity() : page.owners
  const fact = createAuthorityFact({
    logId: page.logId,
    author: by,
    authorTimeMs: tick(),
    assertions: [
      ...gone.map((p): AuthorityAssertion => ({ relation: 'revoke_device', principalHex: p.gate.publicKeyHex })),
      ...atGate(add),
      next.declared,
      ...(ownersToo ? [...admitAs(owners.publicKeyHex, 'owner'), { relation: 'revoke_device' as const, principalHex: by.publicKeyHex }] : []),
    ],
  })
  const taken = await page.host.service.submitAuthorityFact(page.logId, fact, { lockboxes: boxes ?? next.lockboxes })
  return { taken, page: taken.ok ? { ...page, people, owners, epoch } : page }
}

/** What a device finds by itself: its boxes, by its own name at the gate, whatever happened since. */
async function keysOf(page: SealedPage, who: { readonly gate: LogIdentity }) {
  const { lockboxes } = await page.host.boot({ logId: page.logId, authProof: createBootAuthProof(who.gate, page.logId, crypto.randomUUID(), Date.now()) })
  return new Map(await Promise.all(lockboxes.map(async lockbox => [
    lockbox.epoch,
    await openGroupLockbox({ logId: page.logId, lockbox, recipient: who.gate, identity: who.gate, wrapSecretKey: who.gate.wrapSecretKey }),
  ] as const)))
}

/** A signed entry, sealed, sent under a pseudonym. */
async function sealed(page: SealedPage, who: { readonly gate: LogIdentity }, fact: SignedFact, { epoch = page.epoch, seed }: { epoch?: number; seed?: Uint8Array } = {}) {
  const mine = (await keysOf(page, who)).get(epoch)
  const encryptedEnvelope = await encryptFactForGroup({
    fact,
    groupKey: mine?.epochKey ?? new Uint8Array(32),
    epoch,
    sealMetadata: true,
    pseudonymSeed: seed ?? mine?.pseudonymSeed ?? createPseudonym().seed,
  })
  return page.host.service.submitEntry(page.logId, { domain: 'inside', encryptedEnvelope })
}

const say = (page: SealedPage, who: Person, text: string, how?: { epoch?: number; seed?: Uint8Array }) =>
  sealed(
    page,
    who,
    signFact({
      v: 1,
      author: who.device.publicKey,
      authorTime: tick(),
      target: { kind: 'log', logId: page.logId },
      label: GROUP,
      parts: [{ kind: 'command', topic: 'rights', command: 'say', input: { text } }],
      nonce: crypto.getRandomValues(new Uint8Array(16)),
    }, who.device.signingSeed),
    how,
  )

const pull = (page: SealedPage, who: { readonly gate: LogIdentity }) =>
  page.host.service.pullAfter(page.logId, 'inside', '', {
    reader: signHostRequest({ action: 'pull', logId: page.logId, body: { domain: 'inside' }, issuedAtMs: Date.now(), signer: who.gate }),
  })

async function entries(page: SealedPage, who: { readonly gate: LogIdentity }): Promise<SignedFact[]> {
  const keys = await keysOf(page, who)
  const out: SignedFact[] = []
  for (const { encryptedEnvelope: e } of (await pull(page, who)).entries) {
    if (e && keys.has(e.epoch)) out.push(await decryptFactFromGroup(e, keys.get(e.epoch)!.epochKey))
  }
  return out
}

const read = async (page: SealedPage, who: { readonly gate: LogIdentity }): Promise<[string, string][]> =>
  (await entries(page, who))
    .filter(f => f.parts[0]?.kind === 'command')
    .map(f => {
      const part = f.parts[0]!
      const text = part.kind === 'command' ? (part.input as { text: string }).text : ''
      return [hex(f.author), text]
    })

/** A fact about rights for the domain inside: the ordinary one, under the domain's label. */
const rightsFact = (logId: string, author: LogIdentity, assertions: readonly AuthorityAssertion[]): SignedFact => {
  const { v, target, parts, authorTime, author: by } = createAuthorityFact({ logId, author, authorTimeMs: tick(), assertions: [...assertions] })
  return signFact({ v, target, parts, authorTime, author: by, label: GROUP, nonce: crypto.getRandomValues(new Uint8Array(16)) }, author.signingSeed)
}
const inside = (page: SealedPage, by: Person, assertions: readonly AuthorityAssertion[]) =>
  sealed(page, by, rightsFact(page.logId, by.device, assertions))
const letIn = (page: SealedPage, p: Person): AuthorityAssertion[] => {
  page.known.set(p.device.publicKeyHex, p)
  return admitAs(p.device.publicKeyHex, p.role as 'owner' | 'writer' | 'reader', p.name)
}
const takeOut = (p: Person): AuthorityAssertion[] => [{ relation: 'revoke_device', principalHex: p.device.publicKeyHex }]

/** The authority as the page's readers have it: the rules of `authority`, fed from the domain inside. */
async function rights(page: SealedPage, who: { readonly gate: LogIdentity }) {
  const { genesis } = await page.host.boot({ logId: page.logId })
  const view = new LogAuthorityView(genesis)
  // checked when it was opened. The rules take only the label of the public domain today; that is the one thing in them that has to change
  view.ingest((await entries(page, who)).filter(f => f.parts[0]?.kind !== 'command').map(f => ({ ...f, label: 'public' })))
  const { registers } = view.latest()
  return { registers, can: (hexKey: string, cap: string, target?: string) => capable(authorityGenesisOf(genesis), registers, hexKey, cap, target) }
}

/** The throwaway keys of all who are members inside. */
const membersInside = async (page: SealedPage, who: { readonly gate: LogIdentity }): Promise<Set<string>> =>
  new Set([...authorityPrincipals((await rights(page, who)).registers)].map(k => page.known.get(k)!.gate.publicKeyHex))

const factsOutside = async (page: SealedPage, who: { readonly gate: LogIdentity }): Promise<SignedFact[]> =>
  (await page.host.service.pullAfter(page.logId, 'authority', '', {
    reader: signHostRequest({ action: 'pull', logId: page.logId, body: { domain: 'authority' }, issuedAtMs: Date.now(), signer: who.gate }),
  })).entries.map(e => e.publicFact!).filter(Boolean)

/** The outer authority after each of its facts. */
async function outside(page: SealedPage, who: { readonly gate: LogIdentity }) {
  const { genesis } = await page.host.boot({ logId: page.logId })
  const view = new LogAuthorityView(genesis)
  const states = []
  for (const fact of await factsOutside(page, who)) {
    view.ingest([fact])
    states.push(view.latest().registers)
  }
  return states
}

/** The names the host lets in, as every member can see them. */
const namesOutside = async (page: SealedPage, who: { readonly gate: LogIdentity }): Promise<string[]> =>
  [...authorityPrincipals((await outside(page, who)).at(-1)!)].filter(k => k !== page.owners.publicKeyHex)

/** One fact in the outer authority, by whoever signs it. */
const factOutside = (page: { readonly host: LogServiceHost; readonly logId: string }, by: LogIdentity, assertions: readonly AuthorityAssertion[]) =>
  page.host.service.submitAuthorityFact(page.logId, createAuthorityFact({ logId: page.logId, author: by, authorTimeMs: tick(), assertions: [...assertions] }))

const release = (n: number): AuthorityAssertion => ({
  relation: 'release',
  branch: 'main',
  treeRoot: `cas:sha256-${String(n).repeat(64)}`,
  entry: 'index.html',
  files: { 'index.html': { hash: String(n).repeat(64), size: 10, type: 'text/html' } },
})

/** The version of the app a device runs: a release is an entry inside, and one whose author may not publish is none. */
async function runs(page: SealedPage, who: { readonly gate: LogIdentity }): Promise<string | null> {
  const { can } = await rights(page, who)
  return (await read(page, who)).filter(([by, text]) => text.startsWith('release ') && can(by, 'bind', 'branch:main')).at(-1)?.[1] ?? null
}

/** The one rule for writing: everybody who may have the key is a member inside. */
async function mayWrite(page: SealedPage, who: { readonly gate: LogIdentity }): Promise<boolean> {
  const members = await membersInside(page, who)
  return (await namesOutside(page, who)).every(name => members.has(name))
}

describe('a sealed page on the service as it is', () => {
  it('members read and write, a reader only reads, a real key opens nothing at the gate', async () => {
    const page = await sealedPage(), [ada, , cleo, dan] = page.people
    expect(await say(page, cleo!, 'hello')).toMatchObject(TAKEN)
    for (const who of [ada!, dan!]) expect(await read(page, who)).toEqual([[cleo!.device.publicKeyHex, 'hello']])
    expect(await say(page, dan!, 'no')).toMatchObject(REFUSED)
    await expect(pull(page, { gate: cleo!.device })).rejects.toThrow('PULL_UNAUTHORIZED')
  })

  it('somebody is taken out: refused from then on, and the others find the new key by themselves', async () => {
    const before = await sealedPage(), [ada, , cleo] = before.people
    const old = (await keysOf(before, cleo!)).get(1)!
    await say(before, cleo!, 'before')
    const { page, taken } = await change(before, { out: ['cleo'] })
    expect(taken).toMatchObject(TAKEN)
    await expect(pull(page, cleo!)).rejects.toThrow('PULL_UNAUTHORIZED')
    expect((await keysOf(page, cleo!)).has(2)).toBe(false)
    for (const epoch of [1, 2]) expect(await say(page, cleo!, 'late', { epoch, ...(old.pseudonymSeed ? { seed: old.pseudonymSeed } : {}) })).toMatchObject(REFUSED)
    expect(await say(page, ada!, 'after')).toMatchObject(TAKEN)
    expect((await read(page, page.people[1]!)).map(x => x[1])).toEqual(['before', 'after'])
  })

  it('a listed key that is not the owners\' changes nothing', async () => {
    const page = await sealedPage()
    for (const p of page.people) for (const by of [p.gate, p.device]) expect((await change(page, { by, add: [person('eve', 'writer')] })).taken).toMatchObject(REFUSED)
  })

  it('an owner is taken out: the owners get another key, the old one does nothing more', async () => {
    const before = await sealedPage(), { page, taken } = await change(before, { out: ['ben'], ownersToo: true })
    expect(taken).toMatchObject(TAKEN)
    expect((await change(page, { by: before.owners, out: ['ada'] })).taken).toMatchObject(REFUSED)
    expect((await change(page, { out: ['dan'] })).taken).toMatchObject(TAKEN)
  })

  it('the key that made the page does nothing any more, outside and inside', async () => {
    const page = await sealedPage(), [ada, , cleo, dan] = page.people
    expect((await change(page, { by: page.creator, out: ['ada'] })).taken).toMatchObject(REFUSED)
    expect(await namesOutside(page, ada!)).not.toContain(page.creator.publicKeyHex)
    expect(await sealed(page, cleo!, rightsFact(page.logId, page.creator, takeOut(ada!)))).toMatchObject(TAKEN)
    const { registers, can } = await rights(page, dan!)
    expect([can(page.creator.publicKeyHex, 'govern'), registers.revoked.has(ada!.device.publicKeyHex)]).toEqual([false, false])
  })

  it('a crash while the page is made: there is no page, or one whose maker\'s key is gone. Handing over and going is one entry', async () => {
    /** Goes down at the n-th write, before or after it. */
    class Failing extends MemoryBytesStore {
      writes = 0
      at = Infinity
      after = false
      async #one<T>(write: () => Promise<T>): Promise<T> {
        if (++this.writes !== this.at) return write()
        if (this.after) await write()
        throw new Error('CRASH')
      }
      override put(...a: Parameters<MemoryBytesStore['put']>) { return this.#one(() => super.put(...a)) }
      override putMany(...a: Parameters<MemoryBytesStore['putMany']>) { return this.#one(() => super.putMany(...a)) }
      override conditionalBatch(...a: Parameters<MemoryBytesStore['conditionalBatch']>) { return this.#one(() => super.conditionalBatch(...a)) }
      override delete(...a: Parameters<MemoryBytesStore['delete']>) { return this.#one(() => super.delete(...a)) }
      override deleteMany(...a: Parameters<MemoryBytesStore['deleteMany']>) { return this.#one(() => super.deleteMany(...a)) }
    }
    const make = async (store: Failing) => {
      const creator = createLogIdentity(), owners = createLogIdentity()
      const { genesis, facts } = buildLogGenesis({
        creator,
        createdAtMs: tick(),
        grants: [],
        initialAuthority: [...admitAs(owners.publicKeyHex, 'owner'), { relation: 'revoke_device', principalHex: creator.publicKeyHex }],
        domains: [{ domain: 'inside', isDefaultDomain: true, topics: ['rights'], privacy: { content: { group: GROUP }, authorTime: 'sealed', author: 'pseudonym' } }],
      })
      expect(facts).toHaveLength(1)
      const crashed = await openLogServiceHost({ identity: createLogIdentity(), store }).openLog({ genesis, facts }).then(() => false, (e: unknown) => (e as Error).message === 'CRASH')
      return { creator, owners, logId: genesis.logId, crashed }
    }
    const whole = new Failing()
    await make(whole)
    expect(whole.writes).toBeGreaterThan(0)
    const seen: boolean[] = []
    for (let at = 1; at <= whole.writes; at++) {
      for (const after of [false, true]) {
        const store = Object.assign(new Failing(), { at, after }), made = await make(store)
        expect(made.crashed).toBe(true)
        store.at = Infinity
        const host = openLogServiceHost({ identity: createLogIdentity(), store })
        const registers = await host.service.authorityRegisters(made.logId).catch(() => null)
        seen.push(registers !== null)
        if (registers !== null) expect([...authorityPrincipals(registers)]).toEqual([made.owners.publicKeyHex])
      }
    }
    expect(new Set(seen)).toEqual(new Set([false, true]))
  })

  it('in two entries it would not hold: nobody but the maker\'s key could finish it', async () => {
    const host = openLogServiceHost({ identity: createLogIdentity(), store: new MemoryBytesStore() }), creator = createLogIdentity(), owners = createLogIdentity()
    const { logId } = await createLog(host, { creator, createdAtMs: tick(), grants: [], initialAuthority: admitAs(owners.publicKeyHex, 'owner') })
    expect(await factOutside({ host, logId }, owners, [{ relation: 'revoke_device', principalHex: creator.publicKeyHex }])).toMatchObject({ ...REFUSED, reason: 'only the creator removes the creator' })
  })

  it('the host has lost the page: the owners\' key puts it back, and no other device\'s', async () => {
    const before = await sealedPage(), [ada, , cleo] = before.people
    await say(before, cleo!, 'before')
    const { page } = await change(before, { out: ['ben'], ownersToo: true })
    await say(page, cleo!, 'after')
    const { genesis } = await page.host.boot({ logId: page.logId })
    const reader = signHostRequest({ action: 'pull', logId: page.logId, body: { domain: 'authority' }, issuedAtMs: Date.now(), signer: ada!.gate })
    const history = { genesis, entries: [...(await page.host.service.pullAfter(page.logId, 'authority', '', { reader })).entries, ...(await pull(page, ada!)).entries] }
    const back = async (signer: LogIdentity) => {
      const host = openLogServiceHost({ identity: createLogIdentity(), store: new MemoryBytesStore() })
      await restoreLog({ service: host, history, signer })
      return host
    }
    for (const signer of [ada!.gate, ada!.device, cleo!.gate, before.owners]) await expect(back(signer)).rejects.toThrow('RESTORE_UNAUTHORIZED')
    const again = { ...page, host: await back(page.owners) }
    expect(await namesOutside(again, ada!).catch((e: unknown) => (e as Error).message)).toEqual(await namesOutside(page, ada!))
  })

  it('two owners change the key at once: the second is refused whole and does it again', async () => {
    const page = await sealedPage(), one = await change(page, { out: ['cleo'] }), two = await change(page, { out: ['dan'] })
    expect([one.taken.ok, two.taken.ok]).toEqual([true, false])
    expect(await read(one.page, page.people[3]!)).toEqual([])
    const again = await change(one.page, { out: ['dan'] })
    expect(again.taken).toMatchObject(TAKEN)
    await expect(pull(again.page, page.people[3]!)).rejects.toThrow('PULL_UNAUTHORIZED')
  })

  it('a wrong box refuses the whole change', async () => {
    const page = await sealedPage(), { lockboxes } = await newKey(page.logId, page.people, 2)
    expect((await change(page, { out: ['cleo'], boxes: lockboxes })).taken).toMatchObject(REFUSED)
    expect(await say(page, page.people[2]!, 'still here')).toMatchObject(TAKEN)
  })

  it('the page\'s key handed on: without a name at the gate it opens nothing at an honest host', async () => {
    const page = await sealedPage(), eve = person('eve', 'writer')
    const { pseudonymSeed } = (await keysOf(page, page.people[2]!)).get(1)!
    await expect(pull(page, eve)).rejects.toThrow('PULL_UNAUTHORIZED')
    expect(await say(page, eve, 'x')).toMatchObject(REFUSED)
    expect(pseudonymSeed).toHaveLength(32)
  })

  it('letting in: first inside, then outside. A crash between them gives nobody a key', async () => {
    const page = await sealedPage(), [ada, ben, cleo] = page.people, eve = person('eve', 'writer')
    expect(await inside(page, ada!, letIn(page, eve))).toMatchObject(TAKEN)
    // ada's device is gone. eve has nothing yet, and the others go on
    expect((await keysOf(page, eve)).size).toBe(0)
    await expect(pull(page, eve)).rejects.toThrow('PULL_UNAUTHORIZED')
    expect(await mayWrite(page, cleo!)).toBe(true)
    // ben's device sees who is inside and not outside, and does the rest
    const out = await namesOutside(page, ben!), missing = [...await membersInside(page, ben!)].filter(k => !out.includes(k))
    expect(missing).toEqual([eve.gate.publicKeyHex])
    const after = (await change(page, { add: [eve] })).page
    expect(await mayWrite(after, cleo!)).toBe(true)
    expect((await keysOf(after, eve)).size).toBe(1)
  })

  it('the other way round somebody would have the key without a right: the others see it and stop', async () => {
    const page = await sealedPage(), [, , cleo] = page.people
    const { page: after } = await change(page, { add: [person('eve', 'writer')] })
    expect(await mayWrite(after, cleo!)).toBe(false)
  })

  it('taking out: first outside, then inside. After a crash the person is out, the others go on, another owner writes the rest', async () => {
    const page = await sealedPage(), [, ben, cleo, dan] = page.people
    const { page: after } = await change(page, { out: ['cleo'] })
    await expect(pull(after, cleo!)).rejects.toThrow('PULL_UNAUTHORIZED')
    expect(await mayWrite(after, dan!)).toBe(true)
    const out = await namesOutside(after, ben!), missing = [...await membersInside(after, ben!)].filter(k => !out.includes(k))
    expect(missing).toEqual([cleo!.gate.publicKeyHex])
    expect(await inside(after, ben!, takeOut(cleo!))).toMatchObject(TAKEN)
    expect((await membersInside(after, dan!)).has(cleo!.gate.publicKeyHex)).toBe(false)
  })

  it('taken out inside only: nobody writes under a key the removed device has', async () => {
    const page = await sealedPage(), [ada, ben, cleo, dan] = page.people
    await inside(page, ada!, takeOut(cleo!))
    expect(await mayWrite(page, dan!)).toBe(false)
    const { page: after } = await change(page, { out: ['cleo'] })
    expect(await mayWrite(after, ben!)).toBe(true)
  })

  it('publishing: only inside, by whoever has the right for the branch there; outside there is no release', async () => {
    const page = await sealedPage(), [ada, ben, cleo, dan] = page.people
    // cleo's coding agent is a writer and no owner
    expect(await say(page, cleo!, 'release 1')).toMatchObject(TAKEN)
    for (const who of page.people) expect(await runs(page, who)).toBe(null)
    const publisher = (p: Person): AuthorityAssertion => ({ relation: 'grant', subject: deviceSubjectOf(p.device.publicKeyHex), role: 'publisher', target: 'branch:main' })
    for (const one of [{ relation: 'role' as const, name: 'publisher', label: 'Publishes', caps: ['bind'] }, publisher(cleo!)]) await inside(page, ada!, [one])
    await say(page, cleo!, 'release 2')
    for (const who of page.people) expect(await runs(page, who)).toBe('release 2')
    // that right is for this branch and goes no further: what cleo writes about rights changes nothing
    await inside(page, cleo!, [{ relation: 'grant', subject: deviceSubjectOf(dan!.device.publicKeyHex), role: 'owner', target: 'page' }])
    await inside(page, cleo!, takeOut(ben!))
    const { registers, can } = await rights(page, dan!)
    expect([can(cleo!.device.publicKeyHex, 'bind', 'branch:other'), can(dan!.device.publicKeyHex, 'govern'), registers.revoked.has(ben!.device.publicKeyHex)]).toEqual([false, false, false])
    // a device that may write and not publish: the host takes the entry, and nobody runs it
    const eve = person('eve', 'writer')
    await inside(page, ada!, letIn(page, eve))
    const { page: after } = await change(page, { add: [eve] })
    expect(await say(after, eve, 'release 3')).toMatchObject(TAKEN)
    for (const who of [ada!, ben!, cleo!, dan!]) expect(await runs(after, who)).toBe('release 2')
    // and at the gate no device can put one
    for (const p of after.people) expect(await factOutside(after, p.gate, [release(1)])).toMatchObject(REFUSED)
  })

  it('helpers who are no members: two of three bring the owners\' right back, and see no entry', async () => {
    const page = await sealedPage(), [, , cleo] = page.people, helpers = ['h1', 'h2', 'h3'].map(n => person(n, 'helper')), fresh = createLogIdentity()
    await say(page, cleo!, 'a word for members')
    const config = (delayMs: number) => createGuardians({ logId: page.logId, guardians: helpers.map(h => h.gate), threshold: 2, delayMs })
    const guardians = await config(1000)
    // named by the owners' key, and the page's key goes to what the helpers can put together
    const next = await newKey(page.logId, page.people, 2)
    const box = await sealGroupLockbox({
      logId: page.logId,
      group: GROUP,
      epoch: 2,
      epochKey: next.key,
      recipientPublicKeyHex: guardians.keyringHex,
      recipientWrapPublicKey: Buffer.from(guardians.keyringWrapKeyHex, 'hex'),
    })
    const named = createAuthorityFact({ logId: page.logId, author: page.owners, authorTimeMs: tick(), assertions: [{ relation: 'guardians', guardians }, next.declared] })
    expect(await page.host.service.submitAuthorityFact(page.logId, named, { lockboxes: [...next.lockboxes, box] })).toMatchObject(TAKEN)
    page.epoch = 2
    await say(page, cleo!, 'and another')
    for (const h of helpers) {
      await expect(pull(page, h)).rejects.toThrow('PULL_UNAUTHORIZED')
      expect(await say(page, h, 'x')).toMatchObject(REFUSED)
      expect(await factOutside(page, h.gate, [release(1)])).toMatchObject(REFUSED)
    }
    // all owners' devices are gone. A new one asks; after the delay two helpers answer
    const wrapKeyHex = hex(fresh.wrapPublicKey)
    const answer = async (h: Person) => {
      const mine = guardians.guardians.find(g => g.principalHex === h.gate.publicKeyHex)!
      const at = { logId: page.logId, keyringHex: guardians.keyringHex, shareIndex: mine.shareIndex }
      const share = await openRecoveryShare({ ...at, sealed: mine.sealedShare, recipient: h.gate })
      return factOutside(page, h.gate, [{
        relation: 'recovery_share',
        principalHex: fresh.publicKeyHex,
        sealedShare: await sealRecoveryShare({ ...at, share, recipientHex: fresh.publicKeyHex, recipientWrapPublicKey: fresh.wrapPublicKey }),
      }])
    }
    expect(await factOutside(page, fresh, [{ relation: 'recovery_request', wrapKeyHex }])).toMatchObject(TAKEN)
    expect(await answer(helpers[0]!)).toMatchObject(REFUSED)
    now += 2000
    expect(await answer(helpers[0]!)).toMatchObject(TAKEN)
    const shares = async () => (await page.host.service.authorityRegisters(page.logId)).recoveryRequests.get(fresh.publicKeyHex)!.shares
    await expect(rebuildRecoveryKeyring({ logId: page.logId, guardians, shares: await shares(), recipient: fresh })).rejects.toThrow('BELOW_THRESHOLD')
    expect(await answer(helpers[1]!)).toMatchObject(TAKEN)
    const keyring = await rebuildRecoveryKeyring({ logId: page.logId, guardians, shares: await shares(), recipient: fresh })
    expect(await read(page, { gate: keyring })).toEqual([[cleo!.device.publicKeyHex, 'and another']])
    expect(await factOutside(page, keyring, [{ relation: 'recover', principalHex: fresh.publicKeyHex }])).toMatchObject(TAKEN)
    // the new key does what the owners' key did: it is the owners' key from now on
    const back = person('ada again', 'owner')
    const after = await change({ ...page, owners: fresh }, { out: ['ada', 'ben'], add: [back] })
    expect(after.taken).toMatchObject(TAKEN)
    expect(await factOutside(page, fresh, [{ relation: 'revoke_device', principalHex: page.owners.publicKeyHex }])).toMatchObject(TAKEN)
    expect(await factOutside(page, page.owners, [release(1)])).toMatchObject(REFUSED)
    expect(await say(after.page, back, 'here again')).toMatchObject(TAKEN)
    expect((await read(after.page, cleo!)).at(-1)).toEqual([back.device.publicKeyHex, 'here again'])
  })

  it('what the host keeps names no real key, nobody, and no word', async () => {
    const before = await sealedPage()
    await say(before, before.people[2]!, 'a word nobody guesses')
    const { page } = await change(before, { out: ['cleo'], add: [person('eve', 'owner')], ownersToo: true })
    await say(page, page.people.at(-1)!, 'nor this one')
    let all = ''
    for await (const e of page.store.iteratePrefix('', { limit: 100_000 })) all += `${e.key}\n${Buffer.from(e.value).toString('latin1')}\n`
    for (const p of [...before.people, page.people.at(-1)!]) {
      expect(all.includes(p.gate.publicKeyHex) || all.includes(Buffer.from(p.gate.publicKey).toString('latin1'))).toBe(true) // so the search does find keys
      for (const s of [p.device.publicKeyHex, Buffer.from(p.device.publicKey).toString('latin1'), deviceSubjectOf(p.device.publicKeyHex), `"${p.name}"`]) expect(all.includes(s)).toBe(false)
    }
    for (const s of ['a word nobody guesses', 'nor this one']) expect(all.includes(s)).toBe(false)
  })
})

/**
 * Adversarial tests for multi-host LogApplicationSession (U-5):
 * a host is only one untrusted holder/relay among those a log lists (`hosts`).
 * Covers stalling (healthy `info()`), tampered/forged checkpoints, peer-checkpoint fallback
 * (including lying peers shadowing honest peers), wrong roots & equivocation, invalid wire
 * responses, write censorship/drops, silent read withholding & false lockouts, honest-lag
 * zero-false-positive checks, and zero first-load overhead on healthy hosts.
 */
import { AUTHORITY_DOMAIN, concatBytes, perfCounters, resetPerfCounters } from '@chronolog/canonical'
import { decodeCasNode, hashCasNode, MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it, vi } from 'vitest'
import { signHostRequest } from './authority-fold.js'
import { lyingAbout, rowsIn } from './checkpoint-state-fixture.js'
import type { BlobReference } from './content-bytes.js'
import { domainsOf } from './domain-records.js'
import { stateRootOf } from './domain-tree.js'
import { GROUP, pageWithHosts, type TestHost } from './hosts.fixture.js'
import { notaryPolicy } from './log-anchors.js'
import type { LogApplicationSession, OpenLogApplicationOptions } from './log-application.js'
import { HOST_BACK_MS } from './log-host-choice.js'
import { memoryFrameLanePair, PeerFactLink } from './log-peer-facts.js'
import { contentOf } from './log-programs.js'
import { restoreLog } from './log-restore.js'
import type { LogServiceApi } from './log-service-runtime.js'
import { decodeCheckpointBundle, encodeCheckpointBundle, type LogCheckpointBundle } from './log-session-checkpoint-format.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { publicNames } from './public-name.js'

const SOON = { timeout: 15_000, interval: 25 }
const read = (app: LogApplicationSession, topic: string) => app.topic<string[]>(topic)

/** Copy all entries, votes, keys, and declared content from `from` to `to`. */
async function copyHost(p: Awaited<ReturnType<typeof pageWithHosts>>, from: TestHost, to: TestHost): Promise<void> {
  const signer = p.owner, logId = p.genesis.logId
  const reader = signHostRequest({ to: from.service.address, action: 'read', logId, body: null, issuedAtMs: p.now(), signer })
  const entries = [], votes = new Map<string, Uint8Array[]>(), keys = []
  for (const { domain } of domainsOf(p.genesis).all) {
    const page = await from.service.pullAfter(logId, domain, '', { reader, votesAfter: '' })
    entries.push(...page.entries); keys.push(...page.keys); votes.set(domain, page.votes.map(v => v.entry!))
  }
  const hashes = new Set<string>()
  for (const e of entries) if (e.entry !== undefined) for (const hash of contentOf(e)) hashes.add(hash)
  const nodes = (await from.service.getContent(logId, publicNames([...hashes]), { closure: true })).nodes
  await restoreLog({ service: p.reach(to.listed.address), history: { genesis: p.genesis, entries, votes, keys }, signer, now: p.now })
  if (hashes.size > 0) await to.service.putContent(signHostRequest({ to: to.service.address, action: 'put_content', logId, body: { nodes, roots: [...hashes] }, issuedAtMs: p.now(), signer }))
}

/**
 * Create a 2-host page where a custom wrapper intercepts requests to Host 1 (and optionally Host 2)
 * before hitting the real HTTP handlers, so tests can simulate any Byzantine host behavior cleanly.
 */
async function adversarialPage(options: {
  readonly rules?: Parameters<typeof pageWithHosts>[2]
  readonly intercept?: (host: TestHost, api: LogServiceApi) => LogServiceApi
  readonly names?: readonly string[]
  readonly patienceMs?: number
} = {}) {
  const p = await pageWithHosts(options.names ?? ['one', 'two'], [], options.rules)
  const [one, two] = p.hosts as unknown as readonly [TestHost, TestHost]
  const patienceMs = options.patienceMs ?? 60
  const wrap = (url: string): LogServiceApi => {
    const host = p.hosts.find(h => h.listed.address === url)!
    const base = p.reach(url)
    const wrapped = options.intercept ? options.intercept(host, base) : base
    return new Proxy(wrapped, {
      get(target, prop) {
        if (prop === 'at') return (nextUrl: string) => wrap(nextUrl)
        return Reflect.get(target, prop, target)
      },
    })
  }
  const openAt = async (
    who: LogPrincipalIdentity,
    store = new MemoryBytesStore(),
    opts: Partial<OpenLogApplicationOptions> = {},
    startHost = one.listed.address,
  ): Promise<LogApplicationSession> => {
    const { hosts: hostsOpt, ...restOpts } = opts
    const app = await p.open(who, store, {
      host: wrap(startHost),
      ...restOpts,
      hosts: { patienceMs, ...hostsOpt },
    })
    return app
  }

  const writer = createLogIdentity()
  const ada = await openAt(p.owner)
  ada.session.setGroupKey(GROUP, p.key)
  await ada.caughtUp()
  await ada.admit({ key: writer.id, gives: [{ may: ['role:writer'] }] })
  expect((await ada.session.submitAuthority([{ relation: 'hosts', hosts: p.hosts.map(h => h.listed) }])).ok).toBe(true)
  const ben = await openAt(writer)
  await ben.sync(); await ada.sync(); await ben.sync()
  p.clock.t += 10
  await ada.write('a', 'add', 'before')
  await ada.write('b', 'add', 'secret')
  await ada.sync(); await ben.sync()
  for (const h of p.hosts.slice(1)) await copyHost(p, one, h)
  await ada.sync(); await ben.sync()
  p.calls()
  return { ...p, one, two, ada, ben, writer, openAt, wrap }
}

/** Build a tampered checkpoint bundle for `topic` while keeping the original signed votes. */
async function forgeBundleFor(owner: LogApplicationSession, domain: string, topic: string, replaceFrom: string, replaceTo: string) {
  const real = (await owner.session.peerCheckpoint(domain, 1 << 30))!
  const parts: Uint8Array[] = []
  for (const ref of real.checkpoint.bundle!.refs) parts.push((await owner.content.get(ref as BlobReference))!)
  const { state } = decodeCheckpointBundle(concatBytes(...parts))
  const first = real.checkpoint.bundle!.first!.map(hash => real.nodes.find(node => node.hash === hash)!.encoded)
  const signed = { base: { state } as LogCheckpointBundle['base'], first }
  const entries = (await rowsIn(signed)).states.get(topic)
  const lie = await lyingAbout(signed, topic, JSON.parse(JSON.stringify(entries).replace(replaceFrom, replaceTo)))
  const forgedBytes = encodeCheckpointBundle(lie)
  const ref = await owner.content.put(forgedBytes, { visibility: 'public', mediaType: 'application/vnd.chronolog.checkpoint+cbor' })
  const root = (ref as { hash: string }).hash
  const forgedNodes: { hash: string; encoded: Uint8Array; partition: 'public' }[] = []
  for (const hash of await owner.cas.reachableExcept([root], new Set())) {
    forgedNodes.push({ hash, encoded: (await owner.cas.getTransferBody(hash, 'none'))!.body, partition: 'public' })
  }
  const lies = lie.first.map(encoded => ({ hash: hashCasNode(encoded), encoded, partition: 'public' as const }))
  return {
    real,
    checkpoint: { ...real.checkpoint, bundle: { roots: [root], refs: [ref], first: lies.map(({ hash }) => hash) } },
    nodes: [...forgedNodes, ...lies],
  }
}

describe('adversarial multi-host defenses (U-5)', () => {
  it('refuses unknown keys in the hosts option bag and makes zero calls to Host 2 on healthy first load', async () => {
    const p = await adversarialPage()
    await expect(p.openAt(p.writer, new MemoryBytesStore(), {
      hosts: { patienceMs: 60, bogusOption: true } as unknown as NonNullable<OpenLogApplicationOptions['hosts']>,
    })).rejects.toThrow('OPTION_UNKNOWN:bogusOption (LogApplicationSession.open hosts)')

    // Healthy cold open + write + sync: Host 2 receives zero requests on first load
    p.calls()
    const fresh = await p.openAt(p.writer, new MemoryBytesStore(), { hosts: { also: [p.two.listed.address], patienceMs: 150 } })
    await fresh.caughtUp()
    await fresh.write('a', 'add', 'fast-path')
    await fresh.sync()
    expect(read(fresh, 'a')).toEqual(['before', 'fast-path'])
    expect(fresh.status.hostFaults).toEqual([])
    expect(p.two.calls).toEqual([])
  }, 60_000)

  it('Attack 1 (Selective stall): fails over when Host 1 answers info() fast while hanging real RPCs, and does not bounce back after HOST_BACK_MS', async () => {
    let stallOne = false
    const p = await adversarialPage({
      patienceMs: 50,
      intercept(host, api) {
        if (host.name !== 'one') return api
        return new Proxy(api, {
          get(target, prop) {
            const value = Reflect.get(target, prop, target) as unknown
            if (typeof value !== 'function') return value
            if (prop === 'info') return (...args: unknown[]) => (value as (...a: unknown[]) => unknown).apply(target, args)
            return (...args: unknown[]) => {
              if (stallOne && ['boot', 'pullAfter', 'submitEntries', 'newsSince', 'compareCopies'].includes(String(prop))) {
                return new Promise<never>(() => { /* hangs forever while info() stays healthy */ })
              }
              return (value as (...a: unknown[]) => unknown).apply(target, args)
            }
          },
        })
      },
    })

    stallOne = true
    await p.ada.write('a', 'add', 'past-stall')
    await expect.poll(async () => {
      await p.ada.sync().catch(() => undefined)
      return [p.ada.status.syncError, p.ada.status.pendingOperations, p.ada.status.activeHost]
    }, SOON).toEqual([null, 0, p.two.listed.address])
    expect(p.ada.status.hostFaults).toEqual(expect.arrayContaining([
      expect.objectContaining({ address: p.one.listed.address, kind: 'stalled' }),
    ]))
    await expect.poll(async () => {
      await p.ben.sync().catch(() => undefined)
      return read(p.ben, 'a')
    }, SOON).toEqual(['before', 'past-stall'])

    // Wait past the abandoned host's next backoff timer (`2 * 200ms = 400ms`) so any leaked silence
    // timer from Host 1 would fire: Host 2 must never be falsely accused or left.
    await new Promise(resolve => setTimeout(resolve, 500))
    await p.ada.sync()
    expect(p.ada.status.activeHost).toBe(p.two.listed.address)
    expect(p.ada.status.hostFaults.some(f => f.address === p.two.listed.address)).toBe(false)

    // Unlike an honest outage, advancing past HOST_BACK_MS must NOT bounce back to the distrusted stalling host
    p.clock.t += HOST_BACK_MS + 10_000
    await p.ada.sync()
    expect(p.ada.status.activeHost).toBe(p.two.listed.address)
  }, 60_000)

  it('Attack 2a/2b (Tampered checkpoints): detects forged domain and authority checkpoints from Host 1 and fails over to Host 2', async () => {
    let poisonDomain: string | null = null
    let forgedCp: unknown = null
    const p = await adversarialPage({
      rules: ada => ({ finality: notaryPolicy(ada.id, { quietMs: 500, intervalMs: 0 }) }),
      intercept(host, api) {
        if (host.name !== 'one') return api
        return new Proxy(api, {
          get(target, prop) {
            const value = Reflect.get(target, prop, target) as unknown
            if (typeof value !== 'function') return value
            if (prop === 'boot') {
              return async (...args: unknown[]) => {
                const res = await (value as (...a: unknown[]) => Promise<Record<string, unknown>>).apply(target, args)
                if (poisonDomain === null || forgedCp === null) return res
                const bestCheckpoints = { ...(res.bestCheckpoints as Record<string, unknown>), [poisonDomain]: forgedCp }
                return { ...res, bestCheckpoints }
              }
            }
            return (...args: unknown[]) => (value as (...a: unknown[]) => unknown).apply(target, args)
          },
        })
      },
    })

    for (let i = 0; i < 6; i++) { await p.ada.write('a', 'add', `item ${i}`); p.clock.t += 10 }
    for (let i = 0; i < 3; i++) { await p.ada.sync(); p.clock.t += 600 }
    await p.ada.sync()
    expect((await p.ada.publishCheckpoint('/')).length).toBe(1)
    expect((await p.ada.publishCheckpoint(AUTHORITY_DOMAIN)).length).toBe(1)
    await p.ada.sync()
    await copyHost(p, p.one, p.two)
    // Publish the honest checkpoints on Host 2 as well
    const cpRoot = await p.one.service.getLatestCheckpoint(p.genesis.logId, '/')
    const cpAuth = await p.one.service.getLatestCheckpoint(p.genesis.logId, AUTHORITY_DOMAIN)
    expect(cpRoot).not.toBeNull()
    expect(cpAuth).not.toBeNull()
    const pubToTwo = async (cp: NonNullable<typeof cpRoot>) => {
      const hashes = [...(cp.state ? [cp.state] : []), ...(cp.bundle?.roots ?? []), ...(cp.bundle?.first ?? []), ...(cp.bundle?.programs ?? [])]
      const nodes = (await p.one.service.getContent(p.genesis.logId, publicNames(hashes), { closure: true })).nodes
      if (nodes.length > 0) await p.two.service.putContent(signHostRequest({ to: p.two.service.address, action: 'put_content', logId: p.genesis.logId, body: { nodes, roots: hashes }, issuedAtMs: p.now(), signer: p.owner }))
      await p.two.service.publishCheckpoint(p.genesis.logId, signHostRequest({ to: p.two.service.address, action: 'publish_checkpoint', logId: p.genesis.logId, body: cp, issuedAtMs: p.now(), signer: p.owner }))
    }
    await pubToTwo(cpRoot!)
    await pubToTwo(cpAuth!)

    // 2a: Poison `/` checkpoint on Host 1 with a forged state bundle
    const forged = await forgeBundleFor(p.ada, '/', 'a', '"item 1"', '"TAMPERED"')
    await p.one.service.putContent(signHostRequest({ to: p.one.service.address, action: 'put_content', logId: p.genesis.logId, body: { nodes: forged.nodes, roots: forged.checkpoint.bundle.roots }, issuedAtMs: p.now(), signer: p.owner }))
    poisonDomain = '/'
    forgedCp = forged.checkpoint

    const cold1 = await p.openAt(p.writer, new MemoryBytesStore(), { hosts: { also: [p.two.listed.address], patienceMs: 60 } })
    await cold1.caughtUp()
    expect(read(cold1, 'a')).not.toContain('TAMPERED')
    expect(read(cold1, 'a')).toContain('item 1')
    expect(cold1.session.checkpointBaseOf('/')).toBeDefined()
    expect(cold1.status.activeHost).toBe(p.two.listed.address)
    expect(cold1.status.hostFaults).toEqual(expect.arrayContaining([
      expect.objectContaining({ address: p.one.listed.address, kind: 'wrong-root', domain: '/' }),
    ]))

    // 2b: Poison `authority` checkpoint on Host 1 with invalid votes
    poisonDomain = AUTHORITY_DOMAIN
    forgedCp = { ...cpAuth!, votes: [] }
    const cold2 = await p.openAt(p.writer, new MemoryBytesStore(), { hosts: { also: [p.two.listed.address], patienceMs: 60 } })
    await cold2.caughtUp()
    expect(cold2.status.activeHost).toBe(p.two.listed.address)
    expect(cold2.session.checkpointBaseOf(AUTHORITY_DOMAIN)).toBeDefined()
    expect(cold2.session.checkpointBaseOf('/')).toBeDefined()
    expect(cold2.status.hostFaults).toEqual(expect.arrayContaining([
      expect.objectContaining({ address: p.one.listed.address, kind: 'wrong-root', domain: AUTHORITY_DOMAIN }),
    ]))
    expect(read(cold2, 'a')).toContain('item 5')
  }, 90_000)

  it('Attack 2c/2d (Peer checkpoint fallback): falls back to linked member checkpoint when the sole host serves a forged checkpoint, even when a lying peer shadows the same root', async () => {
    let forgedCp: unknown = null
    const p = await adversarialPage({
      names: ['one'],
      rules: ada => ({ finality: notaryPolicy(ada.id, { quietMs: 500, intervalMs: 0 }) }),
      intercept(host, api) {
        return new Proxy(api, {
          get(target, prop) {
            const value = Reflect.get(target, prop, target) as unknown
            if (typeof value !== 'function') return value
            if (prop === 'boot') {
              return async (...args: unknown[]) => {
                const res = await (value as (...a: unknown[]) => Promise<Record<string, unknown>>).apply(target, args)
                if (forgedCp === null) return res
                return { ...res, bestCheckpoints: { ...(res.bestCheckpoints as Record<string, unknown>), '/': forgedCp } }
              }
            }
            return (...args: unknown[]) => (value as (...a: unknown[]) => unknown).apply(target, args)
          },
        })
      },
    })

    for (let i = 0; i < 20; i++) { await p.ada.write('a', 'add', `before ${i}`); p.clock.t += 10 }
    for (let i = 0; i < 3; i++) { await p.ada.sync(); p.clock.t += 600 }
    await p.ada.sync()
    expect((await p.ada.publishCheckpoint('/')).length).toBe(1)
    await p.ada.sync()
    const forged = await forgeBundleFor(p.ada, '/', 'a', '"before 3"', '"FORGED"')
    await p.one.service.putContent(signHostRequest({ to: p.one.service.address, action: 'put_content', logId: p.genesis.logId, body: { nodes: forged.nodes, roots: forged.checkpoint.bundle.roots }, issuedAtMs: p.now(), signer: p.owner }))
    forgedCp = forged.checkpoint

    // Write 3 tail entries after the checkpoint
    for (let i = 0; i < 3; i++) { await p.ada.write('a', 'add', `after ${i}`); p.clock.t += 10 }
    for (let i = 0; i < 3; i++) { await p.ada.sync(); p.clock.t += 600 }
    await p.ada.sync()

    // Open cold reader with ONLY the lying host + two linked peers:
    // Peer 1 (liar) offers the SAME signed root with the forged bundle; Peer 2 (honest owner) offers the genuine bundle.
    resetPerfCounters()
    const cold = await p.openAt(p.writer, new MemoryBytesStore(), { deferSync: true, checkpoints: { serviceWaitMs: 500 } })
    const stop = new AbortController()
    // Attach lying peer FIRST so it would have shadowed the honest peer under root-only deduplication
    const lyingSession = await p.openAt(createLogIdentity(), new MemoryBytesStore(), { deferSync: true })
    lyingSession.session.peerCheckpoint = async domain => domain === '/' ? { checkpoint: forged.checkpoint, keys: forged.real.keys, nodes: forged.nodes } : null
    const [coldToLiar, liarToCold] = memoryFrameLanePair()
    const [coldToHonest, honestToCold] = memoryFrameLanePair()
    const linkLiarServer = new PeerFactLink({ session: lyingSession.session, lane: liarToCold, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal })
    const linkLiarClient = new PeerFactLink({ session: cold.session, lane: coldToLiar, peerMayRead: () => true, selfReads: d => !cold.session.heldForCheckpoint(d), initiator: true, signal: stop.signal })
    const linkHonestServer = new PeerFactLink({ session: p.ada.session, lane: honestToCold, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal })
    const linkHonestClient = new PeerFactLink({ session: cold.session, lane: coldToHonest, peerMayRead: () => true, selfReads: d => !cold.session.heldForCheckpoint(d), initiator: true, signal: stop.signal })
    linkLiarServer.start(); linkLiarClient.start(); linkHonestServer.start(); linkHonestClient.start()

    try {
      await cold.caughtUp()
      await vi.waitFor(() => { expect(read(cold, 'a')?.length).toBe(24) }, SOON)
      expect(read(cold, 'a')).not.toContain('FORGED')
      expect(cold.session.checkpointBaseOf('/')).toBeDefined()
      expect(cold.status.hostFaults).toEqual(expect.arrayContaining([
        expect.objectContaining({ address: p.one.listed.address, kind: 'wrong-root', domain: '/' }),
      ]))
      expect(stateRootOf(cold.session.getEngine())).toBe(stateRootOf(p.ada.session.getEngine()))
      // Folded only the tail (3 entries), not all 24 from genesis
      expect(perfCounters()['vm.reduce'] ?? 0).toBeLessThan(15)
    } finally {
      stop.abort()
    }
  }, 90_000)

  it('Attack 4a/4b (Wrong roots & equivocation): notices host that served a wrong root and flags equivocating checkpoints across hosts', async () => {
    let equivocateTwo = false
    const p = await adversarialPage({
      rules: ada => ({ finality: notaryPolicy(ada.id, { quietMs: 500, intervalMs: 0 }) }),
      intercept(host, api) {
        if (host.name !== 'two') return api
        return new Proxy(api, {
          get(target, prop) {
            const value = Reflect.get(target, prop, target) as unknown
            if (typeof value !== 'function') return value
            if (prop === 'getLatestCheckpoint') {
              return async (...args: unknown[]) => {
                const cp = await (value as (...a: unknown[]) => Promise<Record<string, unknown> | null>).apply(target, args)
                if (!equivocateTwo || cp === null || args[1] !== '/') return cp
                // Serve invalid/corrupted vote bytes on Host 2 for `/`
                return { ...cp, votes: [] }
              }
            }
            return (...args: unknown[]) => (value as (...a: unknown[]) => unknown).apply(target, args)
          },
        })
      },
    })

    for (let i = 0; i < 4; i++) { await p.ada.write('a', 'add', `v${i}`); p.clock.t += 10 }
    for (let i = 0; i < 3; i++) { await p.ada.sync(); p.clock.t += 600 }
    await p.ada.sync()
    await p.ada.publishCheckpoint('/')
    await p.ada.sync()
    await copyHost(p, p.one, p.two)
    const cp = await p.one.service.getLatestCheckpoint(p.genesis.logId, '/')
    expect(cp).not.toBeNull()
    const hashes = [...(cp!.state ? [cp!.state] : []), ...(cp!.bundle?.roots ?? []), ...(cp!.bundle?.first ?? []), ...(cp!.bundle?.programs ?? [])]
    const nodes = (await p.one.service.getContent(p.genesis.logId, publicNames(hashes), { closure: true })).nodes
    if (nodes.length > 0) await p.two.service.putContent(signHostRequest({ to: p.two.service.address, action: 'put_content', logId: p.genesis.logId, body: { nodes, roots: hashes }, issuedAtMs: p.now(), signer: p.owner }))
    await p.two.service.publishCheckpoint(p.genesis.logId, signHostRequest({ to: p.two.service.address, action: 'publish_checkpoint', logId: p.genesis.logId, body: cp!, issuedAtMs: p.now(), signer: p.owner }))

    equivocateTwo = true
    const check = await p.ada.checkHosts()
    expect(check.checked).toContain(p.two.listed.address)
    expect(p.ada.status.hostFaults).toEqual(expect.arrayContaining([
      expect.objectContaining({ address: p.two.listed.address, kind: 'wrong-root', domain: '/' }),
    ]))
  }, 60_000)

  it('Attack 5a/5b/5c (Lying protocol responses): 1-strike failover on tampered entry, stalled pull page, and corrupt/unasked CAS content', async () => {
    let mode: 'none' | 'tamper-entry' | 'stalled-page' | 'bad-content' = 'none'
    const p = await adversarialPage({
      intercept(host, api) {
        if (host.name !== 'one') return api
        return new Proxy(api, {
          get(target, prop) {
            const value = Reflect.get(target, prop, target) as unknown
            if (typeof value !== 'function') return value
            if (prop === 'pullAfter') {
              return async (...args: unknown[]) => {
                const res = await (value as (...a: unknown[]) => Promise<{ entries: Array<{ entry?: Uint8Array }>; votes: unknown[]; keys: unknown[]; next: string; nextVotes: string; more: boolean }>).apply(target, args)
                if (mode === 'tamper-entry' && args[1] === '/' && res.entries.length > 0) {
                  return {
                    ...res,
                    entries: res.entries.map(e => e.entry === undefined ? e : { ...e, entry: e.entry.with(-1, e.entry.at(-1)! ^ 1) }),
                  }
                }
                if (mode === 'stalled-page' && args[1] === '/') {
                  const cursor = args[2] as string
                  const votesAfter = (args[3] as { votesAfter?: string } | undefined)?.votesAfter ?? ''
                  return { ...res, entries: [], votes: [], next: cursor, nextVotes: votesAfter, more: true }
                }
                return res
              }
            }
            if (prop === 'getContent') {
              return async (...args: unknown[]) => {
                const res = await (value as (...a: unknown[]) => Promise<{ nodes: Array<{ hash: string; encoded: Uint8Array; partition: 'public' }>; absent: string[] }>).apply(target, args)
                if (mode === 'bad-content' && res.nodes.length > 0) {
                  return {
                    nodes: [{ hash: 'ff'.repeat(32), encoded: new Uint8Array([1, 2, 3]), partition: 'public' as const }],
                    absent: [],
                  }
                }
                return res
              }
            }
            return (...args: unknown[]) => (value as (...a: unknown[]) => unknown).apply(target, args)
          },
        })
      },
    })

    // 5a: Tampered entry in pullAfter -> 1-strike failover to Host 2
    await p.ada.write('a', 'add', 'honest')
    await p.ada.sync()
    await copyHost(p, p.one, p.two)
    mode = 'tamper-entry'
    await expect.poll(async () => {
      await p.ben.sync().catch(() => undefined)
      return [p.ben.status.activeHost, read(p.ben, 'a')]
    }, SOON).toEqual([p.two.listed.address, ['before', 'honest']])
    expect(p.ben.status.hostFaults).toEqual(expect.arrayContaining([
      expect.objectContaining({ address: p.one.listed.address, kind: 'invalid-response' }),
    ]))

    // 5b: Stalled pull page (`more: true`, unchanged cursor) -> 1-strike failover to Host 2
    mode = 'none'
    const c1 = await p.openAt(p.writer, new MemoryBytesStore(), { hosts: { also: [p.two.listed.address], patienceMs: 60 } })
    await c1.caughtUp()
    expect(c1.status.activeHost).toBe(p.one.listed.address)
    await p.ada.write('a', 'add', 'after-stall')
    await p.ada.sync()
    await copyHost(p, p.one, p.two)
    mode = 'stalled-page'
    await expect.poll(async () => {
      await c1.sync().catch(() => undefined)
      return [c1.status.activeHost, read(c1, 'a')]
    }, SOON).toEqual([p.two.listed.address, ['before', 'honest', 'after-stall']])
    expect(c1.status.hostFaults).toEqual(expect.arrayContaining([
      expect.objectContaining({ address: p.one.listed.address, kind: 'invalid-response' }),
    ]))

    // 5c: Unasked / invalid CAS content from Host 1 -> falls back to Host 2 and flags Host 1
    mode = 'none'
    const blobRef = await p.ada.content.put(new TextEncoder().encode('verified payload'), { topic: 'a', visibility: 'public' })
    const hash = (blobRef as { hash: string }).hash
    const got = await p.one.service.getContent(p.genesis.logId, publicNames([hash]), { closure: true })
    await p.two.service.putContent(signHostRequest({ to: p.two.service.address, action: 'put_content', logId: p.genesis.logId, body: { nodes: got.nodes, roots: [hash] }, issuedAtMs: p.now(), signer: p.owner }))
    const c2 = await p.openAt(p.writer, new MemoryBytesStore(), { hosts: { also: [p.two.listed.address], patienceMs: 60 } })
    await c2.caughtUp()
    mode = 'bad-content'
    const bytes = await c2.content.get(blobRef)
    expect(new TextDecoder().decode(bytes!)).toBe('verified payload')
    expect(c2.status.hostFaults).toEqual(expect.arrayContaining([
      expect.objectContaining({ address: p.one.listed.address, kind: 'invalid-response' }),
    ]))
  }, 90_000)

  it('Attack 6a/6b/6c/6d (Write censorship & silent drops): survives false refusal, submit failure, and blackhole drop without losing writes, while finalizing genuine refusals', async () => {
    let submitMode: 'ok' | 'false-refuse' | 'bad-ack' | 'blackhole' = 'ok'
    const p = await adversarialPage({
      intercept(host, api) {
        if (host.name !== 'one') return api
        return new Proxy(api, {
          get(target, prop) {
            const value = Reflect.get(target, prop, target) as unknown
            if (typeof value !== 'function') return value
            if (prop === 'submitEntries') {
              return async (logId: string, params: { domain: string; items: readonly { entry: Uint8Array }[] }) => {
                if (params.domain === '/' && submitMode === 'false-refuse') {
                  return params.items.map(() => ({ ok: false, code: 'UNAUTHORIZED', reason: 'host censored write' }))
                }
                if (params.domain === '/' && submitMode === 'bad-ack') {
                  return params.items.map(() => ({ ok: true, entry: { domain: '/', label: 'public', id: '00'.repeat(32), copy: '00'.repeat(32), at: p.now() } }))
                }
                if (params.domain === '/' && submitMode === 'blackhole') {
                  // Pretend ok: true with the real copy hash, but NEVER store it!
                  const real = await (value as (...a: unknown[]) => Promise<Array<{ ok: true; entry: { copy: string } }>>).apply(target, [logId, params])
                  // Delete from Host 1 by rolling back? Instead compute real receipt on a throwaway call or drop from pullAfter/entriesNamed!
                  // Even simpler: compute copy by calling real on Host 2? No, return fake ok? We need the real copy!
                  // We don't want it stored on Host 1: return real receipt and filter it below via blackholed Set.
                  for (const r of real) if (r.ok) blackholed.add(r.entry.copy)
                  return real
                }
                return (value as (...a: unknown[]) => unknown).apply(target, [logId, params])
              }
            }
            if (prop === 'pullAfter') {
              return async (...args: unknown[]) => {
                const res = await (value as (...a: unknown[]) => Promise<{ entries: Array<{ copy: string }> }>).apply(target, args)
                if (blackholed.size === 0) return res
                return { ...res, entries: res.entries.filter(e => !blackholed.has(e.copy)) }
              }
            }
            if (prop === 'entriesNamed') {
              return async (...args: unknown[]) => {
                const res = await (value as (...a: unknown[]) => Promise<{ entries: Array<{ copy: string }> }>).apply(target, args)
                if (blackholed.size === 0) return res
                return { ...res, entries: res.entries.filter(e => !blackholed.has(e.copy)) }
              }
            }
            return (...args: unknown[]) => (value as (...a: unknown[]) => unknown).apply(target, args)
          },
        })
      },
    })
    const blackholed = new Set<string>()

    // 6a: Host 1 falsely refuses a valid write -> NOT deleted locally, fails over to Host 2, succeeds, flags Host 1
    submitMode = 'false-refuse'
    const op1 = await p.ben.write('a', 'add', 'uncensorable')
    await expect.poll(async () => {
      await p.ben.sync().catch(() => undefined)
      return [p.ben.status.pendingOperations, p.ben.status.activeHost]
    }, SOON).toEqual([0, p.two.listed.address])
    expect(read(p.ben, 'a')).toContain('uncensorable')
    expect(p.ben.status.hostFaults).toEqual(expect.arrayContaining([
      expect.objectContaining({ address: p.one.listed.address, kind: 'withholding', domain: '/' }),
    ]))
    expect(op1.operationId).toBeTruthy()

    // 6c: Host 1 returns SUBMIT_ACK_MISMATCH while pullAfter still works -> fails over to Host 2
    submitMode = 'bad-ack'
    const w2 = await p.openAt(p.writer, new MemoryBytesStore(), { hosts: { also: [p.two.listed.address], patienceMs: 60 } })
    await w2.caughtUp()
    await w2.write('a', 'add', 'past-bad-ack')
    await expect.poll(async () => {
      await w2.sync().catch(() => undefined)
      return [w2.status.pendingOperations, w2.status.activeHost]
    }, SOON).toEqual([0, p.two.listed.address])
    expect(w2.status.hostFaults).toEqual(expect.arrayContaining([
      expect.objectContaining({ address: p.one.listed.address, kind: 'invalid-response' }),
    ]))

    // 6d: Host 1 acknowledges write (`ok: true`) and silently drops it -> detected on pull, flagged, recovered on Host 2
    submitMode = 'blackhole'
    const w3 = await p.openAt(p.writer, new MemoryBytesStore(), { hosts: { also: [p.two.listed.address], patienceMs: 60 } })
    await w3.caughtUp()
    await w3.write('a', 'add', 'dropped-by-one')
    await expect.poll(async () => {
      await w3.sync().catch(() => undefined)
      return [w3.status.activeHost, w3.status.hostFaults.some(f => f.address === p.one.listed.address && f.kind === 'withholding')]
    }, SOON).toEqual([p.two.listed.address, true])
    // Entry is delivered to Host 2 via failover comparison/outbox
    const readerAtTwo = await p.openAt(p.owner, new MemoryBytesStore(), {}, p.two.listed.address)
    await readerAtTwo.caughtUp()
    expect(read(readerAtTwo, 'a')).toContain('dropped-by-one')

    // 6b: Genuine refusal by BOTH hosts -> refused cleanly with zero false hostFaults
    submitMode = 'ok'
    blackholed.clear()
    const stranger = createLogIdentity()
    const s = await p.openAt(stranger, new MemoryBytesStore(), { hosts: { also: [p.two.listed.address], patienceMs: 60 } })
    await s.caughtUp()
    await s.write('a', 'add', 'not-allowed')
    await expect.poll(async () => {
      await s.sync().catch(() => undefined)
      return s.status.pendingOperations
    }, SOON).toBe(0)
    expect(s.status.hostFaults).toEqual([])
    expect(read(s, 'a')).not.toContain('not-allowed')
  }, 90_000)

  it('Attack 7a/7b/7c/7d (Withholding on reads, honest lag zero-false-positives, and multi-host write propagation)', async () => {
    const censoredCopies = new Set<string>()
    let rejectCensoredSubmit = false
    let hidePullOnly = false
    const p = await adversarialPage({
      intercept(host, api) {
        if (host.name !== 'one') return api
        return new Proxy(api, {
          get(target, prop) {
            const value = Reflect.get(target, prop, target) as unknown
            if (typeof value !== 'function') return value
            if (prop === 'pullAfter') {
              return async (...args: unknown[]) => {
                const res = await (value as (...a: unknown[]) => Promise<{ entries: Array<{ copy: string }> }>).apply(target, args)
                if (censoredCopies.size === 0) return res
                return { ...res, entries: res.entries.filter(e => !censoredCopies.has(e.copy)) }
              }
            }
            if (prop === 'submitEntries') {
              return async (logId: string, params: { domain: string; items: readonly { entry: Uint8Array }[] }) => {
                if (rejectCensoredSubmit && params.domain === '/') {
                  return params.items.map(() => ({ ok: false, code: 'UNAUTHORIZED', reason: 'withheld by host 1' }))
                }
                return (value as (...a: unknown[]) => unknown).apply(target, [logId, params])
              }
            }
            if (prop === 'giveCopy') {
              return async (logId: string, page: { domain: string }, request: unknown) => {
                if (rejectCensoredSubmit && page.domain === '/') {
                  throw new Error('COPY_UNAUTHORIZED: withheld by host 1')
                }
                return (value as (...a: unknown[]) => unknown).apply(target, [logId, page, request])
              }
            }
            if (prop === 'newsSince') {
              return async (...args: unknown[]) => {
                const res = await (value as (...a: unknown[]) => Promise<readonly string[]>).apply(target, args)
                if (hidePullOnly) return res.filter(d => d !== '/')
                return res
              }
            }
            return (...args: unknown[]) => (value as (...a: unknown[]) => unknown).apply(target, args)
          },
        })
      },
    })

    // 7c: Honest lagging Host 1 (Ben writes only to Host 2, Host 1 is honest) -> checkHosts heals BOTH with ZERO false positives!
    const benAtTwo = await p.openAt(p.writer, new MemoryBytesStore(), {}, p.two.listed.address)
    await benAtTwo.caughtUp()
    await benAtTwo.write('a', 'add', 'honest-lag')
    await benAtTwo.sync()
    expect(read(p.ada, 'a')).toEqual(['before'])
    const honestCheck = await p.ada.checkHosts()
    expect(honestCheck.pulledEntries).toBeGreaterThanOrEqual(1)
    expect(read(p.ada, 'a')).toContain('honest-lag')
    expect(p.ada.status.hostFaults).toEqual([])

    // 7d: Multi-host write propagation: Ada writes on Host 1, checkHosts pushes it to Host 2
    await p.ada.write('a', 'add', 'propagated-to-two')
    await p.ada.sync()
    const pushCheck = await p.ada.checkHosts()
    expect(pushCheck.pushedEntries).toBeGreaterThanOrEqual(1)
    await benAtTwo.sync()
    expect(read(benAtTwo, 'a')).toContain('propagated-to-two')

    // 7a: Host 1 actively withholds Ben's write on Host 2 (refuses it when offered) -> caught, flagged, switched to Host 2!
    rejectCensoredSubmit = true
    await benAtTwo.write('a', 'add', 'censored-by-one')
    await benAtTwo.sync()
    await p.ada.sync()
    expect(read(p.ada, 'a')).not.toContain('censored-by-one')
    const caught = await p.ada.checkHosts()
    expect(caught.pulledEntries).toBeGreaterThanOrEqual(1)
    expect(read(p.ada, 'a')).toContain('censored-by-one')
    expect(p.ada.status.hostFaults).toEqual(expect.arrayContaining([
      expect.objectContaining({ address: p.one.listed.address, kind: 'withholding', domain: '/' }),
    ]))
    expect(p.ada.status.activeHost).toBe(p.two.listed.address)

    // 7b: Selective-view Host 1 holds an entry in its store/compareCopies yet hides it from pullAfter/newsSince
    rejectCensoredSubmit = false
    const victim = await p.openAt(p.writer, new MemoryBytesStore(), { hosts: { also: [p.two.listed.address], patienceMs: 60 } })
    await victim.caughtUp()
    await benAtTwo.write('a', 'add', 'split-view')
    await benAtTwo.sync()
    // Copy to Host 1 so Host 1's store/compareCopies HAS it, then filter it from Host 1's pullAfter & newsSince!
    await copyHost(p, p.two, p.one)
    const reader = signHostRequest({ to: p.one.service.address, action: 'read', logId: p.genesis.logId, body: null, issuedAtMs: p.now(), signer: p.owner })
    const allOne = (await p.one.service.pullAfter(p.genesis.logId, '/', '', { reader })).entries
    censoredCopies.add(allOne.at(-1)!.copy)
    hidePullOnly = true
    await victim.sync()
    expect(read(victim, 'a')).not.toContain('split-view')
    await victim.checkHosts()
    expect(read(victim, 'a')).toContain('split-view')
    expect(victim.status.hostFaults).toEqual(expect.arrayContaining([
      expect.objectContaining({ address: p.one.listed.address, kind: 'withholding', domain: '/' }),
    ]))
    expect(victim.status.activeHost).toBe(p.two.listed.address)
  }, 90_000)

  it('Attack 7e/7f (False lockout & false LOG_GONE): member locked out or told LOG_GONE by Host 1 fails over to Host 2 and flags Host 1', async () => {
    let lockOutWriter = false
    let fakeGone = false
    const p = await adversarialPage({
      intercept(host, api) {
        if (host.name !== 'one') return api
        return new Proxy(api, {
          get(target, prop) {
            const value = Reflect.get(target, prop, target) as unknown
            if (typeof value !== 'function') return value
            if (prop === 'boot' || prop === 'pullAfter') {
              return async (...args: unknown[]) => {
                if (fakeGone) throw new Error('LOG_GONE: host 1 claims deleted')
                if (lockOutWriter) throw new Error('LOG_PRIVATE: host 1 withholds admission')
                return (value as (...a: unknown[]) => unknown).apply(target, args)
              }
            }
            if (prop === 'standing') {
              return async (...args: unknown[]) => {
                if (fakeGone) throw new Error('LOG_GONE: host 1 claims deleted')
                if (lockOutWriter) return { reads: false, removed: false, waits: false, invited: false, open: false, removal: [], keys: [], nowMs: p.now() }
                return (value as (...a: unknown[]) => unknown).apply(target, args)
              }
            }
            return (...args: unknown[]) => (value as (...a: unknown[]) => unknown).apply(target, args)
          },
        })
      },
    })

    // 7e: False lockout (LOG_PRIVATE + standing reads:false) -> fails over to Host 2, reads private domain, flags Host 1
    lockOutWriter = true
    const locked = await p.openAt(p.writer, new MemoryBytesStore(), { hosts: { also: [p.two.listed.address], patienceMs: 60 } })
    await expect.poll(async () => {
      await locked.sync().catch(() => undefined)
      return [locked.status.activeHost, locked.status.standing, read(locked, 'a')]
    }, SOON).toEqual([p.two.listed.address, null, ['before']])
    expect(locked.status.hostFaults).toEqual(expect.arrayContaining([
      expect.objectContaining({ address: p.one.listed.address, kind: 'withholding', domain: AUTHORITY_DOMAIN }),
    ]))

    // 7f: False LOG_GONE on Host 1 -> fails over to Host 2, hostGone stays false
    lockOutWriter = false
    fakeGone = true
    const goneTest = await p.openAt(p.writer, new MemoryBytesStore(), { hosts: { also: [p.two.listed.address], patienceMs: 60 } })
    await expect.poll(async () => {
      await goneTest.sync().catch(() => undefined)
      return [goneTest.status.hostGone, goneTest.status.activeHost, read(goneTest, 'a')]
    }, SOON).toEqual([false, p.two.listed.address, ['before']])
  }, 60_000)

  it('Attack 7g (Automatic background checkAfterMs): detects withholding without manual checkHosts() call', async () => {
    let rejectSubmit = false
    const p = await adversarialPage({
      intercept(host, api) {
        if (host.name !== 'one') return api
        return new Proxy(api, {
          get(target, prop) {
            const value = Reflect.get(target, prop, target) as unknown
            if (typeof value !== 'function') return value
            if (prop === 'submitEntries') {
              return async (logId: string, params: { domain: string; items: readonly { entry: Uint8Array }[] }) => {
                if (rejectSubmit && params.domain === '/') return params.items.map(() => ({ ok: false, code: 'UNAUTHORIZED', reason: 'censored' }))
                return (value as (...a: unknown[]) => unknown).apply(target, [logId, params])
              }
            }
            if (prop === 'giveCopy') {
              return async (logId: string, page: { domain: string }, request: unknown) => {
                if (rejectSubmit && page.domain === '/') throw new Error('COPY_UNAUTHORIZED: censored')
                return (value as (...a: unknown[]) => unknown).apply(target, [logId, page, request])
              }
            }
            return (...args: unknown[]) => (value as (...a: unknown[]) => unknown).apply(target, args)
          },
        })
      },
    })

    const benAtTwo = await p.openAt(p.writer, new MemoryBytesStore(), {}, p.two.listed.address)
    await benAtTwo.caughtUp()
    rejectSubmit = true
    await benAtTwo.write('a', 'add', 'auto-discovered')
    await benAtTwo.sync()

    const reader = await p.openAt(p.writer, new MemoryBytesStore(), {
      hosts: { also: [p.two.listed.address], patienceMs: 60, checkAfterMs: 100 },
    })
    await expect.poll(() => [read(reader, 'a'), reader.status.activeHost], SOON).toEqual([['before', 'auto-discovered'], p.two.listed.address])
    expect(reader.status.hostFaults).toEqual(expect.arrayContaining([
      expect.objectContaining({ address: p.one.listed.address, kind: 'withholding', domain: '/' }),
    ]))
  }, 60_000)

  it('Attack 3 (Withheld checkpoint / pruned history): recovers from a linked member peer checkpoint when Host 1 drops history and withholds checkpoints', async () => {
    let withholdAndPrune = false
    const p = await adversarialPage({
      names: ['one'],
      rules: ada => ({ finality: notaryPolicy(ada.id, { quietMs: 500, intervalMs: 0 }) }),
      intercept(host, api) {
        return new Proxy(api, {
          get(target, prop) {
            const value = Reflect.get(target, prop, target) as unknown
            if (typeof value !== 'function') return value
            if (prop === 'boot') {
              return async (...args: unknown[]) => {
                if (!withholdAndPrune) return (value as (...a: unknown[]) => Promise<Record<string, unknown>>).apply(target, args)
                const req = { ...(args[0] as Record<string, unknown>), checkpoints: false }
                const res = await (value as (...a: unknown[]) => Promise<Record<string, unknown>>).apply(target, [req])
                const fp = (res.firstPages as Record<string, Record<string, unknown>>)['/'] ?? { entries: 0, votes: 0, more: true }
                return {
                  ...res,
                  bestCheckpoints: { ...(res.bestCheckpoints as Record<string, unknown>), '/': null },
                  firstPages: { ...(res.firstPages as Record<string, Record<string, unknown>>), '/': { ...fp, more: true } },
                }
              }
            }
            return (...args: unknown[]) => (value as (...a: unknown[]) => unknown).apply(target, args)
          },
        })
      },
    })

    for (let i = 0; i < 16; i++) { await p.ada.write('a', 'add', `hist ${i}`); p.clock.t += 10 }
    for (let i = 0; i < 3; i++) { await p.ada.sync(); p.clock.t += 600 }
    await p.ada.sync()
    expect((await p.ada.publishCheckpoint('/')).length).toBe(1)
    await p.ada.sync()
    await p.ada.write('a', 'add', 'tail 1')
    for (let i = 0; i < 3; i++) { await p.ada.sync(); p.clock.t += 600 }
    await p.ada.sync()

    withholdAndPrune = true
    resetPerfCounters()
    const cold = await p.openAt(p.writer, new MemoryBytesStore(), { deferSync: true, checkpoints: { serviceWaitMs: 500 } })
    const stop = new AbortController()
    const [coldEnd, ownerEnd] = memoryFrameLanePair()
    const ownerLink = new PeerFactLink({ session: p.ada.session, lane: ownerEnd, peerMayRead: () => true, selfReads: () => true, initiator: false, signal: stop.signal })
    const coldLink = new PeerFactLink({ session: cold.session, lane: coldEnd, peerMayRead: () => true, selfReads: d => !cold.session.heldForCheckpoint(d), initiator: true, signal: stop.signal })
    ownerLink.start(); coldLink.start()

    try {
      await cold.caughtUp()
      await vi.waitFor(() => { expect(read(cold, 'a')?.length).toBe(18) }, SOON)
      expect(cold.session.checkpointBaseOf('/')).toBeDefined()
      expect(perfCounters()['vm.reduce'] ?? 0).toBeLessThan(12)
    } finally {
      stop.abort()
    }
  }, 90_000)

  it('Attack 4a (Signed wrong root served by Host 1): checkBases detects wrong root, records hostFault on Host 1, refolds true entries, and switches to Host 2', async () => {
    const p = await adversarialPage({
      rules: ada => ({ finality: notaryPolicy(ada.id, { quietMs: 500, intervalMs: 0 }) }),
    })
    for (let i = 0; i < 4; i++) { await p.ada.write('a', 'add', `true ${i}`); p.clock.t += 10 }
    for (let i = 0; i < 3; i++) { await p.ada.sync(); p.clock.t += 600 }
    await p.ada.sync()
    await copyHost(p, p.one, p.two)

    // Compromised root signer publishes a lying checkpoint ONLY to Host 1
    const exported = (await p.ada.session.exportCheckpoint('/'))!
    const lie = await lyingAbout(exported, 'a', ['LIED_STATE'])
    const lieBytes = encodeCheckpointBundle(lie)
    const lieRef = await p.ada.content.put(lieBytes, { visibility: 'public' }) as { hash: string }
    await p.ada.session.publishContent([lieRef.hash])
    for (const part of lie.first) {
      const { bytes, links } = decodeCasNode(part)
      await p.ada.cas.put(bytes, links, 'public')
    }
    await p.ada.session.publishState('/', lie.base.state!.hash)
    expect(await p.ada.session.publishCheckpoint(lie, { roots: [lieRef.hash], refs: [lieRef] })).not.toBeNull()

    // Cold reader boots on Host 1, starts from the signed wrong root, then checkBases catches it and switches off Host 1
    const fresh = await p.openAt(p.writer, new MemoryBytesStore(), {
      hosts: { also: [p.two.listed.address], patienceMs: 60 },
      checkpoints: { checkAfterMs: 100 },
    })
    await fresh.caughtUp()
    await vi.waitFor(() => {
      expect(fresh.status.wrongRoots).toMatchObject([{ domain: '/', stateRoot: lie.base.stateRoot }])
      expect(fresh.status.hostFaults).toEqual(expect.arrayContaining([
        expect.objectContaining({ address: p.one.listed.address, kind: 'wrong-root', domain: '/', stateRoot: lie.base.stateRoot }),
      ]))
      expect(fresh.status.activeHost).toBe(p.two.listed.address)
    }, { timeout: 20_000, interval: 50 })
    await vi.waitFor(() => {
      expect(read(fresh, 'a')).toEqual(['before', 'true 0', 'true 1', 'true 2', 'true 3'])
    }, SOON)
  }, 90_000)
})

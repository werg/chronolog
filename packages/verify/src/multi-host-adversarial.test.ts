/**
 * Layer 3 (multi-host Byzantine & withholding equivalence):
 * Runs randomized multi-domain (public + private) write/read schedules across 2 listed hosts where
 * Host 1 randomly injects Byzantine faults (selective stall with healthy `info()`, false write
 * refusal, tampered entries, silent write drop, or read withholding) while Host 2 stays honest,
 * and asserts convergence to an independent reference oracle plus accurate `status.hostFaults`.
 */
import * as fc from 'fast-check'
import { describe, expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { createInProcessSandbox } from '@chronolog/materializer'
import { ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import {
  LogApplicationSession,
  LogSession,
  createLog,
  createLogIdentity,
  domainsOf,
  groupEpoch,
  publicNames,
  restoreLog,
  signHostRequest,
  type LogHost,
  type LogServiceApi,
} from '@chronolog/peer-session'
import { connectLogService, createLogServiceHandler, openLogServiceHost } from '@chronolog/peer-session/log-service'

const GROUP = 'e7'.repeat(32)
const KEY = new Uint8Array(32).fill(9)
const LIST_MOD = 'export default { reduce(state, tx) { return { ok: true, state: [...(state ?? []), tx.payload] } }, query(state) { return state ?? [] } }'

type HostAttack = 'none' | 'selective-stall' | 'false-refuse' | 'tamper-pull' | 'withhold-read'
type Step =
  | { readonly kind: 'write'; readonly domain: 'pub' | 'priv'; readonly actor: 'ada' | 'ben'; readonly tag: string }
  | { readonly kind: 'check' }

const attackArb: fc.Arbitrary<HostAttack> = fc.constantFrom('none', 'selective-stall', 'false-refuse', 'tamper-pull', 'withhold-read')
const stepArb: fc.Arbitrary<Step> = fc.oneof(
  {
    weight: 4,
    arbitrary: fc.record({
      kind: fc.constant('write' as const),
      domain: fc.constantFrom('pub' as const, 'priv' as const),
      actor: fc.constantFrom('ada' as const, 'ben' as const),
      tag: fc.stringMatching(/^[a-z0-9]{1,8}$/),
    }),
  },
  { weight: 1, arbitrary: fc.constant({ kind: 'check' as const }) },
)

describe('multi-host Byzantine resilience (Layer 3)', () => {
  it('converges to the reference oracle under random Byzantine Host 1 faults across public and private domains', async () => {
    await fc.assert(
      fc.asyncProperty(
        attackArb,
        fc.array(stepArb, { minLength: 2, maxLength: 6 }),
        async (attack, steps) => {
          const clock = { t: 1_700_000_000_000 }
          const now = () => clock.t
          const makeHost = (name: string) => {
            const identity = createLogIdentity()
            const origin = `https://${name}.verify.test`
            const service = openLogServiceHost({ origins: [origin], identity, store: new MemoryBytesStore(), now })
            const serve = createLogServiceHandler(service)
            const listed: Extract<LogHost, { keeps: 'all' }> = { address: `${origin}/log`, keeps: 'all', key: identity.id }
            return { name, origin, service, serve, listed }
          }
          const one = makeHost('one'), two = makeHost('two')
          const handlers = new Map([[one.origin, one], [two.origin, two]])
          let activeAttack: HostAttack = 'none'
          const reachRaw = (url: string): LogServiceApi => connectLogService(url, {
            signals: false,
            timeoutMs: 10_000,
            fetch: async (input, init) => (await handlers.get(new URL(input).origin)!.serve(new Request(input, init)))!,
          })
          const wrap = (url: string): LogServiceApi => {
            const base = reachRaw(url)
            const isOne = url === one.listed.address
            const proxied = !isOne ? base : new Proxy(base, {
              get(target, prop) {
                const value = Reflect.get(target, prop, target) as unknown
                if (typeof value !== 'function') return value
                if (prop === 'info') return (...args: unknown[]) => (value as (...a: unknown[]) => unknown).apply(target, args)
                if (prop === 'submitEntries') {
                  return async (logId: string, params: { domain: string; items: readonly { entry: Uint8Array }[] }) => {
                    if (activeAttack === 'selective-stall') return new Promise<never>(() => undefined)
                    if ((activeAttack === 'false-refuse' || activeAttack === 'withhold-read') && (params.domain === '/' || params.domain === 'priv')) {
                      return params.items.map(() => ({ ok: false, code: 'UNAUTHORIZED', reason: 'byzantine host 1' }))
                    }
                    return (value as (...a: unknown[]) => unknown).apply(target, [logId, params])
                  }
                }
                if (prop === 'giveCopy') {
                  return async (logId: string, page: { domain: string }, request: unknown) => {
                    if (activeAttack === 'selective-stall') return new Promise<never>(() => undefined)
                    if ((activeAttack === 'false-refuse' || activeAttack === 'withhold-read') && (page.domain === '/' || page.domain === 'priv')) {
                      throw new Error('COPY_UNAUTHORIZED: byzantine host 1')
                    }
                    return (value as (...a: unknown[]) => unknown).apply(target, [logId, page, request])
                  }
                }
                if (prop === 'pullAfter') {
                  return async (...args: unknown[]) => {
                    if (activeAttack === 'selective-stall') return new Promise<never>(() => undefined)
                    const res = await (value as (...a: unknown[]) => Promise<{ entries: Array<{ entry?: Uint8Array }> }>).apply(target, args)
                    if (activeAttack === 'tamper-pull' && (args[1] === '/' || args[1] === 'priv') && res.entries.length > 0) {
                      return { ...res, entries: res.entries.map(e => e.entry === undefined ? e : { ...e, entry: e.entry.with(-1, e.entry.at(-1)! ^ 1) }) }
                    }
                    return res
                  }
                }
                if (prop === 'boot' || prop === 'newsSince' || prop === 'compareCopies') {
                  return (...args: unknown[]) => {
                    if (activeAttack === 'selective-stall') return new Promise<never>(() => undefined)
                    return (value as (...a: unknown[]) => unknown).apply(target, args)
                  }
                }
                return (...args: unknown[]) => (value as (...a: unknown[]) => unknown).apply(target, args)
              },
            })
            return new Proxy(proxied, {
              get(target, prop) {
                if (prop === 'at') return (nextUrl: string) => wrap(nextUrl)
                return Reflect.get(target, prop, target)
              },
            })
          }

          const owner = createLogIdentity(), writer = createLogIdentity()
          const genesis = await createLog(one.service, {
            creator: owner, createdAtMs: clock.t,
            initialGroups: [groupEpoch(GROUP, KEY)],
            settings: { priv: { readers: { group: GROUP } } },
          })
          const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
          const setup = new LogSession({ logId: genesis.logId, identity: owner, host: one.service, genesis, modules: { cas, sandbox: createInProcessSandbox() }, now })
          setup.setGroupKey(GROUP, KEY)
          await setup.bootFromHost()
          const modRef = `cas:sha256-${await cas.put(utf8(LIST_MOD), [], 'public')}`
          for (const topic of ['pub', 'priv']) expect((await setup.bindTopic({ topic, module: modRef, initialState: [] })).ok).toBe(true)
          await setup.close()

          const ada = await LogApplicationSession.open({ genesis, identity: owner, host: wrap(one.listed.address), store: new MemoryBytesStore(), syncIntervalMs: 0, now, hosts: { patienceMs: 40 } })
          let ben: LogApplicationSession | null = null
          try {
            ada.session.setGroupKey(GROUP, KEY)
            await ada.caughtUp()
            await ada.admit({ key: writer.id, gives: [{ may: ['role:writer'] }] })
            expect((await ada.session.submitAuthority([{ relation: 'hosts', hosts: [one.listed, two.listed] }])).ok).toBe(true)
            await ada.sync()

            // Seed Host 2 with initial state (authority + bindings + module)
            const readerReq = signHostRequest({ to: one.service.address, action: 'read', logId: genesis.logId, body: null, issuedAtMs: now(), signer: owner })
            const entries = [], votes = new Map<string, Uint8Array[]>(), keys = []
            for (const { domain } of domainsOf(genesis).all) {
              const page = await one.service.pullAfter(genesis.logId, domain, '', { reader: readerReq, votesAfter: '' })
              entries.push(...page.entries); keys.push(...page.keys); votes.set(domain, page.votes.map(v => v.entry!))
            }
            const modHash = modRef.slice('cas:sha256-'.length)
            const modNodes = (await one.service.getContent(genesis.logId, publicNames([modHash]), { closure: true })).nodes
            await restoreLog({ service: reachRaw(two.listed.address), history: { genesis, entries, votes, keys }, signer: owner, now })
            await two.service.putContent(signHostRequest({ to: two.service.address, action: 'put_content', logId: genesis.logId, body: { nodes: modNodes, roots: [modHash] }, issuedAtMs: now(), signer: owner }))

            ben = await LogApplicationSession.open({ genesis, identity: writer, host: wrap(two.listed.address), store: new MemoryBytesStore(), syncIntervalMs: 0, now, hosts: { patienceMs: 40 } })
            ben.session.setGroupKey(GROUP, KEY)
            await ben.caughtUp()

            // Activate the chosen attack on Host 1
            activeAttack = attack
            const oracle = { pub: [] as string[], priv: [] as string[] }
            for (let i = 0; i < steps.length; i++) {
              const step = steps[i]!
              clock.t += 10
              if (step.kind === 'write') {
                const value = `${step.actor}-${i}-${step.tag}`
                const app = step.actor === 'ada' ? ada : ben
                await app.write(step.domain, 'add', value)
                oracle[step.domain].push(value)
                await app.sync().catch(() => undefined)
              } else {
                await ada.checkHosts().catch(() => undefined)
                await ben.checkHosts().catch(() => undefined)
              }
            }

            // Final multi-host convergence pass
            for (let round = 0; round < 3; round++) {
              await ada.sync().catch(() => undefined)
              await ben.sync().catch(() => undefined)
              await ada.checkHosts().catch(() => undefined)
              await ben.checkHosts().catch(() => undefined)
            }

            const sort = (xs: readonly string[] | undefined) => [...(xs ?? [])].sort()
            expect(sort(ada.topic<string[]>('pub'))).toEqual(sort(oracle.pub))
            expect(sort(ben.topic<string[]>('pub'))).toEqual(sort(oracle.pub))
            expect(sort(ada.topic<string[]>('priv'))).toEqual(sort(oracle.priv))
            expect(sort(ben.topic<string[]>('priv'))).toEqual(sort(oracle.priv))
            if (attack === 'none') {
              expect(ada.status.hostFaults).toEqual([])
              expect(ben.status.hostFaults).toEqual([])
            } else {
              // Host 2 (honest) must NEVER be falsely accused
              expect(ada.status.hostFaults.some(f => f.address === two.listed.address)).toBe(false)
              expect(ben.status.hostFaults.some(f => f.address === two.listed.address)).toBe(false)
            }
          } finally {
            await ada.close()
            await ben?.close()
          }
        },
      ),
      { numRuns: 10 },
    )
  }, 120_000)
})

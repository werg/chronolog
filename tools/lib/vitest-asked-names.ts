import { afterEach, vi } from 'vitest'
import type { LogService as Service } from '../../packages/peer-session/src/log-service-runtime.js'

// In a log with a private domain no device asks the service for content by a name that nobody told it in the clear. The service would learn from it which
// known file is in there. So each question is held against all that the service heard before: whatever it doesn't have and never heard of fails the test.
const asked: (() => string | null)[] = []
const open = new Set<string>()
/** The test knows that this content is public, and tells a device so (`isPublic`), though no log names it. */
export const knownPublic = (names: Iterable<string>): void => { for (const name of names) open.add(name) }
afterEach(() => {
  open.clear()
  const wrong = asked.splice(0).flatMap(one => one() ?? [])
  if (wrong.length > 0) throw new Error(`the service was asked for content that nobody named to it, ${wrong.length} times:\n${wrong.slice(0, 5).join('\n')}`)
})

// What asked stands behind the service's own frames and those of the requests between
Error.stackTraceLimit = 40
const ASKS = new Set(['getContent', 'holdsContent', 'contentBlob'])
const KNOWN = /[0-9a-f]{64}/gu

vi.mock('../../packages/peer-session/src/log-service-runtime.js', async load => {
  const runtime = await load<{ readonly LogService: typeof Service }>()
  /** By log: what the service heard, or null while the log has no private domain. */
  const logs = new Map<string, { readonly names: Set<string>; readonly bodies: string[] } | null>()
  const hear = (value: unknown, into: { readonly names: Set<string>; readonly bodies: string[] }, depth = 0): void => {
    if (typeof value === 'string') { for (const [name] of value.matchAll(KNOWN)) into.names.add(name) }
    else if (value instanceof Uint8Array) { if (value.length <= 1 << 20) into.bodies.push(Buffer.from(value).toString('latin1')) }
    else if (value instanceof Map || value instanceof Set) { for (const item of value) hear(item, into, depth + 1) }
    else if (value !== null && typeof value === 'object' && depth < 12) for (const [key, item] of Object.entries(value)) { hear(key, into, depth + 1); hear(item, into, depth + 1) }
  }
  const isPrivate = (genesis: { readonly domains?: readonly { readonly privacy?: { readonly content?: unknown } }[] } | undefined) => genesis?.domains?.some(({ privacy }) => privacy?.content !== undefined && privacy.content !== 'public') === true
  const own = runtime.LogService.prototype as unknown as Record<string, unknown>
  for (const name of Object.getOwnPropertyNames(own)) {
    const call = Object.getOwnPropertyDescriptor(own, name)?.value as unknown
    if (name === 'constructor' || typeof call !== 'function') continue
    own[name] = function (this: unknown, ...args: unknown[]) {
      const answer = (call as (...args: unknown[]) => unknown).apply(this, args)
      const first = args[0] as string | { readonly logId?: string; readonly genesis?: { readonly logId: string } } | undefined
      const genesis = [first, ...args.slice(1)].map(arg => (arg as { readonly genesis?: { readonly logId?: string } } | null | undefined)?.genesis ?? arg as { readonly logId?: string } | undefined).find(isPrivate as (arg: unknown) => boolean)
      if (genesis?.logId !== undefined && !logs.has(genesis.logId)) logs.set(genesis.logId, { names: new Set(), bodies: [] })
      const logId = typeof first === 'string' ? first : first?.logId ?? (first as { readonly body?: { readonly logId?: string } } | undefined)?.body?.logId ?? genesis?.logId
      const heard = logId === undefined ? undefined : logs.get(logId)
      if (heard === undefined || heard === null) return answer
      if (!ASKS.has(name)) { hear(args, heard); return answer }
      const at = new Error(name).stack?.split('\n').filter(line => line.includes('/packages/')) ?? []
      // A test that looks itself what the service has is no device. And a state's parts and copies are asked for by the names they have sealed, which say nothing
      if (at.every(line => /\.(?:test|fixture)\.ts|\/log-service\.ts/u.test(line)) || at.some(line => line.includes('DomainStates.nodes'))) return answer
      return Promise.resolve(answer).then(got => {
        const names = args.slice(1).flatMap(arg => typeof arg === 'string' ? [arg] : Array.isArray(arg) ? arg as string[] : [])
        const { nodes = [], held = [] } = (got ?? {}) as { readonly nodes?: readonly { readonly hash: string }[]; readonly held?: readonly string[] }
        const has = new Set([...nodes.map(node => node.hash), ...held])
        for (const hash of names) if (/^[0-9a-f]{64}$/u.test(hash) && !has.has(hash) && !open.has(hash) && !heard.names.has(hash)) {
          const raw = Buffer.from(hash, 'hex').toString('latin1'), known = () => heard.names.has(hash) || heard.bodies.some(body => body.includes(hash) || body.includes(raw))
          const said = `${name} ${hash}${at.slice(0, 8).join('')}`
          // Whoever asks what it has of something that is to be published names it a moment later
          if (!known()) asked.push(() => name === 'holdsContent' && known() ? null : said)
        }
        return got
      })
    }
  }
  return runtime
})

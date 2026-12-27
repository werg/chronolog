/**
 * A host of public content: it has nodes by their hash, and nothing else. Whoever asks it signs nothing and doesn't say for which log.
 * It isn't trusted: every node is checked against its name by whoever takes it.
 */
import { ContentAddressedStore, decodeCasNode, plainCasTransferBody, type BytesStore, type CasCompression, type TransferBody, type TransferOutcome } from '@chronolog/records'
import { casNodeNamed } from './content-limits.js'
import type { LogServiceApi } from './log-service-runtime.js'
import { publicNames } from './public-name.js'
import { errorMessage, LOG_SERVICE_CONTENT_BATCH_BYTES, LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES, LOG_SERVICE_HOLDS_CONTENT_HASHES } from './log-session-wire-limits.js'

export interface ContentHost {
  /** The nodes as they go over the wire, in the order asked for; null for one it doesn't have. `links`: with what each links. */
  readonly read: (hashes: readonly string[], compression: CasCompression, options?: { readonly links?: boolean }) => Promise<readonly TransferOutcome[]>
  /**
   * Whether it has everything under each of `hashes`: only what was checked down to its last node, since nothing below is looked at
   * or sent again after a yes. It answers from an index, never by walking. Of a graph that is still filling the answer is no; what
   * is there of it can be read all the same.
   */
  readonly whole: (hashes: readonly string[]) => Promise<readonly boolean[]>
  /** How many bytes each of `hashes` takes with everything under it, or null where it doesn't know. */
  readonly size?: (hashes: readonly string[]) => Promise<readonly (number | null)[]>
  /**
   * What it gives may be taken back (`contentWhile`). Then only a request that names a log gets it: one that names none is
   * answered to anybody, and caches keep the answer for all.
   */
  readonly passing?: true
}

/**
 * Content in a store with the layout of a `ContentAddressedStore` (`cas/pub/<hash>`), such as an operator's images. All of the
 * store is given to anybody who asks for it by its hash, for good. So only what was published for everybody may lie in it, and
 * `whole` says yes for nothing else: never for what a private page also happens to hold. A no doesn't say why.
 */
export function contentInStore({ store, whole, size }: { readonly store: BytesStore } & Pick<ContentHost, 'whole' | 'size'>): ContentHost {
  const cas = new ContentAddressedStore({ store })
  return { whole, ...(size === undefined ? {} : { size }), read: (hashes, compression, options) => cas.getTransferBodies(hashes, compression, options) }
}

/** How many hashes `contentAt` remembers as whole. */
const MAX_KNOWN_WHOLE = 16_384

/**
 * Content at another host (`connectLogService`). A service waits for its answer inside a write, so one that doesn't answer in
 * `patienceMs` counts as failing, and is left alone for `restMs`.
 */
export function contentAt(host: Pick<LogServiceApi, 'getContent' | 'holdsContent' | 'contentSize'>, { patienceMs = 3_000, restMs = 30_000 }: { readonly patienceMs?: number; readonly restMs?: number } = {}): ContentHost {
  const known = new Set<string>()
  let failed: { readonly at: number; readonly error: Error } | null = null
  const answer = async <T>(asked: Promise<T>): Promise<T> => {
    let timer: ReturnType<typeof setTimeout> | undefined
    try {
      const got = await Promise.race([asked, new Promise<never>((_, no) => { timer = setTimeout(() => { no(new Error('no answer')) }, patienceMs) })])
      failed = null
      return got
    } catch (cause) {
      failed = { at: Date.now(), error: new Error(`CONTENT_HOST_FAILED: ${errorMessage(cause)}`, { cause }) }
      throw failed.error
    } finally { clearTimeout(timer) }
  }
  const resting = (): void => { if (failed !== null && Date.now() - failed.at < restMs) throw failed.error }
  const ask = async (hashes: readonly string[], compression: CasCompression): Promise<ReadonlyMap<string, TransferBody>> => {
    const out = new Map<string, TransferBody>()
    for (let left = hashes; left.length > 0;) {
      resting()
      const { nodes, absent } = await answer(host.getContent(null, publicNames(left), compression === 'none' ? {} : { encodings: [compression] })), none = new Set(absent), inflate = { inflated: 0, max: LOG_SERVICE_CONTENT_BATCH_PLAIN_BYTES }
      for (const { hash, encoded } of nodes) {
        const plain = plainCasTransferBody(hash, encoded, LOG_SERVICE_CONTENT_BATCH_BYTES * 2, inflate)
        if (!casNodeNamed(hash, plain)) throw new Error(`CAS_NODE_HASH_MISMATCH:${hash}`)
        out.set(hash, { body: encoded, plainByteLength: plain.byteLength, ...decodeCasNode(plain) })
      }
      for (const hash of absent) known.delete(hash)
      const rest = left.filter(hash => !none.has(hash) && !out.has(hash))
      if (rest.length === left.length) throw new Error('CONTENT_FETCH_NO_PROGRESS')
      left = rest
    }
    return out
  }
  return {
    async read(hashes, compression) {
      try {
        const got = await ask([...new Set(hashes)], compression)
        return hashes.map(hash => ({ ok: true, value: got.get(hash) ?? null }))
      } catch (error) { return hashes.map(() => ({ ok: false, error })) }
    },
    async whole(hashes) {
      const left = hashes.filter(hash => !known.has(hash))
      for (let i = 0; i < left.length; i += LOG_SERVICE_HOLDS_CONTENT_HASHES) {
        resting()
        for (const hash of (await answer(host.holdsContent(null, publicNames(left.slice(i, i + LOG_SERVICE_HOLDS_CONTENT_HASHES))))).held) {
          if (known.size >= MAX_KNOWN_WHOLE) known.delete(known.values().next().value!)
          known.add(hash)
        }
      }
      return hashes.map(hash => known.has(hash))
    },
    async size(hashes) { resting(); return answer(host.contentSize(hashes)) },
  }
}

/** `host`, for as long as `may` says yes: it is asked anew each time, and only for a request that names a log. */
export function contentWhile(host: ContentHost, may: () => Promise<boolean>): ContentHost {
  return {
    passing: true,
    read: async (hashes, ...how) => (await may() ? host.read(hashes, ...how) : hashes.map(() => ({ ok: true, value: null }))),
    whole: async hashes => (await may() ? host.whole(hashes) : hashes.map(() => false)),
    size: async hashes => (host.size !== undefined && await may() ? host.size(hashes) : hashes.map(() => null)),
  }
}

/**
 * Several as one: each is asked for what those before it don't have. Where one fails and no other has a node, the failure is the
 * answer to a read: the node may be there. `whole` says no then.
 */
export function contentFrom(hosts: readonly ContentHost[]): ContentHost {
  return {
    async read(hashes, compression, options) {
      const out: TransferOutcome[] = hashes.map(() => ({ ok: true, value: null }))
      let left = hashes.map((_, i) => i)
      for (const host of hosts) {
        if (left.length === 0) break
        const got = await host.read(left.map(i => hashes[i]!), compression, options)
        for (const [j, i] of left.entries()) { const one = got[j]!; if (one.ok ? one.value !== null : out[i]!.ok) out[i] = one }
        left = left.filter(i => { const one = out[i]!; return !one.ok || one.value === null })
      }
      return out
    },
    async whole(hashes) {
      const out = hashes.map(() => false)
      for (const host of hosts) {
        const left = hashes.flatMap((_, i) => (out[i] ? [] : [i]))
        if (left.length === 0) break
        const flags = await host.whole(left.map(i => hashes[i]!)).catch(() => null)
        for (const [j, i] of left.entries()) out[i] = flags?.[j] === true
      }
      return out
    },
    async size(hashes) {
      const out: (number | null)[] = hashes.map(() => null)
      for (const host of hosts) {
        const left = hashes.flatMap((_, i) => (out[i] === null ? [i] : []))
        if (left.length === 0) break
        const sizes = await host.size?.(left.map(i => hashes[i]!)).catch(() => null)
        for (const [j, i] of left.entries()) out[i] = sizes?.[j] ?? null
      }
      return out
    },
  }
}

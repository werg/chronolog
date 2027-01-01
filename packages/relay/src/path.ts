import { RelayError, relayCheck } from './problem.js'
import { exposes, sealings, seesAddress, seesService } from './rules.js'

/** A service or executor as an app lists it. `signer` names the key that signs its daily keys: that ML-DSA-65 key's SHA-256, in lowercase hex. */
export interface GatewayListing {
  readonly operator: string
  /** The address that its keys are signed for. */
  readonly url: string
  readonly signer: string
  /** The same gateway as an onion service, for a path over Tor without a relay. */
  readonly onion?: string
}

/** A relay as an app lists it. Who runs it is what the list says; nothing proves it. */
export interface RelayListing {
  readonly id: string
  readonly operator: string
  readonly url: string
  readonly onion?: string
  /** The relay's own gateway, through which it can stand behind another relay. */
  readonly gateway?: { readonly url: string; readonly signer: string }
}

export const TOR_PROXY = 'socks5://127.0.0.1:9050'

/** How the first address on the path is reached. */
export type Network =
  | { readonly kind: 'direct' }
  /** Any SOCKS5 proxy. Names are resolved by it, never here. */
  | { readonly kind: 'socks5'; readonly proxy: string }
  /** Tor's own proxy, by default at `TOR_PROXY`. Onion addresses are used where they are listed. */
  | { readonly kind: 'tor'; readonly proxy?: string }
  /** The browser itself runs over Tor. A page can't check that, so the first address has to be an onion address: that one isn't found in any other way. */
  | { readonly kind: 'tor-browser' }

/** What a person sets, as plain JSON for an app or the OS to keep and to show. */
export interface PathSetting {
  readonly v: 1
  /** Ids from the app's list, the one nearest to the person first. Two or more are a chain, each sealed inside the one before. */
  readonly relays: readonly string[]
  readonly network: Network
  /** Refuse a path on which one operator, or one signing key, stands twice, the service's own included. */
  readonly distinctOperators?: boolean
}

const isRecord = (value: unknown): value is Record<string, unknown> => typeof value === 'object' && value !== null && !Array.isArray(value)
const only = (value: Record<string, unknown>, keys: readonly string[]): boolean => Object.keys(value).every(key => keys.includes(key))

function readNetwork(value: unknown): Network | null {
  if (!isRecord(value)) return null
  const { kind, proxy } = value
  if (proxy !== undefined && (typeof proxy !== 'string' || !URL.canParse(proxy) || new URL(proxy).protocol !== 'socks5:')) return null
  if ((kind === 'direct' || kind === 'tor-browser') && only(value, ['kind'])) return { kind }
  if (kind === 'socks5' && typeof proxy === 'string' && only(value, ['kind', 'proxy'])) return { kind, proxy }
  if (kind === 'tor' && only(value, ['kind', 'proxy'])) return typeof proxy === 'string' ? { kind, proxy } : { kind }
  return null
}

/** Reads a setting that was kept as JSON. What it doesn't know is an error, never left out: a setting half understood could be a shorter path. */
export function parsePathSetting(value: unknown): PathSetting {
  const network = isRecord(value) ? readNetwork(value.network) : null
  if (isRecord(value) && network && value.v === 1 && Array.isArray(value.relays) && value.relays.every(id => typeof id === 'string') &&
    (value.distinctOperators === undefined || typeof value.distinctOperators === 'boolean') && only(value, ['v', 'relays', 'network', 'distinctOperators'])) {
    return { v: 1, relays: value.relays, network, ...(value.distinctOperators === undefined ? {} : { distinctOperators: value.distinctOperators }) }
  }
  throw new RelayError('RELAY_PATH_INVALID', 'this is no setting for a path')
}

/** The first relay of the list, reached directly: what an app uses until the person sets something else. */
export function defaultPath(relays: readonly RelayListing[]): PathSetting {
  relayCheck(relays[0], 'RELAY_PATH_INVALID', 'the list has no relay')
  return { v: 1, relays: [relays[0].id], network: { kind: 'direct' } }
}

/** One sealing on the way: for `gateway`, handed in at `at`. */
export interface Hop { readonly at: string; readonly gateway: { readonly url: string; readonly signer: string } }
/** For a screen: what each party gets to know, and what weakens the path. */
export interface PathReview {
  readonly parties: readonly { readonly operator: string; readonly part: 'relay' | 'service'; readonly sees: readonly ('address' | 'service' | 'content')[] }[]
  /**
   * `same-operator`: one operator stands at two places and can join what it sees at both.
   * `one-relay`: a single relay knows the address and the service, and the two together know all.
   */
  readonly warnings: readonly ('same-operator' | 'one-relay')[]
}
export interface ResolvedPath { readonly hops: readonly Hop[]; readonly network: Network; readonly review: PathReview }

const isOnion = (url: URL): boolean => url.hostname.endsWith('.onion')
function checkAddress(text: string, overTor: boolean): string {
  const url = URL.canParse(text) ? new URL(text) : null
  relayCheck(url && !url.username && !url.password && !url.hash, 'RELAY_PATH_INVALID', `${text} is no address of a relay or gateway`)
  relayCheck(url.protocol === 'https:' || url.protocol === 'http:' && (isOnion(url) || ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)), 'RELAY_PATH_INVALID', `${text} is not encrypted on its way`)
  relayCheck(overTor || !isOnion(url), 'RELAY_PATH_INVALID', `${text} is reached over Tor only`)
  return text
}
function handIn(relay: string, gateway: string): string {
  const url = new URL(relay)
  url.searchParams.set('gateway', gateway)
  return url.href
}

/** Works out the path, or throws. It never leaves anything out to get one. */
export function resolvePath(setting: PathSetting, relays: readonly RelayListing[], service: GatewayListing): ResolvedPath {
  const { relays: ids, network, distinctOperators } = parsePathSetting(setting)
  const chosen = ids.map(id => {
    const found = relays.filter(relay => relay.id === id)
    relayCheck(found.length === 1, 'RELAY_PATH_INVALID', `the list has ${found.length} relays named ${id}`)
    return found[0]!
  })
  relayCheck(new Set(ids).size === ids.length, 'RELAY_PATH_INVALID', 'one relay stands twice on the path')
  const isDirect = network.kind === 'direct'
  relayCheck(!exposes(chosen.length, isDirect), 'RELAY_PATH_EXPOSED', 'without a relay or proxy the service would see the address')

  const overTor = network.kind === 'tor' || network.kind === 'tor-browser', first = chosen[0] ?? service
  relayCheck(network.kind !== 'tor-browser' || first.onion, 'RELAY_PATH_INVALID', `${first.operator} has no onion address, so nothing shows that this browser runs over Tor`)
  const start = checkAddress(overTor && first.onion ? first.onion : first.url, overTor)

  const gateways = [...chosen.slice(1).map(relay => {
    relayCheck(relay.gateway, 'RELAY_PATH_INVALID', `${relay.id} has no gateway, so it can only stand first`)
    return relay.gateway
  }), { url: service.url, signer: service.signer }]
  const hops = gateways.map((gateway, at): Hop => {
    const relay = chosen[at]
    return { at: relay ? handIn(at === 0 ? start : checkAddress(relay.url, true), gateway.url) : start, gateway }
  })

  relayCheck(hops.length === sealings(chosen.length), 'RELAY_PATH_INVALID', 'a part of the path is missing')

  const names = [...chosen, service].map(({ operator }) => operator.trim().toLowerCase())
  relayCheck(gateways.every(({ signer }) => /^[0-9a-f]{64}$/u.test(signer)), 'RELAY_PATH_INVALID', 'a signer is no SHA-256 of a key')
  const signers = gateways.map(({ signer }) => signer)
  const repeated = new Set(names).size < names.length || new Set(signers).size < signers.length
  relayCheck(!distinctOperators || !repeated, 'RELAY_OPERATORS_NOT_DISTINCT', 'one operator stands at two places of the path')
  return { hops, network, review: {
    parties: [
      ...chosen.map(({ operator }, at) => ({ operator, part: 'relay' as const, sees: [
        ...(seesAddress(at, isDirect) ? ['address' as const] : []), ...(seesService(at, chosen.length) ? ['service' as const] : []),
      ] })),
      { operator: service.operator, part: 'service' as const, sees: ['content' as const] },
    ],
    warnings: [...(repeated ? ['same-operator' as const] : []), ...(chosen.length === 1 && isDirect ? ['one-relay' as const] : [])],
  } }
}

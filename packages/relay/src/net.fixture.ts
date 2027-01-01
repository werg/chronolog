import { mldsa65PublicKeyFromSeedSync, signMLDSA65Sync, verifyMLDSA65Sync } from '@chronolog/crypto'
import { digest, hex } from './bytes.js'
import { createGateway, type GatewayOptions } from './gateway.js'
import { GatewayKeys, memoryKeyStore, type StatementSigner } from './keys.js'
import type { GatewayListing, PathSetting, RelayListing } from './path.js'
import { createRelay, type RelayOptions } from './relay.js'
import type { Handler, Transport } from './wire.js'

export const PERSON = '203.0.113.7'
/** What one host was given: from where, and every byte and header of it. */
export interface Seen { readonly host: string; readonly from: string; readonly url: string; readonly headers: string; readonly body: Uint8Array }

/** Hosts by name. Each request arrives with the address of whoever sent it, as Cloudflare adds it. */
export class Net {
  readonly hosts = new Map<string, Handler>()
  readonly seen: Seen[] = []
  from(address: string): Transport {
    return async (url, init) => {
      const request = new Request(url, init), host = new URL(url).host, handler = this.hosts.get(host)
      init.signal?.throwIfAborted()
      if (!handler) throw new TypeError(`no such host: ${host}`)
      const body = new Uint8Array(await request.clone().arrayBuffer())
      request.headers.set('CF-Connecting-IP', address)
      this.seen.push({ host, from: address, url, headers: JSON.stringify([...request.headers]), body })
      return handler(request)
    }
  }
  at(host: string): Seen[] { return this.seen.filter(seen => seen.host === host) }
}

export const SERVICE_URL = 'https://service.example'
export const direct = (...relays: string[]): PathSetting => ({ v: 1, relays, network: { kind: 'direct' } })

export const verify = verifyMLDSA65Sync
export const fromHex = (text: string): Uint8Array => Uint8Array.from(text.match(/../gu) ?? [], pair => parseInt(pair, 16))
/** A signing key, and the name of it that a listing has. */
export async function aSigner(): Promise<{ readonly signer: StatementSigner; readonly id: string }> {
  const seed = crypto.getRandomValues(new Uint8Array(32)), publicKey = mldsa65PublicKeyFromSeedSync(seed)
  return { signer: { publicKey, sign: message => signMLDSA65Sync(seed, message, publicKey) }, id: await digest(publicKey) }
}

export async function aGateway(net: Net, host: string, operator: string, more: Partial<GatewayOptions> & Pick<GatewayOptions, 'target' | 'serves'>): Promise<{ readonly listing: GatewayListing; readonly keys: GatewayKeys }> {
  const { signer, id } = await aSigner(), url = `https://${host}/gateway`
  const keys = new GatewayKeys({ gateway: url, signer, store: memoryKeyStore(), ...(more.now ? { now: more.now } : {}) })
  net.hosts.set(host, createGateway({ keys, ...more }))
  return { keys, listing: { operator, url, signer: id } }
}

/** A relay with a gateway of its own, whose service is the relay itself: so it can stand behind another one. */
export async function aRelay(net: Net, name: string, gateways: readonly string[], more: Partial<RelayOptions> = {}): Promise<RelayListing> {
  const host = `${name}.example`, url = `https://${host}/relay`
  const relay = createRelay({ gateways: gateways.map(to => ({ url: to })), address: request => request.headers.get('CF-Connecting-IP'), fetch: net.from(`address of ${name}`), ...more })
  const { listing } = await aGateway(net, host, name, { serves: to => to.href.startsWith(`${url}?`), target: relay })
  const gateway = net.hosts.get(host)!
  net.hosts.set(host, request => new URL(request.url).pathname === '/relay' ? relay(request) : gateway(request))
  return { id: name, operator: `operator of ${name}`, url, gateway: { url: listing.url, signer: listing.signer } }
}

export const text = (bytes: Uint8Array): string => new TextDecoder().decode(bytes)
export const contains = (bytes: Uint8Array, part: string): boolean => hex(bytes).includes(hex(new TextEncoder().encode(part)))

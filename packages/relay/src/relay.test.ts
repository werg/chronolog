import { afterEach, describe, expect, it, vi } from 'vitest'
import { createRelayClient, relayWitness, type RelayClientOptions } from './client.js'
import { EPOCH_MS, SKEW_MS, epochAt } from './epoch.js'
import { REQUEST_OVERHEAD, REQUEST_TYPE, RESPONSE_OVERHEAD } from './envelope.js'
import type { GatewayOptions } from './gateway.js'
import { GatewayKeys, memoryKeyStore, readEpochKey } from './keys.js'
import { addressBlock, addressTag, memoryLimiter, memoryReplayGuard } from './limits.js'
import { Net, PERSON, SERVICE_URL, aGateway, aRelay, aSigner, contains, direct, text, verify } from './net.fixture.js'
import type { RelayError } from './problem.js'
import type { RelayOptions } from './relay.js'

const NOON = Date.UTC(2027, 0, 1, 12, 0, 30)
const failsWith = (code: string, more: Partial<RelayError> = {}) => expect.objectContaining({ code, ...more }) as Error

async function world({ gateway = {}, relay = {}, client = {} }: { gateway?: Partial<GatewayOptions>; relay?: Partial<RelayOptions>; client?: Partial<RelayClientOptions> } = {}) {
  const net = new Net(), clock = { now: NOON }, now = () => clock.now, asked: { url: string; headers: string; body: string }[] = []
  const service = await aGateway(net, 'service.example', 'the service', {
    now, serves: url => url.origin === SERVICE_URL,
    target: async request => {
      asked.push({ url: request.url, headers: JSON.stringify([...request.headers]), body: await request.text() })
      return new Response('the secret answer', { status: 201, headers: { etag: '"7"', 'set-cookie': 'who=you', 'x-more': '1' } })
    },
    ...gateway,
  })
  const near = await aRelay(net, 'near', [service.listing.url], { now, ...relay })
  const open = (more: Partial<RelayClientOptions> = {}) => createRelayClient({ service: service.listing, relays: [near], path: direct('near'), verify, fetch: net.from(PERSON), now, ...client, ...more })
  return { net, clock, now, asked, service, near, open }
}

describe('a request through one relay', () => {
  it('shows the relay who asks and not what, and the service what and not who', async () => {
    const { net, asked, open } = await world()
    const response = await open().fetch(`${SERVICE_URL}/log/append?x=1`, { method: 'POST', headers: { 'content-type': 'text/plain' }, body: 'the secret ask' })
    expect([response.status, response.headers.get('etag'), await response.text()]).toEqual([201, '"7"', 'the secret answer'])
    expect(asked).toEqual([{ url: `${SERVICE_URL}/log/append?x=1`, headers: '[["content-type","text/plain"]]', body: 'the secret ask' }])
    // No header beyond the list comes back: a cookie would mark the client
    expect([response.headers.get('set-cookie'), response.headers.get('x-more')]).toEqual([null, null])

    expect(net.at('near.example').every(seen => seen.from === PERSON && !contains(seen.body, 'secret') && !contains(seen.body, 'append'))).toBe(true)
    expect(net.at('near.example')).toHaveLength(2)
    expect(net.at('service.example')).toHaveLength(2)
    for (const seen of net.at('service.example')) expect([seen.from, `${seen.url} ${seen.headers} ${text(seen.body)}`.includes(PERSON)]).toEqual(['address of near', false])
  })

  it('has one of a few sizes, whatever is asked and answered', async () => {
    const { net, open } = await world()
    for (const length of [0, 1, 3000, 5000]) await open().fetch(`${SERVICE_URL}/`, { method: 'POST', headers: { 'content-type': 'text/plain' }, body: 'x'.repeat(length) })
    const sizes = net.at('service.example').filter(seen => seen.body.length > 0).map(seen => seen.body.length - REQUEST_OVERHEAD)
    expect(sizes).toEqual([4096, 4096, 4096, 8192])
  })

  it('refuses a header that says who asks, before anything is sent', async () => {
    const { net, open } = await world()
    await expect(open().fetch(`${SERVICE_URL}/`, { headers: { authorization: 'Bearer me' } })).rejects.toThrow(failsWith('RELAY_HEADER_REFUSED'))
    expect(net.seen).toEqual([])
    // A client that is told to send it is refused by a gateway that doesn't take it
    await expect(open({ requestHeaders: ['x-visitor-ip'] }).fetch(`${SERVICE_URL}/`, { headers: { 'x-visitor-ip': '1' } })).rejects.toThrow(failsWith('RELAY_HEADER_REFUSED', { sent: 'no' }))
  })

  it('leads to the service and to no other host', async () => {
    const { net, asked, open } = await world()
    await expect(open().fetch('https://internal.example/')).rejects.toThrow(failsWith('RELAY_TARGET_REFUSED', { sent: 'no' }))
    const elsewhere = await net.hosts.get('near.example')!(new Request('https://near.example/relay?gateway=https%3A%2F%2Finternal.example%2F', { method: 'POST', body: 'x' }))
    expect([elsewhere.status, asked]).toEqual([404, []])
  })

  it('passes on only what is sealed and padded', async () => {
    const { net, service } = await world()
    const relay = net.hosts.get('near.example')!, at = `https://near.example/relay?gateway=${encodeURIComponent(service.listing.url)}`
    const post = (size: number, type = REQUEST_TYPE) => relay(new Request(at, { method: 'POST', headers: { 'content-type': type }, body: new Uint8Array(size) }))
    expect([(await post(5000)).status, (await post(5000, 'text/plain')).status, (await post(9_000_000)).status]).toEqual([400, 415, 413])
    expect(net.at('service.example')).toEqual([])
  })
})

describe('repetition', () => {
  it('does nothing when a relay sends a request again', async () => {
    const { net, asked, open } = await world()
    await open().fetch(`${SERVICE_URL}/pay`, { method: 'POST' })
    const sent = net.at('service.example').find(seen => seen.body.length > 0)!
    const again = await net.hosts.get('service.example')!(new Request(sent.url, { method: 'POST', headers: { 'content-type': REQUEST_TYPE }, body: sent.body as BodyInit }))
    expect([again.status, (await again.arrayBuffer()).byteLength, asked.length]).toEqual([200, 4096 + RESPONSE_OVERHEAD, 1])
  })

  it('does nothing when it comes back after it was forgotten', async () => {
    const { net, clock, now, asked, open } = await world({ gateway: { replay: { claim: async () => true } } })
    await open().fetch(`${SERVICE_URL}/pay`, { method: 'POST' })
    const sent = net.at('service.example').find(seen => seen.body.length > 0)!
    clock.now = now() + SKEW_MS + 60_000
    await net.hosts.get('service.example')!(new Request(sent.url, { method: 'POST', headers: { 'content-type': REQUEST_TYPE }, body: sent.body as BodyInit }))
    expect(asked).toHaveLength(1)
  })

  it('remembers a request for as long as it would be taken', async () => {
    const clock = { now: 0 }, guard = memoryReplayGuard({ entries: 1, now: () => clock.now })
    expect([await guard.claim('a', 10), await guard.claim('a', 10)]).toEqual([true, false])
    await expect(guard.claim('b', 10)).rejects.toThrow('RELAY_REPLAY_GUARD_FULL')
    clock.now = 10
    expect(await guard.claim('b', 20)).toBe(true)
  })

  it("takes a client whose clock is wrong at its second try, by the gateway's sealed word", async () => {
    const { asked, now, net, open } = await world()
    expect((await open({ now: () => now() - 20 * 60_000 }).fetch(`${SERVICE_URL}/`)).status).toBe(201)
    expect([asked.length, net.at('service.example').filter(seen => seen.body.length > 0).length]).toEqual([1, 2])
  })

  it('does not take later what it refused as too early', async () => {
    const { net, clock, now, asked, open } = await world()
    await open({ now: () => now() + 20 * 60_000 }).fetch(`${SERVICE_URL}/pay`, { method: 'POST' })
    const [early] = net.at('service.example').filter(seen => seen.body.length > 0)
    expect(asked).toHaveLength(1)
    clock.now += 20 * 60_000
    await net.hosts.get('service.example')!(new Request(early!.url, { method: 'POST', headers: { 'content-type': REQUEST_TYPE }, body: early!.body as BodyInit }))
    expect(asked).toHaveLength(1)
  })

  it('is never tried by the client itself: a failed request may have been done', async () => {
    const { net, asked, open } = await world()
    const gateway = net.hosts.get('service.example')!
    net.hosts.set('service.example', async request => { const response = await gateway(request); if (request.method === 'GET') return response; throw new Error('lost') })
    await expect(open().fetch(`${SERVICE_URL}/pay`, { method: 'POST' })).rejects.toThrow(failsWith('RELAY_UNREACHABLE', { sent: 'maybe' }))
    expect(asked).toHaveLength(1)
  })
})

describe("the gateway's keys", () => {
  it('refuses a key that is signed by somebody else, for another gateway or another day', async () => {
    const { service, now, open } = await world(), epoch = epochAt(now())
    const bytes = (await service.keys.statement(epoch))!, expected = { gateway: service.listing.url, signer: service.listing.signer, epoch, verify }
    expect((await readEpochKey(bytes, expected)).publicKey).toHaveLength(1184)
    for (const other of [{ signer: 'a'.repeat(64) }, { gateway: 'https://other.example/gateway' }, { epoch: epoch + 1 }]) {
      await expect(readEpochKey(bytes, { ...expected, ...other })).rejects.toThrow(failsWith('RELAY_KEYS_INVALID'))
    }
    await expect(open({ service: { ...service.listing, signer: 'a'.repeat(64) } }).fetch(`${SERVICE_URL}/`)).rejects.toThrow(failsWith('RELAY_KEYS_INVALID'))
  })

  it('catches a gateway that gives one reader a key of their own, and keeps the proof', async () => {
    const net = new Net(), now = () => NOON, { signer, id } = await aSigner(), url = 'https://service.example/gateway'
    const [forAll, forOne] = [0, 1].map(() => new GatewayKeys({ gateway: url, signer, store: memoryKeyStore(), now }))
    const service = await aGateway(net, 'service.example', 'the service', { keys: forOne!, now, serves: () => true, target: async () => new Response('ok') })
    const listing = { ...service.listing, signer: id }
    const near = await aRelay(net, 'near', [url], { now })
    const client = (witnesses: RelayClientOptions['witnesses']) => createRelayClient({ service: listing, relays: [near], path: direct('near'), verify, fetch: net.from(PERSON), now, ...(witnesses ? { witnesses } : {}) })

    const failure = await client([async (_, epoch) => forAll!.statement(epoch)]).fetch(`${SERVICE_URL}/`).then(() => null, (error: unknown) => error as RelayError)
    expect(failure).toMatchObject({ code: 'RELAY_KEYS_DIFFER', sent: 'no' })
    const keys = await Promise.all(failure!.evidence.map(bytes => readEpochKey(bytes, { gateway: url, signer: listing.signer, epoch: epochAt(NOON), verify })))
    expect(keys).toHaveLength(2)
    expect(keys[0]!.publicKey).not.toEqual(keys[1]!.publicKey)
    // Nothing was sealed to the key
    expect(net.at('service.example').filter(seen => seen.body.length > 0)).toEqual([])

    await expect(client([async () => null]).fetch(`${SERVICE_URL}/`)).rejects.toThrow(failsWith('RELAY_KEYS_UNAVAILABLE'))
    expect((await client([relayWitness(near.url, net.from(PERSON))]).fetch(`${SERVICE_URL}/`)).status).toBe(200)
  })

  it('gives all readers of a relay the same copy', async () => {
    const { net, near, service, open } = await world(), ask = net.from(PERSON), url = `${near.url}?gateway=${encodeURIComponent(service.listing.url)}&keys=${epochAt(NOON)}`
    const read = async () => new Uint8Array(await (await ask(url, { method: 'GET' })).arrayBuffer())
    const [first, second] = await Promise.all([read(), read()]), asked = () => net.at('service.example').filter(seen => seen.url.includes('keys=')).length, before = asked()
    expect(second).toEqual(first)
    await open().fetch(`${SERVICE_URL}/`)
    expect(await read()).toEqual(first)
    expect(asked()).toBe(before)
  })

  it('changes at midnight, takes what was on its way, and then forgets the old key', async () => {
    const clock = { now: NOON }, store = memoryKeyStore(), { signer } = await aSigner()
    const keys = new GatewayKeys({ gateway: 'https://g.example/', signer, store, now: () => clock.now }), day = epochAt(NOON), midnight = (day + 1) * EPOCH_MS
    const old = (await keys.secretKey(day & 0xff))!.slice()
    expect(old.some(byte => byte !== 0)).toBe(true)
    clock.now = midnight + SKEW_MS - 1
    expect(await keys.secretKey(day & 0xff)).toEqual(old)
    expect(await keys.secretKey(day + 1 & 0xff)).not.toEqual(old)
    clock.now = midnight + SKEW_MS
    expect([await keys.secretKey(day & 0xff), await keys.statement(day), await store.get(day)]).toEqual([null, null, null])
  })

  it('is one for a day, however many instances make one at once', async () => {
    const store = memoryKeyStore(), { signer } = await aSigner()
    const instances = [0, 1, 2].map(() => new GatewayKeys({ gateway: 'https://g.example/', signer, store, now: () => NOON }))
    const [first, ...others] = await Promise.all(instances.map(keys => keys.statement(epochAt(NOON))))
    for (const other of others) expect(other).toEqual(first)
  })
})

describe('limits', () => {
  afterEach(() => { vi.restoreAllMocks() })

  it('counts by address, and says to nobody which address', async () => {
    const keys: string[] = [], limiter = memoryLimiter({ perMinute: 2, now: () => NOON })
    const { net, open } = await world({ relay: { limiter: { take: async key => { keys.push(key); return limiter.take(key) } } } })
    const client = open()
    await client.fetch(`${SERVICE_URL}/`)
    await expect(client.fetch(`${SERVICE_URL}/`)).rejects.toThrow(failsWith('RELAY_LIMITED'))
    expect((await open({ fetch: net.from('203.0.113.8') }).fetch(`${SERVICE_URL}/`)).status).toBe(201)
    expect(new Set(keys).size).toBe(2)
    expect(keys.every(key => /^[0-9a-f]{32}$/u.test(key))).toBe(true)
  })

  it('has a new tag every hour, and one for a whole IPv6 /64', () => {
    const secret = new Uint8Array(32)
    expect(addressTag(secret, PERSON, NOON)).not.toBe(addressTag(secret, PERSON, NOON + 3_600_000))
    expect(['2001:db8:0:1::5', '2001:0db8:0:1:ffff::1%eth0', '2001:db8::1:0:0:0:9', '::1', '::ffff:1.2.3.4', '1.2.3.4'].map(addressBlock))
      .toEqual(['2001:db8:0:1::/64', '2001:db8:0:1::/64', '2001:db8:0:1::/64', '0:0:0:0::/64', '1.2.3.4', '1.2.3.4'])
  })

  it('logs nothing, also where everything fails', async () => {
    const said = (['log', 'info', 'warn', 'error', 'debug'] as const).map(name => vi.spyOn(console, name).mockImplementation(() => {}))
    const { net, open } = await world({ relay: { limiter: { take: async () => { throw new Error('broken') } } }, gateway: { target: async () => { throw new Error('broken') } } })
    await expect(open().fetch(`${SERVICE_URL}/`)).rejects.toThrow(failsWith('RELAY_KEYS_UNAVAILABLE'))
    expect((await net.hosts.get('near.example')!(new Request('https://near.example/relay'))).status).toBe(503)
    for (const spy of said) expect(spy).not.toHaveBeenCalled()
  })

  it('ends a service that takes too long, and says that it may have been done', async () => {
    const { open } = await world({ gateway: { timeoutMs: 20, target: () => new Promise(() => {}) } })
    await expect(open().fetch(`${SERVICE_URL}/`)).rejects.toThrow(failsWith('RELAY_TIMEOUT', { sent: 'maybe' }))
  })
})

describe('a result that is fetched later', () => {
  it('asks until it is there, each time anew', async () => {
    let left = 3
    const { net, open } = await world({ gateway: { target: async () => new Response('result', { status: left-- > 1 ? 404 : 200 }) } })
    expect(await (await open().pickUp(`${SERVICE_URL}/result`, {}, { everyMs: 1 })).text()).toBe('result')
    const sent = net.at('service.example').filter(seen => seen.body.length > 0).map(seen => text(seen.body))
    expect([sent.length, new Set(sent).size]).toEqual([3, 3])
  })

  it('gives up in the end, or when it is told to', async () => {
    const { open } = await world({ gateway: { target: async () => new Response(null, { status: 404 }) } })
    await expect(open().pickUp(`${SERVICE_URL}/result`, {}, { everyMs: 1, forMs: 0 })).rejects.toThrow(failsWith('RELAY_PICKUP_TIMEOUT'))
    await expect(open().pickUp(`${SERVICE_URL}/result`, {}, { signal: AbortSignal.abort(new Error('enough')) })).rejects.toThrow('enough')
  })
})

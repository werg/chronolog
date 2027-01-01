import { describe, expect, it } from 'vitest'
import { createRelayClient, type RelayClientOptions } from './client.js'
import { Net, PERSON, SERVICE_URL, aGateway, aRelay, contains, direct, verify } from './net.fixture.js'
import { defaultPath, parsePathSetting, resolvePath, type PathSetting } from './path.js'
import type { Transport } from './wire.js'

const failsWith = (code: string) => expect.objectContaining({ code }) as Error

async function chain() {
  const net = new Net()
  const { listing: service } = await aGateway(net, 'service.example', 'the service', { serves: url => url.origin === SERVICE_URL, target: async () => new Response('the secret answer') })
  const far = await aRelay(net, 'far', [service.url]), middle = await aRelay(net, 'middle', [far.gateway!.url]), near = await aRelay(net, 'near', [middle.gateway!.url, far.gateway!.url, service.url])
  const relays = [near, middle, far]
  const open = (path: PathSetting, more: Partial<RelayClientOptions> = {}) => createRelayClient({ service, relays, path, verify, fetch: net.from(PERSON), ...more })
  return { net, service, relays, open }
}

describe('a chain of relays', () => {
  it('shows each party its neighbours and nothing else', async () => {
    const { net, service, relays, open } = await chain()
    const client = open(direct('near', 'middle', 'far'))
    expect(await (await client.fetch(`${SERVICE_URL}/secret`)).text()).toBe('the secret answer')
    const senders = (host: string) => [...new Set(net.at(host).map(seen => seen.from))]
    expect([senders('near.example'), senders('middle.example'), senders('far.example'), senders('service.example')])
      .toEqual([[PERSON], ['address of near'], ['address of middle'], ['address of far']])
    const nears = net.at('near.example'), middles = net.at('middle.example')
    // The first doesn't learn which service, nor that there is a third relay. The second doesn't either
    for (const name of ['service.example', 'far.example', 'secret']) expect(nears.some(seen => `${seen.url}${seen.headers}`.includes(name) || contains(seen.body, name))).toBe(false)
    for (const name of ['service.example', 'secret']) expect(middles.some(seen => `${seen.url}${seen.headers}`.includes(name) || contains(seen.body, name))).toBe(false)
    // What the service gets is nowhere in what the first two had, so they can't match it with the service
    const sealed = (host: string) => net.at(host).filter(seen => seen.body.length > 0).map(seen => seen.body.join())
    const arrived = sealed('service.example')
    expect(arrived).toHaveLength(1)
    for (const host of ['near.example', 'middle.example']) expect(sealed(host).some(body => arrived.includes(body))).toBe(false)
    expect(client.review).toEqual(resolvePath(direct('near', 'middle', 'far'), relays, service).review)
    expect(client.review).toEqual({ warnings: [], parties: [
      { operator: 'operator of near', part: 'relay', sees: ['address'] }, { operator: 'operator of middle', part: 'relay', sees: [] },
      { operator: 'operator of far', part: 'relay', sees: ['service'] }, { operator: 'the service', part: 'service', sees: ['content'] },
    ] })
  })

  it('fails where a part of it fails, and goes no other way', async () => {
    for (const broken of ['near', 'middle', 'far']) {
      const { net, open } = await chain(), client = open(direct('near', 'middle', 'far'))
      net.hosts.delete(`${broken}.example`)
      await expect(client.fetch(`${SERVICE_URL}/`)).rejects.toMatchObject({ name: 'RelayError' })
      expect(net.seen.filter(seen => seen.from === PERSON).every(seen => seen.host === 'near.example')).toBe(true)
      expect(net.at('service.example')).toEqual([])
    }
  })
})

describe('the setting', () => {
  it('is refused where it would show the address, or is not understood', async () => {
    const { relays, service } = await chain()
    const refused = (path: unknown, code: string) => { expect(() => resolvePath(path as PathSetting, relays, service)).toThrow(failsWith(code)) }
    refused(direct(), 'RELAY_PATH_EXPOSED')
    refused(direct('nobody'), 'RELAY_PATH_INVALID')
    refused(direct('near', 'near'), 'RELAY_PATH_INVALID')
    refused({ ...direct('near'), v: 2 }, 'RELAY_PATH_INVALID')
    refused({ ...direct('near'), fallback: 'direct' }, 'RELAY_PATH_INVALID')
    refused({ ...direct('near'), network: { kind: 'vpn' } }, 'RELAY_PATH_INVALID')
    refused({ ...direct('near'), network: { kind: 'socks5', proxy: 'http://localhost' } }, 'RELAY_PATH_INVALID')
    const without = relays.map(({ gateway: _, ...relay }) => relay)
    expect(() => resolvePath(direct('near', 'far'), without, service)).toThrow(failsWith('RELAY_PATH_INVALID'))
    expect(() => resolvePath(direct('near'), [{ ...relays[0]!, url: 'http://near.example/relay' }], service)).toThrow(failsWith('RELAY_PATH_INVALID'))
  })

  it('goes through JSON, and begins with the first relay of the list', async () => {
    const { relays } = await chain()
    const setting: PathSetting = { v: 1, relays: ['near'], network: { kind: 'tor', proxy: 'socks5://127.0.0.1:9150' }, distinctOperators: true }
    expect(parsePathSetting(JSON.parse(JSON.stringify(setting)))).toEqual(setting)
    expect(defaultPath(relays)).toEqual(direct('near'))
    expect(() => defaultPath([])).toThrow(failsWith('RELAY_PATH_INVALID'))
  })

  it('warns of one operator at two places, or refuses it if the person wants that', async () => {
    const { relays, service } = await chain(), same = { ...service, operator: ' Operator of NEAR ' }
    expect(resolvePath(direct('near'), relays, same).review.warnings).toEqual(['same-operator', 'one-relay'])
    expect(resolvePath(direct('near', 'far'), relays, same).review.warnings).toEqual(['same-operator'])
    expect(() => resolvePath({ ...direct('near', 'far'), distinctOperators: true }, relays, same)).toThrow(failsWith('RELAY_OPERATORS_NOT_DISTINCT'))
    // Another name for the same signing key helps nobody
    expect(() => resolvePath({ ...direct('near', 'far'), distinctOperators: true }, relays, { ...service, signer: relays[2]!.gateway!.signer })).toThrow(failsWith('RELAY_OPERATORS_NOT_DISTINCT'))
    expect(resolvePath({ ...direct('near', 'far'), distinctOperators: true }, relays, service).review.warnings).toEqual([])
  })
})

describe('Tor', () => {
  const ONION = `${'a'.repeat(56)}.onion`

  it('reaches the gateway at its onion address, without a relay', async () => {
    const { net, service, open } = await chain(), proxies: string[] = [], gateway = net.hosts.get('service.example')!
    net.hosts.set(ONION, gateway)
    const socks = (proxy: string): Transport => { proxies.push(proxy); return net.from('an exit of Tor') }
    const client = open({ v: 1, relays: [], network: { kind: 'tor' } }, { service: { ...service, onion: `http://${ONION}/gateway` }, socks })
    expect((await client.fetch(`${SERVICE_URL}/`)).status).toBe(200)
    expect([proxies, [...new Set(net.seen.map(seen => `${seen.from} > ${seen.host}`))]]).toEqual([['socks5://127.0.0.1:9050'], [`an exit of Tor > ${ONION}`]])
  })

  it('goes before a chain too, and the relay sees only Tor', async () => {
    const { net, open } = await chain()
    const client = open({ v: 1, relays: ['near', 'far'], network: { kind: 'socks5', proxy: 'socks5://127.0.0.1:1080' } }, { socks: () => net.from('an exit of Tor') })
    await client.fetch(`${SERVICE_URL}/`)
    expect(net.seen.some(seen => seen.from === PERSON)).toBe(false)
    expect(client.review.parties[0]!.sees).toEqual([])
  })

  it('is no direct connection where there is no proxy', async () => {
    const { net, service, open } = await chain()
    expect(() => open({ v: 1, relays: ['near'], network: { kind: 'tor' } })).toThrow(failsWith('RELAY_NETWORK_UNAVAILABLE'))
    const down = open({ v: 1, relays: ['near'], network: { kind: 'tor' } }, { socks: () => async () => { throw new Error('refused') } })
    await expect(down.fetch(`${SERVICE_URL}/`)).rejects.toThrow(failsWith('RELAY_KEYS_UNAVAILABLE'))
    // A browser has to show that it runs over Tor by finding an onion address
    expect(() => open({ v: 1, relays: [], network: { kind: 'tor-browser' } })).toThrow(failsWith('RELAY_PATH_INVALID'))
    await expect(open({ v: 1, relays: [], network: { kind: 'tor-browser' } }, { service: { ...service, onion: `http://${ONION}/gateway` } }).fetch(`${SERVICE_URL}/`)).rejects.toThrow(failsWith('RELAY_KEYS_UNAVAILABLE'))
    expect(net.seen).toEqual([])
    expect(() => open(direct('near'), { relays: [{ id: 'near', operator: 'x', url: `http://${ONION}/relay` }] })).toThrow(failsWith('RELAY_PATH_INVALID'))
  })
})

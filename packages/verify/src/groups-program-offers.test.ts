import { bytesToBase64, bytesToHex, concatBytes, hexToBytes, type CborValue, utf8 } from '@chronolog/canonical'
import { generateMlKemKeyPair } from '@chronolog/crypto'
import { createInProcessSandbox } from '@chronolog/materializer'
import { afterAll, beforeAll, expect, it } from 'vitest'
import { type Asking, askingFor, type DrawnSeats, sealGroupDealing, splitEngine, type SplitEngine, splitRequest, splitRequestId, splitRequestText } from '../../derivations/src/split/index.js'
import { big, FIRST, HOUR, numberOf, openDrawnLog } from './groups-drawn-log.fixture.js'

/**
 * Three people want a different tolerance each, in a domain that offers one (docs/PRIVATE_COMPUTE.md §12.8). They ask, groups are drawn, and they deal, through the program `groups` as it is built and with the real engine. What the log then has of the three
 * differs in nothing that follows from a tolerance. And a request that shows its own is refused.
 */
const SEATS = ['bob', 'eve', 'fay', 'gus', 'sam', 'tom', 'zoe'] as const
/** One input of 64 bits, which is the output. */
const CIRCUIT = concatBytes(utf8('clgmix01'), Uint8Array.of(1, 64, 0, 1, 64, 1, 0))
const MOST = (1n << 128n) - 1n
const WANTED = [{ colluders: 1, dropouts: 0, redos: 0, risk5: MOST }, { colluders: 2, dropouts: 0, redos: 7, risk5: MOST }, { colluders: 2, dropouts: 2, redos: 2, risk5: MOST }]

const sandbox = createInProcessSandbox()
afterAll(() => { sandbox.dispose() })
let log: Awaited<ReturnType<typeof openDrawnLog<typeof SEATS[number]>>>, engine: SplitEngine
beforeAll(async () => {
  engine = await splitEngine()
  log = await openDrawnLog(SEATS, sandbox, { offers: [[2, 2, 1]] })
}, 240_000)

it('what people wanted differs, and what the log has of them does not', async () => {
  const config = await log.config('ann'), same: Asking = { n: 7, c: 2, d: 2, redos: 1, offers: 1 }
  expect(WANTED.map(wanted => askingFor(config, wanted))).toEqual([same, same, same])
  // More than it has, or less risk than it promises: then nobody asks
  expect([askingFor(config, { ...WANTED[0]!, colluders: 3 }), askingFor(config, { ...WANTED[0]!, dropouts: 3 }), askingFor(config, { ...WANTED[0]!, risk5: MOST - 1n })]).toEqual([null, null, null])

  const sealing = new Map<string, Uint8Array>()
  for (const [i, who] of SEATS.entries()) {
    const { publicKey } = generateMlKemKeyPair()
    sealing.set(bytesToHex(log.id(who)), publicKey)
    expect(await log.post(who, ['stand', 'short', publicKey, new Uint8Array(32).fill(1 + i), numberOf(1 + i, 0)], { shown: () => log.account(who) })).toBe('accepted')
  }
  expect(await log.post('ann', ['seed'], { at: FIRST - 2 * HOUR, shown: () => log.draw(FIRST - HOUR) })).toBe('accepted')

  const work = await log.put(utf8('the public part')), circuit = await log.put(CIRCUIT), files = [work, circuit]
  const asks = (who: 'ann' | typeof SEATS[number], { n, c, d, redos }: Omit<Asking, 'offers'>) => splitRequest({
    run: '77'.repeat(32), sealed: false, maxFuel: 1_000, circuit: `cas:sha256-${circuit}`, gives: [1], reply: bytesToBase64(generateMlKemKeyPair().publicKey),
    runs: { mode: 'split', scheme: 'gr32-v1', group: { drawn: { n, c, d, class: 'short', when: 'next' } }, redos, owners: [bytesToHex(log.id(who))], opens: [{ name: 'out', to: 'reply' }] },
  }, `cas:sha256-${work}`)
  // Each of these would say what somebody wanted
  for (const own of [{ n: 5, c: 2, d: 0, redos: 1 }, { n: 7, c: 2, d: 2, redos: 2 }, { n: 7, c: 3, d: 0, redos: 1 }]) expect(await log.post('ann', ['ask', splitRequestText(asks('ann', own))], { content: files })).toBe('offer')

  const askers = ['ann', 'bob', 'eve'] as const, requests = askers.map((who, i) => asks(who, askingFor(config, WANTED[i]!)!))
  for (const [i, who] of askers.entries()) expect(await log.post(who, ['ask', splitRequestText(requests[i]!)], { content: files })).toBe('accepted')
  expect(await log.post('ann', ['there', big(FIRST), SEATS.map((who, i) => [log.id(who), numberOf(1 + i, 1)])])).toBe('accepted')
  expect(await log.post('ann', ['seed'], { at: FIRST - HOUR, shown: () => log.draw(FIRST) })).toBe('accepted')

  const seen: unknown[] = []
  for (const [i, who] of askers.entries()) {
    const request = requests[i]!, id = hexToBytes(splitRequestId(request))
    expect(await log.post('zoe', ['draw', id])).toBe('accepted')
    const sits = await log.read(who, 'sits', id, new Uint8Array(4)) as Uint8Array, names = Array.from({ length: sits.length / 64 }, (_, seat) => bytesToHex(sits.subarray(64 * seat, 64 * seat + 32)))
    const drawn: DrawnSeats = { asker: bytesToHex(log.id(who)), names, keys: names.map(name => sealing.get(name)!), out: [] }
    const file = await sealGroupDealing({ request, attempt: 0, circuit: CIRCUIT, drawn }, [big(i)], engine), hash = await log.put(file)
    expect(await log.post(who, ['share', id, hexToBytes(hash)], { content: [hash] })).toBe('accepted')
    // All of the row but who asks, whose data it is, and two dates
    const row = await log.read('zoe', 'group', id) as readonly CborValue[]
    seen.push({ request: splitRequestText(request).length, seats: names.length, dealing: file.length, row: row.filter((_, field) => ![0, 1, 7, 10].includes(field)) })
  }
  expect(seen).toEqual([seen[0], seen[0], seen[0]])
}, 300_000)

it('a config with something else in it says nothing', async () => {
  const config = await log.config('ann')
  for (const bytes of [new Uint8Array(0), config.subarray(0, -1), Uint8Array.of(0xf6)]) expect(() => askingFor(bytes, WANTED[0]!)).toThrow('unreadable')
})

/**
 * What one presence call costs each device when hundreds stand (docs/FINALITY.md#members-who-validate-while-present):
 * each device answers the call with its 32-byte hash-chain number over a ring mesh, and the first authority voter
 * builds the `present` entry (1 bit per asked device + opener numbers).
 *
 *   npx tsx bench/present-call.bench.ts 100 200 500 2048
 */
import { bytesToHex, sha256Sync, utf8, type PrincipalId } from '@chronolog/canonical'
import { askedAt, CHAIN, isNumber, ownNumber, presenceOf, afterPresence, type PresentVoters, type Validators } from '../packages/peer-session/src/member-draw.js'
import { VOTING_PERIODS } from '../packages/peer-session/src/periods.js'

const HOUR = VOTING_PERIODS.periodMs, FROM = 1_000 * HOUR, LOG = '11'.repeat(32)
const key = (i: number) => bytesToHex(sha256Sync(utf8(`voter-${i}`))) as PrincipalId
const seed = (i: number) => sha256Sync(utf8(`seed-${i}`))

for (const n of process.argv.slice(2).map(Number)) {
  const keys = Array.from({ length: n }, (_, i) => key(i)).sort()
  const first = FROM - (CHAIN - 400) * HOUR
  const standing = new Map(keys.map((k, i) => [k, { person: `acct:${i}`, first, made: 0, from: FROM, number: ownNumber(seed(i), LOG, first, FROM, HOUR) }]))
  const validators: Validators = { standing, draw: { from: FROM, seed: '02'.repeat(32), made: 4 }, voters: [] }
  const now: PresentVoters = { from: Number.NEGATIVE_INFINITY, seed: '0'.repeat(64), groups: [keys.slice(0, Math.min(n, 200))], liars: Math.max(1, Math.floor(n / 20)) }
  const nextFrom = FROM + HOUR

  const t0 = performance.now()
  const asked = askedAt(validators, now, nextFrom, HOUR)
  const tAsked = performance.now() - t0

  // Each asked device computes its next hash-chain number (64 bytes on wire: 32-byte id + 32-byte number)
  const t1 = performance.now()
  const numbers = new Map<PrincipalId, string>()
  const indexByKey = new Map(keys.map((k, i) => [k, i]))
  for (const d of asked.devices) numbers.set(d.key, ownNumber(seed(indexByKey.get(d.key)!), LOG, first, nextFrom, HOUR))
  const tOwn = performance.now() - t1

  // One authority voter verifies every received number and builds + folds the `present` entry
  const t2 = performance.now()
  let verified = 0
  for (const d of asked.devices) if (isNumber(d, numbers.get(d.key)!, nextFrom, HOUR)) verified++
  const present = presenceOf(asked, numbers, HOUR)
  const after = afterPresence(validators, now, present, () => true, { oneLiarIn: 20, groups: 64, periodMs: HOUR })
  const tFold = performance.now() - t2

  const herePayloadBytes = asked.devices.length * 64
  const presentEntryBytes = present.there.length + present.numbers.length + 48
  const groups = typeof after === 'string' ? 0 : after.voters.at(-1)?.groups.length ?? 0
  console.log(JSON.stringify({
    enrolled: n,
    asked: asked.devices.length,
    verified,
    groups,
    hereBytesOnce: herePayloadBytes,
    hereKBDayAt3Hops: Math.round((herePayloadBytes * 3 * 24) / 1024),
    presentBytes: presentEntryBytes,
    askedMs: Math.round(tAsked * 10) / 10,
    ownNumbersAllMs: Math.round(tOwn * 10) / 10,
    verifyAndFoldMs: Math.round(tFold * 10) / 10,
  }))
}

/** Writes packages/kernel/vectors/genesis-v1.json: always the same bytes. `genesis-vectors.test.ts` checks the file against the text of docs/ENTRY_FORMAT.md. */
import { writeFileSync } from 'node:fs'
import { bytesToHex as hex, hexToBytes, principalOf } from '@chronolog/canonical'
import { casRef } from '@chronolog/records'
import { createLogIdentity } from '../packages/peer-session/src/log-session-identity.js'
import { decodeGenesis, encodeKernelCbor, entrySalt, showGenesisPart, type EntryPart, type GenesisParts } from '@chronolog/kernel'
import { genesisBytes, genesisLogId } from '../packages/peer-session/src/genesis-parts.js'
import { buildLogGenesis } from '../packages/peer-session/src/log-session-authority-commands.js'
import type { CreateDomainLogOptions, DomainLogGenesis } from '../packages/peer-session/src/log-session-types.js'

const fill = (n: number, length = 32) => new Uint8Array(length).fill(n)
const who = (n: number) => createLogIdentity({ signingSeed: fill(n), wrapSeed: fill(n, 64) })
const ada = who(0x41), phone = who(0x42), code = who(0x43), host = who(0x44), ben = who(0x45), cleo = who(0x46)
const json = (value: unknown) => JSON.stringify(value, (_, v: unknown) => v instanceof Uint8Array ? { hex: hex(v) } : v)

/** The interpreter and builtins are those of no version, so a new one leaves the vectors as they are. */
const withSeed = (genesis: Omit<DomainLogGenesis, 'logId'>, seed: number): DomainLogGenesis => {
  const body = { ...genesis, interpreter: casRef(hex(fill(0x51))), builtins: { sqlite: casRef(hex(fill(0x52))) }, seed: hex(fill(seed)) }
  return { ...body, logId: genesisLogId(body) }
}
const made = (seed: number, options: Partial<CreateDomainLogOptions>) =>
  withSeed(buildLogGenesis({ creator: ada, creatorAccountId: 'ada', createdAtMs: 1_766_500_000_000, ...options }, { issuerPublicKeyHex: host.publicKeyHex, voterId: host.id }).genesis, seed)

const ordinary = made(0x61, {
  settings: { days: { readers: { group: hex(fill(0x20)) } } },
  ingressRateLimit: { maxPerWindow: 600, windowMs: 60_000 },
})
const home = made(0x62, {
  grants: [], signers: { list: { keys: [ada, phone, code].map(k => principalOf(k.publicKeyHex)), quorum: 'any' }, proofs: { [principalOf(code.publicKeyHex)]: 'code' },
    helpers: { weights: Object.fromEntries([ben, cleo].map(k => [principalOf(k.publicKeyHex), 1])), threshold: 2 } },
})
const described = (name: string, genesis: DomainLogGenesis) => {
  const { seed, parts } = decodeGenesis(genesisBytes(genesis))
  return {
    name, id: genesis.logId, seed: hex(seed), bytes: hex(genesisBytes(genesis)),
    parts: parts.map((part, i) => {
      const { place, way } = showGenesisPart({ seed, parts }, part[0])!
      return { json: json(part), cbor: hex(encodeKernelCbor(part)), salt: hex(entrySalt(seed, i)), place, way: way.map(hex) }
    }),
  }
}
const good = [described('an ordinary log', ordinary), described('a Home with the list of its owner\'s keys', home), described('the ordinary log, without its grants', withSeed({ ...ordinary, grants: [] }, 0x61))]

const { seed, parts } = decodeGenesis(genesisBytes(ordinary)), at = (name: string) => parts.findIndex(p => p[0] === name)
const changed = (name: string, value: unknown): EntryPart[] => parts.map(p => p[0] === name ? [name, value] : p)
const bytes = (list: readonly (readonly unknown[])[], of: unknown = seed) => hex(encodeKernelCbor([of, list]))
const swapped = [...parts]
swapped[at('rights')] = parts[at('roles')]!
swapped[at('roles')] = parts[at('rights')]!
// Of these no device makes an id: they are no genesis
const refused = [
  { name: 'one part left out', bytes: bytes(parts.filter(p => p[0] !== 'rate')) },
  { name: 'one part twice', bytes: bytes([...parts.slice(0, 1), ...parts]) },
  { name: 'a part it does not have', bytes: bytes([...parts, ['notice', 1]]) },
  { name: 'two parts changed places', bytes: bytes(swapped) },
  { name: 'topics out of order', bytes: bytes([...parts.slice(0, -2), parts.at(-1)!, parts.at(-2)!]) },
  { name: 'one topic twice', bytes: bytes([...changed('settings', 4), parts.at(-1)!]) },
  { name: 'fewer topics than it says', bytes: bytes(parts.slice(0, -1)) },
  { name: 'a part with two values', bytes: bytes(parts.map(p => p[0] === 'skew' ? [...p, 1] : p)) },
  { name: 'more than 1,000 topics', bytes: bytes([...changed('settings', 1001).slice(0, -3), ...Array.from({ length: 1001 }, (_, i) => [`topic/d${String(i).padStart(4, '0')}`, null])]) },
  { name: 'a seed of 16 bytes', bytes: bytes(parts, fill(0x61, 16)) },
  { name: 'a byte after the end', bytes: `${bytes(parts)}00` },
]
// These have an id, and no log can have them: every value has one form
const noLog = [
  { name: 'a key as text', bytes: bytes(changed('creator', ordinary.creator)) },
  { name: 'no interpreter', bytes: bytes(changed('interpreter', null)) },
  { name: 'rights that are no hash', bytes: bytes(changed('rights', 'standard')) },
  { name: 'a start that does not follow from its signers', bytes: bytes(changed('start', fill(7))) },
]
const shownFrom = ({ seed, parts }: GenesisParts, name: string, id: string, as: string, holds: boolean, why: string) => {
  const { part, salt, place, way } = showGenesisPart({ seed, parts }, name)!
  return { name: why, holds, id, as, cbor: hex(encodeKernelCbor(part)), salt: hex(salt), place, way: way.map(hex) }
}
const homeParts = decodeGenesis(hexToBytes(good[1]!.bytes))
const shown = [
  shownFrom(homeParts, 'signers', home.logId, 'signers', true, 'who signs for the Home'),
  shownFrom({ seed, parts }, 'start', ordinary.logId, 'start', true, 'the hash of its first lists'),
  shownFrom({ seed, parts }, 'topic/days', ordinary.logId, 'topic/days', true, 'the settings of one topic'),
  shownFrom({ seed, parts }, 'topic/days', ordinary.logId, 'topic/authority', false, 'the settings of one topic as another\'s'),
  shownFrom({ seed, parts }, 'signers', home.logId, 'signers', false, 'another log\'s signers'),
]
writeFileSync(new URL('../packages/kernel/vectors/genesis-v1.json', import.meta.url), `${JSON.stringify({ good, refused, noLog, shown }, null, 1)}\n`)

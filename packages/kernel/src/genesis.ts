/**
 * A log's genesis as parts (docs/ENTRY_FORMAT.md, section 2): one for each thing it says, so any of them can be shown without
 * the others, and the log's id over all. What the values have to be is for whoever reads them.
 */
import { blake3Keyed, compareBytes, utf8 } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor } from './cbor-helper.js'
import { entrySalt, entryUse, isDigest, partsTree, shownPartRoot, type EntryPart, type ShownPart } from './entry.js'

/** The parts every genesis has, in this order, with `null` where a log has none. One `domain/<name>` for each domain follows. */
export const GENESIS_PARTS = ['creator', 'account', 'created', 'rules', 'roles', 'grants', 'signers', 'start', 'finality', 'signals', 'issuers', 'skew', 'rate', 'origin', 'domains'] as const
/** With the fixed parts this leaves a way of 10 digests, as in an entry. */
export const MAX_GENESIS_DOMAINS = 1000

export class GenesisError extends Error {
  readonly code = 'GENESIS_INVALID'
  constructor(message: string) {
    super(`GENESIS_INVALID: ${message}`)
    this.name = 'GenesisError'
  }
}

export interface GenesisParts {
  /** 32 random bytes the parts' salts are made of: only who has the whole genesis gets it. */
  readonly seed: Uint8Array
  readonly parts: readonly EntryPart[]
}

/** One form for one genesis: every fixed part in its place, then each domain once, ascending, as many as `domains` says. */
function assertParts({ seed, parts }: GenesisParts): void {
  if (!isDigest(seed)) throw new GenesisError('a seed has 32 bytes')
  for (const [index, name] of GENESIS_PARTS.entries()) if (parts[index]?.[0] !== name) throw new GenesisError(`part ${index} is \`${name}\``)
  if (!parts.every(part => part.length === 2)) throw new GenesisError('a part is its name and its value')
  const domains = parts.slice(GENESIS_PARTS.length), count = parts[GENESIS_PARTS.length - 1]![1]
  if (domains.length > MAX_GENESIS_DOMAINS) throw new GenesisError(`a log starts with at most ${MAX_GENESIS_DOMAINS} domains`)
  if (count !== domains.length) throw new GenesisError(`it says ${String(count)} domains and has ${domains.length}`)
  for (const [index, [name]] of domains.entries()) {
    if (typeof name !== 'string' || !name.startsWith('domain/') || name.length === 'domain/'.length) throw new GenesisError('after the fixed parts come domains')
    if (index > 0 && compareBytes(utf8(domains[index - 1]![0]), utf8(name)) >= 0) throw new GenesisError('domains stand once each and in ascending order')
  }
}

const ID = entryUse('genesis')

/** The log's id. */
export function genesisId(genesis: GenesisParts): Uint8Array {
  assertParts(genesis)
  return blake3Keyed(ID, partsTree(genesis.seed, genesis.parts).levels.at(-1)![0]!)
}

export function encodeGenesis(genesis: GenesisParts): Uint8Array {
  assertParts(genesis)
  return encodeKernelCbor([genesis.seed, genesis.parts])
}

/** Only canonical bytes are read. */
export function decodeGenesis(bytes: Uint8Array): GenesisParts {
  const value = decodeKernelCbor(bytes)
  if (!Array.isArray(value) || value.length !== 2 || !Array.isArray(value[1]) || !value[1].every(Array.isArray)) throw new GenesisError('a genesis is its seed and its parts')
  const genesis = { seed: value[0] as Uint8Array, parts: value[1] as unknown as EntryPart[] }
  assertParts(genesis)
  return genesis
}

/** The part `name` for somebody who doesn't get the others, or null: this log has no such domain. */
export function showGenesisPart(genesis: GenesisParts, name: string): ShownPart | null {
  assertParts(genesis)
  const index = genesis.parts.findIndex(part => part[0] === name)
  if (index < 0) return null
  const { levels, places } = partsTree(genesis.seed, genesis.parts), place = places[index]!
  return { part: genesis.parts[index]!, salt: entrySalt(genesis.seed, index), place, way: levels.slice(0, -1).map((level, up) => level[place >> up ^ 1]!) }
}

/** What the log `id` says under `name`, or undefined: what was shown is no part of its genesis, or not this one. */
export function shownGenesisValue(id: Uint8Array, shown: ShownPart, name: string): unknown {
  const root = shown.part.length === 2 ? shownPartRoot(shown, name) : null
  return root !== null && compareBytes(blake3Keyed(ID, root), id) === 0 ? shown.part[1] : undefined
}

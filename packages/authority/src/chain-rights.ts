/**
 * Evaluates a finite chain of Chronolog powers (`Power[]`) over the ONE rights module (`rights.wasm`,
 * via `Rights` in `rights.ts`), with zero mirrored evaluator logic.
 *
 * Used by standalone power-chain consumers (such as `@chronolog/home-identity` standing agent chains
 * and relying parties) so chains share identical `Power` validation (`chainPowerProblem`), place hierarchy
 * (`place.ts` / `rust/core/places`), loan-depth bounds (`MAX_LOANS = 8`), `lends` limits, `until`
 * clamping, `except` exclusions, `laws` accumulation, `only` narrowing, `tied` propagation, and
 * `DeclaredWord.lend` (`'never' | 'once'`) enforcement with Chronolog logs.
 */
import { blake3Sync, utf8 } from '@chronolog/canonical'
import { isWord, PROGRAM_WORD, type DeclaredWord, type DeclaredWords } from '@chronolog/protocol'
import { isRuntimeCapability, NEVER, PAGE_WORDS, RUNTIME_CAPABILITIES } from './model.js'
import { isPlace, type Place } from './place.js'
import {
  isKind,
  isMeant,
  kindOf,
  MAX_LOANS,
  conditionOrder,
  chainPowerProblem,
  narrowingsOf,
  roleOf,
  type May,
  type Narrowing,
  type OnlyLines,
  type Power,
} from './power.js'
import {
  ACTS,
  AGENT,
  EVERY,
  FIRST_WORD,
  GONE,
  holdsAt,
  installRights,
  JOINED,
  latin,
  LEND,
  maskOf,
  NO_ROW,
  NOT_HELD,
  packPower,
  packRow,
  packTopic,
  partyKey,
  placeKey,
  powerKey,
  preloadRights,
  Rights,
  runtimeWord,
  topicKey,
  type Party,
  type RightsRows,
  type RowPower,
  type Via,
} from './rights.js'
import { rowIdOf, type RowId } from './rule.js'

export {
  installRights,
  isKind,
  isMeant,
  conditionOrder,
  preloadRights,
  type DeclaredWord,
  type DeclaredWords,
  type Narrowing,
  type OnlyLines,
}

const HEX64 = /^[0-9a-f]{64}$/u
const UTF8_DECODER = new TextDecoder()
const isArray = (v: unknown): boolean => Array.isArray(v)

/** One link of an evaluated power chain (lent from its predecessor in the chain). */
export interface ChainPowerLink {
  /** Stable identifier of the agent/principal for this hop (matched against `revokedParties`). */
  readonly who: string
  /** Optional 64-hex link identifier (matched against `revokedPowers`; used as power id for single-power links). */
  readonly id?: RowId
  /** Powers lent at this hop (each validated with `chainPowerProblem(p, 'lends')`). */
  readonly powers: readonly Power[]
  /** Optional per-power 64-hex ids matching `powers` (each matched against `revokedPowers`). */
  readonly powerIds?: readonly RowId[]
}

/** Inputs to `evaluatePowers`: a root principal's given powers followed by 0..N lent links. */
export interface EvaluatePowersInput {
  /** Stable identifier of the root principal (matched against `revokedParties`). */
  readonly rootWho: string
  /** Given powers held by the root principal (validated with `chainPowerProblem(p, 'gives')`, words only — no roles). */
  readonly rootPowers: readonly Power[]
  /** Optional per-power 64-hex ids matching `rootPowers` (each matched against `revokedPowers`). */
  readonly rootPowerIds?: readonly RowId[]
  /** Ordered delegation links from root down to the terminal principal. */
  readonly links: readonly ChainPowerLink[]
  /** Declared program words (`<ns>.<name>`) and their `lend` rules (`'once' | 'never'`), bound at `/`. */
  readonly declaredWords?: DeclaredWords
  /** Power or link ids revoked (omitted from rows so no line may pass through them). */
  readonly revokedPowers?: ReadonlySet<RowId>
  /** Party identifiers revoked (`rootWho` or any `link.who`, marked `GONE` in rows). */
  readonly revokedParties?: ReadonlySet<string>
}

/** One active line of powers from `rights.wasm` (`Via`) with decoded `Place` and `head` principal id. */
export interface ChainVia {
  /** Terminal power id on this line (64 lowercase hex). */
  readonly id: RowId
  /** All power ids along the line, from the root given power down to `id`. */
  readonly links: readonly RowId[]
  /** Effective expiry of the line (minimum `until` across all links; `NEVER` if unbounded). */
  readonly until: number
  /** Place where the root power of this line was given. */
  readonly first: Place
  /** Number of loan hops after the root given power (0 for root itself, 1 for Link 0, ..., up to `MAX_LOANS`). */
  readonly loans: number
  /** True if any link on the line is tied. */
  readonly tied: boolean
  /** Who lent the first loan (`rootWho` for any lent line, `null` for root itself). */
  readonly head: string | null
  /** Union of all `laws` hashes on the line, ascending. */
  readonly laws: readonly string[]
  /** All narrowings on the line, each once, in `conditionOrder` (empty when un-narrowed). */
  readonly only: readonly Narrowing[]
}

function cborBytes(text: string): Uint8Array {
  const n = text.length
  const head = n < 24
    ? [0x40 | n]
    : n < 256
      ? [0x58, n]
      : n < 65536
        ? [0x59, n >> 8, n & 0xff]
        : [0x5a, n >>> 24, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]
  const out = new Uint8Array(head.length + n)
  out.set(head)
  for (let i = 0; i < n; i++) out[head.length + i] = text.charCodeAt(i)
  return out
}

function placeNamed(key: string): Place {
  const bytes = new Uint8Array(key.length)
  for (let i = 0; i < key.length; i++) bytes[i] = key.charCodeAt(i)
  return UTF8_DECODER.decode(bytes)
}

function hash32(domain: string, value: string): string {
  return latin(blake3Sync(utf8(`${domain}\0${value}`)))
}

function isValidAtMs(atMs: number): boolean {
  return Number.isSafeInteger(atMs) && atMs >= 0
}

function requireAtMs(atMs: number | undefined): number {
  if (atMs === undefined) throw new Error('CHAIN_RIGHTS: atMs is required')
  return atMs
}

function requireRowId(id: string, label: string): RowId {
  if (!HEX64.test(id)) throw new Error(`CHAIN_POWER_INVALID: ${label} must be 64 lowercase hex characters`)
  return id
}

function packChainPower(
  power: Power,
  who: Party,
  lender: Party | undefined,
  wordOf: (cap: string) => number,
): RowPower {
  const may = power.may.filter(w => power.at === '/' || !PAGE_WORDS.has(w))
  const wordsIn = (list: readonly May[]): { readonly words: number; readonly apps: readonly number[] } => ({
    words: maskOf(list),
    apps: [...new Set(list.filter(w => w !== '*' && !isRuntimeCapability(w)).map(wordOf))],
  })
  return {
    who,
    all: may.includes('*'),
    role: false,
    ...wordsIn(may),
    except: wordsIn(power.except ?? []),
    place: placeKey(power.at),
    until: power.until ?? NEVER,
    lends: power.lends ?? MAX_LOANS,
    ends: power.endsWithPerson === true,
    tied: power.tied === true,
    laws: power.laws ?? [],
    only: narrowingsOf(power.only ?? []),
    ...(lender === undefined ? {} : { lender }),
    ...(lender === undefined || power.from === undefined || power.from === 'me' ? {} : { from: power.from }),
  }
}

/**
 * Live rights view for a power chain, backed directly by `Rights` (`rights.wasm`).
 * Immutable after construction; every query delegates directly to `rights.wasm`.
 */
export class ChainRights {
  readonly depth: number
  readonly #rows: RightsRows
  readonly #rights: Rights
  readonly #terminalParty: Party
  readonly #partyNames: ReadonlyMap<Party, string>
  readonly #wordNumbers: Map<string, number>
  readonly #wordNames: Map<number, string>
  readonly #knownAppWords: Set<string>
  readonly #allKinds: readonly string[]
  readonly #hasAppExcept: boolean
  readonly #usedPowerIds: ReadonlySet<RowId>
  #nextWord: number

  constructor(input: EvaluatePowersInput) {
    if (typeof input.rootWho !== 'string' || input.rootWho.length === 0) {
      throw new Error('CHAIN_POWER_INVALID: rootWho must be a non-empty string')
    }
    if (input.rootPowerIds !== undefined && input.rootPowerIds.length !== input.rootPowers.length) {
      throw new Error('CHAIN_POWER_INVALID: rootPowerIds length must match rootPowers length')
    }

    this.depth = input.links.length
    this.#wordNumbers = new Map()
    this.#wordNames = new Map()
    this.#knownAppWords = new Set()
    this.#nextWord = FIRST_WORD

    const rows = new Map<string, Uint8Array>()
    const keysIndex = new Map<string, readonly string[]>()
    const partyNames = new Map<Party, string>()
    const usedPowerIds = new Set<RowId>()
    const usedLinkIds = new Set<RowId>()
    const knownKinds = new Set<string>()
    let hasAppExcept = false

    const claimPowerId = (id: RowId, label: string): RowId => {
      requireRowId(id, label)
      if (usedPowerIds.has(id)) throw new Error(`CHAIN_POWER_INVALID: duplicate power id ${id}`)
      usedPowerIds.add(id)
      return id
    }

    const recordPowerMeta = (power: Power): void => {
      for (const w of power.may) {
        if (w !== '*' && !isRuntimeCapability(w)) {
          this.#wordOf(w)
          this.#knownAppWords.add(w)
        }
      }
      if (power.except !== undefined) {
        for (const w of power.except) {
          if (!isRuntimeCapability(w)) {
            this.#wordOf(w)
            this.#knownAppWords.add(w)
            hasAppExcept = true
          }
        }
      }
      if (power.only !== undefined) {
        for (const c of power.only) knownKinds.add(kindOf(c))
      }
    }

    // 1. Pack declared program words into the root `/` TopicRow so `rights.wasm` enforces `lend: 'once' | 'never'`.
    if (input.declaredWords !== undefined) {
      const topicWords: Array<readonly [word: number, lend: number]> = []
      for (const [name, spec] of Object.entries(input.declaredWords)) {
        if (!PROGRAM_WORD.test(name)) {
          throw new Error(`CHAIN_POWER_INVALID: declared word ${JSON.stringify(name)} must be <ns>.<name>`)
        }
        const lendName = spec.lend ?? 'any'
        if (lendName !== 'any' && lendName !== 'once' && lendName !== 'never') {
          throw new Error(`CHAIN_POWER_INVALID: invalid lend rule for ${name}`)
        }
        const num = this.#wordOf(name)
        this.#knownAppWords.add(name)
        topicWords.push([num, LEND[lendName]])
      }
      if (topicWords.length > 0) {
        rows.set(topicKey(placeKey('/')), cborBytes(packTopic({ own: false, sets: false, words: topicWords })))
      }
    }

    // 2. Pack root party (`Who::Key` so `r.agent === false` and there is no ambient `device` right).
    const rootParty: Party = `\x03${hash32('chronolog/chain-root-party/v1', input.rootWho)}`
    partyNames.set(rootParty, input.rootWho)
    const rootRevoked = input.revokedParties?.has(input.rootWho) === true
    const rootLiveIds: RowId[] = []

    for (let j = 0; j < input.rootPowers.length; j++) {
      const power = input.rootPowers[j]!
      const problem = chainPowerProblem(power, 'gives')
      if (problem !== null) throw new Error(`CHAIN_POWER_INVALID: rootPowers[${j}]: ${problem}`)
      if (power.may.some(w => roleOf(w) !== null)) {
        throw new Error(`CHAIN_POWER_INVALID: rootPowers[${j}]: roles are not supported in power chains`)
      }
      const id = claimPowerId(
        input.rootPowerIds?.[j] ?? rowIdOf(`chronolog/chain-root/v1:${input.rootWho}`, j),
        `rootPowerIds[${j}]`,
      )
      recordPowerMeta(power)
      if (input.revokedPowers?.has(id) === true) continue
      rows.set(powerKey(id), cborBytes(packPower(packChainPower(power, rootParty, undefined, w => this.#wordOf(w)))))
      rootLiveIds.push(id)
    }

    rows.set(partyKey(rootParty), cborBytes(packRow({
      ...NO_ROW,
      flags: rootRevoked ? GONE : JOINED,
      may: rootLiveIds,
    })))

    // 3. Pack each delegation hop as its own `AGENT` `Who::Person` with a paired `ACTS` key in `KEYS`
    //    so `rights.wasm` enforces `agent === true`, `lend: 'never' | 'once'`, `MAX_LOANS = 8`, and strict hop ordering.
    let prevParty: Party = rootParty
    for (let i = 0; i < input.links.length; i++) {
      const link = input.links[i]!
      if (typeof link.who !== 'string' || link.who.length === 0) {
        throw new Error(`CHAIN_POWER_INVALID: links[${i}].who must be a non-empty string`)
      }
      if (link.id !== undefined) {
        requireRowId(link.id, `links[${i}].id`)
        if (usedLinkIds.has(link.id)) throw new Error(`CHAIN_POWER_INVALID: duplicate link id ${link.id}`)
        usedLinkIds.add(link.id)
      }
      if (link.powerIds !== undefined && link.powerIds.length !== link.powers.length) {
        throw new Error(`CHAIN_POWER_INVALID: links[${i}].powerIds length must match powers length`)
      }

      const hopSeed = `${i}\0${link.who}`
      const agentPerson32 = hash32('chronolog/chain-hop-agent/v1', hopSeed)
      const agentParty: Party = `\x02${agentPerson32}`
      const agentKey32 = hash32('chronolog/chain-hop-key/v1', hopSeed)
      const agentKeyParty: Party = `\x03${agentKey32}`
      partyNames.set(agentParty, link.who)

      const linkRevoked = (link.id !== undefined && input.revokedPowers?.has(link.id) === true)
        || input.revokedParties?.has(link.who) === true
      const linkLiveIds: RowId[] = []

      for (let j = 0; j < link.powers.length; j++) {
        const power = link.powers[j]!
        const problem = chainPowerProblem(power, 'lends')
        if (problem !== null) throw new Error(`CHAIN_POWER_INVALID: links[${i}].powers[${j}]: ${problem}`)
        const defaultId = link.powers.length === 1 && link.id !== undefined
          ? link.id
          : rowIdOf(link.id ?? `chronolog/chain-link/v1:${i}:${link.who}`, j)
        const id = claimPowerId(link.powerIds?.[j] ?? defaultId, `links[${i}].powerIds[${j}]`)
        recordPowerMeta(power)
        if (linkRevoked || input.revokedPowers?.has(id) === true) continue
        rows.set(powerKey(id), cborBytes(packPower(packChainPower(power, agentParty, prevParty, w => this.#wordOf(w)))))
        linkLiveIds.push(id)
      }

      rows.set(partyKey(agentParty), cborBytes(packRow({
        ...NO_ROW,
        flags: linkRevoked ? (AGENT | GONE) : (AGENT | JOINED),
        may: linkLiveIds,
      })))
      rows.set(partyKey(agentKeyParty), cborBytes(packRow({
        ...NO_ROW,
        flags: linkRevoked ? (ACTS | GONE) : (ACTS | JOINED),
        whose: agentPerson32,
      })))
      keysIndex.set(`\x07${agentPerson32}`, [agentKeyParty])
      prevParty = agentParty
    }

    this.#allKinds = [...knownKinds].sort()
    this.#hasAppExcept = hasAppExcept
    this.#partyNames = partyNames
    this.#usedPowerIds = usedPowerIds
    this.#terminalParty = prevParty
    this.#rows = {
      get: k => rows.get(k),
      list: group => keysIndex.get(group) ?? [],
    }
    this.#rights = new Rights(this.#rows)
  }

  #wordOf(word: string): number {
    const rt = runtimeWord(word)
    if (rt !== undefined) return rt
    let num = this.#wordNumbers.get(word)
    if (num === undefined) {
      num = this.#nextWord++
      this.#wordNumbers.set(word, num)
      this.#wordNames.set(num, word)
    }
    return num
  }

  /** Read-only word lookup for queries: unknown app words share one unused sentinel without mutating this `ChainRights`. */
  #queryWord(word: string): number {
    const rt = runtimeWord(word)
    if (rt !== undefined) return rt
    return this.#wordNumbers.get(word) ?? this.#nextWord
  }

  #capOf(word: number): string | undefined {
    if (word < RUNTIME_CAPABILITIES.length) return RUNTIME_CAPABILITIES[word]
    return this.#wordNames.get(word)
  }

  #decodeVia(v: Via): ChainVia {
    return {
      id: v.id,
      links: v.links,
      until: v.until,
      first: placeNamed(v.first),
      loans: v.loans,
      tied: v.tied,
      head: v.head === null ? null : (this.#partyNames.get(v.head) ?? null),
      laws: v.laws,
      only: narrowingsOf(v.only),
    }
  }

  /** Until when the terminal party holds `word` in full at `place` (`NEVER`: unbounded; `NOT_HELD`: not held). Narrowed powers do not count. */
  until(word: string, place: Place): number {
    if (!isWord(word) || !isPlace(place)) return NOT_HELD
    return this.#rights.until(this.#terminalParty, this.#queryWord(word), placeKey(place))
  }

  /**
   * Latest time (`NEVER`: unbounded; `NOT_HELD`: none held) until which the terminal party holds at
   * least one word named by `powers` at its place (plain or narrowed), answered directly by `rights.wasm`.
   */
  maxUntil(powers: readonly Power[]): number {
    let best = NOT_HELD
    for (const power of powers) {
      if (!isPlace(power.at)) continue
      const place = placeKey(power.at)
      for (const word of power.may) {
        if (word === '*') {
          const held = this.#rights.words(this.#terminalParty, place, [], this.#allKinds)
          for (const [, until] of held) {
            if (until > best) best = until
          }
          if (this.#hasAppExcept) {
            for (const name of this.#knownAppWords) {
              const until = this.#rights.until(this.#terminalParty, this.#queryWord(name), place, [], this.#allKinds)
              if (until > best) best = until
            }
          }
        } else if (isWord(word)) {
          const until = this.#rights.until(this.#terminalParty, this.#queryWord(word), place, [], this.#allKinds)
          if (until > best) best = until
        }
      }
    }
    return best
  }

  // Every question names its time: whoever keeps a `ChainRights` for a session would else go on asking as of when it was made

  /** Active un-narrowed lines by which the terminal party holds `word` in full at `place` at `atMs`, in `rights.wasm` rank order. Narrowed powers do not count. */
  via(word: string, place: Place, atMs: number): readonly ChainVia[] {
    const at = requireAtMs(atMs)
    if (!isValidAtMs(at) || !isWord(word) || !isPlace(place)) return []
    return this.#rights.via(this.#terminalParty, this.#queryWord(word), placeKey(place), at).map(v => this.#decodeVia(v))
  }

  /**
   * Narrowings of each live line by which the terminal party holds `word` at `place` at `atMs`, for a
   * caller that reads every kind in `reads` (`Power.only`), for `isMeant`.
   * An empty inner array (`[[]]`) means the word is held in full; `[]` means no right.
   * Any line narrowed by a kind not in `reads` does not count.
   */
  only(word: string, place: Place, atMs: number, reads: readonly string[] = []): OnlyLines {
    const at = requireAtMs(atMs)
    if (!isArray(reads) || !reads.every(isKind)) {
      throw new Error('CHAIN_RIGHTS: reads must name valid narrowing kinds')
    }
    if (!isValidAtMs(at) || !isWord(word) || !isPlace(place)) return []
    return this.#rights.via(this.#terminalParty, this.#queryWord(word), placeKey(place), at, [], reads).map(v => narrowingsOf(v.only))
  }

  /** Whether the terminal party holds `word` in full at `place` at `atMs`. Narrowed powers do not count. */
  can(word: string, place: Place, atMs: number): boolean {
    const at = requireAtMs(atMs)
    if (!isValidAtMs(at)) return false
    return holdsAt(this.until(word, place), at)
  }

  /** Sorted words held in full by the terminal party at `place` at `atMs`. Narrowed powers do not count. */
  words(place: Place, atMs: number): readonly string[] {
    const at = requireAtMs(atMs)
    if (!isValidAtMs(at) || !isPlace(place)) return []
    const held = this.#rights.words(this.#terminalParty, placeKey(place))
    const out = new Set<string>()
    for (const [wordNum, until] of held) {
      if (wordNum === EVERY || !holdsAt(until, at)) continue
      const name = this.#capOf(wordNum)
      if (name !== undefined) out.add(name)
    }
    if (held.has(EVERY) || this.#hasAppExcept) {
      for (const name of this.#knownAppWords) {
        if (!out.has(name) && this.can(name, place, at)) out.add(name)
      }
    }
    return [...out].sort()
  }

  /** Whether the terminal party holds at least one live word (plain or narrowed) at `place` at `atMs`. */
  hasAnyAt(place: Place, atMs: number): boolean {
    const at = requireAtMs(atMs)
    if (!isValidAtMs(at) || !isPlace(place)) return false
    const key = placeKey(place)
    const held = this.#rights.words(this.#terminalParty, key, [], this.#allKinds)
    for (const [, until] of held) {
      if (holdsAt(until, at)) return true
    }
    if (this.#hasAppExcept) {
      for (const name of this.#knownAppWords) {
        if (holdsAt(this.#rights.until(this.#terminalParty, this.#queryWord(name), key, [], this.#allKinds), at)) {
          return true
        }
      }
    }
    return false
  }

  /**
   * Whether the terminal party may lend every power in `childPowers` at `atMs`, checked directly
   * against `rights.wasm` by extending the chain by one hypothetical hop for each power.
   */
  mayLend(childPowers: readonly Power[], atMs: number): boolean {
    const at = requireAtMs(atMs)
    if (!isValidAtMs(at) || !isArray(childPowers) || childPowers.length === 0) return false
    for (const power of childPowers) {
      if (chainPowerProblem(power, 'lends') !== null) return false
    }

    const extraWords = new Map<string, number>()
    let nextExtra = this.#nextWord
    const wordFor = (word: string): number => {
      const rt = runtimeWord(word)
      if (rt !== undefined) return rt
      const known = this.#wordNumbers.get(word)
      if (known !== undefined) return known
      let extra = extraWords.get(word)
      if (extra === undefined) {
        extra = nextExtra++
        extraWords.set(word, extra)
      }
      return extra
    }

    for (let j = 0; j < childPowers.length; j++) {
      const power = childPowers[j]!
      const childSeed = `${this.depth}\0${j}`
      const childPerson32 = hash32('chronolog/chain-may-lend-hop/v1', childSeed)
      const childParty: Party = `\x02${childPerson32}`
      const childKey32 = hash32('chronolog/chain-may-lend-key/v1', childSeed)
      const childKeyParty: Party = `\x03${childKey32}`
      let salt = 0
      let childPowerId = rowIdOf('chronolog/chain-may-lend/v1', j)
      while (this.#usedPowerIds.has(childPowerId)) {
        salt += 1
        childPowerId = rowIdOf(`chronolog/chain-may-lend/v1:${salt}`, j)
      }

      const overlay = new Map<string, Uint8Array>([
        [powerKey(childPowerId), cborBytes(packPower(packChainPower(power, childParty, this.#terminalParty, wordFor)))],
        [partyKey(childParty), cborBytes(packRow({ ...NO_ROW, flags: AGENT | JOINED, may: [childPowerId] }))],
        [partyKey(childKeyParty), cborBytes(packRow({ ...NO_ROW, flags: ACTS | JOINED, whose: childPerson32 }))],
      ])
      const childKeysPrefix = `\x07${childPerson32}`
      const extendedRows: RightsRows = {
        get: k => overlay.get(k) ?? this.#rows.get(k),
        list: group => (group === childKeysPrefix ? [childKeyParty] : this.#rows.list(group)),
      }
      const extended = new Rights(extendedRows)
      const place = placeKey(power.at)
      const reads = power.only === undefined
        ? this.#allKinds
        : [...new Set([...this.#allKinds, ...power.only.map(kindOf)])]

      for (const word of power.may) {
        if (word === '*') continue
        if (extended.via(childParty, wordFor(word), place, at, [], reads).length === 0) return false
      }
      if (power.may.includes('*')) {
        const held = extended.words(childParty, place, [], reads)
        let anyLive = false
        for (const [, until] of held) {
          if (holdsAt(until, at)) {
            anyLive = true
            break
          }
        }
        if (!anyLive && (this.#hasAppExcept || power.except !== undefined)) {
          for (const name of this.#knownAppWords) {
            if (holdsAt(extended.until(childParty, wordFor(name), place, [], reads), at)) {
              anyLive = true
              break
            }
          }
        }
        if (!anyLive) return false
      }
    }
    return true
  }
}

/** Evaluate a power chain directly through `rights.wasm` (`ChainRights`). */
export function evaluatePowers(input: EvaluatePowersInput): ChainRights {
  return new ChainRights(input)
}

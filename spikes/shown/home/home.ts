// Home's host, as far as rights go: the authority state as a tree, points it signs, a stream that says when somebody lost a right, and answers for passes
// that others hold. The rows are those of PROOFS_BY_DESIGN §3.1; the kernel's work (who may change what) is not here. A stand-in, over real HTTP.
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, verify, type KeyObject } from 'node:crypto'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { Tree, type Edit, type NotShown } from '@chronolog/state-tree'
import { NO_END, opened, seatOf, showsRight, slotsOf, type SeatSlot, type WireSeatEvidence } from './seat.ts'
import { digestOf, hash, hex, listWay, minute, numbersOf, seatRecord, vacant, type AudienceRow } from './tree.ts'

export const CLOSE_MS = 5000 // release logs' window, §4.1

export interface PointBody {
  readonly log: string
  readonly recovery: number
  readonly atMs: number
  readonly early: boolean
  readonly authority: { readonly place: number; readonly root: string }
  readonly seats?: { readonly root: string; readonly depth: number }
}

export interface SignedPoint extends PointBody {
  readonly signature: string
}

export interface SeatPoint extends SignedPoint {
  readonly seats: { readonly root: string; readonly depth: number }
}

export interface StoredAudience extends AudienceRow {
  readonly caps: readonly string[]
  readonly lost: number
  readonly target: string
}

export interface AudienceKeys {
  readonly cohorts: readonly string[]
  readonly bits: readonly string[]
}

export interface AudienceProof {
  readonly keys: AudienceKeys
  readonly proof: string
}

export interface HomeEvent {
  readonly point: SeatPoint
  readonly audiences: Readonly<Record<string, AudienceProof>>
}

export interface HomeEvidence extends WireSeatEvidence {
  readonly point: SeatPoint
}

export interface HomeSnapshot {
  readonly tree: Tree
  readonly place: number
  readonly audiences: Readonly<Record<string, AudienceKeys>>
}

export interface PublishedHomeState extends HomeSnapshot {
  readonly point: SeatPoint
}

export interface AgainQuery {
  readonly device: string
  readonly audience: string
  readonly evidence: HomeEvidence
}

export type AgainAnswer =
  | { readonly sealed: true; readonly refused?: undefined; readonly gone?: undefined; readonly evidence?: undefined }
  | { readonly refused: string; readonly sealed?: undefined; readonly gone?: undefined; readonly evidence?: undefined }
  | { readonly gone: true; readonly sealed?: undefined; readonly refused?: undefined; readonly evidence?: undefined }
  | { readonly evidence: HomeEvidence; readonly sealed?: undefined; readonly refused?: undefined; readonly gone?: undefined }

interface StoredSeat {
  readonly slot: Uint8Array
  readonly cohorts: Map<number, number>
  readonly devices: readonly Uint8Array[]
  readonly fact: Uint8Array
  readonly since: number
  readonly member: number
}

const body = (point: PointBody & { readonly signature?: string }): Uint8Array =>
  digestOf({ v: 'chronolog/point/v1', ...point, signature: undefined })
export const raw = (key: KeyObject): string => key.export({ type: 'spki', format: 'der' }).toString('hex')
export const kidOf = (publicHex: string): Uint8Array => new Uint8Array(createHash('sha256').update(Buffer.from(publicHex, 'hex')).digest())
export const signed = <T extends PointBody>(point: T, privateKey: KeyObject): T & { readonly signature: string } =>
  ({ ...point, signature: sign(null, body(point), privateKey).toString('hex') })
export const pointHolds = (point: SignedPoint, publicHex: string): boolean =>
  verify(null, body(point), createPublicKey({ key: Buffer.from(publicHex, 'hex'), format: 'der', type: 'spki' }), Buffer.from(point.signature, 'hex'))
export const newKey = () => generateKeyPairSync('ml-dsa-65')

/** What a follower reads of an audience: what it is about, when somebody last lost the right, and the cohorts with their bits. The tree shows no map's keys, so they come along. */
const rowShown = (tree: Tree, name: string, keys: AudienceKeys): AudienceProof => ({
  keys,
  proof: hex(tree.record(t => {
    for (const part of ['lost', 'target']) t.get(['audience', name, part])
    const caps = t.get(['audience', name, 'caps'])
    const count = caps.found === 'list' ? caps.count : 0
    for (let i = 0; i < count; i++) t.get(['audience', name, 'caps', i])
    for (const part of ['cohorts', 'bits'] as const) {
      t.get(['audience', name, part])
      for (const key of keys[part]) t.get(['audience', name, part, key])
    }
  })),
})

function expectTree(next: Tree | NotShown): Tree {
  if (!(next instanceof Tree)) throw new Error('STATE_TREE_MISSING')
  return next
}

export class Home {
  readonly log: string
  readonly closeMs: number
  readonly paranoid: boolean
  readonly signer: string
  readonly audiences: Record<string, StoredAudience> = {}
  readonly asked: Record<string, Set<number>> = {}
  readonly seats: StoredSeat[] = []
  readonly followers = new Set<(event: HomeEvent) => void>()
  ownerThere = true
  silent = false
  place = 0
  tree: Tree
  state!: PublishedHomeState
  unsigned: HomeSnapshot | undefined
  server: Server | undefined
  url: string | undefined
  #private: KeyObject
  #timers = new Set<ReturnType<typeof setTimeout>>()

  /** `paranoid`: the rights are sealed from the host. Points come from an owner's device, if one is there; the host only passes them on. */
  constructor({ log = 'home-1', closeMs = CLOSE_MS, paranoid = false }: { log?: string; closeMs?: number; paranoid?: boolean } = {}) {
    this.log = log
    this.closeMs = closeMs
    this.paranoid = paranoid
    const keys = newKey()
    this.signer = raw(keys.publicKey)
    this.#private = keys.privateKey
    this.tree = Tree.of({ audience: {}, cohorts: {}, epochs: {}, groups: {}, policy: {}, releases: {}, roles: {}, seats: [], settings: {} })
  }

  #cohortsOf(n: number): Map<number, number> { return this.seats[n]!.cohorts }

  /** The two halves of a seat, from the registers. */
  halves(n: number): { readonly unnamed: Uint8Array; readonly slots: SeatSlot[]; readonly root: Uint8Array } {
    const s = this.seats[n]!
    const plain = [...s.cohorts].filter(([, until]) => until === NO_END)
    const timed = [...s.cohorts].filter(([, until]) => until !== NO_END)
    const bits = (list: readonly (readonly [number, number])[]): bigint =>
      list.filter(([c]) => c < 64).reduce((m, [c]) => m | (1n << BigInt(c)), 0n)
    const unnamed = seatRecord({
      slot: s.slot,
      cohorts: bits(plain),
      timed: bits(timed),
      until: timed.length ? Math.min(...timed.map(([, u]) => u)) : 0,
      since: s.since,
      member: s.member,
    })
    return { unnamed, ...slotsOf({ fact: s.fact, seat: n, devices: s.devices, cohorts: [...s.cohorts] }) }
  }

  #seatEdit(n: number): Edit {
    const { unnamed, root } = this.halves(n)
    return { path: ['seats', n], record: seatOf(unnamed, root) }
  }

  /** One accepted fact: its edits, and the audiences somebody lost by it. */
  #change(edits: Edit[], lost: readonly string[] = []): void {
    this.place = Math.max(Date.now(), this.place + 1)
    for (const name of lost) edits.push(this.#row(name, { ...this.audiences[name]!, lost: this.place }))
    this.tree = expectTree(this.tree.with(edits))
    const state: HomeSnapshot = {
      tree: this.tree,
      place: this.place,
      audiences: Object.fromEntries(Object.entries(this.audiences).map(([name, { cohorts, bits }]) => [name, { cohorts: Object.keys(cohorts), bits: Object.keys(bits) }])),
    }
    this.#publish(true, state)
    // closed once nothing dated earlier can come in any more; the root for this place stays
    const timer = setTimeout(() => { this.#timers.delete(timer); this.#publish(false, state) }, this.closeMs)
    this.#timers.add(timer)
  }

  #row(name: string, row: StoredAudience): Edit {
    this.audiences[name] = row
    const seen = (this.asked[name] ??= new Set())
    for (const c of Object.keys(row.cohorts)) seen.add(Number(c))
    return { path: ['audience', name], value: row }
  }

  point(early: boolean, { tree, place }: { readonly tree: Tree; readonly place: number }): SeatPoint {
    const { root, depth } = listWay(tree.prove(['seats', 0]), 0)
    return signed(
      { log: this.log, recovery: 0, atMs: Date.now(), early, authority: { place, root: hex(tree.root) }, seats: { root: hex(root), depth } },
      this.#private,
    )
  }

  #publish(early: boolean, state: HomeSnapshot): void {
    // on a paranoid Home nobody outside hears of a change before an owner's device has signed it
    if (this.paranoid && !this.ownerThere) { if (state.place === this.place) this.unsigned = state; return }
    const point = this.point(early, state)
    if (state.place === this.place) this.state = { ...state, point }
    this.send(this.event({ ...state, point }))
  }

  event({ point, tree, audiences }: PublishedHomeState): HomeEvent {
    return { point, audiences: Object.fromEntries(Object.entries(audiences).map(([name, keys]) => [name, rowShown(tree, name, keys)])) }
  }

  send(event: HomeEvent): void { for (const send of this.followers) send(event) }

  /** An owner's device comes back and signs what is open. */
  ownerBack(): void {
    this.ownerThere = true
    if (this.unsigned) {
      const s = this.unsigned
      this.unsigned = undefined
      this.#publish(true, s)
      this.#publish(false, s)
    }
  }

  /** `cohorts`: number to end in minutes, or NO_END; `bits`: number to bit, for those asked for without a name. */
  audience(
    name: string,
    cohorts: Readonly<Record<string, number>>,
    bits: Readonly<Record<string, number>>,
    { caps = ['write'], target = 'page' }: { caps?: readonly string[]; target?: string } = {},
  ): void {
    this.#change([this.#row(name, { bits, caps, cohorts, lost: Date.now(), target })])
  }

  /** Another set of cohorts for a question; whoever was in one that goes has lost the right. */
  regroup(name: string, cohorts: Readonly<Record<string, number>>, bits: Readonly<Record<string, number>>): void {
    this.#row(name, { ...this.audiences[name]!, bits, cohorts })
    this.#change([], [name])
  }

  join({ slot, cohorts, device, since = minute(Date.now()) }: {
    readonly slot: Uint8Array
    readonly cohorts: readonly (readonly [number, number])[]
    readonly device: string
    readonly since?: number
  }): number {
    const n = this.seats.push({ slot, cohorts: new Map(cohorts), devices: [kidOf(device)], fact: randomBytes(32), since, member: minute(Date.now()) }) - 1
    this.#change([this.#seatEdit(n)])
    return n
  }

  /** Many at once, to have a Home of some size. */
  fill(count: number): void {
    const from = this.seats.length
    for (let i = 0; i < count; i++) {
      this.seats.push({
        slot: randomBytes(32),
        cohorts: new Map(i % 3 === 0 ? [[0, NO_END]] : [[0, NO_END], [1, NO_END]]),
        devices: [new Uint8Array(randomBytes(32))],
        fact: randomBytes(32),
        since: 1,
        member: 1,
      })
    }
    this.#change(Array.from({ length: count }, (_, i) => this.#seatEdit(from + i)))
  }

  #rewrite(n: number, more: (fact: Uint8Array) => Partial<StoredSeat>, losing: readonly string[]): void {
    const fact = randomBytes(32)
    this.seats[n] = { ...this.seats[n]!, fact, ...more(fact) }
    this.#change([this.#seatEdit(n)], losing)
  }

  #asking(cohorts: readonly number[]): string[] {
    return Object.entries(this.audiences)
      .filter(([, a]) => cohorts.some(c => Object.hasOwn(a.cohorts, String(c))))
      .map(([name]) => name)
  }

  /** The slot no longer opens, all else is zero or empty. */
  remove(n: number): void {
    this.#rewrite(n, fact => ({ slot: vacant(this.seats[n]!.slot, fact), cohorts: new Map(), devices: [], since: 0, member: 0 }), this.#asking([...this.#cohortsOf(n).keys()]))
  }

  /** One of a person's devices is lost: the secret it knows stops counting at once. */
  removeDevice(n: number, device: string): void {
    const gone = hex(kidOf(device))
    this.#rewrite(
      n,
      fact => ({ slot: vacant(this.seats[n]!.slot, fact), devices: this.seats[n]!.devices.filter(d => hex(d) !== gone) }),
      this.#asking([...this.#cohortsOf(n).keys()]),
    )
  }

  addDevice(n: number, device: string): void {
    this.#rewrite(n, () => ({ devices: [...this.seats[n]!.devices, kidOf(device)] }), [])
  }

  /** In a cohort until then; `null`: out of it. */
  cohort(n: number, cohort: number, until: number | null): void {
    const had = this.#cohortsOf(n).get(cohort) ?? -1
    const cohorts = new Map(this.#cohortsOf(n))
    if (until === null) cohorts.delete(cohort)
    else cohorts.set(cohort, until)
    this.#rewrite(n, () => ({ cohorts }), (until ?? -1) < had ? this.#asking([cohort]) : [])
  }

  secret(n: number, slot: Uint8Array): void {
    this.#rewrite(n, () => ({ slot, since: minute(Date.now()) }), [])
  }

  /** The two slots for one question, under the newest signed point; null if this device or person has no right to it. */
  evidence(seat: number, device: string, audience: string): HomeEvidence | null {
    const { point, tree } = this.state
    const row = this.audiences[audience], person = this.seats[seat]
    if (!row || !person) return null
    const { slots, unnamed } = this.halves(seat)
    const now = minute(Date.now()), numbers = numbersOf(row, now), id = hex(kidOf(device))
    const openSlot = (is: (content: NonNullable<SeatSlot['content']>) => boolean) => {
      const at = slots.findIndex(s => s.content !== null && is(s.content))
      if (at < 0) return null
      const slot = slots[at]!
      return { at, salt: hex(slot.salt), beside: slot.beside.map(hex) }
    }
    const d = openSlot(c => Boolean(c.device && hex(c.device) === id))
    const best = [...person.cohorts].filter(([c, until]) => numbers.includes(c) && until >= now).sort((a, b) => b[1] - a[1])[0]
    if (!d || !best) return null
    const cohortSlot = openSlot(c => c.cohort === best[0])
    if (!cohortSlot) return null
    return {
      point,
      seat,
      unnamed: hex(hash('seat-self', unnamed)),
      beside: listWay(tree.prove(['seats', seat]), seat).beside.map(hex),
      slots: { device: d, cohort: { ...cohortSlot, cohort: best[0], until: best[1] } },
    }
  }

  /** Whether this once showed the right, under a point of this Home: a check like any follower's, of whatever age. */
  #shownOnce({ device, audience, evidence }: AgainQuery): boolean {
    try {
      const { point } = evidence
      const askedSet = this.asked[audience]
      if (!askedSet || point.log !== this.log || !pointHolds(point, this.signer)) return false
      return showsRight({ root: Buffer.from(point.seats.root, 'hex'), depth: point.seats.depth }, opened(evidence), kidOf(device), [...askedSet], 0) !== null
    } catch { return false }
  }

  /** For somebody who was shown a right before: is it still there? Whoever cannot show what they were shown hears nothing about anybody. */
  again(asked: AgainQuery): AgainAnswer {
    if (this.paranoid) return { sealed: true }
    if (!this.#shownOnce(asked)) return { refused: 'NOT_SHOWN_TO_YOU' }
    const evidence = this.evidence(asked.evidence.seat, asked.device, asked.audience)
    return evidence === null ? { gone: true } : { evidence }
  }

  async listen(): Promise<string> {
    this.server = createServer((req, res) => {
      void (async () => {
        const url = new URL(req.url ?? '/', 'http://home')
        if (url.pathname === '/follow') {
          res.writeHead(200, { 'content-type': 'application/x-ndjson' })
          const send = (e: HomeEvent): void => { res.write(JSON.stringify(e) + '\n') }
          this.followers.add(send)
          req.on('close', () => this.followers.delete(send))
          send(this.event(this.state))
        } else if (url.pathname === '/again' && !this.silent) {
          let text = ''
          for await (const chunk of req) text += String(chunk)
          const queries = JSON.parse(text) as readonly AgainQuery[]
          res.end(JSON.stringify(queries.map(q => this.again(q))))
        } else res.writeHead(404).end()
      })()
    }).listen(0, '127.0.0.1')
    await new Promise<void>(r => { this.server!.on('listening', r) })
    return `http://127.0.0.1:${(this.server.address() as AddressInfo).port}`
  }

  close(): void {
    for (const t of this.#timers) clearTimeout(t)
    this.server?.closeAllConnections()
    this.server?.close()
  }
}

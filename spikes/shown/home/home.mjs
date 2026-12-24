// @ts-nocheck: a prototype whose types are not written down; what becomes of it in packages/ is TypeScript
// Home's host, as far as rights go: the authority state as a tree, points it signs, a stream that says when somebody lost a right, and answers for passes
// that others hold. The rows are those of PROOFS_BY_DESIGN §3.1; the kernel's work (who may change what) is not here. A stand-in, over real HTTP.
/* global Buffer, URL, clearTimeout, setTimeout */
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto'
import { createServer } from 'node:http'
import { Tree } from '@chronolog/state-tree'
import { NO_END, opened, seatOf, showsRight, slotsOf } from './seat.mjs'
import { digestOf, hash, hex, listWay, minute, numbersOf, seatRecord, vacant } from './tree.mjs'

export const CLOSE_MS = 5000 // release logs' window, §4.1
const body = (point) => digestOf({ v: 'chronolog/point/v1', ...point, signature: undefined })
export const raw = (key) => key.export({ type: 'spki', format: 'der' }).toString('hex')
export const kidOf = (publicHex) => new Uint8Array(createHash('sha256').update(Buffer.from(publicHex, 'hex')).digest())
export const signed = (point, privateKey) => ({ ...point, signature: sign(null, body(point), privateKey).toString('hex') })
export const pointHolds = (point, publicHex) => verify(null, body(point), createPublicKey({ key: Buffer.from(publicHex, 'hex'), format: 'der', type: 'spki' }), Buffer.from(point.signature, 'hex'))
export const newKey = () => generateKeyPairSync('ml-dsa-65')

/** What a follower reads of an audience: what it is about, when somebody last lost the right, and the cohorts with their bits. The tree shows no map's keys, so they come along. */
const rowShown = (tree, name, keys) => ({ keys, proof: hex(tree.record((t) => {
  for (const part of ['lost', 'target']) t.get(['audience', name, part])
  const { count } = t.get(['audience', name, 'caps'])
  for (let i = 0; i < count; i++) t.get(['audience', name, 'caps', i])
  for (const part of ['cohorts', 'bits']) { t.get(['audience', name, part]); for (const key of keys[part]) t.get(['audience', name, part, key]) }
})) })

export class Home {
  #private
  #timers = new Set()
  /** `paranoid`: the rights are sealed from the host. Points come from an owner's device, if one is there; the host only passes them on. */
  constructor({ log = 'home-1', closeMs = CLOSE_MS, paranoid = false } = {}) {
    Object.assign(this, { log, closeMs, paranoid, ownerThere: true, audiences: {}, asked: {}, seats: [], followers: new Set(), place: 0 })
    const keys = newKey()
    this.signer = raw(keys.publicKey)
    this.#private = keys.privateKey
    this.tree = Tree.of({ audience: {}, cohorts: {}, epochs: {}, groups: {}, policy: {}, releases: {}, roles: {}, seats: [], settings: {} })
  }

  #cohortsOf(n) { return this.seats[n].cohorts }
  /** The two halves of a seat, from the registers. */
  halves(n) {
    const s = this.seats[n]
    const plain = [...s.cohorts].filter(([, until]) => until === NO_END), timed = [...s.cohorts].filter(([, until]) => until !== NO_END)
    const bits = (list) => list.filter(([c]) => c < 64).reduce((m, [c]) => m | 1n << BigInt(c), 0n)
    const unnamed = seatRecord({ slot: s.slot, cohorts: bits(plain), timed: bits(timed), until: timed.length ? Math.min(...timed.map(([, u]) => u)) : 0, since: s.since, member: s.member })
    return { unnamed, ...slotsOf({ fact: s.fact, seat: n, devices: s.devices, cohorts: [...s.cohorts] }) }
  }
  #seatEdit(n) { const { unnamed, root } = this.halves(n); return { path: ['seats', n], record: seatOf(unnamed, root) } }

  /** One accepted fact: its edits, and the audiences somebody lost by it. */
  #change(edits, lost = []) {
    this.place = Math.max(Date.now(), this.place + 1)
    for (const name of lost) edits.push(this.#row(name, { ...this.audiences[name], lost: this.place }))
    this.tree = this.tree.with(edits)
    const state = { tree: this.tree, place: this.place, audiences: Object.fromEntries(Object.entries(this.audiences).map(([name, { cohorts, bits }]) => [name, { cohorts: Object.keys(cohorts), bits: Object.keys(bits) }])) }
    this.#publish(true, state)
    // closed once nothing dated earlier can come in any more; the root for this place stays
    const timer = setTimeout(() => { this.#timers.delete(timer); this.#publish(false, state) }, this.closeMs)
    this.#timers.add(timer)
  }
  #row(name, row) {
    this.audiences[name] = row
    for (const c of Object.keys(row.cohorts)) (this.asked[name] ??= new Set()).add(Number(c))
    return { path: ['audience', name], value: row }
  }
  point(early, { tree, place }) {
    const { root, depth } = listWay(tree.prove(['seats', 0]), 0)
    return signed({ log: this.log, recovery: 0, atMs: Date.now(), early, authority: { place, root: hex(tree.root) }, seats: { root: hex(root), depth } }, this.#private)
  }
  #publish(early, state) {
    // on a paranoid Home nobody outside hears of a change before an owner's device has signed it
    if (this.paranoid && !this.ownerThere) { if (state.place === this.place) this.unsigned = state; return }
    const point = this.point(early, state)
    if (state.place === this.place) this.state = { ...state, point }
    this.send(this.event({ ...state, point }))
  }
  event({ point, tree, audiences }) { return { point, audiences: Object.fromEntries(Object.entries(audiences).map(([name, keys]) => [name, rowShown(tree, name, keys)])) } }
  send(event) { for (const send of this.followers) send(event) }
  /** An owner's device comes back and signs what is open. */
  ownerBack() { this.ownerThere = true; if (this.unsigned) { const s = this.unsigned; this.unsigned = undefined; this.#publish(true, s); this.#publish(false, s) } }

  /** `cohorts`: number to end in minutes, or NO_END; `bits`: number to bit, for those asked for without a name. */
  audience(name, cohorts, bits, { caps = ['write'], target = 'page' } = {}) { this.#change([this.#row(name, { bits, caps, cohorts, lost: Date.now(), target })]) }
  /** Another set of cohorts for a question; whoever was in one that goes has lost the right. */
  regroup(name, cohorts, bits) { this.#row(name, { ...this.audiences[name], bits, cohorts }); this.#change([], [name]) }
  join({ slot, cohorts, device, since = minute(Date.now()) }) {
    const n = this.seats.push({ slot, cohorts: new Map(cohorts), devices: [kidOf(device)], fact: randomBytes(32), since, member: minute(Date.now()) }) - 1
    this.#change([this.#seatEdit(n)])
    return n
  }
  /** Many at once, to have a Home of some size. */
  fill(count) {
    const from = this.seats.length
    for (let i = 0; i < count; i++) this.seats.push({ slot: randomBytes(32), cohorts: new Map(i % 3 === 0 ? [[0, NO_END]] : [[0, NO_END], [1, NO_END]]), devices: [new Uint8Array(randomBytes(32))], fact: randomBytes(32), since: 1, member: 1 })
    this.#change(Array.from({ length: count }, (_, i) => this.#seatEdit(from + i)))
  }
  #rewrite(n, more, losing) { const fact = randomBytes(32); this.seats[n] = { ...this.seats[n], fact, ...more(fact) }; this.#change([this.#seatEdit(n)], losing) }
  #asking(cohorts) { return Object.entries(this.audiences).filter(([, a]) => cohorts.some((c) => Object.hasOwn(a.cohorts, c))).map(([name]) => name) }
  /** The slot no longer opens, all else is zero or empty. */
  remove(n) { this.#rewrite(n, (fact) => ({ slot: vacant(this.seats[n].slot, fact), cohorts: new Map(), devices: [], since: 0, member: 0 }), this.#asking([...this.#cohortsOf(n).keys()])) }
  /** One of a person's devices is lost: the secret it knows stops counting at once. */
  removeDevice(n, device) {
    const gone = hex(kidOf(device))
    this.#rewrite(n, (fact) => ({ slot: vacant(this.seats[n].slot, fact), devices: this.seats[n].devices.filter((d) => hex(d) !== gone) }), this.#asking([...this.#cohortsOf(n).keys()]))
  }
  addDevice(n, device) { this.#rewrite(n, () => ({ devices: [...this.seats[n].devices, kidOf(device)] }), []) }
  /** In a cohort until then; `null`: out of it. */
  cohort(n, cohort, until) {
    const had = this.#cohortsOf(n).get(cohort) ?? -1
    const cohorts = new Map(this.#cohortsOf(n))
    if (until === null) cohorts.delete(cohort)
    else cohorts.set(cohort, until)
    this.#rewrite(n, () => ({ cohorts }), (until ?? -1) < had ? this.#asking([cohort]) : [])
  }
  secret(n, slot) { this.#rewrite(n, () => ({ slot, since: minute(Date.now()) }), []) }

  /** The two slots for one question, under the newest signed point; null if this device or person has no right to it. */
  evidence(seat, device, audience) {
    const { point, tree } = this.state
    const row = this.audiences[audience], person = this.seats[seat]
    if (!row || !person) return null
    const { slots, unnamed } = this.halves(seat)
    const now = minute(Date.now()), numbers = numbersOf(row, now), id = hex(kidOf(device))
    const open = (is) => { const at = slots.findIndex((s) => s.content && is(s.content)); return at < 0 ? null : { at, salt: hex(slots[at].salt), beside: slots[at].beside.map(hex) } }
    const d = open((c) => c.device && hex(c.device) === id)
    const best = [...person.cohorts].filter(([c, until]) => numbers.includes(c) && until >= now).sort((a, b) => b[1] - a[1])[0]
    if (!d || !best) return null
    return { point, seat, unnamed: hex(hash('seat-self', unnamed)), beside: listWay(tree.prove(['seats', seat]), seat).beside.map(hex),
      slots: { device: d, cohort: { ...open((c) => c.cohort === best[0]), cohort: best[0], until: best[1] } } }
  }
  /** Whether this once showed the right, under a point of this Home: a check like any follower's, of whatever age. */
  #shownOnce({ device, audience, evidence }) {
    try {
      const { point } = evidence
      if (point.log !== this.log || !pointHolds(point, this.signer)) return false
      return showsRight({ root: Buffer.from(point.seats.root, 'hex'), depth: point.seats.depth }, opened(evidence), kidOf(device), [...this.asked[audience]], 0) !== null
    } catch { return false }
  }
  /** For somebody who was shown a right before: is it still there? Whoever cannot show what they were shown hears nothing about anybody. */
  again(asked) {
    if (this.paranoid) return { sealed: true }
    if (!this.#shownOnce(asked)) return { refused: 'NOT_SHOWN_TO_YOU' }
    const evidence = this.evidence(asked.evidence.seat, asked.device, asked.audience)
    return evidence === null ? { gone: true } : { evidence }
  }

  async listen() {
    this.server = createServer(async (req, res) => {
      const url = new URL(req.url, 'http://home')
      if (url.pathname === '/follow') {
        res.writeHead(200, { 'content-type': 'application/x-ndjson' })
        const send = (e) => res.write(JSON.stringify(e) + '\n')
        this.followers.add(send)
        req.on('close', () => this.followers.delete(send))
        send(this.event(this.state))
      } else if (url.pathname === '/again' && !this.silent) {
        let text = ''
        for await (const chunk of req) text += chunk
        res.end(JSON.stringify(JSON.parse(text).map((q) => this.again(q))))
      } else res.writeHead(404).end()
    }).listen(0, '127.0.0.1')
    await new Promise((r) => this.server.on('listening', r))
    return `http://127.0.0.1:${this.server.address().port}`
  }
  close() { for (const t of this.#timers) clearTimeout(t); this.server?.closeAllConnections(); this.server?.close() }
}

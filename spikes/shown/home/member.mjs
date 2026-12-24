// @ts-nocheck: a prototype whose types are not written down; what becomes of it in packages/ is TypeScript
// A person's device: its key, the person's two secrets for Home, and what it shows. It has all of Home's authority state, here by a reference to `home`.
/* global Buffer, performance */
import { randomBytes, sign } from 'node:crypto'
import { newKey, raw } from './home.mjs'
import { commitment, hex, lasting, listWay, markOf, seatSecret, seatStatement } from './tree.mjs'
import { useOf } from './use.mjs'

export class Member {
  constructor(home, shown) {
    const keys = newKey()
    Object.assign(this, { home, shown, device: raw(keys.publicKey), private: keys.privateKey, secret: new Uint8Array(randomBytes(32)), stays: new Uint8Array(randomBytes(32)) })
  }
  get slot() { return commitment(this.secret, this.stays) }
  byName({ asker, question, account, channel, until }) {
    const evidence = this.home.evidence(this.seat, this.device, question)
    const use = useOf({ asker, question, action: null, account, channel, until })
    return { device: this.device, evidence, signature: sign(null, use, this.private).toString('hex'), account, channel, until }
  }
  /** `terms` as the checker says them; `use` is made here from what the person agreed to. `terms.stays`: with a mark that a change of secret leaves as it is. */
  hidden(terms, use) {
    const { point, tree } = this.home.state
    const { unnamed, root: shown } = this.home.halves(this.seat)
    const [from, other] = terms.stays ? [this.stays, this.secret] : [this.secret, lasting(this.stays)]
    const mark = markOf(from, terms.scope)
    const statement = seatStatement({ depth: point.seats.depth, root: Buffer.from(point.seats.root, 'hex'), mark, ...terms, use })
    const t = performance.now()
    const proof = this.shown.prove(statement, seatSecret({ secret: from, other, unnamed, seat: this.seat, beside: listWay(tree.prove(['seats', this.seat]), this.seat).beside, shown }))
    this.proveMs = performance.now() - t
    return { place: point.authority.place, mark: hex(mark), at: terms.at, proof }
  }
}

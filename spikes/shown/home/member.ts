// A person's device: its key, the person's two secrets for Home, and what it shows. It has all of Home's authority state, here by a reference to `home`.
import { randomBytes, sign, type KeyObject } from 'node:crypto'
import type { ShownRuntime } from '../web/shown.ts'
import type { HiddenProof, NamedClaim, ProofTerms } from './checker.ts'
import { newKey, raw, type Home } from './home.ts'
import { commitment, hex, lasting, listWay, markOf, seatSecret, seatStatement } from './tree.ts'
import { useOf } from './use.ts'

export class Member {
  readonly home: Home
  readonly shown: ShownRuntime
  readonly device: string
  readonly private: KeyObject
  secret: Uint8Array
  stays: Uint8Array
  seat = 0
  proveMs = 0

  constructor(home: Home, shown: ShownRuntime) {
    const keys = newKey()
    this.home = home
    this.shown = shown
    this.device = raw(keys.publicKey)
    this.private = keys.privateKey
    this.secret = new Uint8Array(randomBytes(32))
    this.stays = new Uint8Array(randomBytes(32))
  }

  get slot(): Uint8Array { return commitment(this.secret, this.stays) }

  byName({ asker, question, account, channel, until }: {
    readonly asker: string
    readonly question: string
    readonly account: string | null
    readonly channel: string
    readonly until: number
  }): NamedClaim {
    const evidence = this.home.evidence(this.seat, this.device, question)
    const use = useOf({ asker, question, action: null, account, channel, until })
    return { device: this.device, evidence, signature: sign(null, use, this.private).toString('hex'), account, channel, until }
  }

  /** `terms` as the checker says them; `use` is made here from what the person agreed to. `terms.stays`: with a mark that a change of secret leaves as it is. */
  hidden(terms: ProofTerms, use: Uint8Array): HiddenProof {
    const { point, tree } = this.home.state
    const { unnamed, root: shown } = this.home.halves(this.seat)
    const [from, other] = terms.stays ? [this.stays, this.secret] : [this.secret, lasting(this.stays)]
    const mark = markOf(from, terms.scope)
    const statement = seatStatement({ depth: point.seats.depth, root: Buffer.from(point.seats.root, 'hex'), mark, ...terms, use })
    const t = performance.now()
    const proof = this.shown.prove(
      statement,
      seatSecret({ secret: from, other, unnamed, seat: this.seat, beside: listWay(tree.prove(['seats', this.seat]), this.seat).beside, shown }),
    )
    this.proveMs = performance.now() - t
    return { place: point.authority.place, mark: hex(mark), at: terms.at, proof }
  }
}

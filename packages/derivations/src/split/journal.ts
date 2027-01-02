/**
 * What a seat has on disk, so that after a crash it goes on and says the same again (docs/PRIVATE_COMPUTE_PHASE2-4.md §5.5). The engine can't be stored in the middle. It is a function of its
 * seed and of what it got, so these are stored, and it is played again.
 *
 * - `start`: the seed, the boxes for the other seats, and which dealings the attempt was begun with. Before anything leaves.
 * - `pairs`: the keys with the others, once all of them have them.
 * - `0`, `1`, …: the messages of the others in each round. Before the next round's own messages leave.
 * - `end`: the sealed output, or that the seat stopped. Then all of the above is overwritten with nothing. Were it gone, another process could write something else there. **In a drawn group it stays for now,** since a seat may have to say
 *   what it saw (naming.ts). It is overwritten once it said that, or once an output was agreed on.
 * - `heard`: the hashes of all three sealed outputs, as this seat heard them.
 * - `told`: what it said of a run that failed.
 *
 * Each is written once. Where something is there already, from another process with the same disk, that counts. All of it is sealed under a key that follows from the seat's own secret key,
 * so neither a seed nor a share lies readable on a disk.
 */
import { bytesToHex, concatBytes, throwHostFault, utf8 } from '@chronolog/canonical'
import { aes256GcmOpenSync, aes256GcmSealSync, hkdfSha256 } from '@chronolog/crypto'
import type { BytesStore } from '@chronolog/records'
import { packList, random, readList, tag, u32be, viewOf } from './form.js'
import type { PairBox } from './pairs.js'
import type { SplitStop } from './reasons.js'

/** What is asked of a store: to forget, and that it can be written to only where nothing is. Those of `@chronolog/records` for Node and for browsers can. */
export type SplitStore = Required<Pick<BytesStore, 'get' | 'put' | 'delete' | 'compareAndSwap'>>

export interface SplitStart {
  readonly seed: Uint8Array
  /** A hash of all dealings. */
  readonly dealt: Uint8Array
  readonly boxes: readonly PairBox[]
}
/** The end, with what is needed to say once more what the others may lack. `keys` are `PairKeys.keys`, `last` the messages of the round before. Of a drawn seat that stopped `now` are those of `round`, if it sent them. Empty where there are none. `named`: if it waited in vain, for whom the first of `who` said that it waits itself. */
export type SplitClosed = { readonly keys: readonly Uint8Array[]; readonly round: number } & (
  | { readonly output: Uint8Array; readonly last: readonly Uint8Array[] }
  | { readonly why: SplitStop; readonly who: readonly number[]; readonly last: readonly Uint8Array[]; readonly now: readonly Uint8Array[]; readonly named: number | null }
)

const STRICT = { durability: 'strict' } as const
const NONCE_BYTES = 12
const STOPS: readonly SplitStop[] = ['check', 'message', 'gone', 'told', 'broken']

export class SplitJournal {
  readonly #store: SplitStore
  readonly #name: string
  readonly #key: Uint8Array
  readonly #stays: boolean

  /** `stays`: that of a drawn group, where the end doesn't overwrite the rest. */
  constructor(store: SplitStore, context: Uint8Array, place: number, secretKey: Uint8Array, stays = false) {
    this.#stays = stays
    this.#store = store
    this.#name = `split/${bytesToHex(context)}/${place}`
    this.#key = hkdfSha256(secretKey, context, tag('chronolog-split-disk/v1'), 32)
  }

  #seal(name: string, parts: readonly Uint8Array[]): Uint8Array {
    const nonce = random(NONCE_BYTES)
    return concatBytes(nonce, aes256GcmSealSync(this.#key, nonce, utf8(`${this.#name}/${name}`), packList(parts)))
  }
  async #read(name: string): Promise<Uint8Array[] | null> {
    const bytes = await this.#store.get(`${this.#name}/${name}`)
    if (bytes === null) return null
    let parts: Uint8Array[] | null = null
    try { parts = readList(aes256GcmOpenSync(this.#key, bytes.subarray(0, NONCE_BYTES), utf8(`${this.#name}/${name}`), bytes.subarray(NONCE_BYTES))) } catch (error) { throwHostFault(error) }
    // Going on without it could say something else than before
    if (parts === null) throw new Error(`SPLIT_JOURNAL_DAMAGED: ${name}`)
    return parts
  }
  /** Writes it if nothing is there, and gives what is there then. */
  async #once(name: string, parts: readonly Uint8Array[]): Promise<readonly Uint8Array[]> {
    if (await this.#store.compareAndSwap(`${this.#name}/${name}`, null, this.#seal(name, parts), STRICT)) return parts
    const there = await this.#read(name)
    if (there === null) throw new Error(`SPLIT_JOURNAL_DAMAGED: ${name}`)
    return there
  }

  /** What the attempt was begun with. Null where it ended already. */
  async start({ seed, dealt, boxes }: SplitStart): Promise<SplitStart | null> {
    const [there, was, ...rest] = await this.#once('start', [seed, dealt, ...boxes.flatMap(b => [b.box, b.secret])])
    if (there === undefined || was === undefined) return null
    return { seed: there, dealt: was, boxes: boxes.map((_, i) => ({ box: rest[2 * i]!, secret: rest[2 * i + 1]! })) }
  }
  pairs(): Promise<readonly Uint8Array[] | null> { return this.#kept('pairs', this.#read('pairs')) }
  keepPairs(keys: readonly Uint8Array[]): Promise<readonly Uint8Array[]> { return this.#kept('pairs', this.#once('pairs', keys)) }
  round(n: number): Promise<readonly Uint8Array[] | null> { return this.#kept(String(n), this.#read(String(n))) }
  keepRound(n: number, messages: readonly Uint8Array[]): Promise<readonly Uint8Array[]> { return this.#kept(String(n), this.#once(String(n), messages)) }
  /** Another process with this disk ended the attempt meanwhile, and this one has to start anew to see it. */
  async #kept<T extends readonly Uint8Array[] | null>(name: string, parts: Promise<T>): Promise<T> {
    const there = await parts
    if (there?.length === 0) throw new Error(`SPLIT_JOURNAL_ENDED: ${name}`)
    return there
  }

  /** The seed, if the attempt began and nothing was overwritten. */
  async seed(): Promise<Uint8Array | null> { return (await this.#kept('start', this.#read('start')))?.[0] ?? null }

  /** The end if there is one. Among three named seats the rest is overwritten, also where a crash came between the two. */
  async end(): Promise<SplitClosed | null> {
    const parts = await this.#read('end')
    if (parts === null) return null
    if (!this.#stays) await this.clear()
    return readClosed(parts)
  }
  async close(end: SplitClosed): Promise<SplitClosed> {
    const there = await this.#once('end', [u32be(end.round), packList(end.keys), ...'output' in end
      ? [end.output, packList(end.last)]
      : [Uint8Array.of(STOPS.indexOf(end.why), ...end.who), packList(end.last), packList(end.now), Uint8Array.from(end.named === null ? [] : [end.named])]])
    if (!this.#stays) await this.clear()
    return readClosed(there)
  }
  /** Overwrites all but the end and what was told. Nobody needs it any more. `start` is the last one, and so says whether it was done. */
  async clear(): Promise<void> {
    if ((await this.#read('start'))?.length === 0) return
    const nothing = (name: string) => this.#store.put(`${this.#name}/${name}`, this.#seal(name, []), STRICT)
    for (let n = 0; await this.#store.get(`${this.#name}/${n}`) !== null; n++) await nothing(String(n))
    await nothing('pairs')
    await nothing('start')
  }
  /** Deletes all of it. Only for an attempt whose time is over: one that is begun again afterwards has another seed. */
  async forget(): Promise<void> {
    const drop = (name: string) => this.#store.delete(`${this.#name}/${name}`, STRICT)
    for (let n = 0; await this.#store.get(`${this.#name}/${n}`) !== null; n++) await drop(String(n))
    for (const name of ['pairs', 'start', 'heard', 'told', 'end']) await drop(name)
  }

  keepHeard(hashes: readonly Uint8Array[]): Promise<readonly Uint8Array[]> { return this.#once('heard', hashes) }
  heard(): Promise<readonly Uint8Array[] | null> { return this.#read('heard') }
  /** Before it goes to the log: a seat says it once, and not two things. */
  async keepTold(file: Uint8Array): Promise<Uint8Array> {
    const [there] = await this.#once('told', [file])
    return there!
  }
  async told(): Promise<Uint8Array | null> { return (await this.#read('told'))?.[0] ?? null }
}

function readClosed([at, pairs, body, before, sent, other]: readonly Uint8Array[]): SplitClosed {
  const keys = pairs === undefined ? null : readList(pairs)
  const last = before === undefined ? null : readList(before), now = sent === undefined ? undefined : readList(sent)
  if (at === undefined || body === undefined || keys === null || last === null || now === null) throw new Error('SPLIT_JOURNAL_DAMAGED: end')
  const round = viewOf(at).getUint32(0)
  return now === undefined ? { keys, round, output: body, last } : { keys, round, why: STOPS[body[0] ?? 0] ?? 'broken', who: [...body.subarray(1)], last, now, named: other?.[0] ?? null }
}

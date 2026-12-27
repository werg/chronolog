import { MemoryBytesStore, type BytesStore } from './bytes-store.js'
import type { CasPartition, ContentAddressedStore } from './cas.js'

/**
 * Content of one thread for a program in another, over a port that both also use for something else: the program's side is a store
 * (`PortBytesStore`), the other answers from its content (`giveContent`). What a program asks for at once goes as one message, and
 * the answers carry many nodes in one buffer that is handed over: a program with a memory of tens of megabytes reads thousands.
 */
export interface ContentPort {
  postMessage(message: unknown, transfer?: Transferable[]): void
  addEventListener(type: 'message', listener: (event: { readonly data: unknown }) => void): void
  removeEventListener(type: 'message', listener: (event: { readonly data: unknown }) => void): void
}

interface Asks { readonly contentAsk: number; readonly keys: readonly string[] }
/** The next `sizes.length` values asked for, one after another in `bytes`; -1 for one that isn't there. */
interface Gives { readonly contentGive: number; readonly sizes: readonly number[]; readonly bytes: Uint8Array }
interface Fails { readonly contentGive: number; readonly error: string }

/** An answer goes on its way once it has this much: the asker works on it meanwhile, and neither side holds more than one twice. */
export const CONTENT_ANSWER_BYTES = 4 * 1024 * 1024
/** Read together, which the store does side by side. */
const READ_AT_ONCE = 512
const KEY = /^cas\/(pub|priv)\/([0-9a-f]{64})$/u

const contentKey = (key: string): { readonly partition: CasPartition; readonly hash: string } | null => {
  const [, part, hash] = KEY.exec(key) ?? []
  return hash === undefined ? null : { partition: part === 'pub' ? 'public' : 'private', hash }
}

interface Waiting { readonly keys: readonly string[]; readonly got: (Uint8Array | null)[]; readonly done: (values: readonly (Uint8Array | null)[]) => void; readonly failed: (error: Error) => void }

/**
 * The asking side: its own writes, and beside them what the other side has. It keeps nothing of that, and what comes is as the other
 * side stores it: the `ContentAddressedStore` over it checks each node against its hash and keeps those it reads (`retainReads`).
 */
export class PortBytesStore extends MemoryBytesStore implements BytesStore {
  readonly #port: ContentPort
  readonly #open = new Map<number, Waiting>()
  #next = 0
  /** Asked for in this turn, which go together. */
  #gathering: { readonly keys: string[]; readonly values: Promise<readonly (Uint8Array | null)[]> } | null = null
  #closed: Error | null = null

  constructor(port: ContentPort) {
    super()
    this.#port = port
    port.addEventListener('message', this.#listen)
  }

  override async get(key: string): Promise<Uint8Array | null> { return (await this.getMany([key]))[0] ?? null }

  async getMany(keys: readonly string[]): Promise<readonly (Uint8Array | null)[]> {
    const own = await Promise.all(keys.map(key => super.get(key)))
    // What else a store holds is about itself: with the other one's count of its writes it could never write
    const asked = keys.flatMap((key, i) => own[i] === null && contentKey(key) !== null ? [i] : [])
    if (asked.length === 0) return own
    const from = this.#ask(asked.map(i => keys[i]!)), values = [...own]
    const given = await from.values
    for (const [n, i] of asked.entries()) values[i] = given[from.at + n] ?? null
    return values
  }

  /** Who waits for an answer gets `error`, and so does who asks from now on. */
  close(error: Error): void {
    this.#closed = error
    this.#port.removeEventListener('message', this.#listen)
    for (const { failed } of this.#open.values()) failed(error)
    this.#open.clear()
  }

  #ask(keys: readonly string[]): { readonly values: Promise<readonly (Uint8Array | null)[]>; readonly at: number } {
    if (this.#gathering === null) {
      const all: string[] = []
      this.#gathering = {
        keys: all,
        values: Promise.resolve().then(() => {
          this.#gathering = null
          if (this.#closed !== null) throw this.#closed
          const id = this.#next++
          return new Promise((done, failed) => {
            this.#open.set(id, { keys: all, got: [], done, failed })
            this.#port.postMessage({ contentAsk: id, keys: all } satisfies Asks)
          })
        }),
      }
    }
    const at = this.#gathering.keys.length
    this.#gathering.keys.push(...keys)
    return { values: this.#gathering.values, at }
  }

  readonly #listen = ({ data }: { readonly data: unknown }): void => {
    const answer = data as Partial<Gives & Fails> | null
    const id = answer?.contentGive, waits = id === undefined ? undefined : this.#open.get(id)
    if (id === undefined || waits === undefined) return
    if (answer!.error !== undefined) { this.#open.delete(id); waits.failed(new Error(answer!.error)); return }
    let at = 0
    for (const size of answer!.sizes!) {
      waits.got.push(size < 0 ? null : answer!.bytes!.subarray(at, at + size))
      at += Math.max(size, 0)
    }
    if (waits.got.length < waits.keys.length) return
    this.#open.delete(id)
    waits.done(waits.got)
  }
}

/** The answering side, from `cas`, until what it returns is called. */
export function giveContent(port: ContentPort, cas: Pick<ContentAddressedStore, 'getStoredMany'>): () => void {
  const answer = async ({ contentAsk: id, keys }: Asks): Promise<void> => {
    let values: (Uint8Array | null)[] = [], bytes = 0
    const send = (): void => {
      const all = new Uint8Array(bytes), sizes = values.map(value => value?.byteLength ?? -1)
      let at = 0
      for (const value of values) if (value !== null) { all.set(value, at); at += value.byteLength }
      values = []
      bytes = 0
      port.postMessage({ contentGive: id, sizes, bytes: all } satisfies Gives, [all.buffer])
    }
    for (let from = 0; from < keys.length; from += READ_AT_ONCE) {
      const asked = keys.slice(from, from + READ_AT_ONCE).map(key => {
        const node = contentKey(key)
        if (node === null) throw new Error('CONTENT_KEY_INVALID')
        return node
      })
      for (const value of await cas.getStoredMany(asked)) {
        values.push(value)
        bytes += value?.byteLength ?? 0
        if (bytes >= CONTENT_ANSWER_BYTES) send()
      }
    }
    if (values.length > 0) send()
  }
  const listen = ({ data }: { readonly data: unknown }): void => {
    const asks = data as Partial<Asks> | null
    if (typeof asks?.contentAsk !== 'number') return
    answer(asks as Asks).catch((cause: unknown) => { port.postMessage({ contentGive: asks.contentAsk!, error: cause instanceof Error ? cause.message : String(cause) } satisfies Fails) })
  }
  port.addEventListener('message', listen)
  return () => { port.removeEventListener('message', listen) }
}

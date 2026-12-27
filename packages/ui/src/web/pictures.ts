/// <reference lib="dom" />
/** Pictures from the log's content (`<Img>`): the tab has their bytes from the device and never asks a server for one. */
import { createContext } from 'react'

const STARTS: readonly (readonly [type: string, at: number, starts: string])[] = [
  ['image/png', 0, '\x89PNG'], ['image/jpeg', 0, '\xff\xd8\xff'], ['image/gif', 0, 'GIF8'], ['image/webp', 8, 'WEBP'], ['image/avif', 4, 'ftypavif'], ['image/svg+xml', 0, '<svg'], ['image/svg+xml', 0, '<?xml'],
]
/** By what it starts with. A picture runs no script and loads nothing, an SVG neither. */
export const pictureType = (bytes: Uint8Array): string | null => STARTS.find(([, at, starts]) => String.fromCharCode(...bytes.subarray(at, at + starts.length)) === starts)?.[0] ?? null

const AGAIN_MS = 5_000
export class Pictures {
  #urls = new Map<string, string | null>()
  /** Those that weren't there, and when they were last asked for. */
  #missing = new Map<string, number>()
  #hear = new Set<() => void>()
  #closed = false
  readonly #get: (hash: string) => Promise<Uint8Array | null>
  constructor(get: (hash: string) => Promise<Uint8Array | null>) { this.#get = get }
  on = (tell: () => void): (() => void) => { this.#hear.add(tell); return () => { this.#hear.delete(tell) } }
  url = (hash: string): string | null => this.#urls.get(hash) ?? null
  async load(hash: string): Promise<void> {
    if (this.#urls.has(hash)) return
    this.#urls.set(hash, null)
    const bytes = await this.#get(hash).catch(() => null), type = bytes && pictureType(bytes)
    if (this.#closed) return
    if (!type) { this.#urls.delete(hash); this.#missing.set(hash, Date.now()); return }
    this.#missing.delete(hash)
    this.#urls.set(hash, URL.createObjectURL(new Blob([bytes as BlobPart], { type })))
    for (const tell of this.#hear) tell()
  }
  /** Something changed on the log: what wasn't there may be by now. */
  again(): void { for (const [hash, asked] of this.#missing) if (Date.now() - asked > AGAIN_MS) { this.#missing.delete(hash); void this.load(hash) } }
  close(): void { this.#closed = true; for (const url of this.#urls.values()) if (url !== null) URL.revokeObjectURL(url); this.#urls.clear() }
}
export const PicturesOf = createContext(new Pictures(async () => null))

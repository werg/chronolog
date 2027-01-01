/**
 * What a process sees of the files: its table from names to places (docs/WASI_PROCESSES.md, "What a process sees of the files"). The rules are
 * in `rust/file-view`, for every host and for proofs; this is how the hosts here call them.
 */
import { compileWasmSync, instantiateShipped, unpack } from '@chronolog/canonical'
import { FILE_VIEW_WASM } from './file-view-wasm.js'
import { shippedExports } from './shipped-exports.js'

interface Exports {
  readonly memory: WebAssembly.Memory
  input(size: number): number
  output(): number
  output_size(): number
  whole(): number
  scoped(size: number): number
  read(size: number): number
  written(view: number): void
  at(view: number, size: number): number
  name_of(view: number, size: number): number
  mounted(view: number, size: number): number
  rows(view: number): number
  listed(view: number, size: number): void
  mounts(view: number): void
  own(view: number): number
  next(view: number, size: number): number
}

/** Something mounted at the name `at`: mount number `keep` of the table so far, what that table has at the name `from`, or the private file system at `place`. */
export type Mount = { readonly at: string } & (
  | { readonly keep: number; readonly readOnly?: boolean }
  | { readonly from: string; readonly readOnly?: boolean }
  | { readonly place: string }
)

let compiled: WebAssembly.Module | undefined
const encoder = new TextEncoder(), decoder = new TextDecoder('utf-8', { ignoreBOM: true })
const ROOM = 16_384

/** The views of one job. */
export class FileViews {
  readonly #calls = shippedExports<Exports>('file-view', instantiateShipped(compiled ??= compileWasmSync(unpack(FILE_VIEW_WASM), 'file-view'), 'file-view'))
  #room = 0
  #input = new Uint8Array(0)

  /** Writes `text` where a call reads it: how many bytes it has. */
  #put(text: string): number {
    const most = text.length * 3
    if (most > this.#room) this.#room = Math.max(ROOM, most)
    else if (this.#input.byteLength > 0) return encoder.encodeInto(text, this.#input).written
    const at = this.#calls.input(this.#room)
    this.#input = new Uint8Array(this.#calls.memory.buffer, at >>> 0, this.#room)
    return encoder.encodeInto(text, this.#input).written
  }
  #said(): string {
    const { memory } = this.#calls, at = this.#calls.output() >>> 0
    return decoder.decode(new Uint8Array(memory.buffer, at, this.#calls.output_size()))
  }

  /** Every path as it is. */
  whole(): FileView { return new FileView(this, this.#calls.whole()) }
  /** Only these paths and what is below them; the rest is closed. */
  scoped(paths: readonly string[]): FileView {
    return new FileView(this, this.#calls.scoped(this.#put(paths.filter(path => !path.includes('\0')).map(path => `${path}\0`).join(''))))
  }
  /** The view of which `text` was kept; undefined where it is none. */
  read(text: string): FileView | undefined {
    const view = this.#calls.read(this.#put(text))
    return view < 0 ? undefined : new FileView(this, view)
  }
  text(view: number): string {
    this.#calls.written(view)
    return this.#said()
  }
  at(view: number, name: string): Place | number {
    const found = this.#calls.at(view, this.#put(name))
    return found < 0 ? -found : { path: this.#said(), readOnly: found === 1 }
  }
  nameOf(view: number, place: string, hint: string): string | undefined {
    return this.#calls.name_of(view, this.#put(`${place}\0${hint}`)) < 0 ? undefined : this.#said()
  }
  rows(view: number): number { return this.#calls.rows(view) }
  mounted(view: number, name: string): number { return this.#calls.mounted(view, this.#put(name)) }
  listed(view: number, name: string): (readonly [name: string, place: string])[] {
    this.#calls.listed(view, this.#put(name))
    const said = this.#said().split('\0')
    return Array.from({ length: said.length >> 1 }, (_, i) => [said[2 * i]!, said[2 * i + 1]!])
  }
  mounts(view: number): (Place & { readonly at: string })[] {
    this.#calls.mounts(view)
    const said = this.#said().split('\0')
    return Array.from({ length: Math.floor(said.length / 3) }, (_, i) => ({ at: said[3 * i]!, path: said[3 * i + 1]!, readOnly: said[3 * i + 2] === 'r' }))
  }
  own(view: number): FileView { return new FileView(this, this.#calls.own(view)) }
  next(view: number, mounts: readonly Mount[]): FileView | number {
    const made = this.#calls.next(view, this.#put(mounts.map(mount => {
      const [kind, what] = 'keep' in mount ? ['K', mount.keep] : 'from' in mount ? ['B', mount.from] : ['P', mount.place]
      return `${kind}${'readOnly' in mount && mount.readOnly === true ? 'r' : ''}\0${mount.at}\0${what}\0`
    }).join('')))
    return made < 0 ? -made : new FileView(this, made)
  }
}

/** Where a name leads, and whether nothing may be changed there by that name. */
export interface Place { readonly path: string; readonly readOnly: boolean }

/**
 * One table, which does not change. Names and places are normalized paths; a place may also lie in a private file system (`tmpfs1/a`).
 * What each call costs stands with it in `rust/file-view/src/lib.rs`.
 */
export class FileView {
  /** A call asks for the same name several times. */
  #last: { readonly name: string; readonly found: Place | number } | undefined
  #text: string | undefined
  #privateRoots: readonly string[] | undefined
  constructor(private readonly views: FileViews, private readonly id: number) {}
  /** Where `name` leads, or the errno. */
  at(name: string): Place | number {
    if (this.#last?.name !== name) this.#last = { name, found: this.views.at(this.id, name) }
    return this.#last.found
  }
  /** A name of `place`, `hint` if it is one; undefined where the process does not see it. Goes through all rows where `hint` is none. */
  nameOf(place: string, hint: string): string | undefined { return this.views.nameOf(this.id, place, hint) }
  /** How many names it has places for: what a call that goes through all of them is paid by. */
  rows(): number { return this.views.rows(this.id) }
  /** Whether something is mounted at `name` or below it, and whether below it. */
  holds(name: string): boolean { return this.views.mounted(this.id, name) !== 0 }
  covers(name: string): boolean { return this.views.mounted(this.id, name) >= 2 }
  /** What is mounted in the directory `name`. */
  listed(name: string): (readonly [name: string, place: string])[] { return this.views.listed(this.id, name) }
  /** Everything that is mounted, in its order: what `/proc/<pid>/mountinfo` is made of. */
  mounts(): readonly (Place & { readonly at: string })[] { return this.views.mounts(this.id) }
  /** The same for a process that is to have a table of its own: it cannot take apart what it was given. */
  own(): FileView { return this.views.own(this.id) }
  /** The table with these mounts, all at once, or the errno. Nothing in it is not in this one. */
  next(mounts: readonly Mount[]): FileView | number { return this.views.next(this.id, mounts) }
  /** As a checkpoint has it. Every step's checkpoint asks for it. */
  text(): string { return this.#text ??= this.views.text(this.id) }
  /** The private file systems that places of it lie in. The end of every process asks for them. */
  privateRoots(): readonly string[] {
    return this.#privateRoots ??= [...new Set([...this.text().matchAll(/\0(tmpfs[0-9]+)(?=[/\0])/gu)].map(([, root]) => root!))]
  }
}

/** What the module `tree.wasm` has besides reading (rust/core/tree-wasm), and what every call with edits is written with. */
import type { Edit } from './changes.js'
import type { CheckExports } from './module.js'
import type { Bytes } from './value.js'

export interface TreeExports extends CheckExports {
  build(size: number): number
  edit(tree: number, size: number): number
  covered(tree: number, size: number): number
  record(): void
  recorded(tree: number, neighbours: number): number
  key_of(size: number): number
  keys_at(tree: number, size: number): number
  written_with(tree: number, size: number): number
  keys_of_edit(tree: number, size: number): number
  keys_hash(size: number): number
  holds(tree: number, size: number): number
  seats(size: number): number
  show_seat(size: number): number
  nodes_new(states: number, size: number): number
  nodes_free(nodes: number): void
  nodes_open(nodes: number, size: number): number
  nodes_release(nodes: number, tree: number): void
  nodes_keep(nodes: number, size: number): number
  nodes_load(nodes: number, size: number): number
  nodes_place(nodes: number, size: number): number
  nodes_digest(tree: number, size: number): number
  nodes_build(nodes: number, size: number): number
  nodes_edit(nodes: number, tree: number, size: number): number
  nodes_edit_with(nodes: number, tree: number, size: number): number
  nodes_told(nodes: number, size: number): number
  nodes_list(nodes: number, tree: number, size: number): number
  nodes_differ(nodes: number, was: number, tree: number, size: number): number
  whole_value(depth: number, size: number): number
  nodes_whole(nodes: number, tree: number, size: number): number
  nodes_keys(nodes: number, tree: number, size: number): number
  nodes_proof(tree: number, neighbours: number, size: number): number
  nodes_write(nodes: number, tree: number): number
  nodes_write_after(nodes: number, tree: number, before: number): number
}

/**
 * The two keys of one place in a private state under one state key, 32 bytes each. `secret` makes the salt of what is written there and leads nowhere else;
 * `inside` opens all that is written in the map or list there, now and later. So both are for whoever may read that place for good. Anyone else gets a witness.
 */
export interface PlaceKey { readonly secret: Uint8Array; readonly inside: Uint8Array }

export function putEdits(args: Bytes, edits: readonly Edit[]): Bytes {
  for (const e of edits) {
    args.path(e.path)
    if ('gone' in e) args.byte(0)
    else if ('record' in e) {
      if (e.record.length !== 64) throw new Error('STATE_TREE_RECORD: a record has 64 bytes')
      args.byte(2).put(e.record)
    } else if ('known' in e) {
      if (e.known.length !== 32) throw new Error('STATE_TREE_DIGEST: a digest has 32 bytes')
      args.byte(e.private ? 4 : 3).put(e.known)
    } else args.byte(1).sized(() => args.value(e.value))
  }
  return args
}

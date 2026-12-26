/** For a reader that keeps no state: check what a root has at a path. A small module of its own. */
import { type Answer, lazily, type SeatBinding, TreeModule } from './module.js'
import type { Path } from './value.js'
import { TREE_CHECK_WASM } from './tree-check-wasm.js'

const host = /* @__PURE__ */ lazily('tree-check', TREE_CHECK_WASM, module => new TreeModule(module))
export const preloadTreeCheck = (): Promise<void> => host.preload()
/** Takes `tree-check.wasm` ready compiled, for a runtime that compiles none itself (workerd). */
export const installTreeCheck = (module: WebAssembly.Module): void => host.install(module)

/** What the state with this root has at `path`, which must come from whoever asks, not from whoever answers. */
export const check = (root: Uint8Array, path: Path, proof: Uint8Array): Answer => host.load().check(root, path, proof)

/** The same for several paths in one proof. */
export const checkAll = (root: Uint8Array, paths: readonly Path[], proof: Uint8Array): readonly Answer[] => host.load().checkAll(root, paths, proof)

/** Whether the seat with this record has the device (its key's id), the cohort until `until` (minutes), and any requested subject/handle binding, as `slots` shows (`showSeat`). */
export const seated = (record: Uint8Array, device: Uint8Array, cohort: number, until: number, slots: Uint8Array, bound?: SeatBinding): boolean =>
  host.load().seated(record, device, cohort, until, slots, bound)

export { type Answer, type SeatBinding, WitnessError } from './module.js'
export type { Path, Plain, Step } from './value.js'

/** For a reader that keeps no state: check what a root has at a path. A small module of its own. */
import { type Answer, lazily, TreeModule } from './module.js'
import type { Path } from './value.js'
import { TREE_CHECK_WASM_BASE64 } from './tree-check-wasm.js'

const host = /* @__PURE__ */ lazily('tree-check', TREE_CHECK_WASM_BASE64, module => new TreeModule(module))
export const preloadTreeCheck = (): Promise<void> => host.preload()
/** Takes `tree-check.wasm` ready compiled, for a runtime that compiles none itself (workerd). */
export const installTreeCheck = (module: WebAssembly.Module): void => host.install(module)

/** What the state with this root has at `path`, which must come from whoever asks, not from whoever answers. */
export const check = (root: Uint8Array, path: Path, proof: Uint8Array): Answer => host.load().check(root, path, proof)

/** The same for several paths in one proof. */
export const checkAll = (root: Uint8Array, paths: readonly Path[], proof: Uint8Array): readonly Answer[] => host.load().checkAll(root, paths, proof)

/** Whether the seat with this record has the device (its key's id) and the cohort until `until` (minutes), as `slots` shows (`showSeat`). */
export const seated = (record: Uint8Array, device: Uint8Array, cohort: number, until: number, slots: Uint8Array): boolean =>
  host.load().seated(record, device, cohort, until, slots)

export { type Answer, TreeDeviceError, WitnessError } from './module.js'
export type { Path, Plain, Step } from './value.js'

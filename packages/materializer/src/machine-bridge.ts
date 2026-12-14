import { bytesToHex, sha256Sync, utf8, compileAsyncFirst, instantiateWasm, WasmModuleCache } from '@chronolog/canonical'
import type { ExecutionProfileId, JetRegistry } from '@chronolog/kernel'
import { MerklePageFile, type CasPartition, type ContentAddressedStore, type ReadMerklePageFileResult } from '@chronolog/records'
import { PendingWasmCompileError } from './sandbox-errors.js'

/**
 * Host half of the `chronolog:machine` builtin: a pinned machine emulator (a WebAssembly reactor) that
 * a device-host module steps synchronously from inside the sandbox.
 *
 * The emulator is content: a reactor module named by its CAS hash, run as the pinned machine of a
 * `riscv-linux-v1` derivation. Its only imports are `chronolog_pages` (guest RAM in 4 KiB Merkle
 * pages, faulted in from the content store as the guest touches them); it has no clock, RNG or I/O,
 * so a machine's state is a function of its starting roots and the calls it receives.
 *
 * The builtin is never part of a binding's `builtins` grant: a reducer reaches a machine only through
 * a derivation whose descriptor names the emulator (`ReducerInvocationInput.machine`).
 *
 * Metering: guest cycles are `wasmOps` (the emulator reports them: cooperative metering), charged at
 * `MACHINE_CYCLES_PER_FUEL` cycles per fuel unit; a step never runs past the cycles the remaining fuel
 * affords, so exhaustion lands on the same cycle everywhere. RAM pages are charged per CAS node like
 * `chronolog:pages`, bytes crossing the boundary like any host bridge.
 */

/** What an invocation may run: the emulator modules a derivation descriptor pins. */
export interface MachineGrant {
  /** Emulator module CAS hashes (64 hex) the invocation may open. */
  readonly emulators: readonly string[]
  /** Largest guest RAM an opened machine may have. */
  readonly maxRamBytes: number
}

/** Guest cycles per fuel unit (a fuel unit is ~10k metered WASM instructions; a cycle costs ~50). */
export const MACHINE_CYCLES_PER_FUEL = 200
/**
 * The leaf of a machine's RAM and device-snapshot page files. The emulator hands RAM over in its own
 * 64 KiB pages; stored as 4 KiB leaves, a command that changes a few words of a page adds only the
 * pieces it changed, and zero pieces add nothing.
 */
export const MACHINE_PAGE_SIZE = 4096

export const MACHINE_MODULE_SHIM = `
const _h = globalThis.__chronologHost;
const _open = _h.machineOpen, _step = _h.machineStep, _read9p = _h.machineRead9p, _complete9p = _h.machineComplete9p,
  _vsockPush = _h.machineVsockPush, _vsockDrain = _h.machineVsockDrain, _uart = _h.machineUart, _checkpoint = _h.machineCheckpoint, _close = _h.machineClose;
const _parse = JSON.parse, _stringify = JSON.stringify, _U8 = Uint8Array, _DV = DataView, _isView = ArrayBuffer.isView, _AB = ArrayBuffer, _TypeError = TypeError;
delete _h.machineOpen; delete _h.machineStep; delete _h.machineRead9p; delete _h.machineComplete9p; delete _h.machineVsockPush;
delete _h.machineVsockDrain; delete _h.machineUart; delete _h.machineCheckpoint; delete _h.machineClose;
function _buf(data) {
  if (data instanceof _AB) return data;
  if (_isView(data)) { const c = new _U8(data.byteLength); c.set(new _U8(data.buffer, data.byteOffset, data.byteLength)); return c.buffer; }
  throw new _TypeError('MACHINE_BYTES_INVALID');
}
export function open(options) {
  const id = _open(_stringify(options ?? {}));
  return {
    step(maxCycles, advanceMtime = 0) { return _parse(_step(id, Number(maxCycles), Number(advanceMtime))); },
    read9p() { return new _U8(_read9p(id)); },
    complete9p(bytes) { _complete9p(id, _buf(bytes)); },
    vsockPush(bytes) { _vsockPush(id, _buf(bytes)); },
    vsockDrain() {
      const all = new _U8(_vsockDrain(id));
      const dv = new _DV(all.buffer);
      const out = [];
      for (let o = 0; o < all.byteLength;) { const n = dv.getUint32(o, true); out.push(all.slice(o + 4, o + 4 + n)); o += 4 + n; }
      return out;
    },
    uart() { return new _U8(_uart(id)); },
    checkpoint() { return _parse(_checkpoint(id)); },
    close() { _close(id); },
  };
}
`

/** Normative description of `chronolog:machine@1`: changing any rule changes the pinned builtin id. */
export const MACHINE_BUILTIN_DESCRIPTOR = JSON.stringify({
  builtin: 'chronolog:machine',
  version: 1,
  shim: MACHINE_MODULE_SHIM,
  abi: 'chronolog-machine-reactor/v1: cm_init cm_boot cm_step cm_stop_arg0 cm_stop_arg1 cm_cycles cm_mtime cm_9p_request cm_9p_complete cm_vsock_push cm_vsock_drain cm_uart_drain cm_snapshot cm_commit cm_alloc cm_free cm_out_ptr; imports chronolog_pages only',
  ram: { pageSize: MACHINE_PAGE_SIZE, slot: 0 },
  snapshot: 'device snapshot bytes in a 4 KiB MerklePageFile',
  boot: 'open({ boot }): a fresh machine (no snapshot, no RAM) given cm_boot the bundle bytes of a 4 KiB MerklePageFile',
  metering: { cycles: 'wasmOps', cyclesPerFuel: MACHINE_CYCLES_PER_FUEL, stepClamp: 'affordable cycles', pages: 'per CAS node', bytes: 'hostBytesFuel' },
  stop: ['cycles', 'wfi', 'virtio9p', 'halted', 'fatal', 'virtioMmio9p', 'virtioMmioVsock'],
})
export const MACHINE_BUILTIN_ID = `chronolog:machine@1:${bytesToHex(sha256Sync(utf8(MACHINE_BUILTIN_DESCRIPTOR)))}`

const STOP_KINDS = ['cycles', 'wfi', 'virtio9p', 'halted', 'fatal', 'virtioMmio9p', 'virtioMmioVsock', 'pageMissing', 'pageLost'] as const

/**
 * Resumable page faults (an emulator that exports `cm_resume`): `chronolog_pages.read` answers
 * `PAGE_MISSING` for a node the store does not hold, instead of throwing through the emulator. The
 * emulator then stops cleanly (`pageMissing`: the faulting instruction did not happen) or refuses
 * the host call that needed it (nothing changed), so the host fetches the node and continues the
 * same machine; `pageLost` (`-3` from a host call) means it could not stop cleanly and is unusable.
 * None of this is visible to the guest: a step ends exactly where an uninterrupted one would.
 */
const PAGE_MISSING = -2

/**
 * The most RAM pages a machine records as its working set (`MachineInstance.hotPages`): 4 MiB, the
 * first pages it touched. A resume fetches at most these ahead of the run (docs/LAZY_MEMORY.md, D).
 */
export const MACHINE_HOT_PAGES_MAX = 1024

/**
 * The RAM pages (4 KiB indices, first touched first) a machine read or wrote between opening at
 * `from` and checkpointing to each of `to`. Advice for a later resume from any of those roots,
 * never part of what a step computes: two devices may record different sets and agree on everything else.
 */
export interface MachineWorkingSet {
  readonly from: string | null
  readonly to: readonly string[]
  readonly pages: readonly number[]
}

/** A host call's outcome on a resumable machine: done, refused for a missing page (call it again), or the machine is unusable. */
export type MachineCallOutcome = 'done' | 'missing' | 'lost'

interface ReactorExports {
  readonly memory: WebAssembly.Memory
  cm_alloc(len: number): number
  cm_free(ptr: number, len: number): void
  cm_out_ptr(): number
  cm_init(ptr: number, len: number, profile: number, ramSize: bigint): number
  cm_boot(ptr: number, len: number): number
  cm_step(maxCycles: bigint, advanceMtime: bigint): number
  cm_resume?(maxCycles: bigint): number
  cm_stop_arg0(): bigint
  cm_stop_arg1(): bigint
  cm_cycles(): bigint
  cm_mtime(): bigint
  cm_9p_request(): number
  cm_9p_complete(ptr: number, len: number): number
  cm_vsock_push(ptr: number, len: number): number | undefined
  cm_vsock_drain(): number
  cm_uart_drain(): number
  cm_snapshot(): number
  cm_commit(): number
}

/** Profile id used when resolving native reactor jets from `JetRegistry`. */
export const MACHINE_JET_PROFILE = 'riscv-linux-v1' as ExecutionProfileId

/** Host page callbacks passed to both Wasm and native reactor backends (shared `MerklePageFile` + `FuelMeter`). */
export interface MachinePagesCallbacks {
  open(slot: number): number
  /** Fill `out` starting at byte `offset`; returns bytes read or `-2` (`PAGE_MISSING`). */
  read(handle: number, offset: number, out: Uint8Array): number
  /** Write `data` starting at byte `offset`; returns bytes written or `< 0`. */
  write(handle: number, offset: number, data: Uint8Array): number
  /** Commit dirty pages and return the 64-char hex root string, or `null` on failure. */
  commit(handle: number): string | null
  close(handle: number): number
}

/**
 * Synchronous backend contract for `MachineInstance`: implemented by the canonical Wasm reactor
 * (`WasmMachineReactorBackend`) and by any conforming native jet (e.g. Cranelift RV64GC JIT).
 */
export interface MachineReactorBackend {
  readonly resumable: boolean
  init(snapshot: Uint8Array, profile: number, ramSize: number): number
  boot(bundle: Uint8Array): number
  step(maxCycles: number, advanceMtime: number): number
  resume?(maxCycles: number): number
  stopArg0(): bigint
  stopArg1(): bigint
  cycles(): bigint
  mtime(): bigint
  read9p(): Uint8Array
  complete9p(bytes: Uint8Array): number
  vsockPush(bytes: Uint8Array): number | undefined
  vsockDrain(): Uint8Array
  uartDrain(): Uint8Array
  snapshot(): Uint8Array
  commit(): Uint8Array
  close?(): void
}

/** Input passed to a `ChronologJet` registered under `(emulatorHash, MACHINE_JET_PROFILE)`. */
export interface MachineReactorJetInput {
  readonly pages: MachinePagesCallbacks
  readonly emulatorHash: string
}

class WasmMachineReactorBackend implements MachineReactorBackend {
  readonly #x: ReactorExports
  readonly resumable: boolean

  constructor(module: WebAssembly.Module, pages: MachinePagesCallbacks) {
    this.resumable = WebAssembly.Module.exports(module).some(e => e.name === 'cm_resume')
    const ref: { x?: ReactorExports } = {}
    const mem = (): Uint8Array => new Uint8Array(ref.x!.memory.buffer)
    const imports = {
      open: (slot: number): number => pages.open(slot),
      read: (h: number, offset: number, ptr: number, len: number): number =>
        pages.read(h, offset >>> 0, mem().subarray(ptr, ptr + len)),
      write: (h: number, offset: number, ptr: number, len: number): number =>
        pages.write(h, offset >>> 0, mem().subarray(ptr, ptr + len)),
      commit: (h: number, outPtr: number): number => {
        const root = pages.commit(h)
        if (root === null) return -1
        mem().set(utf8(root), outPtr)
        return root.length
      },
      close: (h: number): number => pages.close(h),
    }
    const instance = instantiateWasm(module, { chronolog_pages: imports })
    ref.x = instance.exports as unknown as ReactorExports
    this.#x = ref.x
  }

  #withInput<T>(bytes: Uint8Array, fn: (ptr: number, len: number) => T): T {
    const n = bytes.byteLength
    const p = this.#x.cm_alloc(n)
    new Uint8Array(this.#x.memory.buffer).set(bytes, p)
    try { return fn(p, n) } finally { this.#x.cm_free(p, n) }
  }

  #out(len: number): Uint8Array {
    const p = this.#x.cm_out_ptr()
    return new Uint8Array(this.#x.memory.buffer).slice(p, p + len)
  }

  init(snapshot: Uint8Array, profile: number, ramSize: number): number {
    return this.#withInput(snapshot, (p, n) => this.#x.cm_init(p, n, profile, BigInt(ramSize)))
  }

  boot(bundle: Uint8Array): number {
    return this.#withInput(bundle, (p, n) => this.#x.cm_boot(p, n))
  }

  step(maxCycles: number, advanceMtime: number): number {
    return this.#x.cm_step(BigInt(maxCycles), BigInt(advanceMtime))
  }

  resume(maxCycles: number): number {
    if (this.#x.cm_resume === undefined) throw new Error('MACHINE_NOT_RESUMABLE')
    return this.#x.cm_resume(BigInt(maxCycles))
  }

  stopArg0(): bigint { return this.#x.cm_stop_arg0() }
  stopArg1(): bigint { return this.#x.cm_stop_arg1() }
  cycles(): bigint { return this.#x.cm_cycles() }
  mtime(): bigint { return this.#x.cm_mtime() }
  read9p(): Uint8Array { return this.#out(this.#x.cm_9p_request()) }
  complete9p(bytes: Uint8Array): number { return this.#withInput(bytes, (p, n) => this.#x.cm_9p_complete(p, n)) }
  vsockPush(bytes: Uint8Array): number | undefined { return this.#withInput(bytes, (p, n) => this.#x.cm_vsock_push(p, n)) }
  vsockDrain(): Uint8Array { return this.#out(this.#x.cm_vsock_drain()) }
  uartDrain(): Uint8Array { return this.#out(this.#x.cm_uart_drain()) }
  snapshot(): Uint8Array { return this.#out(this.#x.cm_snapshot()) }
  commit(): Uint8Array { return this.#out(this.#x.cm_commit()) }
}

const EMULATORS = new WasmModuleCache('machine-emulator')

/** Tests: forget the compiled emulator modules. */
export function clearMachineEmulatorModules(): void {
  EMULATORS.clear()
}

/**
 * The emulator module CAS node `hash` names, compiled once per process. Throws `missing(hash)` when
 * absent. A module past `WASM_SYNC_COMPILE_LIMIT` not compiled yet is never compiled here: it goes
 * is thrown as a `PendingWasmCompileError` (the caller compiles it asynchronously and runs again).
 */
export function machineEmulatorModule(
  cas: Pick<ContentAddressedStore, 'getSync'> & { getSyncView?: ContentAddressedStore['getSyncView'] },
  hash: string,
  missing: (hash: string) => never,
): WebAssembly.Module {
  const cached = EMULATORS.get(hash)
  if (cached !== undefined) return cached
  const node = cas.getSyncView !== undefined ? cas.getSyncView(hash, 'any') : cas.getSync(hash, 'any')
  if (node === null) return missing(hash)
  if (compileAsyncFirst(node.bytes)) {
    const bytes = node.bytes.slice()
    throw new PendingWasmCompileError(async () => { await EMULATORS.compile(hash, () => bytes) }, () => { EMULATORS.compileSync(hash, () => bytes) })
  }
  return EMULATORS.compileSync(hash, () => node.bytes)
}

export interface MachineStepResult {
  readonly kind: typeof STOP_KINDS[number]
  readonly cycles: number
  readonly mtime: number
  readonly wakeAtMtime?: number | null
  readonly exitCode?: number
  readonly reqLen?: number
  readonly pendingTx?: number
  /** `pageMissing` / `pageLost`: the RAM page index. Never seen by the guest. */
  readonly page?: number
}

export interface MachineOpenOptions {
  readonly cas: ContentAddressedStore
  readonly partition: CasPartition
  readonly readPartitions: readonly CasPartition[]
  /** Canonical WebAssembly reactor module (optional when `jetRegistry` resolves a native backend for `emulatorHash`). */
  readonly module?: WebAssembly.Module
  /** Canonical CAS hash of the emulator module (used for `JetRegistry` resolution). */
  readonly emulatorHash?: string
  /** Optional local accelerator registry (bypassed when `auditMode` is true). */
  readonly jetRegistry?: JetRegistry
  /** When true, always execute the canonical WebAssembly reactor even if a jet is registered. */
  readonly auditMode?: boolean
  readonly snapshotRoot: string | null
  readonly ramRoot: string | null
  /**
   * A fresh machine booted from a bundle (`[fw_len][img_len][initrd_len][args_len][fw][img][initrd][args]`,
   * little-endian u32 lengths, as a page file in the store) instead of restored: how a machine image
   * is made by a derivation. Exclusive with `snapshotRoot` and `ramRoot`.
   */
  readonly bootRoot?: string | null
  readonly profile: number
  readonly ramSize: number
  readonly onMissingCas: (hash: string, parent?: string) => never
  /** Whole page files already streamed asynchronously for this invocation (boot bundle, device snapshot). */
  readonly preloadedFiles?: ReadonlyMap<string, ReadMerklePageFileResult>
  /** Replay the exact per-node read metering for a preloaded page file so warm and cold runs charge identically. */
  readonly onPreloadedRead?: (bytes: number) => void
  /** Called when a whole page-file read (`snapshotRoot` / `bootRoot`) misses a node synchronously. */
  readonly onMissingPageFile?: (root: string, hash: string, parent?: string) => never
}

function toSafe(v: bigint, what: string): number {
  if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error(`MACHINE_${what}_OUT_OF_RANGE`)
  return Number(v)
}

/** One open machine. Calls touching the content store run inside the caller's meter. */
export class MachineInstance {
  readonly #backend: MachineReactorBackend
  readonly #options: MachineOpenOptions
  /** The emulator stops for a missing page instead of failing (`cm_resume`). */
  readonly resumable: boolean
  /** True when this instance is running on a registered native jet rather than the Wasm reactor. */
  readonly jetted: boolean
  /** The missing-node error the last refused read raised, for the host to throw once the call ends. */
  #miss: unknown = null
  #missing = false
  #closed = false
  /** RAM pages read or written, first touched first, up to `MACHINE_HOT_PAGES_MAX`. Never seen by the guest. */
  readonly #touched = new Set<number>()

  constructor(options: MachineOpenOptions) {
    this.#options = options
    const ram: { file: MerklePageFile | null } = { file: null }
    const pages: MachinePagesCallbacks = {
      open: (slot: number): number => {
        if (slot !== 0) return -1
        ram.file = this.#pageFile(options.ramRoot)
        return 1
      },
      // RAM past the end of the image is zero (`readInto` zero-fills; a missing node throws)
      read: (_h: number, offset: number, out: Uint8Array): number => {
        if (ram.file === null) return -1
        this.#touch(offset >>> 0, out.byteLength)
        this.#missing = false
        try {
          ram.file.readInto(offset >>> 0, out)
        } catch (e) {
          // A node the store lacks: the emulator stops cleanly; the host fetches it and continues
          if (!this.resumable || !this.#missing) throw e
          this.#miss = e
          return PAGE_MISSING
        }
        return out.byteLength
      },
      write: (_h: number, offset: number, data: Uint8Array): number => {
        if (ram.file === null) return -1
        this.#touch(offset >>> 0, data.byteLength)
        ram.file.writeFrom(offset >>> 0, data)
        return data.byteLength
      },
      commit: (): string | null => {
        if (ram.file === null) return null
        return ram.file.commit()
      },
      close: (): number => 0,
    }

    let backend: MachineReactorBackend | null = null
    let jetted = false
    if (options.jetRegistry !== undefined && options.emulatorHash !== undefined && options.auditMode !== true) {
      const jet = options.jetRegistry.resolve(options.emulatorHash, { profileId: MACHINE_JET_PROFILE })
      if (jet !== null) {
        const outcome = jet.invoke({ pages, emulatorHash: options.emulatorHash } satisfies MachineReactorJetInput, undefined)
        if (outcome instanceof Promise) throw new Error('MACHINE_JET_MUST_BE_SYNCHRONOUS')
        backend = outcome.value as MachineReactorBackend
        jetted = true
      }
    }
    if (backend === null) {
      if (options.module === undefined) throw new Error('MACHINE_MODULE_REQUIRED')
      backend = new WasmMachineReactorBackend(options.module, pages)
    }
    this.#backend = backend
    this.resumable = backend.resumable
    this.jetted = jetted

    const snapshot = options.snapshotRoot === null ? new Uint8Array(0) : this.#readPageFile(options.snapshotRoot)
    const rc = this.#backend.init(snapshot, options.profile, options.ramSize)
    if (rc !== 0 && this.#miss !== null) {
      this.close()
      throw this.takeMiss()
    }
    if (rc !== 0) {
      this.close()
      throw new Error(`MACHINE_RESTORE_FAILED:${rc}`)
    }
    if (options.bootRoot != null) {
      const bundle = this.#readPageFile(options.bootRoot)
      const booted = this.#backend.boot(bundle)
      if (booted !== 0) {
        this.close()
        throw new Error(`MACHINE_BOOT_FAILED:${booted}`)
      }
    }
  }

  #pageFile(root: string | null): MerklePageFile {
    return new MerklePageFile({
      dbRoot: root,
      cas: this.#options.cas,
      partition: this.#options.partition,
      allowedReadPartitions: this.#options.readPartitions,
      pageSize: MACHINE_PAGE_SIZE,
      onMissingCas: (hash, parent) => {
        this.#missing = true
        return this.#options.onMissingCas(hash, parent)
      },
    })
  }

  #readPageFile(root: string): Uint8Array {
    const preloaded = this.#options.preloadedFiles?.get(root)
    if (preloaded !== undefined) {
      for (const size of preloaded.readSizes) this.#options.onPreloadedRead?.(size)
      return preloaded.bytes
    }
    const onMissing = this.#options.onMissingPageFile !== undefined
      ? (hash: string, parent?: string): never => this.#options.onMissingPageFile!(root, hash, parent)
      : (hash: string, parent?: string): never => {
          this.#missing = true
          return this.#options.onMissingCas(hash, parent)
        }
    const file = new MerklePageFile({
      dbRoot: root,
      cas: this.#options.cas,
      partition: this.#options.partition,
      allowedReadPartitions: this.#options.readPartitions,
      pageSize: MACHINE_PAGE_SIZE,
      onMissingCas: onMissing,
    })
    return file.readRange(0, file.byteLength)
  }

  #touch(offset: number, length: number): void {
    if (length <= 0) return
    const last = Math.floor((offset + length - 1) / MACHINE_PAGE_SIZE)
    for (let page = Math.floor(offset / MACHINE_PAGE_SIZE); page <= last && this.#touched.size < MACHINE_HOT_PAGES_MAX; page++) this.#touched.add(page)
  }

  /** The RAM root this machine was opened at (`null`: booted, or opened without RAM). */
  get ramRoot(): string | null { return this.#options.ramRoot }

  /** The RAM pages it touched so far (`MachineWorkingSet.pages`), first touched first. */
  hotPages(): readonly number[] { return [...this.#touched] }

  get cycles(): number { return toSafe(this.#backend.cycles(), 'CYCLES') }

  step(maxCycles: number, advanceMtime: number): MachineStepResult {
    return this.#stop(this.#backend.step(maxCycles, advanceMtime))
  }

  /** After `pageMissing`, once the store holds the node: the rest of that step, `maxCycles` being what it had left. */
  resume(maxCycles: number): MachineStepResult {
    if (!this.resumable || this.#backend.resume === undefined) throw new Error('MACHINE_NOT_RESUMABLE')
    return this.#stop(this.#backend.resume(maxCycles))
  }

  /** The error the missing node raised (a `MissingDependencyError` from `onMissingCas`), once. */
  takeMiss(): unknown {
    const miss = this.#miss ?? new Error('MACHINE_PAGE_LOST')
    this.#miss = null
    return miss
  }

  #stop(tag: number): MachineStepResult {
    const kind = STOP_KINDS[tag] ?? 'fatal'
    const a0 = this.#backend.stopArg0()
    const a1 = this.#backend.stopArg1()
    return {
      kind,
      cycles: toSafe(this.#backend.cycles(), 'CYCLES'),
      mtime: toSafe(this.#backend.mtime(), 'MTIME'),
      ...(kind === 'wfi' ? { wakeAtMtime: a1 === 1n ? toSafe(a0, 'MTIME') : null } : {}),
      ...(kind === 'halted' ? { exitCode: Number(BigInt.asIntN(32, a0)) } : {}),
      ...(kind === 'virtioMmio9p' ? { reqLen: Number(a0) } : {}),
      ...(kind === 'virtioMmioVsock' ? { pendingTx: Number(a0) } : {}),
      ...(kind === 'pageMissing' || kind === 'pageLost' ? { page: Number(a0) } : {}),
    }
  }

  #outcome(rc: number | undefined): MachineCallOutcome {
    if (rc === -2) return 'missing'
    if (rc === -3) return 'lost'
    return 'done'
  }

  read9p(): Uint8Array { return this.#backend.read9p() }
  complete9p(bytes: Uint8Array): MachineCallOutcome {
    const rc = this.#backend.complete9p(bytes)
    if (rc === -1) throw new Error('MACHINE_9P_NOT_PENDING')
    return this.#outcome(rc)
  }
  vsockPush(bytes: Uint8Array): MachineCallOutcome { return this.#outcome(this.#backend.vsockPush(bytes)) }
  /** `[u32 len][packet]*` */
  vsockDrain(): Uint8Array { return this.#backend.vsockDrain() }
  uart(): Uint8Array { return this.#backend.uartDrain() }

  /** Store the machine: the device snapshot as a page file, RAM's changed pages. Both roots. */
  checkpoint(): { readonly snapshot: string; readonly ramRoot: string } {
    const snap = this.#backend.snapshot()
    const file = this.#pageFile(null)
    file.writeFrom(0, snap)
    const snapshot = file.commit()
    const root = this.#backend.commit()
    if (root.byteLength !== 64) throw new Error('MACHINE_RAM_COMMIT_FAILED')
    return { snapshot, ramRoot: new TextDecoder().decode(root) }
  }

  /** Release any native backend resources held by this machine. Safe to call repeatedly. */
  close(): void {
    if (this.#closed) return
    this.#closed = true
    this.#backend.close?.()
  }
}

/** One fuel charge a machine call made: `[resource, delta, unscheduled units]`, or `['$latch']` (exhaust the meter). */
export type MachineCharge = readonly [resource: string, delta: number, units: number | null]

/** A machine call that finished: replayed (its result, its charges) when the invocation runs again. */
export interface LoggedMachineCall {
  readonly name: string
  /** What the call was asked (a replay that asks otherwise has diverged). */
  readonly key: string
  readonly result: unknown
  readonly charges: readonly MachineCharge[]
}

/** A call a missing node stopped: what it charged so far, and what continuing it needs. */
export interface PendingMachineCall {
  readonly index: number
  readonly name: string
  readonly key: string
  readonly id: number
  readonly charges: MachineCharge[]
  /** `step`: the cycles it may run in all, and the cycle count it started at. */
  readonly budget?: number
  readonly before?: number
}

/**
 * The machine calls of one top-level invocation, across the attempts its missing nodes cost
 * (`QuickJsSandbox.#invokeTop`). An attempt runs the reducer again from the start; every machine
 * call it repeats is answered from here, with the same charges, and the open machines stay live. The
 * call a missing node stopped continues where it stopped (`MachineInstance.resume`, or the refused
 * host call again), so an attempt costs the reducer's own JS, never the guest's cycles again. The
 * result, the charges in their order and the meter at every call are the uninterrupted run's.
 */
export class MachineCallLog {
  calls: LoggedMachineCall[] = []
  readonly live = new Map<number, MachineInstance>()
  /** Whole immutable page files streamed asynchronously across attempts of one invocation. */
  readonly preloadedFiles = new Map<string, ReadMerklePageFileResult>()
  pending: PendingMachineCall | null = null
  nextId = 1
  /** What each checkpointed machine touched (`MachineWorkingSet`), by handle, reported once the invocation ends. */
  readonly workingSets = new Map<number, MachineWorkingSet>()

  /** Forget everything: the next attempt runs every call afresh (a machine that could not stop cleanly). */
  reset(): void {
    for (const m of this.live.values()) m.close()
    this.workingSets.clear()
    this.calls = []
    this.live.clear()
    this.pending = null
    this.nextId = 1
  }
}

/** A replay that asked a different machine call than the attempt before: the log is reset; run again. */
export class MachineReplayDivergedError extends Error {
  constructor(detail: string) {
    super(`MACHINE_REPLAY_DIVERGED:${detail}`)
    this.name = 'MachineReplayDivergedError'
  }
}

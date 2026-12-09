import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { MerklePageFile, type CasPartition, type ContentAddressedStore } from '@chronolog/records'

/**
 * Host half of the `chronolog:machine` builtin: a pinned machine emulator (a WebAssembly reactor) that
 * a device-host module steps synchronously from inside the sandbox.
 *
 * The emulator is content: a reactor module named by its CAS hash, run as the pinned machine of a
 * `riscv-linux-v1` derivation. Its only imports are `chronolog_pages` (guest RAM as 64 KiB Merkle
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
/** Machine RAM pages: the emulator's 64 KiB page. */
export const MACHINE_PAGE_SIZE = 65536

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
  snapshot: 'device snapshot bytes in a 64 KiB MerklePageFile',
  metering: { cycles: 'wasmOps', cyclesPerFuel: MACHINE_CYCLES_PER_FUEL, stepClamp: 'affordable cycles', pages: 'per CAS node', bytes: 'hostBytesFuel' },
  stop: ['cycles', 'wfi', 'virtio9p', 'halted', 'fatal', 'virtioMmio9p', 'virtioMmioVsock'],
})
export const MACHINE_BUILTIN_ID = `chronolog:machine@1:${bytesToHex(sha256Sync(utf8(MACHINE_BUILTIN_DESCRIPTOR)))}`

const STOP_KINDS = ['cycles', 'wfi', 'virtio9p', 'halted', 'fatal', 'virtioMmio9p', 'virtioMmioVsock'] as const

interface ReactorExports {
  readonly memory: WebAssembly.Memory
  cm_alloc(len: number): number
  cm_free(ptr: number, len: number): void
  cm_out_ptr(): number
  cm_init(ptr: number, len: number, profile: number, ramSize: bigint): number
  cm_step(maxCycles: bigint, advanceMtime: bigint): number
  cm_stop_arg0(): bigint
  cm_stop_arg1(): bigint
  cm_cycles(): bigint
  cm_mtime(): bigint
  cm_9p_request(): number
  cm_9p_complete(ptr: number, len: number): number
  cm_vsock_push(ptr: number, len: number): void
  cm_vsock_drain(): number
  cm_uart_drain(): number
  cm_snapshot(): number
  cm_commit(): number
}

const compiled = new Map<string, WebAssembly.Module>()

/** The emulator module CAS node `hash` names, compiled once per process. Throws `missing(hash)` when absent. */
export function machineEmulatorModule(cas: Pick<ContentAddressedStore, 'getSync'>, hash: string, missing: (hash: string) => never): WebAssembly.Module {
  const cached = compiled.get(hash)
  if (cached !== undefined) return cached
  const node = cas.getSync(hash, 'any')
  if (node === null) return missing(hash)
  const mod = new WebAssembly.Module(node.bytes as Uint8Array<ArrayBuffer>)
  compiled.set(hash, mod)
  return mod
}

export interface MachineStepResult {
  readonly kind: typeof STOP_KINDS[number]
  readonly cycles: number
  readonly mtime: number
  readonly wakeAtMtime?: number | null
  readonly exitCode?: number
  readonly reqLen?: number
  readonly pendingTx?: number
}

export interface MachineOpenOptions {
  readonly cas: ContentAddressedStore
  readonly partition: CasPartition
  readonly readPartitions: readonly CasPartition[]
  readonly module: WebAssembly.Module
  readonly snapshotRoot: string | null
  readonly ramRoot: string | null
  readonly profile: number
  readonly ramSize: number
  readonly onMissingCas: (hash: string, parent?: string) => never
}

function toSafe(v: bigint, what: string): number {
  if (v > BigInt(Number.MAX_SAFE_INTEGER)) throw new Error(`MACHINE_${what}_OUT_OF_RANGE`)
  return Number(v)
}

/** One open machine. Calls touching the content store run inside the caller's meter. */
export class MachineInstance {
  readonly #x: ReactorExports
  readonly #options: MachineOpenOptions

  constructor(options: MachineOpenOptions) {
    this.#options = options
    const ram: { file: MerklePageFile | null } = { file: null }
    const mem = (): Uint8Array => new Uint8Array(this.#x.memory.buffer)
    const pages = {
      open: (slot: number): number => {
        if (slot !== 0) return -1
        ram.file = this.#pageFile(options.ramRoot)
        return 1
      },
      // RAM past the end of the image is zero (`readInto` zero-fills; a missing node throws)
      read: (_h: number, offset: number, ptr: number, len: number): number => {
        if (ram.file === null) return -1
        ram.file.readInto(offset >>> 0, mem().subarray(ptr, ptr + len))
        return len
      },
      write: (_h: number, offset: number, ptr: number, len: number): number => {
        if (ram.file === null) return -1
        ram.file.writeFrom(offset >>> 0, mem().subarray(ptr, ptr + len))
        return len
      },
      commit: (_h: number, outPtr: number): number => {
        if (ram.file === null) return -1
        const root = ram.file.commit()
        mem().set(utf8(root), outPtr)
        return root.length
      },
      close: (): number => 0,
    }
    const instance = new WebAssembly.Instance(options.module, { chronolog_pages: pages })
    this.#x = instance.exports as unknown as ReactorExports
    const snapshot = options.snapshotRoot === null ? new Uint8Array(0) : this.#readPageFile(options.snapshotRoot)
    const rc = this.#withInput(snapshot, (p, n) => this.#x.cm_init(p, n, options.profile, BigInt(options.ramSize)))
    if (rc !== 0) throw new Error(`MACHINE_RESTORE_FAILED:${rc}`)
  }

  #pageFile(root: string | null): MerklePageFile {
    return new MerklePageFile({
      dbRoot: root,
      cas: this.#options.cas,
      partition: this.#options.partition,
      allowedReadPartitions: this.#options.readPartitions,
      pageSize: MACHINE_PAGE_SIZE,
      onMissingCas: (hash, parent) => this.#options.onMissingCas(hash, parent),
    })
  }

  #readPageFile(root: string): Uint8Array {
    const file = this.#pageFile(root)
    return file.readRange(0, file.byteLength)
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

  get cycles(): number { return toSafe(this.#x.cm_cycles(), 'CYCLES') }

  step(maxCycles: number, advanceMtime: number): MachineStepResult {
    const tag = this.#x.cm_step(BigInt(maxCycles), BigInt(advanceMtime))
    const kind = STOP_KINDS[tag] ?? 'fatal'
    const a0 = this.#x.cm_stop_arg0()
    const a1 = this.#x.cm_stop_arg1()
    return {
      kind,
      cycles: toSafe(this.#x.cm_cycles(), 'CYCLES'),
      mtime: toSafe(this.#x.cm_mtime(), 'MTIME'),
      ...(kind === 'wfi' ? { wakeAtMtime: a1 === 1n ? toSafe(a0, 'MTIME') : null } : {}),
      ...(kind === 'halted' ? { exitCode: Number(BigInt.asIntN(32, a0)) } : {}),
      ...(kind === 'virtioMmio9p' ? { reqLen: Number(a0) } : {}),
      ...(kind === 'virtioMmioVsock' ? { pendingTx: Number(a0) } : {}),
    }
  }

  read9p(): Uint8Array { return this.#out(this.#x.cm_9p_request()) }
  complete9p(bytes: Uint8Array): void {
    if (this.#withInput(bytes, (p, n) => this.#x.cm_9p_complete(p, n)) !== 0) throw new Error('MACHINE_9P_NOT_PENDING')
  }
  vsockPush(bytes: Uint8Array): void { this.#withInput(bytes, (p, n) => this.#x.cm_vsock_push(p, n)) }
  /** `[u32 len][packet]*` */
  vsockDrain(): Uint8Array { return this.#out(this.#x.cm_vsock_drain()) }
  uart(): Uint8Array { return this.#out(this.#x.cm_uart_drain()) }

  /** Store the machine: the device snapshot as a page file, RAM's changed pages. Both roots. */
  checkpoint(): { readonly snapshot: string; readonly ramRoot: string } {
    const snap = this.#out(this.#x.cm_snapshot())
    const file = this.#pageFile(null)
    file.writeFrom(0, snap)
    const snapshot = file.commit()
    const root = this.#out(this.#x.cm_commit())
    if (root.byteLength !== 64) throw new Error('MACHINE_RAM_COMMIT_FAILED')
    return { snapshot, ramRoot: new TextDecoder().decode(root) }
  }
}

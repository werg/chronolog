/**
 * Canonical fixed binary encoding of a resident process's checkpoint state, matching
 * `proofs/system/core/src/state_format.rs` byte for byte.
 *
 * Security invariant (docs/WASM_NATIVE_NEXT.md, Part 3):
 * Any field present in a checkpoint that this binary format cannot represent MUST throw
 * `JOB_SLICE_UNSUPPORTED_FIELD:<name>`, refusing the proof by name.
 */
import { base64ToBytes, bytesToBase64, bytesToHex, compareCodePoints, concatBytes, decodeCanonicalCbor, decodeUtf8, DEFAULT_DECODE_LIMITS, encodeCanonicalCbor, hexToBytes, sha256Sync, utf8 } from '@chronolog/canonical'
import { casRef, computeCasHash, parseCasRef, readBlobDag, tryDecodeMerklePageManifest, type CasPartition, type ContentAddressedStore } from '@chronolog/records'
import type { StoredContent } from './paged-file.js'
import type { StoredSignals } from './process-signals.js'
import type { StoredWasiExt } from './wasi-ext.js'
import type { StoredTerminal } from './wasi-tty.js'
import type { StoredMerkleCheckpoint } from './wasi-proc-v3-quantum.js'
import { decodeLinkRow, encodeLinkRow } from './wasm-continuation-prototype.js'
import type { DynamicLinkState } from './wasm-dynamic-linking.js'
import { MissingDependencyError } from './sandbox-errors.js'

export const PROCESS_STATE_VERSION = 2
const HOST_STATE_DOMAIN = utf8('chronolog-wasm-host-state/v2\0')
const PROCESS_STATE_DOMAIN = utf8('chronolog-wasm-state/v2\0')
const RUNTIME_GLOBALS = 16

const BUILTIN_FD_CODES: Readonly<Record<string, number>> = {
  stdin: 1, stdout: 2, stderr: 3, preopen: 4, chronolog: 5, device: 6,
}

// Strict allowlists for every checkpoint object. Adding any new field to the runtime checkpoint
// without adding it here causes an immediate named refusal.
const ALLOWED_CHECKPOINT_KEYS = new Set([
  'format', 'commitment', 'entry', 'argsBase64', 'fuelPolicy', 'maxFuel', 'quantumFuel',
  'index', 'cumulativeFuelUsed', 'memoryRoot', 'memoryBytes', 'stackRoot', 'globalsBase64',
  'linkRoot', 'tmpRoot', 'wasiState', 'wasiStateRoot',
])
const ALLOWED_HOST_KEYS = new Set([
  'args', 'env', 'stdinBase64', 'stdinOffset', 'stdoutBase64', 'stderrBase64',
  'stdoutDropped', 'stderrDropped', 'rngCounter', 'inbox', 'overlayFiles', 'deletedPaths',
  'overlayDirs', 'flushedPaths', 'modes', 'times', 'changedNs', 'openFds', 'ext', 'aliases',
  'nextFd', 'terminal', 'stdinNonblock', 'symlinks', 'inodes', 'inodesChosen', 'locks', 'pollSince',
])
const ALLOWED_OPEN_FD_KEYS = new Set([
  'builtin', 'fd', 'path', 'name', 'readOnly', 'offset', 'writable', 'writeOnly', 'append',
  'dirty', 'content', 'contentOf', 'directory', 'detached',
])
const ALLOWED_EXT_KEYS = new Set([
  'handles', 'mappings', 'nonblock', 'cloexec', 'cwd', 'cwdName', 'umask', 'signals',
])
const ALLOWED_TERMINAL_KEYS = new Set([
  'termios', 'lineBase64', 'eofs', 'breaks', 'literals', 'lineLiterals', 'next', 'group', 'session',
])
const ALLOWED_SIGNALS_KEYS = new Set(['caught', 'ignored', 'blocked', 'pending'])
const ALLOWED_MAP_KEYS = new Set(['addr', 'len', 'prot', 'offset', 'shared', 'region', 'behind'])

function assertAllowedKeys(obj: Readonly<Record<string, unknown>>, allowed: ReadonlySet<string>, prefix: string): void {
  for (const key of Object.keys(obj)) {
    if (obj[key] !== undefined && !allowed.has(key)) {
      throw new Error(`JOB_SLICE_UNSUPPORTED_FIELD:${prefix}${key}`)
    }
  }
}

class BinWriter {
  #buf = new Uint8Array(256)
  #len = 0
  #grow(need: number): void {
    if (this.#len + need <= this.#buf.byteLength) return
    let next = this.#buf.byteLength * 2
    while (next < this.#len + need) next *= 2
    const buf = new Uint8Array(next)
    buf.set(this.#buf.subarray(0, this.#len))
    this.#buf = buf
  }
  u8(v: number): void { this.#grow(1); this.#buf[this.#len++] = v & 0xff }
  bool(v: boolean): void { this.u8(v ? 1 : 0) }
  u32(v: number): void {
    this.#grow(4)
    new DataView(this.#buf.buffer, this.#buf.byteOffset + this.#len, 4).setUint32(0, v >>> 0, true)
    this.#len += 4
  }
  i32(v: number): void {
    this.#grow(4)
    new DataView(this.#buf.buffer, this.#buf.byteOffset + this.#len, 4).setInt32(0, v | 0, true)
    this.#len += 4
  }
  u64(v: bigint | number): void {
    this.#grow(8)
    new DataView(this.#buf.buffer, this.#buf.byteOffset + this.#len, 8).setBigUint64(0, typeof v === 'bigint' ? v : BigInt(v), true)
    this.#len += 8
  }
  i64(v: bigint | number): void {
    this.#grow(8)
    new DataView(this.#buf.buffer, this.#buf.byteOffset + this.#len, 8).setBigInt64(0, typeof v === 'bigint' ? v : BigInt(v), true)
    this.#len += 8
  }
  raw(b: Uint8Array): void { this.#grow(b.byteLength); this.#buf.set(b, this.#len); this.#len += b.byteLength }
  digest(d: Uint8Array): void {
    if (d.byteLength !== 32) throw new Error('JOB_SLICE_INVALID_DIGEST')
    this.raw(d)
  }
  bytes(b: Uint8Array): void { this.u32(b.byteLength); this.raw(b) }
  str(s: string): void { this.bytes(utf8(s)) }
  optStr(s: string | null | undefined): void {
    if (s === undefined || s === null) { this.u8(0) } else { this.u8(1); this.str(s) }
  }
  optI32(v: number | undefined): void {
    if (v === undefined) { this.u8(0) } else { this.u8(1); this.i32(v) }
  }
  optU32(v: number | undefined): void {
    if (v === undefined) { this.u8(0) } else { this.u8(1); this.u32(v) }
  }
  optU64(v: bigint | number | undefined): void {
    if (v === undefined) { this.u8(0) } else { this.u8(1); this.u64(v) }
  }
  optDigest(d: Uint8Array | undefined): void {
    if (d === undefined) { this.u8(0) } else { this.u8(1); this.digest(d) }
  }
  u32Vec(v: readonly number[]): void { this.u32(v.length); for (const x of v) this.u32(x) }
  contentRef(c: StoredContent): void {
    const paged = 'pageRoot' in c
    const ref = paged ? c.pageRoot : c.ref
    this.digest(hexToBytes(parseCasRef(ref)))
    this.u64(c.size)
    this.u64(c.stored)
    this.u8((paged ? 1 : 0) | (c.program === true ? 2 : 0))
  }
  finish(): Uint8Array { return this.#buf.slice(0, this.#len) }
}

const byNum = (a: number, b: number): number => a - b

export interface EncodedProcessState {
  readonly stateBytes: Uint8Array
  readonly hostBytes: Uint8Array
  readonly hostDigest: Uint8Array
  readonly stateName: Uint8Array
}

/** Encodes a minimal canonical v2 `HostProcessState` for a plain stdio-only job (no files, `/tmp`, libraries, terminal, signals, locks, or mappings). */
export function encodePlainHostProcessState(unread: Uint8Array, stdoutTotal: bigint, stderrTotal: bigint): Uint8Array {
  const hw = new BinWriter()
  hw.u8(PROCESS_STATE_VERSION)
  hw.bytes(unread)
  hw.u64(stdoutTotal)
  hw.u64(stderrTotal)
  hw.bool(false) // stdinNonblock
  hw.u8(0) // terminal: None
  hw.u8(0) // link: None
  hw.optStr('/') // cwd
  hw.optStr(undefined) // cwdName
  hw.u32(0o022) // umask
  hw.u32(0) // nextFd
  hw.u32(0) // aliases
  hw.u32(0) // nonblock
  hw.u32(0) // cloexec
  hw.u32(0) // openFds
  hw.u32(0) // overlayFiles
  hw.u32(0) // deletedPaths
  hw.u32(0) // overlayDirs
  hw.u32(0) // flushedPaths
  hw.u32(0) // modes
  hw.u32(0) // times
  hw.u32(0) // symlinks
  hw.u32(0) // inodes
  hw.u64(0n) // inodesChosen
  hw.optDigest(undefined) // tmpRoot
  hw.u32(0) // locks
  hw.optU64(undefined) // changedNs
  hw.u64(0n) // rngCounter
  hw.optU64(undefined) // pollSince
  hw.u8(0) // signals: None
  hw.u32(0) // mappings
  return hw.finish()
}

/**
 * Encodes a runtime `StoredMerkleCheckpoint` into the exact canonical binary `ProcessState` matching
 * `proofs/system/core/src/state_format.rs`. Refuses any unsupported or unknown checkpoint field by name.
 */
export async function encodeCheckpointProcessState(
  cas: ContentAddressedStore,
  checkpointRef: string,
  salt: Uint8Array = new Uint8Array(32),
  partition: CasPartition = 'public',
): Promise<EncodedProcessState> {
  const getBytes = async (hash: string): Promise<Uint8Array> =>
    (await cas.get(hash, partition))?.bytes ?? Promise.reject(new MissingDependencyError(hash, 'cas'))

  const cpRaw = JSON.parse(new TextDecoder().decode(await getBytes(parseCasRef(checkpointRef)))) as StoredMerkleCheckpoint & Record<string, unknown>
  assertAllowedKeys(cpRaw, ALLOWED_CHECKPOINT_KEYS, 'checkpoint.')

  if (cpRaw.memoryRoot === undefined || cpRaw.stackRoot === undefined || cpRaw.globalsBase64 === undefined || cpRaw.memoryBytes === undefined) {
    throw new Error('JOB_SLICE_UNSUPPORTED_FIELD:checkpoint.missing_image')
  }
  let hostObj: (NonNullable<StoredMerkleCheckpoint['wasiState']> & Record<string, unknown>) | undefined
  if (cpRaw.wasiStateRoot !== undefined) {
    const hostBytes = await readBlobDag(cas, parseCasRef(cpRaw.wasiStateRoot), partition)
    if (hostBytes === null) throw new MissingDependencyError(parseCasRef(cpRaw.wasiStateRoot), 'cas')
    hostObj = JSON.parse(new TextDecoder().decode(hostBytes)) as NonNullable<StoredMerkleCheckpoint['wasiState']> & Record<string, unknown>
  } else {
    hostObj = cpRaw.wasiState as (NonNullable<StoredMerkleCheckpoint['wasiState']> & Record<string, unknown>) | undefined
  }
  if (hostObj === undefined) throw new Error('JOB_SLICE_UNSUPPORTED_FIELD:checkpoint.missing_wasiState')
  assertAllowedKeys(hostObj, ALLOWED_HOST_KEYS, 'wasiState.')

  if (hostObj.inbox.length > 0) throw new Error('JOB_SLICE_UNSUPPORTED_FIELD:wasiState.inbox')

  // Memory manifest hash
  const memNode = await cas.get(parseCasRef(cpRaw.memoryRoot), partition)
  if (memNode === null) throw new MissingDependencyError(parseCasRef(cpRaw.memoryRoot), 'cas')
  const memManifest = tryDecodeMerklePageManifest(memNode.bytes, memNode.links)
  if (memManifest === null || memManifest.pageSize !== 4096) throw new Error('JOB_SLICE_MEMORY')
  const memoryName = hexToBytes(computeCasHash(memNode.bytes, memNode.links))

  const frames = await getBytes(parseCasRef(cpRaw.stackRoot))
  const allGlobals = base64ToBytes(cpRaw.globalsBase64)
  const mainGlobals = allGlobals.slice(0, Math.max(0, allGlobals.length - RUNTIME_GLOBALS))

  // Decode linkRoot (canonical CBOR `[encodeLinkRow(...), sideProgramRefs]`) if present
  let linkState: {
    readonly state: DynamicLinkState
    readonly moduleGlobals: readonly Uint8Array[]
  } | undefined
  if (cpRaw.linkRoot !== undefined) {
    const linkBytes = await getBytes(parseCasRef(cpRaw.linkRoot))
    const decoded = decodeCanonicalCbor(linkBytes, DEFAULT_DECODE_LIMITS) as unknown[]
    if (!Array.isArray(decoded) || decoded.length !== 2 || !(decoded[0] instanceof Uint8Array) || !Array.isArray(decoded[1])) {
      throw new Error('JOB_SLICE_INVALID_LINK_ROOT')
    }
    const linkRow = decoded[0]
    const linkModules = decoded[1] as string[]
    const { state, globals } = decodeLinkRow(linkRow)
    if (linkModules.length !== state.modules.length) {
      throw new Error('JOB_SLICE_INVALID_LINK_ROOT')
    }
    linkState = { state, moduleGlobals: globals }
  }

  // Encode HostProcessState
  const hw = new BinWriter()
  hw.u8(PROCESS_STATE_VERSION)
  // 1. Streams & terminal
  const unread = base64ToBytes(hostObj.stdinBase64).subarray(hostObj.stdinOffset)
  hw.bytes(unread)
  const stdoutBytes = base64ToBytes(hostObj.stdoutBase64)
  const stderrBytes = base64ToBytes(hostObj.stderrBase64)
  hw.u64(BigInt(stdoutBytes.byteLength) + BigInt(hostObj.stdoutDropped ?? 0))
  hw.u64(BigInt(stderrBytes.byteLength) + BigInt(hostObj.stderrDropped ?? 0))
  hw.bool(hostObj.stdinNonblock === true)

  const term = hostObj.terminal as (StoredTerminal & Record<string, unknown>) | undefined
  if (term === undefined) {
    hw.u8(0)
  } else {
    assertAllowedKeys(term, ALLOWED_TERMINAL_KEYS, 'wasiState.terminal.')
    hw.u8(1)
    hw.u32(term.termios.iflag)
    hw.u32(term.termios.oflag)
    hw.u32(term.termios.cflag)
    hw.u32(term.termios.lflag)
    for (let i = 0; i < 32; i++) hw.u8(term.termios.cc[i] ?? 0)
    hw.bytes(base64ToBytes(term.lineBase64))
    hw.u32Vec(term.eofs)
    hw.u32Vec(term.breaks)
    hw.u32Vec(term.literals ?? [])
    hw.u32Vec(term.lineLiterals ?? [])
    hw.bool(term.next === true)
    hw.u32(term.group ?? 1)
    hw.u32(term.session ?? 1)
  }

  // 2. Dynamic linker & libraries
  if (linkState === undefined) {
    hw.u8(0)
  } else {
    const { state: ls, moduleGlobals } = linkState
    hw.u8(1)
    hw.u32(ls.tableSize)
    hw.u32(ls.errorBuffer)
    hw.optStr(ls.error ?? undefined)
    hw.u32(ls.modules.length)
    for (let i = 0; i < ls.modules.length; i++) {
      const m = ls.modules[i]!
      hw.str(m.path)
      hw.digest(hexToBytes(m.hash))
      hw.bool(m.global)
      hw.u32(m.refs)
      hw.u32(m.memoryBase)
      hw.u32(m.tableBase)
      hw.u32Vec(m.needed)
      hw.u32(m.bindings.length)
      for (const [k, v] of m.bindings) { hw.str(k); hw.i64(v) }
      hw.bytes(moduleGlobals[i] ?? new Uint8Array(0))
    }
    hw.u32(ls.slots.length)
    for (const [idx, prov, name] of ls.slots) { hw.u32(idx); hw.i32(prov); hw.str(name) }
  }

  // 3. Files & VFS
  const ext = hostObj.ext as (StoredWasiExt & Record<string, unknown>) | undefined
  if (ext !== undefined) {
    assertAllowedKeys(ext, ALLOWED_EXT_KEYS, 'wasiState.ext.')
    if (ext.handles.length > 0) throw new Error('JOB_SLICE_UNSUPPORTED_FIELD:wasiState.ext.handles')
  }
  const cwd = ext === undefined ? '/' : (ext.cwd === undefined ? '/' : ext.cwd)
  hw.optStr(cwd)
  hw.optStr(ext?.cwdName)
  hw.u32(ext?.umask ?? 0o022)
  hw.u32(0) // nextFd: a job takes the lowest free number
  const aliases = [...(hostObj.aliases ?? [])].sort((a, b) => a[0] - b[0])
  hw.u32(aliases.length)
  for (const [a, b] of aliases) { hw.u32(a); hw.u32(b) }
  hw.u32Vec([...(ext?.nonblock ?? [])].sort(byNum))
  hw.u32Vec([...(ext?.cloexec ?? [])].sort(byNum))

  const openFds = [...(hostObj.openFds ?? [])].sort((a, b) => a.fd - b.fd)
  hw.u32(openFds.length)
  for (const f of openFds) {
    assertAllowedKeys(f as unknown as Record<string, unknown>, ALLOWED_OPEN_FD_KEYS, 'wasiState.openFds[].')
    hw.i32(f.fd)
    const builtinCode = f.builtin === undefined ? 0 : BUILTIN_FD_CODES[f.builtin]
    if (builtinCode === undefined) throw new Error(`JOB_SLICE_UNSUPPORTED_FIELD:wasiState.openFds[].builtin:${String(f.builtin)}`)
    hw.u8(builtinCode)
    hw.str(f.path)
    hw.optStr(f.name)
    const flags = (f.readOnly === true ? 1 : 0)
      | (f.writable ? 2 : 0)
      | (f.writeOnly === true ? 4 : 0)
      | (f.append ? 8 : 0)
      | (f.dirty ? 16 : 0)
      | (f.directory === true ? 32 : 0)
      | (f.detached === true ? 64 : 0)
    hw.u8(flags)
    hw.u64(f.offset)
    if (f.content === undefined) { hw.u8(0) } else { hw.u8(1); hw.contentRef(f.content) }
    hw.optI32(f.contentOf)
  }

  const overlayFiles = Object.entries(hostObj.overlayFiles).sort(([a], [b]) => compareCodePoints(a, b))
  hw.u32(overlayFiles.length)
  for (const [path, content] of overlayFiles) { hw.str(path); hw.contentRef(content) }

  const deletedPaths = [...hostObj.deletedPaths].sort(compareCodePoints)
  hw.u32(deletedPaths.length)
  for (const p of deletedPaths) hw.str(p)

  const overlayDirs = [...(hostObj.overlayDirs ?? [])].sort(compareCodePoints)
  hw.u32(overlayDirs.length)
  for (const p of overlayDirs) hw.str(p)

  const flushedPaths = [...(hostObj.flushedPaths ?? [])].sort(compareCodePoints)
  hw.u32(flushedPaths.length)
  for (const p of flushedPaths) hw.str(p)

  const modes = Object.entries(hostObj.modes ?? {}).sort(([a], [b]) => compareCodePoints(a, b))
  hw.u32(modes.length)
  for (const [p, m] of modes) { hw.str(p); hw.u32(m) }

  const times = Object.entries(hostObj.times ?? {}).sort(([a], [b]) => compareCodePoints(a, b))
  hw.u32(times.length)
  for (const [p, t] of times) { hw.str(p); hw.u64(BigInt(t)) }

  const symlinks = Object.entries(hostObj.symlinks ?? {}).sort(([a], [b]) => compareCodePoints(a, b))
  hw.u32(symlinks.length)
  for (const [p, target] of symlinks) { hw.str(p); hw.str(target) }

  const inodes = Object.entries(hostObj.inodes ?? {}).sort(([a], [b]) => compareCodePoints(a, b))
  hw.u32(inodes.length)
  for (const [p, ino] of inodes) { hw.str(p); hw.u64(ino) }
  hw.u64(hostObj.inodesChosen ?? 0)

  hw.optDigest(cpRaw.tmpRoot === undefined ? undefined : hexToBytes(parseCasRef(cpRaw.tmpRoot)))

  const locks = [...(hostObj.locks ?? [])].sort((a, b) => a[0] - b[0] || Number(a[1]) - Number(b[1]))
  hw.u32(locks.length)
  for (const [fd, excl] of locks) { hw.u32(fd); hw.bool(excl) }

  // 4. Time & chance
  hw.optU64(hostObj.changedNs === undefined ? undefined : BigInt(hostObj.changedNs))
  hw.u64(hostObj.rngCounter)
  hw.optU64(hostObj.pollSince)

  // 5. Signals
  const sig = ext?.signals as (StoredSignals & Record<string, unknown>) | undefined
  if (sig === undefined) {
    hw.u8(0)
  } else {
    assertAllowedKeys(sig, ALLOWED_SIGNALS_KEYS, 'wasiState.ext.signals.')
    hw.u8(1)
    hw.u64(sig.caught === undefined ? 0n : BigInt(`0x${sig.caught}`))
    hw.u64(sig.ignored === undefined ? 0n : BigInt(`0x${sig.ignored}`))
    const blocked = [...(sig.blocked ?? [])].sort((a, b) => a[0] - b[0])
    hw.u32(blocked.length)
    for (const [tid, mask] of blocked) { hw.u32(tid); hw.u64(BigInt(`0x${mask}`)) }
    hw.u32Vec(sig.pending ?? [])
  }

  // 6. Shared memory mappings
  const maps = [...(ext?.mappings ?? [])].sort((a, b) => a.addr - b.addr)
  hw.u32(maps.length)
  for (const m of maps) {
    assertAllowedKeys(m as unknown as Record<string, unknown>, ALLOWED_MAP_KEYS, 'wasiState.ext.mappings[].')
    hw.u32(m.addr)
    hw.u32(m.len)
    hw.u32(m.prot)
    hw.u64(m.offset)
    hw.i32(m.shared)
    hw.u32(m.region)
    if (m.behind === undefined) { hw.u8(0) } else { hw.u8(1); hw.u64(m.behind[0]); hw.u64(m.behind[1]) }
  }

  const hostBytes = hw.finish()
  const hostDigest = sha256Sync(concatBytes(HOST_STATE_DOMAIN, hostBytes))

  // Encode outer ProcessState
  const sw = new BinWriter()
  sw.u8(PROCESS_STATE_VERSION)
  sw.digest(salt)
  const slices = BigInt(cpRaw.index)
  const fuel = BigInt(cpRaw.cumulativeFuelUsed)
  sw.u64(slices)
  sw.u64(fuel)
  sw.u64(cpRaw.memoryBytes)
  sw.digest(memoryName)
  sw.bytes(frames)
  sw.bytes(mainGlobals)
  sw.bytes(hostBytes)
  const stateBytes = sw.finish()

  const u64Le = (v: bigint): Uint8Array => {
    const out = new Uint8Array(8)
    new DataView(out.buffer).setBigUint64(0, v, true)
    return out
  }
  const stateName = sha256Sync(concatBytes(
    PROCESS_STATE_DOMAIN,
    salt,
    memoryName,
    sha256Sync(frames),
    sha256Sync(mainGlobals),
    u64Le(slices),
    u64Le(fuel),
    hostDigest,
  ))

  return { stateBytes, hostBytes, hostDigest, stateName }
}

const BUILTIN_FD_NAMES: Readonly<Record<number, 'stdin' | 'stdout' | 'stderr' | 'preopen' | 'chronolog' | 'device'>> = {
  1: 'stdin', 2: 'stdout', 3: 'stderr', 4: 'preopen', 5: 'chronolog', 6: 'device',
}

class BinReader {
  #pos = 0
  constructor(private readonly buf: Uint8Array) {}
  #take(n: number): Uint8Array {
    if (this.#pos + n > this.buf.byteLength) throw new Error('JOB_SLICE_STATE_EOF')
    const out = this.buf.subarray(this.#pos, this.#pos + n)
    this.#pos += n
    return out
  }
  u8(): number { return this.#take(1)[0]! }
  bool(): boolean {
    const v = this.u8()
    if (v !== 0 && v !== 1) throw new Error('JOB_SLICE_STATE_BOOL')
    return v === 1
  }
  u32(): number { const b = this.#take(4); return new DataView(b.buffer, b.byteOffset, 4).getUint32(0, true) }
  i32(): number { const b = this.#take(4); return new DataView(b.buffer, b.byteOffset, 4).getInt32(0, true) }
  u64(): bigint { const b = this.#take(8); return new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0, true) }
  i64(): bigint { const b = this.#take(8); return new DataView(b.buffer, b.byteOffset, 8).getBigInt64(0, true) }
  digest(): Uint8Array { return this.#take(32).slice() }
  bytes(): Uint8Array { return this.#take(this.u32()).slice() }
  str(): string { return decodeUtf8(this.bytes()) }
  optStr(): string | undefined { const t = this.u8(); return t === 0 ? undefined : t === 1 ? this.str() : (() => { throw new Error('JOB_SLICE_STATE_TAG') })() }
  optI32(): number | undefined { const t = this.u8(); return t === 0 ? undefined : t === 1 ? this.i32() : (() => { throw new Error('JOB_SLICE_STATE_TAG') })() }
  optU32(): number | undefined { const t = this.u8(); return t === 0 ? undefined : t === 1 ? this.u32() : (() => { throw new Error('JOB_SLICE_STATE_TAG') })() }
  optU64(): bigint | undefined { const t = this.u8(); return t === 0 ? undefined : t === 1 ? this.u64() : (() => { throw new Error('JOB_SLICE_STATE_TAG') })() }
  optDigest(): Uint8Array | undefined { const t = this.u8(); return t === 0 ? undefined : t === 1 ? this.digest() : (() => { throw new Error('JOB_SLICE_STATE_TAG') })() }
  u32Vec(): number[] { const n = this.u32(); const out: number[] = []; for (let i = 0; i < n; i++) out.push(this.u32()); return out }
  contentRef(): StoredContent {
    const hash = bytesToHex(this.digest()), size = Number(this.u64()), stored = Number(this.u64()), flags = this.u8()
    const paged = (flags & 1) !== 0, program = (flags & 2) !== 0
    return (paged
      ? { pageRoot: casRef(hash), size, stored, ...(program ? { program: true as const } : {}) }
      : { ref: casRef(hash), size, stored, ...(program ? { program: true as const } : {}) })
  }
  finish(): void { if (this.#pos !== this.buf.byteLength) throw new Error('JOB_SLICE_STATE_TRAILING') }
}

export interface DecodedHostProcessState {
  readonly unread: Uint8Array
  readonly written: readonly [bigint, bigint]
  readonly stdinNonblock: boolean
  readonly terminal?: StoredTerminal
  readonly link?: { readonly state: DynamicLinkState; readonly moduleGlobals: readonly Uint8Array[] }
  readonly cwd: string | null
  readonly cwdName?: string
  readonly umask: number
  readonly nextFd: number
  readonly aliases: readonly (readonly [number, number])[]
  readonly nonblock: readonly number[]
  readonly cloexec: readonly number[]
  readonly openFds: NonNullable<NonNullable<StoredMerkleCheckpoint['wasiState']>['openFds']>
  readonly overlayFiles: Record<string, StoredContent>
  readonly deletedPaths: readonly string[]
  readonly overlayDirs: readonly string[]
  readonly flushedPaths: readonly string[]
  readonly modes: Record<string, number>
  readonly times: Record<string, string>
  readonly symlinks: Record<string, string>
  /** The inodes that the job chose for what it made on the drive, by path. */
  readonly inodes: Record<string, number>
  readonly inodesChosen: number
  readonly tmpRoot?: string
  readonly locks: readonly (readonly [number, boolean])[]
  readonly changedNs?: string
  readonly rngCounter: number
  readonly pollSince?: number
  readonly signals?: StoredSignals
  readonly mappings: StoredWasiExt['mappings']
  readonly contentLinks: readonly string[]
}

/** Decodes canonical `HostProcessState` bytes back into checkpoint structures and CAS link hashes. */
export function decodeHostProcessState(bytes: Uint8Array): DecodedHostProcessState {
  const r = new BinReader(bytes)
  if (r.u8() !== PROCESS_STATE_VERSION) throw new Error('JOB_SLICE_STATE_VERSION')
  const contentLinks = new Set<string>()
  const noteContent = (c: StoredContent): StoredContent => {
    contentLinks.add(parseCasRef('pageRoot' in c ? c.pageRoot : c.ref))
    return c
  }
  const unread = r.bytes()
  const written: readonly [bigint, bigint] = [r.u64(), r.u64()]
  const stdinNonblock = r.bool()
  let terminal: StoredTerminal | undefined
  if (r.u8() === 1) {
    const iflag = r.u32(), oflag = r.u32(), cflag = r.u32(), lflag = r.u32()
    const cc: number[] = []
    for (let i = 0; i < 32; i++) cc.push(r.u8())
    const lineBase64 = bytesToBase64(r.bytes())
    const eofs = r.u32Vec(), breaks = r.u32Vec(), literals = r.u32Vec(), lineLiterals = r.u32Vec()
    const next = r.bool(), group = r.u32(), session = r.u32()
    terminal = {
      termios: { iflag, oflag, cflag, lflag, cc }, lineBase64, eofs, breaks,
      ...(literals.length > 0 ? { literals } : {}),
      ...(lineLiterals.length > 0 ? { lineLiterals } : {}),
      ...(next ? { next: true as const } : {}),
      ...(group !== 1 ? { group } : {}),
      ...(session !== 1 ? { session } : {}),
    }
  }
  let link: { readonly state: DynamicLinkState; readonly moduleGlobals: readonly Uint8Array[] } | undefined
  if (r.u8() === 1) {
    const tableSize = r.u32(), errorBuffer = r.u32(), lastError = r.optStr()
    const nMods = r.u32()
    const modules = [], moduleGlobals: Uint8Array[] = []
    for (let i = 0; i < nMods; i++) {
      const path = r.str(), hash = bytesToHex(r.digest()), global = r.bool(), refs = r.u32()
      const memoryBase = r.u32(), tableBase = r.u32(), needed = r.u32Vec()
      const nBind = r.u32(), bindings: (readonly [string, number])[] = []
      for (let j = 0; j < nBind; j++) bindings.push([r.str(), Number(r.i64())])
      moduleGlobals.push(r.bytes())
      modules.push({ path, hash, global, refs, memoryBase, tableBase, needed, bindings })
    }
    const nSlots = r.u32(), slots: (readonly [number, number, string])[] = []
    for (let i = 0; i < nSlots; i++) slots.push([r.u32(), r.i32(), r.str()])
    link = { state: { modules, slots, tableSize, errorBuffer, error: lastError ?? null }, moduleGlobals }
  }
  const cwd = r.optStr() ?? null
  const cwdName = r.optStr()
  const umask = r.u32(), nextFd = r.u32()
  const nAliases = r.u32(), aliases: [number, number][] = []
  for (let i = 0; i < nAliases; i++) aliases.push([r.u32(), r.u32()])
  const nonblock = r.u32Vec(), cloexec = r.u32Vec()
  const nFds = r.u32(), openFds: NonNullable<NonNullable<StoredMerkleCheckpoint['wasiState']>['openFds']>[number][] = []
  for (let i = 0; i < nFds; i++) {
    const fd = r.i32(), bCode = r.u8(), path = r.str(), name = r.optStr(), flags = r.u8(), offset = Number(r.u64())
    const content = r.u8() === 1 ? noteContent(r.contentRef()) : undefined
    const contentOf = r.optI32()
    openFds.push({
      ...(bCode !== 0 ? { builtin: BUILTIN_FD_NAMES[bCode]! } : {}),
      fd, path, ...(name !== undefined ? { name } : {}),
      ...((flags & 1) !== 0 ? { readOnly: true as const } : {}),
      offset, writable: (flags & 2) !== 0,
      ...((flags & 4) !== 0 ? { writeOnly: true as const } : {}),
      append: (flags & 8) !== 0, dirty: (flags & 16) !== 0,
      ...(content !== undefined ? { content } : {}),
      ...(contentOf !== undefined ? { contentOf } : {}),
      ...((flags & 32) !== 0 ? { directory: true as const } : {}),
      ...((flags & 64) !== 0 ? { detached: true as const } : {}),
    })
  }
  const nOv = r.u32(), overlayFiles: Record<string, StoredContent> = {}
  for (let i = 0; i < nOv; i++) overlayFiles[r.str()] = noteContent(r.contentRef())
  const nDel = r.u32(), deletedPaths: string[] = []
  for (let i = 0; i < nDel; i++) deletedPaths.push(r.str())
  const nDirs = r.u32(), overlayDirs: string[] = []
  for (let i = 0; i < nDirs; i++) overlayDirs.push(r.str())
  const nFlushed = r.u32(), flushedPaths: string[] = []
  for (let i = 0; i < nFlushed; i++) flushedPaths.push(r.str())
  const nModes = r.u32(), modes: Record<string, number> = {}
  for (let i = 0; i < nModes; i++) modes[r.str()] = r.u32()
  const nTimes = r.u32(), times: Record<string, string> = {}
  for (let i = 0; i < nTimes; i++) times[r.str()] = String(r.u64())
  const nSym = r.u32(), symlinks: Record<string, string> = {}
  for (let i = 0; i < nSym; i++) symlinks[r.str()] = r.str()
  const nInodes = r.u32(), inodes: Record<string, number> = {}
  for (let i = 0; i < nInodes; i++) inodes[r.str()] = Number(r.u64())
  const inodesChosen = Number(r.u64())
  const tmpDigest = r.optDigest()
  const tmpRoot = tmpDigest === undefined ? undefined : casRef(bytesToHex(tmpDigest))
  const nLocks = r.u32(), locks: [number, boolean][] = []
  for (let i = 0; i < nLocks; i++) locks.push([r.u32(), r.bool()])
  const changedNsVal = r.optU64()
  const changedNs = changedNsVal === undefined ? undefined : String(changedNsVal)
  const rngCounter = Number(r.u64())
  const pollSinceVal = r.optU64()
  const pollSince = pollSinceVal === undefined ? undefined : Number(pollSinceVal)
  let signals: StoredSignals | undefined
  if (r.u8() === 1) {
    const caught = r.u64(), ignored = r.u64(), nBlk = r.u32(), blocked: [number, string][] = []
    for (let i = 0; i < nBlk; i++) blocked.push([r.u32(), r.u64().toString(16)])
    const pending = r.u32Vec()
    signals = {
      ...(caught !== 0n ? { caught: caught.toString(16) } : {}),
      ...(ignored !== 0n ? { ignored: ignored.toString(16) } : {}),
      ...(blocked.length > 0 ? { blocked } : {}),
      ...(pending.length > 0 ? { pending } : {}),
    }
  }
  const nMaps = r.u32(), mappings: StoredWasiExt['mappings'] = []
  for (let i = 0; i < nMaps; i++) {
    const addr = r.u32(), len = r.u32(), prot = r.u32(), offset = Number(r.u64()), shared = r.i32(), region = r.u32()
    const behind: readonly [number, number] | undefined = r.u8() === 1 ? [Number(r.u64()), Number(r.u64())] : undefined
    mappings.push({ addr, len, prot, offset, shared, region, ...(behind !== undefined ? { behind } : {}) })
  }
  r.finish()
  return {
    unread, written, stdinNonblock, ...(terminal !== undefined ? { terminal } : {}), ...(link !== undefined ? { link } : {}),
    cwd, ...(cwdName !== undefined ? { cwdName } : {}), umask, nextFd, aliases, nonblock, cloexec, openFds,
    overlayFiles, deletedPaths, overlayDirs, flushedPaths, modes, times, symlinks, inodes, inodesChosen,
    ...(tmpRoot !== undefined ? { tmpRoot } : {}), locks, ...(changedNs !== undefined ? { changedNs } : {}),
    rngCounter, ...(pollSince !== undefined ? { pollSince } : {}), ...(signals !== undefined ? { signals } : {}),
    mappings, contentLinks: [...contentLinks],
  }
}

/** Computes `ProcessState::name()` from a canonical binary `HostProcessState`. */
export function processStateNameV2(params: {
  readonly salt: Uint8Array
  readonly memoryRootHash: Uint8Array
  readonly frames: Uint8Array
  readonly globals: Uint8Array
  readonly slices: bigint
  readonly fuel: bigint
  readonly hostBytes: Uint8Array
}): Uint8Array {
  const hostDigest = sha256Sync(concatBytes(HOST_STATE_DOMAIN, params.hostBytes))
  const u64Le = (v: bigint): Uint8Array => {
    const out = new Uint8Array(8)
    new DataView(out.buffer).setBigUint64(0, v, true)
    return out
  }
  return sha256Sync(concatBytes(
    PROCESS_STATE_DOMAIN,
    params.salt,
    params.memoryRootHash,
    sha256Sync(params.frames),
    sha256Sync(params.globals),
    u64Le(params.slices),
    u64Le(params.fuel),
    hostDigest,
  ))
}

/** Stores a `linkRoot` CAS node using canonical CBOR `encodeLinkRow` matching `wasi-proc-v3-quantum.ts`. */
export async function putLinkRoot(
  cas: ContentAddressedStore,
  linkState: DynamicLinkState,
  moduleGlobals: readonly Uint8Array[],
  sideProgramRefs: readonly string[],
  commitments: readonly string[],
  partition: CasPartition = 'public',
): Promise<string> {
  if (sideProgramRefs.length !== linkState.modules.length || commitments.length !== linkState.modules.length) {
    throw new Error('JOB_SLICE_LINK_MODULES_MISMATCH')
  }
  const linkRow = encodeLinkRow(linkState, commitments, moduleGlobals)
  const links = sideProgramRefs.map(parseCasRef)
  return casRef(await cas.put(encodeCanonicalCbor([linkRow, [...sideProgramRefs]]), links, partition))
}

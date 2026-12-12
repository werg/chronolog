import { base64ToBytes, bytesToBase64, decodeUtf8 } from '@chronolog/canonical'

// WASI preview1 errno values. All operations are synchronous and non-blocking.
const ACCES = 2, ADDRINUSE = 3, AGAIN = 6, BADF = 8, CHILD = 12, CONNREFUSED = 14
const FAULT = 21, INVAL = 28, ISCONN = 30, MFILE = 33, MSGSIZE = 35, NOENT = 44
const NOMEM = 48, NOTCONN = 53, NOTSOCK = 57, PIPE = 64
const MAX_FDS = 1024, MAX_ENDPOINTS = 128, CAPACITY = 65536, MAX_DATAGRAMS = 256
const PAGE = 4096, MAX_MAPPINGS = 128, MAX_MAPPING_BYTES = 16 * 1024 * 1024
const POLLIN = 1, POLLOUT = 4, POLLERR = 8, POLLHUP = 16, POLLNVAL = 32
const STREAM = 1, DGRAM = 2

interface FileDescription {
  readonly kind: string
  readonly writable: boolean
  readonly data: Uint8Array
  readonly reader?: { readonly byteLength: number; readInto(offset: number, out: Uint8Array): unknown }
}

interface Endpoint {
  readonly id: number
  readonly kind: 'read' | 'write' | 'socket'
  readonly domain: number
  readonly type: number
  refs: number
  address?: string
  peer?: number
  backlog?: number
  pending: number[]
  packets: number[]
  buffer: Uint8Array
  start: number
  used: number
}

interface Mapping<F> {
  addr: number
  len: number
  prot: number
  offset: number
  shared?: F
}

export interface StoredWasiExt {
  readonly nextId: number
  readonly nextPid: number
  readonly endpoints: (Omit<Endpoint, 'buffer' | 'start' | 'used'> & { bytes: string })[]
  readonly handles: [number, number][]
  readonly children: [number, number][]
  readonly mappings: Mapping<number>[]
}

// One local namespace for a synchronous process tree. Only numeric references cross a checkpoint.
class LocalNetwork {
  readonly endpoints = new Map<number, Endpoint>()
  nextId = 1
  nextPid = 1

  create(kind: Endpoint['kind'], domain = 0, type = STREAM): Endpoint {
    const ep: Endpoint = { kind, domain, type, id: this.nextId++, refs: 1, pending: [], packets: [],
      buffer: new Uint8Array(0), start: 0, used: 0 }
    this.endpoints.set(ep.id, ep)
    return ep
  }

  release(id: number): void {
    const ep = this.endpoints.get(id)!
    if (--ep.refs !== 0) return
    this.endpoints.delete(id)
    for (const queued of ep.pending) this.release(queued)
  }
}

/** An inherited table copies the slots, not the underlying open file descriptions or endpoints. */
export class ExtDescriptors<F extends FileDescription> {
  readonly handles = new Map<number, number>()
  constructor(readonly files: Map<number, F>, readonly net = new LocalNetwork()) {}

  free(start = 4): number {
    for (let fd = start; fd < MAX_FDS; fd++) if (!this.files.has(fd) && !this.handles.has(fd)) return fd
    return -1
  }

  openSlot(nextFd: number): number {
    const slot = this.free(nextFd)
    return slot < 0 && nextFd > 4 ? this.free() : slot
  }

  close(fd: number): number {
    const id = this.handles.get(fd)
    if (id === undefined) return this.files.delete(fd) ? 0 : BADF
    this.handles.delete(fd)
    this.net.release(id)
    return 0
  }

  dup2(from: number, to: number): number {
    const file = this.files.get(from), id = this.handles.get(from)
    if (to < 0 || to >= MAX_FDS || (!file && id === undefined)) return BADF
    if (from === to) return 0
    this.close(to)
    if (file) this.files.set(to, file)
    else {
      this.net.endpoints.get(id!)!.refs++
      this.handles.set(to, id!)
    }
    return 0
  }

  inherit(): ExtDescriptors<F> {
    const child = new ExtDescriptors(new Map(this.files), this.net)
    for (const [fd, id] of this.handles) {
      this.net.endpoints.get(id)!.refs++
      child.handles.set(fd, id)
    }
    return child
  }
}

interface ExtHost<F extends FileDescription> {
  readonly memory: () => Uint8Array
  readonly charge: (bytes?: number) => void
  readonly spawn: (name: string, args: string[], child: ExtDescriptors<F>) => { exitCode: number } | number
  readonly write: (file: F, offset: number, bytes: Uint8Array) => number
  readonly flush?: (file: F) => void
}

function ringCopy(ep: Endpoint, bytes: Uint8Array, write: boolean): void {
  const pos = (ep.start + (write ? ep.used : 0)) % CAPACITY
  const first = Math.min(bytes.length, CAPACITY - pos)
  if (write) {
    if (!ep.buffer.length) ep.buffer = new Uint8Array(CAPACITY)
    ep.buffer.set(bytes.subarray(0, first), pos)
    ep.buffer.set(bytes.subarray(first), 0)
    ep.used += bytes.length
  } else {
    bytes.set(ep.buffer.subarray(pos, pos + first))
    bytes.set(ep.buffer.subarray(0, bytes.length - first), first)
    ep.start = (pos + bytes.length) % CAPACITY
    ep.used -= bytes.length
  }
}

export class WasiExt<F extends FileDescription> {
  private readonly mappings = new Map<number, Mapping<F>>()
  private readonly children = new Map<number, number>()
  private readonly net: LocalNetwork
  private readonly endpoints: Map<number, Endpoint>

  constructor(readonly table: ExtDescriptors<F>, private readonly host: ExtHost<F>) {
    this.net = table.net
    this.endpoints = this.net.endpoints
  }

  snapshot(save: (file: F) => number): StoredWasiExt {
    const endpoints = [...this.endpoints.values()].map(({ buffer, start, used, ...ep }) => {
      const bytes = new Uint8Array(used)
      ringCopy({ ...ep, buffer, start, used }, bytes, false)
      return { ...ep, bytes: bytesToBase64(bytes) }
    })
    return { nextId: this.net.nextId, nextPid: this.net.nextPid, endpoints,
      handles: [...this.table.handles], children: [...this.children],
      mappings: [...this.mappings.values()].map(({ shared, ...m }) => shared ? { ...m, shared: save(shared) } : m) }
  }

  restore(state: StoredWasiExt, load: (id: number) => F | undefined): void {
    if (state.endpoints.length > MAX_ENDPOINTS || state.handles.length > MAX_FDS || state.mappings.length > MAX_MAPPINGS ||
        state.children.length > 128) throw new Error('WASI_EXT_CHECKPOINT_LIMIT')
    this.net.nextId = state.nextId
    this.net.nextPid = state.nextPid
    for (const { bytes, ...saved } of state.endpoints) {
      const ep = { ...saved, start: 0, used: 0, buffer: new Uint8Array(0) }
      if (bytes.length > 4 * Math.ceil(CAPACITY / 3) || ep.packets.length > MAX_DATAGRAMS || ep.pending.length > MAX_ENDPOINTS) {
        throw new Error('WASI_EXT_CHECKPOINT_LIMIT')
      }
      if (bytes.length) ringCopy(ep, base64ToBytes(bytes), true)
      this.endpoints.set(ep.id, ep)
    }
    for (const [fd, id] of state.handles) this.table.handles.set(fd, id)
    for (const [pid, status] of state.children) this.children.set(pid, status)
    for (const { shared, ...m } of state.mappings) {
      // A narrowed fork cannot write through a mapping whose file grant was removed.
      const file = shared === undefined ? undefined : load(shared)
      if (shared === undefined || file) this.mappings.set(m.addr, file ? { ...m, shared: file } : m)
    }
  }

  private valid(ptr: number, length: number): boolean {
    return length >= 0 && (ptr >>> 0) + length <= this.host.memory().length
  }
  private view(): DataView { return new DataView(this.host.memory().buffer) }
  private put(ptr: number, n: number): void { this.view().setUint32(ptr >>> 0, n, true) }
  private text(ptr: number, len: number): string | undefined {
    const span = this.host.memory().subarray(ptr >>> 0, (ptr >>> 0) + len)
    try { return decodeUtf8(span) } catch { return undefined }
  }
  private endpoint(fd: number): Endpoint | undefined {
    return this.endpoints.get(this.table.handles.get(fd) ?? -1)
  }
  private peer(ep: Endpoint): Endpoint | undefined { return this.endpoints.get(ep.peer ?? -1) }
  private socketError(fd: number): number { return this.endpoint(fd) || this.table.files.has(fd) ? NOTSOCK : BADF }

  // One writev is one datagram. Validate every iovec before consuming any bytes, even if a
  // read overlaps its own iovec array. Partial stream transfers leave the rest in the ring.
  transfer(fd: number, ptr: number, count: number, out: number, write: boolean): number {
    this.host.charge()
    const ep = this.endpoint(fd)!
    if (write ? ep.kind === 'read' : ep.kind === 'write') return BADF
    if (count < 0 || count > 1024) return INVAL
    if (!this.valid(ptr, count * 8) || !this.valid(out, 4)) return FAULT
    const view = this.view(), memory = this.host.memory(), vectors: Uint8Array[] = []
    let total = 0
    for (let i = 0; i < count; i++) {
      const at = (ptr >>> 0) + i * 8, base = view.getUint32(at, true), len = view.getUint32(at + 4, true)
      if (!this.valid(base, len)) return FAULT
      vectors.push(memory.subarray(base, base + len))
      total += len
    }
    const peer = this.peer(ep), packet = ep.type === DGRAM
    if (ep.peer === undefined && (write || !packet)) return NOTCONN
    if (write && !peer) return PIPE
    if (write && packet && total > CAPACITY) return MSGSIZE
    const target = write ? peer! : ep
    let size = Math.min(total, write ? CAPACITY - target.used : packet ? target.packets[0] ?? 0 : target.used)
    if (packet && (write ? size < total || target.packets.length >= MAX_DATAGRAMS : !target.packets.length)) return AGAIN
    if (!packet && !size && total && peer) return AGAIN
    this.host.charge(size + count * 8)
    const transferred = size
    const discard = !write && packet ? target.packets.shift()! - size : 0
    if (write && packet) target.packets.push(size)
    for (const vector of vectors) {
      if (!size) break
      const part = vector.subarray(0, size)
      ringCopy(target, part, write)
      size -= part.length
    }
    target.start = (target.start + discard) % CAPACITY
    target.used -= discard
    this.put(out, transferred)
    return 0
  }

  private events(fd: number): number {
    if (fd < 0) return 0
    const ep = this.endpoint(fd)
    if (!ep) return this.table.files.has(fd) ? POLLIN | POLLOUT : POLLNVAL
    if (ep.backlog !== undefined) return ep.pending.length ? POLLIN : 0
    const peer = this.peer(ep)
    let mask = ep.used || ep.packets.length ? POLLIN : 0
    if (ep.peer !== undefined && !peer) mask |= ep.kind === 'write' ? POLLERR : POLLHUP
    if (peer && ep.kind !== 'read' && peer.used < CAPACITY && peer.packets.length < MAX_DATAGRAMS) mask |= POLLOUT
    return mask
  }

  private address(fd: number, ptr: number, len: number, bind: boolean): number {
    this.host.charge()
    const ep = this.endpoint(fd)
    if (ep?.kind !== 'socket') return this.socketError(fd)
    if (len <= 0 || len > 108) return INVAL
    if (!this.valid(ptr, len)) return FAULT
    const address = this.text(ptr, len)
    if (address === undefined) return INVAL
    if (ep.domain === 1) {
      if (!address.startsWith('/') || address.includes('\0') || address.split('/').slice(1).some(x => !x || x === '.' || x === '..')) return ACCES
    } else {
      const match = /^127\.0\.0\.1:([1-9][0-9]{0,4})$/u.exec(address)
      if (!match || Number(match[1]) > 65535) return ACCES
    }
    const dest = [...this.endpoints.values()].find(x => x.address === address && x.domain === ep.domain && x.type === ep.type)
    if (bind) {
      if (ep.address || ep.peer !== undefined) return INVAL
      if (dest) return ADDRINUSE
      ep.address = address
      return 0
    }
    if (ep.peer !== undefined || ep.backlog !== undefined) return ISCONN
    if (!dest) return CONNREFUSED
    if (ep.type === DGRAM) ep.peer = dest.id
    else {
      if (!dest.backlog) return CONNREFUSED
      if (dest.pending.length >= dest.backlog || this.endpoints.size >= MAX_ENDPOINTS) return AGAIN
      const server = this.net.create('socket', ep.domain)
      server.peer = ep.id
      ep.peer = server.id
      dest.pending.push(server.id)
    }
    return 0
  }

  private spawn(pathPtr: number, pathLen: number, argv: number, len: number, actions: number, count: number, out: number): number {
    this.host.charge()
    if (pathLen < 1 || pathLen > 69 || len < 0 || len > 65536 || count < 0 || count > 256) return INVAL
    if (!this.valid(pathPtr, pathLen) || !this.valid(argv, len) || !this.valid(actions, count * 12) || !this.valid(out, 4)) return FAULT
    if (this.net.nextPid > 128) return AGAIN
    this.host.charge(pathLen + len + count * 12)
    const path = this.text(pathPtr, pathLen)
    if (path === undefined) return INVAL
    if (!/^\/pkg\/[A-Za-z0-9._-]{1,64}$/u.test(path) || path === '/pkg/.' || path === '/pkg/..') return NOENT
    const argText = this.text(argv, len)
    if (argText === undefined) return INVAL
    const args = len ? argText.split('\0') : [path]
    if (args.at(-1) === '') args.pop()
    if (args.length > 1024) return INVAL
    const child = this.table.inherit(), view = this.view()
    try {
      // LE triples: (1, oldfd, newfd) for dup2, (2, fd, 0) for close, in caller order.
      for (let i = 0; i < count; i++) {
        const at = (actions >>> 0) + i * 12, op = view.getInt32(at, true)
        const from = view.getInt32(at + 4, true), to = view.getInt32(at + 8, true)
        const rc = op === 1 ? child.dup2(from, to) : op === 2 && !to ? child.close(from) : INVAL
        if (rc) return rc
      }
      const pid = this.net.nextPid++
      const result = this.host.spawn(path.slice(5), args, child)
      if (typeof result === 'number') { this.net.nextPid--; return result }
      this.children.set(pid, (result.exitCode & 255) << 8)
      this.put(out, pid)
      return 0
    } finally {
      for (const id of child.handles.values()) this.net.release(id)
    }
  }

  private map(len: number, prot: number, flags: number, fd: number, offset: bigint, out: number): number {
    this.host.charge()
    if (!this.valid(out, 4)) return FAULT
    if (len <= 0 || (prot & ~7) || ![1, 2, 0x22].includes(flags) || offset < 0n || offset % 4096n || offset > BigInt(Number.MAX_SAFE_INTEGER - len)) return INVAL
    if (len > MAX_MAPPING_BYTES || this.mappings.size >= MAX_MAPPINGS) return NOMEM
    const file = flags === 0x22 ? undefined : this.table.files.get(fd)
    if (flags !== 0x22 && file?.kind !== 'file') return BADF
    if (flags === 1 && (prot & 2) && !file!.writable) return ACCES
    // Guests reserve the top of their existing memory; no engine-dependent memory.grow.
    const memory = this.host.memory(), bytes = Math.ceil(len / PAGE) * PAGE
    let addr = memory.length - bytes
    for (const m of [...this.mappings.values()].sort((a, b) => b.addr - a.addr)) {
      if (addr >= m.addr + m.len) break
      addr = m.addr - bytes
    }
    if (addr < PAGE || ((out >>> 0) < addr + bytes && (out >>> 0) + 4 > addr)) return NOMEM
    this.host.charge(bytes)
    const dest = memory.subarray(addr, addr + bytes)
    dest.fill(0)
    const pos = Number(offset)
    if (file) {
      const size = file.reader?.byteLength ?? file.data.length
      if (pos < size) {
        if (file.reader) file.reader.readInto(pos, dest.subarray(0, Math.min(len, size - pos)))
        else dest.set(file.data.subarray(pos, pos + len))
      }
    }
    this.mappings.set(addr, { addr, len, prot, offset: pos, ...(flags === 1 ? { shared: file! } : {}) })
    this.put(out, addr)
    return 0
  }

  readonly imports = {
    pipe: (ptr: number) => {
      this.host.charge()
      if (!this.valid(ptr, 8)) return FAULT
      const r = this.table.free(), w = this.table.free(r + 1)
      if (r < 0 || w < 0 || this.endpoints.size + 2 > MAX_ENDPOINTS) return MFILE
      const reader = this.net.create('read'), writer = this.net.create('write')
      reader.peer = writer.id
      writer.peer = reader.id
      this.table.handles.set(r, reader.id)
      this.table.handles.set(w, writer.id)
      this.put(ptr, r)
      this.put(ptr + 4, w)
      return 0
    },
    dup2: (from: number, to: number) => {
      this.host.charge()
      const old = this.table.files.get(to)
      const rc = this.table.dup2(from, to)
      if (!rc && old && from !== to) this.host.flush?.(old)
      return rc
    },
    posix_spawn: (path: number, n: number, argv: number, len: number, actions: number, count: number, out: number) =>
      this.spawn(path, n, argv, len, actions, count, out),
    waitpid: (pid: number, out: number, options: number) => {
      this.host.charge()
      if (options & ~1) return INVAL
      if (!this.valid(out, 4)) return FAULT
      const status = this.children.get(pid)
      if (status === undefined) return CHILD
      this.put(out, status)
      this.children.delete(pid)
      return 0
    },
    mmap: (_addr: number, len: number, prot: number, flags: number, fd: number, offset: bigint, out: number) =>
      this.map(len, prot, flags, fd, offset, out),
    munmap: (addr: number, len: number) => {
      this.host.charge()
      const m = this.mappings.get(addr >>> 0)
      if (!m || m.len !== len) return INVAL
      this.mappings.delete(m.addr)
      return 0
    },
    mprotect: (addr: number, len: number, prot: number) => {
      this.host.charge()
      const m = this.mappings.get(addr >>> 0)
      if (!m || len !== m.len || (prot & ~7)) return INVAL
      if ((prot & 2) && m.shared && !m.shared.writable) return ACCES
      // Wasm loads/stores cannot fault per page. Protection gates explicit shared writeback.
      m.prot = prot
      return 0
    },
    msync: (addr: number, len: number, flags: number) => {
      this.host.charge()
      const m = this.mappings.get(addr >>> 0)
      if (!m || len <= 0 || len > m.len || (flags & ~7) || (flags & 5) === 5) return INVAL
      if (!m.shared) return 0
      if (!(m.prot & 2) || !m.shared.writable) return ACCES
      const size = m.shared.reader?.byteLength ?? m.shared.data.length
      if (m.offset >= size) return 0
      const length = Math.min(size - m.offset, len)
      this.host.charge(length)
      return this.host.write(m.shared, m.offset, this.host.memory().subarray(m.addr, m.addr + length))
    },
    sock_open: (domain: number, type: number, out: number) => {
      this.host.charge()
      if (![1, 2].includes(domain) || ![STREAM, DGRAM].includes(type)) return INVAL
      if (!this.valid(out, 4)) return FAULT
      const fd = this.table.free()
      if (fd < 0 || this.endpoints.size >= MAX_ENDPOINTS) return MFILE
      this.table.handles.set(fd, this.net.create('socket', domain, type).id)
      this.put(out, fd)
      return 0
    },
    sock_bind: (fd: number, ptr: number, len: number) => this.address(fd, ptr, len, true),
    sock_connect: (fd: number, ptr: number, len: number) => this.address(fd, ptr, len, false),
    sock_listen: (fd: number, backlog: number) => {
      this.host.charge()
      const ep = this.endpoint(fd)
      if (ep?.kind !== 'socket') return this.socketError(fd)
      if (!ep.address || ep.type !== STREAM || ep.peer !== undefined || backlog < 0) return INVAL
      ep.backlog = Math.min(MAX_ENDPOINTS, Math.max(1, backlog))
      return 0
    },
    sock_accept: (fd: number, out: number) => {
      this.host.charge()
      const ep = this.endpoint(fd)
      if (ep?.kind !== 'socket') return this.socketError(fd)
      if (!ep.backlog) return INVAL
      if (!this.valid(out, 4)) return FAULT
      if (!ep.pending.length) return AGAIN
      const accepted = this.table.free()
      if (accepted < 0) return MFILE
      this.table.handles.set(accepted, ep.pending.shift()!)
      this.put(out, accepted)
      return 0
    },
    sock_poll: (ptr: number, count: number, out: number) => {
      this.host.charge()
      if (count < 0 || count > MAX_FDS) return INVAL
      if (!this.valid(ptr, count * 8) || !this.valid(out, 4)) return FAULT
      this.host.charge(count * 8)
      const view = this.view()
      let ready = 0
      for (let i = 0; i < count; i++) {
        const at = (ptr >>> 0) + i * 8
        const events = this.events(view.getInt32(at, true)) & (view.getUint16(at + 4, true) | POLLERR | POLLHUP | POLLNVAL)
        view.setUint16(at + 6, events, true)
        if (events) ready++
      }
      this.put(out, ready)
      return 0
    },
  }
}

import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import type { CasNode, CasPartition, ContentAddressedStore } from '@chronolog/records'

/**
 * Host half of the `chronolog:pages` and `chronolog:prolly` builtins: their VM module shims, the
 * per-node CAS meter, and the descriptors whose hashes pin them in `DEFAULT_RUNTIME_MANIFEST`.
 */

/** Charge one CAS node a builtin visits (`read`) or stores (`write`), before the walk goes on. */
export type CasNodeMeter = (kind: 'read' | 'write', bytes: number) => void

/**
 * A CAS view that charges every node the page and prolly walks touch. One instance per base store
 * (`meteredCasOf`), so the prolly decoded-node cache, keyed by store identity, survives across
 * invocations; the meter is installed only for the duration of one host call (`run`).
 */
class MeteredCas {
  readonly #base: ContentAddressedStore
  #meter: CasNodeMeter | null = null

  constructor(base: ContentAddressedStore) {
    this.#base = base
  }

  run<T>(meter: CasNodeMeter, fn: () => T): T {
    const previous = this.#meter
    this.#meter = meter
    try { return fn() } finally { this.#meter = previous }
  }

  getSyncView(hash: string, partition: CasPartition | 'any' = 'any'): CasNode | null {
    const node = this.#base.getSyncView !== undefined ? this.#base.getSyncView(hash, partition) : this.#base.getSync(hash, partition)
    if (node !== null) this.#meter?.('read', node.bytes.byteLength)
    return node
  }

  getSync(hash: string, partition: CasPartition | 'any' = 'any'): CasNode | null {
    const node = this.#base.getSync(hash, partition)
    if (node !== null) this.#meter?.('read', node.bytes.byteLength)
    return node
  }

  hasSync(hash: string, partition: CasPartition | 'any' = 'any'): boolean {
    return this.#base.hasSync(hash, partition)
  }

  putSync(bytes: Uint8Array, links: readonly string[] = [], partition: CasPartition = 'private'): string {
    this.#meter?.('write', bytes.byteLength)
    return this.#base.putSync(bytes, links, partition)
  }

  get(hash: string, partition: CasPartition | 'any' = 'any'): Promise<CasNode | null> {
    return this.#base.get(hash, partition)
  }

  put(bytes: Uint8Array, links: readonly string[] = [], partition: CasPartition = 'private'): Promise<string> {
    return this.#base.put(bytes, links, partition)
  }
}

export interface MeteredCasView {
  readonly cas: ContentAddressedStore
  run<T>(meter: CasNodeMeter, fn: () => T): T
}

const meteredViews = new WeakMap<ContentAddressedStore, MeteredCasView>()

export function meteredCasOf(base: ContentAddressedStore): MeteredCasView {
  let view = meteredViews.get(base)
  if (view === undefined) {
    const metered = new MeteredCas(base)
    view = { cas: metered as unknown as ContentAddressedStore, run: (meter, fn) => metered.run(meter, fn) }
    meteredViews.set(base, view)
  }
  return view
}

/**
 * `chronolog:pages`: Merkle-paged sparse files. Content crosses the bridge as an `ArrayBuffer`
 * (byte arrays, typed arrays), UTF-8 text, or base64, never as a JSON array of numbers, so a file's
 * size is bounded by memory and fuel, not by the JSON node limit.
 */
export const PAGES_MODULE_SHIM = `
const _h = globalThis.__chronologHost;
const _open = _h.pagesOpen, _size = _h.pagesSize, _pageSize = _h.pagesPageSize, _read = _h.pagesRead, _write = _h.pagesWrite, _truncate = _h.pagesTruncate, _commit = _h.pagesCommit, _close = _h.pagesClose, _diff = _h.pagesDiff;
const _parse = JSON.parse, _stringify = JSON.stringify, _U8 = Uint8Array, _AB = ArrayBuffer, _isView = ArrayBuffer.isView, _isArray = Array.isArray, _isInt = Number.isInteger, _max = Math.max, _TypeError = TypeError;
delete _h.pagesOpen; delete _h.pagesSize; delete _h.pagesPageSize; delete _h.pagesRead; delete _h.pagesWrite; delete _h.pagesTruncate; delete _h.pagesCommit; delete _h.pagesClose; delete _h.pagesDiff;
function _payload(data) {
  if (typeof data === 'string') return [data, 'text'];
  if (data instanceof _AB) return [data, 'bytes'];
  if (_isView(data)) {
    const copy = new _U8(data.byteLength);
    copy.set(new _U8(data.buffer, data.byteOffset, data.byteLength));
    return [copy.buffer, 'bytes'];
  }
  if (_isArray(data)) {
    const copy = new _U8(data.length);
    for (let i = 0; i < data.length; i++) {
      const b = data[i];
      if (!_isInt(b) || b < 0 || b > 255) throw new _TypeError('PAGES_WRITE_BYTES_INVALID');
      copy[i] = b;
    }
    return [copy.buffer, 'bytes'];
  }
  if (data !== null && typeof data === 'object') {
    if (typeof data.base64 === 'string') return [data.base64, 'base64'];
    if (typeof data.text === 'string') return [data.text, 'text'];
  }
  throw new _TypeError('PAGES_WRITE_BYTES_INVALID');
}
export function open(root = null, options = {}) {
  const handleId = _open(root ?? null, _stringify(options ?? {}));
  const range = (offset, length, encoding) => {
    const at = offset === undefined ? 0 : Number(offset);
    const len = length === undefined ? _max(0, _size(handleId) - at) : Number(length);
    return _read(handleId, at, len, encoding);
  };
  return {
    size() { return _size(handleId); },
    pageSize() { return _pageSize(handleId); },
    read(offset, length) { return new _U8(range(offset, length, 'bytes')); },
    readText(offset, length) { return range(offset, length, 'text'); },
    readBase64(offset, length) { return range(offset, length, 'base64'); },
    write(offset, data) {
      const [payload, kind] = _payload(data);
      _write(handleId, Number(offset), payload, kind);
    },
    truncate(size) { _truncate(handleId, Number(size)); },
    commit() { return _commit(handleId); },
    close() { _close(handleId); },
  };
}
export function diffRoots(fromRoot, toRoot) {
  return _parse(_diff(fromRoot ?? null, toRoot ?? null));
}
`

/**
 * `chronolog:prolly`: order- or hash-keyed Prolly trees. Roots cross as `cas:sha256-` references
 * (bare hashes are accepted), and a value naming a CAS reference links it (`prollyValueLinks`).
 */
export const PROLLY_MODULE_SHIM = `
const _h = globalThis.__chronologHost;
const _prollyEmpty = _h.prollyEmpty, _prollyGet = _h.prollyGet, _prollyMutate = _h.prollyMutate, _prollyRange = _h.prollyRange, _prollyCount = _h.prollyCount, _prollySpliceTree = _h.prollySpliceTree, _prollyChangedKeys = _h.prollyChangedKeys;
const _parse = JSON.parse, _stringify = JSON.stringify, _Str = String;
delete _h.prollyEmpty; delete _h.prollyGet; delete _h.prollyMutate; delete _h.prollyRange; delete _h.prollyCount; delete _h.prollySpliceTree; delete _h.prollyChangedKeys;
export function createEmpty(options = {}) {
  return _prollyEmpty(_stringify(options ?? {}));
}
export function get(root, key) {
  const raw = _prollyGet(_Str(root), _Str(key));
  return raw === '' ? null : _parse(raw);
}
export function set(root, key, value) {
  return _prollyMutate(_Str(root), _stringify([{ type: 'set', key: _Str(key), value: _Str(value) }]));
}
export function del(root, key) {
  return _prollyMutate(_Str(root), _stringify([{ type: 'delete', key: _Str(key) }]));
}
export function mutate(root, ops = []) {
  return _prollyMutate(_Str(root), _stringify(ops ?? []));
}
export function range(root, options = {}) {
  return _parse(_prollyRange(_Str(root), _stringify(options ?? {})));
}
export function count(root) {
  return _prollyCount(_Str(root));
}
export function changedKeys(from, to, options = {}) {
  const raw = _prollyChangedKeys(from === null ? '' : _Str(from), to === null ? '' : _Str(to), _stringify(options ?? {}));
  return raw === '' ? null : _parse(raw);
}
export function spliceTree(root, spec = {}) {
  return _parse(_prollySpliceTree(_Str(root), _stringify(spec ?? {})));
}
`

/**
 * Normative description of `chronolog:pages@1`: the VM shim plus every host rule that decides a
 * root, an answer or a fuel charge. Changing any of them changes the pinned builtin id.
 */
export const PAGES_BUILTIN_DESCRIPTOR = JSON.stringify({
  builtin: 'chronolog:pages',
  version: 1,
  shim: PAGES_MODULE_SHIM,
  format: 'manifest {v:1,pageSize,byteLength,depth,treeRoot} (JSON, links [treeRoot]); pageSize 4096|16384|65536; 64-way interior nodes of 32-byte child hashes, zero = hole; depth = least d with 64^d >= pages (0 for <= 1 page), max 6; empty file treeRoot null; an all-zero page commits as a hole; a reopened root keeps its manifest pageSize',
  transport: 'write: ArrayBuffer | UTF-8 text | base64 (RFC 4648, base64url accepted); read: ArrayBuffer | UTF-8 text (replacement on invalid) | padded base64; roots are cas:sha256- references',
  fuel: 'every CAS node read or written: 1 pageReads/pageWrites + hostBytesFuel(node bytes); every transfer: casBytes hostBytesFuel(bytes)',
  reads: 'roots opened or diffed that are neither in the invocation state nor produced/linked during it are reported to onCasRead',
})

/** Normative description of `chronolog:prolly@1` (see `PAGES_BUILTIN_DESCRIPTOR`). */
export const PROLLY_BUILTIN_DESCRIPTOR = JSON.stringify({
  builtin: 'chronolog:prolly',
  version: 1,
  shim: PROLLY_MODULE_SHIM,
  format: '@chronolog/prolly root header / branch / leaf nodes; value blob links = prollyValueLinks(value): every ASCII cas:sha256-<64 hex> and every canonical CBOR ["cas", bstr(32)] reference it names, sorted and unique',
  transport: 'roots returned as cas:sha256- references, accepted as references or bare hashes; keys and values UTF-8 strings',
  fuel: 'every CAS node read or written: 1 pageReads/pageWrites + hostBytesFuel(node bytes), charged as the walk proceeds; transfer: casBytes hostBytesFuel(bytes); spliceTree reads each node on the way to the paths it writes once, and no value beside them; changedKeys reads the nodes that only one of the trees has, and no value; range scans and changedKeys stop at limit or fuel',
  list: 'spliceTree: chronolog-file-list/v1 rows [path, ref, size, mode?, mtimeNs?, ino?], null for what is left out before another; a file without ino keeps the one it replaces or takes nextIno',
  reads: 'roots read that are neither in the invocation state nor produced/linked during it are reported to onCasRead',
})

function pinnedId(name: string, descriptor: string): string {
  return `${name}@1#sha256-${bytesToHex(sha256Sync(utf8(descriptor)))}`
}

/** `chronolog:pages` builtin id this build implements (must equal `DEFAULT_RUNTIME_MANIFEST`'s). */
export const PAGES_BUILTIN_ID = pinnedId('pages', PAGES_BUILTIN_DESCRIPTOR)
/** `chronolog:prolly` builtin id this build implements (must equal `DEFAULT_RUNTIME_MANIFEST`'s). */
export const PROLLY_BUILTIN_ID = pinnedId('prolly', PROLLY_BUILTIN_DESCRIPTOR)

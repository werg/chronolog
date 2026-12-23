import { setOwn } from '@chronolog/canonical'
import { normalizeJsonValue, type JsonValue } from '@chronolog/protocol'
import { HOST_BYTES_PER_FUEL } from './wasm-sandbox.js'
import { adoptJsonShape, entrySize, jsonShape, JSON_LIMITS_DETAIL, JSON_MAX_NODES, normalizeShared, withinJsonLimits } from './json-tree.js'

/**
 * JSON across the QuickJS boundary in O(touched + new), not O(state).
 *
 * Inputs (state, tx, config, `ctx.topic()`, `ctx.query()` results, verify's before/after) enter the
 * VM as deep-frozen *views* of the host's immutable JSON trees. A small container (at most
 * `VIEW_INLINE_NODES` values and `VIEW_INLINE_SIZE` text units, inside a parent of at most
 * `VIEW_FILL_INLINE_NODES` values and `VIEW_FILL_INLINE_SIZE` units) is sent whole; a larger one
 * becomes a frozen-on-first-touch Proxy
 * whose target is filled by one host call (`node(id)`) the first time any trap runs, after which
 * the traps are dropped and the Proxy forwards natively to its frozen target. A view is
 * indistinguishable from the deep-frozen plain data the reducer used to receive (same keys, order,
 * values, `Array.isArray`, `Object.isFrozen`; ids are per occurrence, so sharing never shows), except
 * that a key looked up on a not-yet-filled object view reports `configurable: true`.
 *
 * Every container the VM holds a view of has an id. On the way out (`export`), a reducer result is
 * walked only through containers it created; a view it returns (or embeds) crosses as its id, and
 * the host splices in its own object for it. Unchanged state therefore crosses as one id, and a
 * new state shares every untouched subtree with the old one (so `json-tree.ts` hashes only the
 * new containers).
 *
 * Fuel: every byte of a view message or result export, plus `VIEW_NODE_BYTES` per container,
 * counts on one per-invocation transfer meter at `HOST_BYTES_PER_FUEL` bytes per fuel unit.
 */

/**
 * Containers with at most this many values, and at most `VIEW_INLINE_SIZE` units of JSON text
 * (`jsonShape(v).size`), are sent to the VM whole rather than as lazy views.
 */
export const VIEW_INLINE_NODES = 64
export const VIEW_INLINE_SIZE = 4096
/**
 * A fill inlines small children only when the filled container itself has at most this many
 * values and `VIEW_FILL_INLINE_SIZE` units of text; a larger one (a big keyed map, or a map of
 * lockboxes) sends each container child as its own lazy view, so copying or looking up a few
 * entries never transfers the rest: a fill costs O(keys), not O(subtree text).
 */
export const VIEW_FILL_INLINE_NODES = 256
export const VIEW_FILL_INLINE_SIZE = 8192
/**
 * The lookup of this many distinct keys of one small object view (at most
 * `VIEW_FILL_INLINE_NODES` values and `VIEW_FILL_INLINE_SIZE` units) fills the whole object
 * instead: one host call instead of one per further key.
 */
export const VIEW_LOOKUPS_BEFORE_FILL = 4
/** Transfer-meter bytes charged per container crossing the boundary (in either direction). */
export const VIEW_NODE_BYTES = 64

/** Child link modes in a view message. */
const INLINE = 0
const LAZY_OBJECT = 1
const LAZY_ARRAY = 2

/**
 * VM half of the bridge, evaluated inside the determinism prelude (it relies on the prelude's
 * `_freeze`, `_keys`, `_getProto`, `_isArray`, `_isFinite`, `_objProto` and `_stringify`).
 * Defines `__viewRoot(text)`, `__viewBind(nodeFn)` and `__viewExport(value)`.
 */
export const VIEW_PRELUDE = `
const _defineProperty = Object.defineProperty;
const _setProto = Object.setPrototypeOf;
const _Proxy = Proxy;
const _jsonParse = JSON.parse;
const _uncurry = (f) => Function.prototype.call.bind(f);
const _wmGet = _uncurry(WeakMap.prototype.get);
const _wmSet = _uncurry(WeakMap.prototype.set);
const _hasOwnK = _uncurry(Object.prototype.hasOwnProperty);
const _objCreate = Object.create;
const _R = Reflect;
const _rGet = _R.get, _rHas = _R.has, _rOwnKeys = _R.ownKeys, _rGopd = _R.getOwnPropertyDescriptor;
const _rDefine = _R.defineProperty, _rDelete = _R.deleteProperty, _rSet = _R.set, _rIsExt = _R.isExtensible;
const _rPrevent = _R.preventExtensions, _rSetProto = _R.setPrototypeOf;
/** VM value -> id of every container exposed in this invocation (ids are per occurrence). */
const __viewIds = new WeakMap();
let __viewNode = null;
const __viewBind = (fn) => { __viewNode = fn; };
const __viewLink = (vals, links) => {
  for (let j = 0; j < links.length; j += 3) {
    const i = links[j], id = links[j + 1], mode = links[j + 2];
    const v = mode === ${INLINE} ? __viewFreeze(vals[i])
      : mode === ${LAZY_ARRAY} ? new _Proxy([], _setProto({ id }, __viewTraps))
        : new _Proxy({}, _setProto({ id, c: null }, __viewObjectTraps));
    _wmSet(__viewIds, v, id);
    vals[i] = v;
  }
};
/** Deep-freeze freshly parsed JSON without recursion (views may be built at the bottom of deep stacks). */
const __viewFreeze = (root) => {
  const todo = [root];
  while (todo.length > 0) {
    const v = todo.pop();
    _freeze(v);
    if (_isArray(v)) {
      for (let i = 0; i < v.length; i++) { const c = v[i]; if (c !== null && typeof c === 'object') todo.push(c); }
    } else {
      for (const k of _keys(v)) { const c = v[k]; if (c !== null && typeof c === 'object') todo.push(c); }
    }
  }
  return root;
};
const __viewDesc = { value: undefined, writable: true, enumerable: true, configurable: true };
const __viewFill = (h, t, message) => {
  const m = message === undefined ? _jsonParse(__viewNode(h.id)) : message;
  const vals = m[1];
  __viewLink(vals, m[2]);
  const d = __viewDesc;
  if (m[0] === 1) {
    for (let i = 0; i < vals.length; i++) { d.value = vals[i]; _defineProperty(t, i, d); }
  } else {
    // Keys looked up before the fill keep the values the reducer already saw.
    const keys = m[3], c = h.c;
    for (let i = 0; i < vals.length; i++) {
      const k = keys[i];
      d.value = c !== null && _hasOwnK(c, k) ? c[k] : vals[i];
      _defineProperty(t, k, d);
    }
  }
  d.value = undefined;
  _freeze(t);
  _setProto(h, null);
};
const __viewTraps = _setProto({
  get(t, k, r) { __viewFill(this, t); return _rGet(t, k, r); },
  has(t, k) { __viewFill(this, t); return _rHas(t, k); },
  ownKeys(t) { __viewFill(this, t); return _rOwnKeys(t); },
  getOwnPropertyDescriptor(t, k) { __viewFill(this, t); return _rGopd(t, k); },
  defineProperty(t, k, d) { __viewFill(this, t); return _rDefine(t, k, d); },
  deleteProperty(t, k) { __viewFill(this, t); return _rDelete(t, k); },
  set(t, k, v, r) { __viewFill(this, t); return _rSet(t, k, v, r); },
  isExtensible(t) { __viewFill(this, t); return _rIsExt(t); },
  preventExtensions(t) { __viewFill(this, t); return _rPrevent(t); },
  setPrototypeOf(t, p) { __viewFill(this, t); return _rSetProto(t, p); },
}, null);
/**
 * Objects answer single-key reads (get, has, getOwnPropertyDescriptor) one key at a time, so a
 * lookup in a large map costs that entry only. Until the first whole-object trap fills the
 * target, a looked-up key lives in the handler's cache and reports configurable: true.
 */
const __viewLookup = (h, t, k) => {
  let c = h.c;
  if (c === null) c = h.c = _objCreate(null);
  else if (_hasOwnK(c, k)) return c[k];
  const m = _jsonParse(__viewNode(h.id, k));
  // The host answers a lookup with the whole (small) object once a reducer has looked up several
  // of its keys: the target is filled and frozen, and the trap answers from it.
  if (m.length === 4) { __viewFill(h, t, m); return __viewFilled; }
  let v;
  if (m.length === 0) v = __viewAbsent;
  else { __viewLink(m[0], m[1]); v = m[0][0]; }
  c[k] = v;
  return v;
};
const __viewAbsent = _freeze(_objCreate(null));
const __viewFilled = _freeze(_objCreate(null));
const __viewObjectTraps = _setProto({
  get(t, k, r) {
    if (typeof k === 'string') { const v = __viewLookup(this, t, k); if (v !== __viewAbsent && v !== __viewFilled) return v; }
    return _rGet(t, k, r);
  },
  has(t, k) {
    if (typeof k === 'string') { const v = __viewLookup(this, t, k); if (v !== __viewAbsent && v !== __viewFilled) return true; }
    return _rHas(t, k);
  },
  getOwnPropertyDescriptor(t, k) {
    if (typeof k === 'string') {
      const v = __viewLookup(this, t, k);
      if (v === __viewAbsent) return undefined;
      if (v !== __viewFilled) return { value: v, writable: false, enumerable: true, configurable: true };
    }
    return _rGopd(t, k);
  },
  ownKeys(t) { __viewFill(this, t); return _rOwnKeys(t); },
  defineProperty(t, k, d) { __viewFill(this, t); return _rDefine(t, k, d); },
  deleteProperty(t, k) { __viewFill(this, t); return _rDelete(t, k); },
  set(t, k, v, r) { __viewFill(this, t); return _rSet(t, k, v, r); },
  isExtensible(t) { __viewFill(this, t); return _rIsExt(t); },
  preventExtensions(t) { __viewFill(this, t); return _rPrevent(t); },
  setPrototypeOf(t, p) { __viewFill(this, t); return _rSetProto(t, p); },
}, null);
const __viewRoot = (text) => {
  const m = _jsonParse(text);
  __viewLink(m[0], m[1]);
  return m[0][0];
};
/**
 * [rootVals, rootLinks, nodes]: rootVals is [] for undefined, else [value-or-null]; nodes are the
 * containers the result created, children first, as [isArray, vals, links, keys]; links are
 * (index, code) pairs with code >= 0 a node index and code < 0 the view id -1 - code.
 */
const __viewExport = (out) => {
  const nodes = [];
  let count = 0;
  const put = (c, vals, links, depth, path) => {
    if (++count > ${JSON_MAX_NODES}) throw new TypeError('INVALID_STATE: Value exceeds depth/node limits at ' + path);
    const t = typeof c;
    if (c === null || t === 'boolean' || t === 'string') { vals[vals.length] = c; return; }
    if (t === 'number') {
      if (!_isFinite(c)) throw new TypeError('INVALID_STATE: Non-finite number at ' + path);
      vals[vals.length] = c;
      return;
    }
    if (t !== 'object') throw new TypeError('INVALID_STATE: Unsupported value (' + t + ') at ' + path);
    const id = _wmGet(__viewIds, c);
    const code = id !== undefined ? -1 - id : walk(c, depth + 1, path);
    links[links.length] = vals.length;
    links[links.length] = code;
    vals[vals.length] = null;
  };
  const walk = (v, depth, path) => {
    if (depth > ${32}) throw new TypeError('INVALID_STATE: Value exceeds depth/node limits at ' + path);
    const vals = [], links = [];
    if (_isArray(v)) {
      for (let i = 0; i < v.length; i++) {
        const c = v[i];
        if (c === undefined) throw new TypeError('INVALID_STATE: undefined array element at ' + path + '[' + i + ']');
        put(c, vals, links, depth, path + '[' + i + ']');
      }
      nodes[nodes.length] = [1, vals, links];
    } else {
      const proto = _getProto(v);
      if (proto !== _objProto && proto !== null) {
        throw new TypeError('INVALID_STATE: Non-plain object (' + (proto && proto.constructor ? proto.constructor.name : 'Object') + ') at ' + path);
      }
      const keys = [];
      for (const k of _keys(v)) {
        const c = v[k];
        if (c === undefined) continue;
        keys[keys.length] = k;
        put(c, vals, links, depth, path + '.' + k);
      }
      nodes[nodes.length] = [0, vals, links, keys];
    }
    return nodes.length - 1;
  };
  const rootVals = [], rootLinks = [];
  if (out !== undefined) put(out, rootVals, rootLinks, -1, '$');
  return _stringify([rootVals, rootLinks, nodes]);
};
`

/** Output that `export` rejected host-side (maps to `vm:invalid_output`). */
export class BridgeOutputError extends Error {}

type Container = Readonly<Record<string, JsonValue>> | readonly JsonValue[]

/**
 * Host half of the bridge for one invocation: assigns view ids, answers fills, and rebuilds
 * exported results around the host's own objects. `charge(units)` debits the invocation's fuel.
 */
export class JsonBridge {
  readonly #nodes: Container[] = []
  /** Key lookups the VM made per view id (see `VIEW_LOOKUPS_BEFORE_FILL`). */
  readonly #lookups = new Map<number, number>()
  #transfer = 0
  #charged = 0

  constructor(private readonly charge: (units: number) => void) {}

  #meter(bytes: number, containers: number): void {
    this.#transfer += bytes + VIEW_NODE_BYTES * containers
    const due = Math.floor(this.#transfer / HOST_BYTES_PER_FUEL)
    if (due > this.#charged) {
      const units = due - this.#charged
      this.#charged = due
      this.charge(units)
    }
  }

  /**
   * Ids are per occurrence, never per host object: whether two places of a tree are one shared
   * object (a replayed replica) or equal copies (a decoded snapshot) must not change what the VM
   * sees, transfers or is charged.
   */
  #slot(value: JsonValue, index: number, vals: JsonValue[], links: number[], inline = true): void {
    if (value === null || typeof value !== 'object') { vals.push(value); return }
    const id = this.#nodes.length
    this.#nodes.push(value)
    const shape = inline ? jsonShape(value) : undefined
    if (shape !== undefined && shape.nodes <= VIEW_INLINE_NODES && shape.size <= VIEW_INLINE_SIZE) {
      vals.push(value)
      links.push(index, id, INLINE)
    } else {
      vals.push(null)
      links.push(index, id, Array.isArray(value) ? LAZY_ARRAY : LAZY_OBJECT)
    }
  }

  /** Message that `__viewRoot` turns into the VM value of `value`. */
  root(value: JsonValue): string {
    const vals: JsonValue[] = []
    const links: number[] = []
    this.#slot(value, 0, vals, links)
    const text = JSON.stringify([vals, links])
    this.#meter(text.length, links.length / 3)
    return text
  }

  /** One own key of lazy object view `id`: `[]` when absent, else a root-style slot message. */
  key(id: number, key: string): string {
    const value = this.#nodes[id]
    if (value === undefined || Array.isArray(value)) throw new Error('VIEW_ID_INVALID')
    const lookups = (this.#lookups.get(id) ?? 0) + 1
    this.#lookups.set(id, lookups)
    const shape = jsonShape(value)
    // An object small enough to have been sent inline (it is lazy only because its parent was
    // large, e.g. one lockbox in a map of them) is filled by its first lookup: one host call
    // instead of one per key. A reducer reading many keys of a somewhat larger object gets it in
    // one fill too. Both are functions of the access pattern and the content only, so sharing
    // never changes them.
    if (shape.nodes <= VIEW_INLINE_NODES && shape.size <= VIEW_INLINE_SIZE) return this.node(id)
    if (lookups >= VIEW_LOOKUPS_BEFORE_FILL && shape.nodes <= VIEW_FILL_INLINE_NODES && shape.size <= VIEW_FILL_INLINE_SIZE) return this.node(id)
    const rec = value as Readonly<Record<string, JsonValue>>
    if (!Object.hasOwn(rec, key) || rec[key] === undefined) {
      this.#meter(2, 0)
      return '[]'
    }
    const vals: JsonValue[] = []
    const links: number[] = []
    this.#slot(rec[key], 0, vals, links)
    const text = JSON.stringify([vals, links])
    this.#meter(text.length + key.length, links.length / 3)
    return text
  }

  /** Fill message of lazy view `id`: its own values, with container children linked. */
  node(id: number): string {
    const value = this.#nodes[id]
    if (value === undefined) throw new Error('VIEW_ID_INVALID')
    const vals: JsonValue[] = []
    const links: number[] = []
    let text: string
    const shape = jsonShape(value)
    const inline = shape.nodes <= VIEW_FILL_INLINE_NODES && shape.size <= VIEW_FILL_INLINE_SIZE
    if (Array.isArray(value)) {
      const list = value as readonly JsonValue[]
      for (let i = 0; i < list.length; i++) this.#slot(list[i]!, i, vals, links, inline)
      text = JSON.stringify([1, vals, links])
    } else {
      const rec = value as Readonly<Record<string, JsonValue>>
      // Like JSON.stringify, a host wrapper's undefined-valued keys are absent.
      const keys = Object.keys(rec).filter(k => rec[k] !== undefined)
      for (let i = 0; i < keys.length; i++) this.#slot(rec[keys[i]!]!, i, vals, links, inline)
      text = JSON.stringify([0, vals, links, keys])
    }
    this.#meter(text.length, 1 + links.length / 3)
    return text
  }

  /**
   * The normalized host value of an `__viewExport` result: new containers are built (keys sorted),
   * views are the host's own objects (normalized copies when they were not normalized), and the
   * whole result is held to `normalizeJsonValue`'s depth/node limits.
   */
  import(text: string): JsonValue {
    const message = JSON.parse(text) as unknown
    if (!Array.isArray(message) || message.length !== 3 || !Array.isArray(message[0]) || !Array.isArray(message[2])) {
      throw new BridgeOutputError('VIEW_EXPORT_INVALID')
    }
    this.#meter(text.length, (message[2] as unknown[]).length)
    if ((message[0] as unknown[]).length === 0) return normalizeJsonValue(undefined)
    try {
      // `JSON.stringify` writes half of a character as its escape: only then a text needs mending
      if (text.includes('\\ud')) {
        const mend = (items: unknown[] | undefined): void => items?.forEach((item, i) => { if (typeof item === 'string') items[i] = item.toWellFormed() })
        mend(message[0] as unknown[])
        for (const node of message[2] as unknown[][]) { mend(node[1] as unknown[]); mend(node[3] as unknown[] | undefined) }
      }
      return this.#rebuild(message as [JsonValue[], number[], [0 | 1, JsonValue[], number[], string[]?][]])
    } catch (err) {
      // Only a reducer that tampered with the prelude's intrinsics can produce a malformed export.
      if (err instanceof BridgeOutputError) throw err
      throw new BridgeOutputError('VIEW_EXPORT_INVALID')
    }
  }

  #rebuild([rootVals, rootLinks, nodes]: [JsonValue[], number[], [0 | 1, JsonValue[], number[], string[]?][]]): JsonValue {
    const built: Container[] = []
    const resolve = (vals: JsonValue[], links: readonly number[], keys?: readonly string[]): { nodes: number; height: number; size: number } => {
      for (let j = 0; j < links.length; j += 2) {
        const code = links[j + 1]!
        if (code >= 0) {
          if (code >= built.length) throw new BridgeOutputError('VIEW_EXPORT_INVALID')
          vals[links[j]!] = built[code]!
        } else {
          const view = this.#nodes[-1 - code]
          if (view === undefined) throw new BridgeOutputError('VIEW_EXPORT_INVALID')
          vals[links[j]!] = normalizeShared(view)
        }
      }
      let count = 1
      let height = 0
      let size = 2
      for (let i = 0; i < vals.length; i++) {
        const v = vals[i]
        if (v === undefined) throw new BridgeOutputError('VIEW_EXPORT_INVALID')
        const s = jsonShape(v)
        count += s.nodes
        size += entrySize(keys === undefined ? null : keys[i]!, s.size)
        if (s.height + 1 > height) height = s.height + 1
      }
      return { nodes: count, height, size }
    }
    for (let n = 0; n < nodes.length; n++) {
      const [isArray, vals, links, keys] = nodes[n]!
      let sorted = true
      if (isArray !== 1) {
        if (!Array.isArray(keys) || keys.length !== vals.length) throw new BridgeOutputError('VIEW_EXPORT_INVALID')
        for (let i = 0; i < keys.length; i++) {
          const k = keys[i]
          if (typeof k !== 'string') throw new BridgeOutputError('VIEW_EXPORT_INVALID')
          if (i > 0) {
            const prev = keys[i - 1]!
            if (k <= prev) {
              if (k === prev) throw new BridgeOutputError('VIEW_EXPORT_INVALID')
              sorted = false
            }
          }
        }
      }
      const shape = resolve(vals, links, isArray === 1 ? undefined : keys)
      let out: Container
      if (isArray === 1) {
        out = vals
      } else {
        const names = keys!
        const rec: Record<string, JsonValue> = {}
        if (sorted) {
          for (let i = 0; i < names.length; i++) {
            const k = names[i]!
            setOwn(rec, k, vals[i]!)
          }
        } else {
          const order = new Array<number>(names.length)
          for (let i = 0; i < names.length; i++) order[i] = i
          order.sort((a, b) => (names[a]! < names[b]! ? -1 : names[a]! > names[b]! ? 1 : 0))
          for (let i = 0; i < order.length; i++) {
            const idx = order[i]!
            const k = names[idx]!
            if (i > 0 && k === names[order[i - 1]!]!) throw new BridgeOutputError('VIEW_EXPORT_INVALID')
            setOwn(rec, k, vals[idx]!)
          }
        }
        out = rec
      }
      adoptJsonShape(out, shape.nodes, shape.height, shape.size)
      built.push(out)
    }
    resolve(rootVals, rootLinks)
    const result = rootVals[0]!
    if (!withinJsonLimits(jsonShape(result))) throw new BridgeOutputError(JSON_LIMITS_DETAIL)
    return result
  }
}

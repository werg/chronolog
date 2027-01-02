import { REDUCER_REJECTION_PRELUDE } from './reducer-rejection.js'
import { VIEW_PRELUDE } from './vm-json-bridge.js'

/**
 * Determinism prelude, evaluated first in every fresh context (before any module body). Its
 * completion value hands the host the intrinsics and two tiny helpers it needs, so the per-call
 * `ctx` object is assembled from host functions without compiling a JS stub per invocation:
 * `[JSON, JSON.parse, JSON.stringify, String, Object.is, makeCtx, __viewExport, __viewRoot, __viewBind]`
 * (the JSON view bridge of `vm-json-bridge.ts`). It is part of the interpreter's body (`quickjs-interpreter.ts`), so a change of
 * it is another interpreter: `QUICKJS_INTERPRETER_REF` changes with it.
 */
export const DETERMINISM_PRELUDE = `
// A key called __proto__ is data like any other: without this accessor, \`copy[key] = value\` and Object.assign
// set it as the copy's own property, not its prototype. Object.getPrototypeOf and { __proto__: … } work as ever.
delete Object.prototype.__proto__;
Object.defineProperty(globalThis, 'Date', { value: undefined, writable: false, configurable: false });
// No dynamic code: reducers are hash-pinned modules, and the parser behind eval / Function spends the
// most native stack per deterministic stack byte of any path (see QUICKJS_STACK_BYTES). The
// constructors stay in place for \`instanceof\` / \`typeof\` checks but throw when called.
const __noDynamicCode = (C) => {
  const D = function () { throw new EvalError('DYNAMIC_CODE_DISABLED'); };
  Object.defineProperty(D, 'prototype', { value: C.prototype, writable: false, configurable: false });
  Object.defineProperty(D, 'name', { value: C.name });
  Object.defineProperty(C.prototype, 'constructor', { value: D, writable: false, configurable: false });
  return D;
};
Object.defineProperty(globalThis, 'Function', { value: __noDynamicCode(Function), writable: false, configurable: false });
for (const C of [(function* () {}).constructor, (async function () {}).constructor, (async function* () {}).constructor]) __noDynamicCode(C);
Object.defineProperty(globalThis, 'eval', { value: function eval() { throw new EvalError('DYNAMIC_CODE_DISABLED'); }, writable: false, configurable: false });
Object.defineProperty(Math, 'random', { value: () => { throw new Error('NONDETERMINISTIC_MATH_RANDOM'); }, writable: false, configurable: false });
for (const k of ['Intl', 'performance', 'WeakRef', 'FinalizationRegistry']) {
  if (typeof globalThis[k] !== 'undefined') {
    Object.defineProperty(globalThis, k, { value: undefined, writable: false, configurable: false });
  }
}
const _freeze = Object.freeze;
const _isFrozen = Object.isFrozen;
const _keys = Object.keys;
const _getProto = Object.getPrototypeOf;
const _isArray = Array.isArray;
const _isFinite = Number.isFinite;
const _objProto = Object.prototype;
const __deepFreeze = (val) => {
  if (val === null || typeof val !== 'object') return val;
  if (_isFrozen(val)) return val;
  _freeze(val);
  if (_isArray(val)) {
    for (let i = 0; i < val.length; i++) __deepFreeze(val[i]);
  } else {
    for (const k of _keys(val)) __deepFreeze(val[k]);
  }
  return val;
};
${REDUCER_REJECTION_PRELUDE}
const _stringify = JSON.stringify;
${VIEW_PRELUDE}
[JSON, JSON.parse, _stringify, String, Object.is,
  (topic, query, can, need, inCircle, via, only, lawShown, topicLastOpId, authorLastOpId, authorLastOpTime, effectId, results, resultOf, before, deadline, domainTopic, domainQuery, config, logId, hasDomain, txShown) => {
    const _ofMatch = (of, f) => {
      if (!f) return true;
      if (f.source !== undefined) return of === f.source;
      if (f.logId !== undefined && f.domain !== undefined) return _isArray(of) && of.length === 2 && of[0] === f.logId && of[1] === f.domain;
      if (f.domain !== undefined) return _isArray(of) && of.length === 2 && (of[0] === 'self' || f.logId === undefined) && of[1] === f.domain;
      return true;
    };
    const _pathEq = (a, b) => {
      if (!_isArray(a) || !_isArray(b) || a.length !== b.length) return false;
      for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
      return true;
    };
    const _pathStarts = (p, prefix) => {
      if (!_isArray(p) || !_isArray(prefix) || p.length < prefix.length) return false;
      for (let i = 0; i < prefix.length; i++) if (p[i] !== prefix[i]) return false;
      return true;
    };
    const shownRow = (filter) => {
      if (!_isArray(txShown) || !filter || !_isArray(filter.prefix)) return null;
      const prefix = filter.prefix;
      for (let i = 0; i < txShown.length; i++) {
        const entry = txShown[i];
        if (!entry || !_ofMatch(entry.of, filter) || !_isArray(entry.rows)) continue;
        let exact = null;
        let hasExact = false;
        let hasTaken = false;
        const fields = {};
        let fieldCount = 0;
        for (let j = 0; j < entry.rows.length; j++) {
          const r = entry.rows[j];
          if (!r || !_pathStarts(r.path, prefix)) continue;
          if (r.taken !== null && r.taken !== undefined) hasTaken = true;
          if (r.path.length === prefix.length) {
            if (r.found === 'value') { exact = r.value; hasExact = true; }
          } else if (r.path.length === prefix.length + 1 && r.found === 'value') {
            fields[String(r.path[prefix.length])] = r.value;
            fieldCount++;
          }
        }
        if (filter.taken === true && !hasTaken) continue;
        if (fieldCount > 0) return __deepFreeze(fields);
        if (hasExact) return __deepFreeze(exact);
      }
      return null;
    };
    const shownZk = (filter) => {
      if (!_isArray(txShown)) return null;
      for (let i = 0; i < txShown.length; i++) {
        const entry = txShown[i];
        if (!entry || !entry.zk || !_ofMatch(entry.of, filter)) continue;
        const z = entry.zk;
        if (filter) {
          if (filter.verifier !== undefined && z.verifier !== filter.verifier) continue;
          if (filter.shape !== undefined && z.shape !== filter.shape) continue;
          if (filter.anchorPath !== undefined && !_pathEq(z.anchorPath, filter.anchorPath)) continue;
        }
        return z;
      }
      return null;
    };
    return _freeze({ logId, topic, query, can, inCircle, via, only, lawShown, before, deadline, reject: __reject, topicLastOpId, authorLastOpId, authorLastOpTime, results, resultOf, shownRow, shownZk, config,
      ...(hasDomain ? { domain: (name) => _freeze({ topic: (t) => domainTopic(name, t), query: (t, q) => domainQuery(name, t, q) }) } : {}),
      // The host keeps what was missing, and makes the refusal of this code. By itself the code says nothing
      need(word, asking) { if (!need(word, asking)) __reject('AUTHORITY_ASK'); },
      effectId(slot) {
        const result = effectId(slot);
        if (result.code) __reject(result.code);
        return result.id;
      }
    });
  },
  __viewExport, __viewRoot, __viewBind];
`

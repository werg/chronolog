import{a as Eo,b as ls,c as ds,e as ps,i as fs,j as ms,k as Io,l as Ft}from"./chunk-KS5UDFKU.mjs";import{a as hs,h as Sr}from"./chunk-2VK4MJAZ.mjs";import{C as cs,a as $e,b as yo,c as go,f as kn,g as os,h as ct,i as ut,r as vo,u as as,v as kr,x as wo,y as Xn,z as ko}from"./chunk-H656ICID.mjs";import{a as st,b as Bt,c as Dt,d as zi,e as zn}from"./chunk-4EXDDSDW.mjs";import{a as wi}from"./chunk-4LTPVMXQ.mjs";import{a as bo,c as wr,d as is,f as lt,g as dt,h as xo,m as ss,o as _o}from"./chunk-4AT4II4H.mjs";import{Aa as _r,Da as ns,Fa as Tn,I as Xi,L as $i,_ as Yi,ba as Ke,ca as We,da as en,ea as Bn,fa as Qi,ia as Ht,ka as at,la as gr,pa as fo,qb as ho,rb as vr,sb as ts,ua as Zi,ub as rs,va as br,wa as es,x as Ut,ya as mo,za as xr}from"./chunk-ZIHS7BKD.mjs";import{C as Fi,Q as Ki,U as Ji,w as _t}from"./chunk-TNQIPMIR.mjs";import{b as Vi,i as Wi,j as Gi,k as uo,l as lo,m as po}from"./chunk-2VKYE7YY.mjs";import{A as oo,B as jt,C as it,D as hr,E as ji,F as io,G as so,H as qt,I as qi,J as Jn,K as Bi,L as yr,M as Di,N as Ui,O as ao,P as co,Y as Hi,e as Ti,f as ur,g as lr,h as bt,i as dr,j as Pt,k as pr,l as On,m as Mi,n as Ni,o as Ci,p as dn,q as Pi,r as to,s as Lt,t as ro,u as rt,v as fr,w as xt,x as mr,y as ot,z as Li}from"./chunk-6V36F3SA.mjs";import{Ca as Nt,Da as Ri,Ea as Gn,Fa as Kn,Ha as Ct,Ia as Ai,Ka as Oi,La as cr,Q as bn,T as Zr,X as Wn,Z as eo,a as hi,ba as no,c as ue,d as qn,da as yt,e as yi,ea as gt,g as Mt,h as nn,i as mn,ja as ar,k as gi,l as bi,n as xi,o as un,oa as ki,pa as Si,u as _i,v as tt,va as Ei,x as vi,ya as Ii}from"./chunk-FO3YN6X3.mjs";import{a as us,c as So}from"./chunk-R5AB54GR.mjs";var Ro=Object.freeze({"chronolog/reducer":`import { validate } from 'chronolog/schema';

/** One command/query envelope from SDK construction through pinned execution and introspection. */
const own = (value, key) => Object.prototype.hasOwnProperty.call(value, key);
const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const list = value => Array.isArray(value) ? value : value ? [value] : [];

function invocation(envelope, field, entries, ctx) {
  if (!object(envelope) || Object.keys(envelope).length !== 2 || !own(envelope, field) || !own(envelope, 'arguments'))
    ctx.reject('invalid_invocation');
  const name = envelope[field];
  if (typeof name !== 'string' || !own(entries, name)) ctx.reject('unknown_' + field, String(name));
  const entry = entries[name];
  const run = typeof entry === 'function' ? entry : entry && entry.run;
  if (typeof run !== 'function') ctx.reject('invalid_' + field);
  const result = validate(entry.input === undefined ? { type: 'object', properties: {} } : entry.input, envelope.arguments);
  if (!result.ok) ctx.reject(result.code, result.detail);
  if (typeof entry.requiredCapability === 'string' && !ctx.can(entry.requiredCapability)) ctx.reject(entry.requiredCapability + '_required');
  if (typeof entry.requiredScope === 'string' && !ctx.can('scope:' + entry.requiredScope)) ctx.reject('scope_required', entry.requiredScope);
  return { entry, run, args: envelope.arguments };
}

export function defineReducer(spec) {
  if (!object(spec) || Object.keys(spec).some(key => !['initialState', 'commands', 'queries', 'pre', 'post'].includes(key))) throw new Error('REDUCER_SPEC_INVALID');
  const initialState = spec.initialState === undefined ? {} : spec.initialState;
  const commands = object(spec.commands) ? spec.commands : {};
  const queries = object(spec.queries) ? spec.queries : {};
  return {
    reduce(state, tx, ctx) {
      const current = state === null || state === undefined ? initialState : state;
      const { entry, run, args } = invocation(tx.payload, 'command', commands, ctx);
      for (const check of list(spec.pre).concat(list(entry.pre))) {
        const result = check(current, args, tx, ctx);
        if (result === false) ctx.reject('precondition_failed');
        if (result && result.ok === false) return result;
      }
      const result = run(current, args, tx, ctx);
      if (result && result.ok === false) return result;
      const nextState = object(result) && own(result, 'state') ? result.state : result;
      const events = object(result) && Array.isArray(result.events) ? result.events : [];
      for (const check of list(spec.post).concat(list(entry.post))) {
        const checked = check(nextState, args, tx, ctx, current);
        if (checked === false) ctx.reject('postcondition_failed');
        if (checked && checked.ok === false) return checked;
      }
      return { ok: true, state: nextState, ...(events.length ? { events } : {}) };
    },
    query(state, envelope, ctx) {
      const current = state === null || state === undefined ? initialState : state;
      if (envelope === null || envelope === undefined) {
        if (!own(queries, 'default')) return current;
        envelope = { query: 'default', arguments: {} };
      }
      const { run, args } = invocation(envelope, 'query', queries, ctx);
      return run(current, args, ctx);
    },
    describe() {
      const describe = entries => Object.entries(entries).map(([name, entry]) => ({
        name, description: entry.description || '',
        input: entry.input || { type: 'object', properties: {} },
      }));
      return { commands: describe(commands), queries: describe(queries) };
    },
  };
}
/** Lift one explicitly raw component into the canonical named application ABI. */
export function componentProgram(component) {
  if (!object(component) || typeof component.describe !== 'function') throw new Error('COMPONENT_DESCRIPTION_REQUIRED');
  const description = component.describe();
  if (!object(description)) throw new Error('COMPONENT_DESCRIPTION_INVALID');
  const commands = Object.create(null);
  const queries = Object.create(null);
  const argumentsObject = (args, ctx) => {
    if (!object(args)) ctx.reject('invalid_arguments');
    return args;
  };
  const declare = (entries, target, makeRun) => {
    if (!Array.isArray(entries)) throw new Error('COMPONENT_DESCRIPTION_INVALID');
    for (const entry of entries) {
      if (!object(entry) || typeof entry.name !== 'string' || entry.name.length === 0 || own(target, entry.name))
        throw new Error('COMPONENT_DESCRIPTION_INVALID');
      target[entry.name] = { ...entry, run: makeRun(entry.name) };
    }
  };
  declare(description.commands, commands, name => (state, args, tx, ctx) => {
    if (typeof component.reduce !== 'function') ctx.reject('component_command_unavailable');
    return component.reduce(state, { ...tx, payload: { ...argumentsObject(args, ctx), action: name } }, ctx);
  });
  declare(description.queries, queries, name => (state, args, ctx) => {
    if (typeof component.query !== 'function') ctx.reject('component_query_unavailable');
    return component.query(state, { ...argumentsObject(args, ctx), query: name }, ctx);
  });
  const program = defineReducer({ initialState: null, commands, queries });
  return {
    ...program,
    query(state, envelope, ctx) {
      // A null topic read is a deliberate diagnostic view, outside named query dispatch.
      if (envelope === null || envelope === undefined) {
        return typeof component.query === 'function' ? component.query(state, null, ctx) : state;
      }
      return program.query(state, envelope, ctx);
    },
    ...(typeof component.onConflict !== 'function' ? {} : {
      onConflict(state, tx, ctx, failure) {
        const { args } = invocation(tx.payload, 'command', commands, ctx);
        return component.onConflict(state, { ...tx, payload: { ...argumentsObject(args, ctx), action: tx.payload.command } }, ctx, failure);
      },
    }),
  };
}
export default defineReducer;
`,"chronolog/schema":`// packages/canonical/src/json-limits.ts
var JSON_VALUE_LIMITS = Object.freeze({ maxBytes: 16 * 1024 * 1024, maxNodes: 1e6, maxDepth: 32 });
var JSON_MAX_VALUES = JSON_VALUE_LIMITS.maxNodes;

// packages/authority/src/input-schema.ts
var own = (value, key) => Object.hasOwn(value, key);
var fail = (code = "APPLICATION_SCHEMA_INVALID") => {
  throw new Error(code);
};
var record = (value) => value !== null && typeof value === "object" && !Array.isArray(value) && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
var SCHEMA_LIMITS = Object.freeze({ maxBytes: 65536, maxNodes: 4096, maxDepth: 32 });
function isJson(value, limits = JSON_VALUE_LIMITS) {
  let nodes = 0, bytes = 0;
  const text = (value2) => {
    if (bytes + value2.length + 2 > limits.maxBytes) return false;
    bytes += 2;
    for (let index = 0; index < value2.length; index++) {
      const code = value2.charCodeAt(index);
      if (code === 34 || code === 92) bytes += 2;
      else if (code < 32) bytes += code === 8 || code === 9 || code === 10 || code === 12 || code === 13 ? 2 : 6;
      else if (code < 128) bytes++;
      else if (code < 2048) bytes += 2;
      else if (code >= 55296 && code <= 56319 && value2.charCodeAt(index + 1) >= 56320 && value2.charCodeAt(index + 1) <= 57343) {
        bytes += 4;
        index++;
      } else bytes += code >= 55296 && code <= 57343 ? 6 : 3;
      if (bytes > limits.maxBytes) return false;
    }
    return bytes <= limits.maxBytes;
  };
  const visit = (item, depth) => {
    if (++nodes > limits.maxNodes || depth > limits.maxDepth || bytes > limits.maxBytes) return false;
    if (item === null || typeof item === "boolean") {
      bytes += item === false ? 5 : 4;
      return bytes <= limits.maxBytes;
    }
    if (typeof item === "string") return text(item);
    if (typeof item === "number") {
      bytes += String(item).length;
      return Number.isFinite(item) && bytes <= limits.maxBytes;
    }
    if (Array.isArray(item)) {
      if (item.length >= limits.maxNodes || Reflect.ownKeys(item).length !== item.length + 1) return false;
      bytes += 2 + Math.max(0, item.length - 1);
      for (let index = 0; index < item.length; index++) {
        const descriptor = Object.getOwnPropertyDescriptor(item, index);
        if (descriptor === void 0 || !own(descriptor, "value") || descriptor.enumerable !== true || !visit(descriptor.value, depth + 1)) return false;
      }
      return bytes <= limits.maxBytes;
    }
    if (!record(item)) return false;
    const keys = Object.keys(item);
    if (Reflect.ownKeys(item).length !== keys.length) return false;
    bytes += 2 + Math.max(0, keys.length - 1) + keys.length;
    for (const key of keys) {
      const descriptor = Object.getOwnPropertyDescriptor(item, key);
      if (!own(descriptor, "value") || !text(key) || !visit(descriptor.value, depth + 1)) return false;
    }
    return bytes <= limits.maxBytes;
  };
  return visit(value, 0);
}
function checkedPattern(value) {
  if (typeof value !== "string" || value.length < 2 || value.length > 512 || value[0] !== "^" || value.at(-1) !== "$") return fail();
  let variable = 0;
  for (let index = 1; index < value.length - 1; index++) {
    const character = value[index];
    if ("()|^$*+?{}".includes(character)) return fail();
    if (character === "\\\\") {
      if (++index >= value.length - 1 || /[1-9k]/u.test(value[index])) return fail();
    } else if (character === "[") {
      let closed = false;
      for (++index; index < value.length - 1; index++) {
        if (value[index] === "\\\\") {
          index++;
          continue;
        }
        if (value[index] === "]") {
          closed = true;
          break;
        }
      }
      if (!closed) return fail();
    }
    const next = value[index + 1];
    if (next === "*" || next === "+" || next === "?") {
      variable++;
      index++;
    } else if (next === "{") {
      const match = /^\\{(\\d+)(?:,(\\d*))?\\}/u.exec(value.slice(index + 1));
      if (match === null) return fail();
      const minimum = Number(match[1]), maximum = match[2] === void 0 ? minimum : match[2] === "" ? 65536 : Number(match[2]);
      if (!Number.isSafeInteger(minimum) || !Number.isSafeInteger(maximum) || minimum > maximum || maximum > 65536) return fail();
      if (minimum !== maximum) variable++;
      index += match[0].length;
    }
    if (variable > 1) return fail();
  }
  try {
    new RegExp(value, "u");
  } catch {
    return fail();
  }
  return value;
}
function checkedInputSchema(value) {
  if (!isJson(value, SCHEMA_LIMITS)) return fail();
  let nodes = 0;
  const visit = (schema, depth) => {
    if (++nodes > 256 || depth > 16) return fail();
    if (schema === true) return true;
    if (!record(schema)) return fail();
    const keys = /* @__PURE__ */ new Set(["description"]), normalized = { ...schema };
    const allow = (...names) => {
      for (const name of names) keys.add(name);
    };
    const bound = (value2, max) => {
      if (value2 !== void 0 && (typeof value2 !== "number" || !Number.isSafeInteger(value2) || value2 < 0 || value2 > max)) fail();
    };
    if (schema.description !== void 0 && (typeof schema.description !== "string" || schema.description.length > 4096)) return fail();
    if (own(schema, "anyOf")) {
      allow("anyOf");
      if (!Array.isArray(schema.anyOf) || schema.anyOf.length < 1 || schema.anyOf.length > 16) return fail();
      normalized.anyOf = schema.anyOf.map((option) => visit(option, depth + 1));
    } else {
      allow("type");
      switch (schema.type) {
        case "string":
          allow("minLength", "maxLength", "enum", "pattern");
          bound(schema.minLength, JSON_VALUE_LIMITS.maxBytes);
          bound(schema.maxLength, JSON_VALUE_LIMITS.maxBytes);
          if (Number(schema.minLength ?? 0) > Number(schema.maxLength ?? JSON_VALUE_LIMITS.maxBytes)) return fail();
          if (schema.enum !== void 0 && (!Array.isArray(schema.enum) || schema.enum.length === 0 || schema.enum.length > 256 || schema.enum.some((item) => typeof item !== "string"))) return fail();
          if (Array.isArray(schema.enum)) normalized.enum = [...schema.enum];
          if (schema.pattern !== void 0) normalized.pattern = checkedPattern(schema.pattern);
          break;
        case "number":
        case "integer":
          allow("minimum", "maximum");
          if ([schema.minimum, schema.maximum].some((value2) => value2 !== void 0 && (typeof value2 !== "number" || !Number.isFinite(value2))) || Number(schema.minimum ?? -Infinity) > Number(schema.maximum ?? Infinity)) return fail();
          break;
        case "boolean":
        case "null":
          break;
        case "array":
          allow("items", "minItems", "maxItems");
          bound(schema.minItems, JSON_VALUE_LIMITS.maxNodes);
          bound(schema.maxItems, JSON_VALUE_LIMITS.maxNodes);
          if (Number(schema.minItems ?? 0) > Number(schema.maxItems ?? JSON_VALUE_LIMITS.maxNodes)) return fail();
          normalized.items = visit(schema.items, depth + 1);
          break;
        case "object":
          allow("properties", "required", "additionalProperties");
          if (!record(schema.properties)) return fail();
          normalized.properties = Object.fromEntries(Object.entries(schema.properties).map(([name, child]) => [name, visit(child, depth + 1)]));
          if (schema.required !== void 0 && (!Array.isArray(schema.required) || schema.required.some((name) => typeof name !== "string" || !own(schema.properties, name)) || new Set(schema.required).size !== schema.required.length)) return fail();
          if (Array.isArray(schema.required)) normalized.required = [...schema.required];
          normalized.additionalProperties = schema.additionalProperties === void 0 || schema.additionalProperties === false ? false : visit(schema.additionalProperties, depth + 1);
          break;
        default:
          return fail("APPLICATION_SCHEMA_UNSUPPORTED");
      }
    }
    if (Object.keys(schema).some((key) => !keys.has(key))) return fail("APPLICATION_SCHEMA_UNSUPPORTED");
    return normalized;
  };
  return visit(value, 0);
}
function validateInput(schema, value, path = "$") {
  let checked;
  try {
    checked = checkedInputSchema(schema);
  } catch {
    return { ok: false, code: "schema:invalid", detail: "Invalid application input schema" };
  }
  if (!isJson(value)) return { ok: false, code: "schema:json", detail: path + " must be bounded canonical JSON" };
  let visits = 0;
  const visit = (spec, item, path2) => {
    const invalid = (code, message) => ({ ok: false, code: "schema:" + code, detail: path2 + " " + message });
    if (++visits > JSON_VALUE_LIMITS.maxNodes * 16) return invalid("complexity", "exceeds the validation work limit");
    if (spec === true) return { ok: true };
    if ("anyOf" in spec) {
      for (const alternative of spec.anyOf) if (visit(alternative, item, path2).ok) return { ok: true };
      return invalid("any_of", "does not match a declared alternative");
    }
    const actual = item === null ? "null" : Array.isArray(item) ? "array" : typeof item;
    if (spec.type !== actual && !(spec.type === "integer" && typeof item === "number" && Number.isSafeInteger(item))) return invalid("type", "expected " + spec.type + ", got " + actual);
    if (spec.type === "string") {
      const text = item;
      let length = 0;
      for (let index = 0; index < text.length; index++, length++) if (text.codePointAt(index) > 65535) index++;
      if (length < (spec.minLength ?? 0)) return invalid("min_length", "is too short");
      if (length > (spec.maxLength ?? JSON_VALUE_LIMITS.maxBytes)) return invalid("max_length", "is too long");
      if (spec.enum !== void 0 && !spec.enum.includes(text)) return invalid("enum", "must be one of enum values");
      if (spec.pattern !== void 0 && !new RegExp(spec.pattern, "u").test(text)) return invalid("pattern", "does not match pattern");
    } else if (spec.type === "number" || spec.type === "integer") {
      if (item < (spec.minimum ?? -Infinity)) return invalid("minimum", "is below minimum");
      if (item > (spec.maximum ?? Infinity)) return invalid("maximum", "is above maximum");
    } else if (spec.type === "array") {
      const items = item;
      if (items.length < (spec.minItems ?? 0)) return invalid("min_items", "has too few items");
      if (items.length > (spec.maxItems ?? JSON_VALUE_LIMITS.maxNodes)) return invalid("max_items", "has too many items");
      for (let index = 0; index < items.length; index++) {
        const result = visit(spec.items, items[index], \`\${path2}[\${index}]\`);
        if (!result.ok) return result;
      }
    } else if (spec.type === "object") {
      const object = item;
      for (const required of spec.required ?? []) if (!own(object, required)) return invalid("required", required + " is required");
      for (const [name, child] of Object.entries(object)) {
        const rule = own(spec.properties, name) ? spec.properties[name] : spec.additionalProperties ?? false;
        if (rule === false) return invalid("additional_property", name + " is not allowed");
        const result = visit(rule, child, \`\${path2}.\${name}\`);
        if (!result.ok) return result;
      }
    }
    return { ok: true };
  };
  return visit(checked, value, path);
}

// packages/materializer/src/std/programs/schema.mjs
var validate = validateInput;
function migrateState(state, migrations, targetVersion) {
  let cur = state && typeof state === "object" ? state : { schemaVersion: 0 };
  let v = Number(cur.schemaVersion || 0);
  while (v < targetVersion) {
    const fn = migrations[v + 1];
    if (typeof fn !== "function") throw new Error("SCHEMA_MIGRATION_MISSING:" + (v + 1));
    cur = { ...fn(cur), schemaVersion: v + 1 };
    v += 1;
  }
  return cur;
}
var schema_default = { validate, migrateState };
export {
  checkedInputSchema,
  schema_default as default,
  migrateState,
  validate,
  validateInput
};
`,"chronolog/groups":`// packages/protocol/src/standard-constants.ts
var MLDSA65_PUBLIC_KEY_BYTES = 1952;
var MLDSA65_SIGNATURE_BYTES = 3309;
var MLKEM768_PUBLIC_KEY_BYTES = 1184;
var LOG_AUTHORITY_ACTIONS = Object.freeze(["admin", "bind", "admit", "deliver_keys", "write", "read"]);
var LOG_PROGRAM_CAPABILITIES = Object.freeze({
  reader: Object.freeze(["read"]),
  member: Object.freeze(["read"]),
  writer: Object.freeze(["write"]),
  publisher: Object.freeze(["bind"]),
  administrator: Object.freeze(["bind", "admin"])
});
var LOG_PROGRAM_CAPABILITY_NAMES = /* @__PURE__ */ new Set([...Object.keys(LOG_PROGRAM_CAPABILITIES), "agent"]);
var LOG_CAPABILITIES = /* @__PURE__ */ new Set([...LOG_AUTHORITY_ACTIONS, ...LOG_PROGRAM_CAPABILITY_NAMES]);
var SIGNING_PUBLIC_KEY_HEX = new RegExp(\`^[0-9a-f]{\${MLDSA65_PUBLIC_KEY_BYTES * 2}}$\`, "u");
var SIGNATURE_HEX = new RegExp(\`^[0-9a-f]{\${MLDSA65_SIGNATURE_BYTES * 2}}$\`, "u");
var WRAP_KEY_HEX = new RegExp(\`^[0-9a-f]{\${MLKEM768_PUBLIC_KEY_BYTES * 2}}$\`, "u");

// packages/protocol/src/keyed-map.ts
var DIGIT = /^[0-9a-f]$/u;
var BUCKET = /^[0-9a-f]{2}$/u;
var KEYED_MAP_SPLIT = 128;
var isMap = (v) => Boolean(v) && typeof v === "object" && !Array.isArray(v);
var has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
var isKey = (k) => SIGNING_PUBLIC_KEY_HEX.test(k);
function keyedMapGet(map, pk) {
  if (!isMap(map) || typeof pk !== "string" || !isKey(pk)) return void 0;
  const ab = pk.slice(0, 2);
  const bucket = has(map, ab) ? map[ab] : void 0;
  if (isMap(bucket) && has(bucket, pk)) return bucket[pk];
  const node = has(map, pk[0]) ? map[pk[0]] : void 0;
  const leaf = isMap(node) && has(node, pk[1]) ? node[pk[1]] : void 0;
  if (isMap(leaf) && has(leaf, pk)) return leaf[pk];
  return has(map, pk) ? map[pk] : void 0;
}
function keyedMapVisit(map, visit) {
  if (!isMap(map)) return false;
  for (const k of Object.keys(map)) {
    const v = map[k];
    if (k.length === 2) {
      if (BUCKET.test(k) && isMap(v)) {
        for (const pk of Object.keys(v)) if (isKey(pk) && pk.slice(0, 2) === k && visit(v[pk], pk)) return true;
      }
    } else if (k.length === 1) {
      if (!DIGIT.test(k) || !isMap(v)) continue;
      for (const k2 of Object.keys(v)) {
        const leaf = v[k2];
        if (k2.length !== 1 || !DIGIT.test(k2) || !isMap(leaf)) continue;
        for (const pk of Object.keys(leaf)) if (isKey(pk) && pk[0] === k && pk[1] === k2 && visit(leaf[pk], pk)) return true;
      }
    } else if (isKey(k) && visit(v, k)) return true;
  }
  return false;
}
function keyedMapEntries(map) {
  const out = [];
  keyedMapVisit(map, (v, pk) => {
    out.push([pk, v]);
    return false;
  });
  return out.sort((a, b) => a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0);
}
function keyedMapKeys(map) {
  return keyedMapEntries(map).map((e) => e[0]);
}
function nest(index) {
  const out = {};
  for (const ab of Object.keys(index)) {
    if (!has(out, ab[0])) out[ab[0]] = {};
    out[ab[0]][ab[1]] = index[ab];
  }
  return out;
}
function twoLevel(m) {
  const keys = Object.keys(m);
  return keys.length > 0 && keys[0].length === 1;
}
function bucketed(map) {
  if (!isMap(map)) return {};
  const keys = Object.keys(map);
  if (keys.every((k) => k.length === 2 && BUCKET.test(k) && isMap(map[k]))) return keys.length > KEYED_MAP_SPLIT ? nest(map) : map;
  if (keys.every((k) => k.length === 1 && DIGIT.test(k) && isMap(map[k]))) return map;
  return keyedMapFrom(keyedMapEntries(map));
}
function keyedMapPut(map, pk, record) {
  let m = bucketed(map);
  if (!twoLevel(m)) {
    const ab = pk.slice(0, 2);
    if (has(m, ab) || Object.keys(m).length < KEYED_MAP_SPLIT) return { ...m, [ab]: { ...has(m, ab) ? m[ab] : {}, [pk]: record } };
    m = nest(m);
  }
  const a = pk[0], b = pk[1];
  const node = has(m, a) ? m[a] : {};
  return { ...m, [a]: { ...node, [b]: { ...has(node, b) && isMap(node[b]) ? node[b] : {}, [pk]: record } } };
}
function keyedMapFrom(pairs) {
  const out = {};
  for (const [pk, v] of pairs) {
    const ab = pk.slice(0, 2);
    if (!has(out, ab)) out[ab] = {};
    out[ab][pk] = v;
  }
  return Object.keys(out).length > KEYED_MAP_SPLIT ? nest(out) : out;
}

// packages/materializer/src/std/programs/groups.mjs
import { get as casGet } from "chronolog:cas";
import { sha256, canonicalJson } from "chronolog:crypto";
import {
  HEX32,
  HEX_PUBLIC_KEY,
  CAS_REF,
  SUITE_MLKEM,
  FLAT_SUITES,
  isTreeSuite,
  normalizeSuite,
  suiteAtLeast,
  validateBox,
  validateBoxesMap,
  recipientHoldsSuiteKey,
  parseHexJson
} from "chronolog/keybox";
var DEFAULT_GROUP = "default";
var PRIVATE_GROUP_RE = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,95}$/;
var DEFAULT_POLICY = { rotateOnRemove: true, minSuite: SUITE_MLKEM, paddingBucketBytes: 0, hideEnvelopeAuthor: false };
var MAX_LEAF_COUNT = 1048576;
var LOCKBOX_SET_FORMAT = "chronolog-lockbox-set/v1";
var LOCKBOX_BUCKET_FORMAT = "chronolog-lockboxes/v1";
var BUCKET_KEY = /^[0-9a-f]{2}$/;
var LOCKBOX_GRANT_FORMAT = "chronolog-lockbox-grant/v1";
function readLockboxSet(ref, epoch) {
  if (typeof ref !== "string" || !CAS_REF.test(ref)) return { ok: false, code: "boxes_ref_invalid" };
  const root = readCasJson(ref);
  if (!root || typeof root !== "object" || Array.isArray(root) || root.format !== LOCKBOX_SET_FORMAT || root.epoch !== epoch) {
    return { ok: false, code: "boxes_ref_invalid" };
  }
  const buckets = root.buckets;
  if (!buckets || typeof buckets !== "object" || Array.isArray(buckets)) return { ok: false, code: "boxes_ref_invalid" };
  const boxes = {};
  for (const b of Object.keys(buckets).sort()) {
    const bucketRef = buckets[b];
    if (!BUCKET_KEY.test(b) || typeof bucketRef !== "string" || !CAS_REF.test(bucketRef)) return { ok: false, code: "boxes_ref_invalid" };
    const node = readCasJson(bucketRef);
    if (!node || node.format !== LOCKBOX_BUCKET_FORMAT || !node.boxes || typeof node.boxes !== "object" || Array.isArray(node.boxes)) {
      return { ok: false, code: "boxes_ref_invalid" };
    }
    const keys = Object.keys(node.boxes);
    if (keys.length === 0) return { ok: false, code: "boxes_ref_invalid" };
    for (const pk of keys) {
      if (!HEX_PUBLIC_KEY.test(pk) || pk.slice(0, 2) !== b) return { ok: false, code: "boxes_ref_invalid", detail: pk };
      boxes[pk] = node.boxes[pk];
    }
  }
  return { ok: true, boxes };
}
function isPublicGroupId(id) {
  return id === DEFAULT_GROUP || typeof id === "string" && HEX32.test(id);
}
function isPrivateGroupId(id) {
  return typeof id === "string" && PRIVATE_GROUP_RE.test(id);
}
function normalizePolicy(raw) {
  const p = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  const minSuite = normalizeSuite(p.minSuite, SUITE_MLKEM);
  if (!minSuite || isTreeSuite(minSuite)) return null;
  const paddingBucketBytes = p.paddingBucketBytes === void 0 ? 0 : Number(p.paddingBucketBytes);
  if (!Number.isSafeInteger(paddingBucketBytes) || paddingBucketBytes < 0 || paddingBucketBytes > 65536) return null;
  const maxOpsPerEpoch = p.maxOpsPerEpoch === void 0 || p.maxOpsPerEpoch === null ? null : Number(p.maxOpsPerEpoch);
  if (maxOpsPerEpoch !== null && (!Number.isSafeInteger(maxOpsPerEpoch) || maxOpsPerEpoch < 1)) return null;
  const autoTreeThreshold = p.autoTreeThreshold === void 0 || p.autoTreeThreshold === null ? null : Number(p.autoTreeThreshold);
  if (autoTreeThreshold !== null && (!Number.isSafeInteger(autoTreeThreshold) || autoTreeThreshold < 2 || autoTreeThreshold > MAX_LEAF_COUNT)) return null;
  const history = p.history === void 0 || p.history === null ? "visible" : p.history;
  if (history !== "visible" && history !== "from-join") return null;
  return {
    rotateOnRemove: p.rotateOnRemove !== false,
    ...maxOpsPerEpoch !== null ? { maxOpsPerEpoch } : {},
    ...autoTreeThreshold !== null ? { autoTreeThreshold } : {},
    ...history !== "visible" ? { history } : {},
    minSuite,
    paddingBucketBytes,
    hideEnvelopeAuthor: p.hideEnvelopeAuthor === true
  };
}
function normalizeDistribution(raw) {
  if (raw === void 0 || raw === null || raw === "flat") return "flat";
  return raw === "tree" ? "tree" : null;
}
function emptyGroup(policy, distribution) {
  return { distribution: distribution || "flat", policy: policy || DEFAULT_POLICY, currentEpoch: -1, epochs: {} };
}
function groupView(raw) {
  const g = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  return {
    ...g,
    distribution: normalizeDistribution(g.distribution) || "flat",
    policy: normalizePolicy(g.policy) || DEFAULT_POLICY,
    currentEpoch: Number.isSafeInteger(g.currentEpoch) ? g.currentEpoch : -1,
    epochs: g.epochs && typeof g.epochs === "object" && !Array.isArray(g.epochs) ? g.epochs : {}
  };
}
function epochHeader(input, policy, scopeLogId) {
  if (typeof input.scopeLogId !== "string" || !HEX32.test(input.scopeLogId)) return { ok: false, code: "epoch_scope_invalid" };
  if (input.scopeLogId !== scopeLogId) return { ok: false, code: "epoch_scope_mismatch" };
  if (!HEX32.test(input.keyCommitment || "")) return { ok: false, code: "key_commitment_invalid" };
  if (input.mailboxVerifyKey !== void 0 && !HEX_PUBLIC_KEY.test(input.mailboxVerifyKey || "")) return { ok: false, code: "mailbox_key_invalid" };
  if (input.recipientKey !== void 0 && !/^[0-9a-f]{2368}$/.test(input.recipientKey || "")) return { ok: false, code: "recipient_key_invalid" };
  if (input.suite === void 0 || input.suite === null) return { ok: false, code: "suite_required" };
  const suite = normalizeSuite(input.suite, null);
  if (!suite) return { ok: false, code: "suite_invalid" };
  if (!suiteAtLeast(suite, policy.minSuite)) return { ok: false, code: "suite_below_minimum" };
  return { ok: true, suite };
}
function readCasJson(ref, maxBytes) {
  const raw = casGet(ref);
  let node;
  try {
    node = JSON.parse(raw);
  } catch {
    return null;
  }
  if (maxBytes !== void 0 && (!node || typeof node.bytesHex !== "string" || node.bytesHex.length > maxBytes * 2)) return null;
  return node && typeof node === "object" ? parseHexJson(node.bytesHex) : null;
}
function readTreeMembers(treeRef, epoch, suite) {
  const root = readCasJson(treeRef, 256 * 1024);
  if (!root || typeof root !== "object" || Array.isArray(root) || root.format !== "chronolog-keytree-dag/v1") return { ok: false, code: "tree_invalid" };
  if (root.epoch !== epoch || root.suite !== suite) return { ok: false, code: "tree_header_mismatch" };
  const leafCount = root.leafCount;
  if (!Number.isSafeInteger(leafCount) || leafCount < 2 || leafCount > MAX_LEAF_COUNT || (leafCount & leafCount - 1) !== 0) {
    return { ok: false, code: "tree_invalid" };
  }
  const maxLeafChunks = Math.ceil(leafCount / 16);
  const maxLeafPages = Math.ceil(maxLeafChunks / 256);
  if (typeof root.treeRootRef !== "string" || !CAS_REF.test(root.treeRootRef) || !Array.isArray(root.leafDirectoryRefs) || root.leafDirectoryRefs.length < 1 || root.leafDirectoryRefs.length > maxLeafPages || !Array.isArray(root.copathBoxes) || root.copathBoxes.length > leafCount * 2) {
    return { ok: false, code: "tree_invalid" };
  }
  if (root.copathBoxDirectoryRefs !== void 0) {
    if (root.copathBoxes.length !== 0 || !Array.isArray(root.copathBoxDirectoryRefs) || root.copathBoxDirectoryRefs.length < 1 || root.copathBoxDirectoryRefs.length > Math.ceil(Math.ceil(leafCount * 2 / 16) / 256) || new Set(root.copathBoxDirectoryRefs).size !== root.copathBoxDirectoryRefs.length) return { ok: false, code: "tree_invalid" };
    for (const ref of root.copathBoxDirectoryRefs) {
      if (typeof ref !== "string" || !CAS_REF.test(ref)) return { ok: false, code: "tree_invalid" };
    }
  }
  const slots = /* @__PURE__ */ new Set();
  const members = [];
  const seen = /* @__PURE__ */ new Set();
  const pageRefs = /* @__PURE__ */ new Set();
  const chunkRefs = /* @__PURE__ */ new Set();
  let previousPage = -1;
  let previousSlot = -1;
  let previousChunkIndex = -1;
  for (const pageRef of root.leafDirectoryRefs) {
    if (typeof pageRef !== "string" || !CAS_REF.test(pageRef) || pageRefs.has(pageRef)) return { ok: false, code: "tree_invalid" };
    pageRefs.add(pageRef);
    const page = readCasJson(pageRef, 64 * 1024);
    if (!page || page.format !== "chronolog-keytree-directory/v1" || page.kind !== "leaves" || !Number.isSafeInteger(page.index) || page.index <= previousPage || page.index >= maxLeafPages || !Array.isArray(page.refs) || page.refs.length < 1 || page.refs.length > 256) return { ok: false, code: "tree_invalid" };
    previousPage = page.index;
    for (const ref of page.refs) {
      if (typeof ref !== "string" || !CAS_REF.test(ref) || chunkRefs.has(ref)) return { ok: false, code: "tree_invalid" };
      chunkRefs.add(ref);
      if (chunkRefs.size > maxLeafChunks) return { ok: false, code: "tree_invalid" };
      const chunk = readCasJson(ref, 64 * 1024);
      if (!chunk || chunk.format !== "chronolog-keytree-leaves/v1" || !Array.isArray(chunk.leaves) || chunk.leaves.length < 1 || chunk.leaves.length > 16) return { ok: false, code: "tree_invalid" };
      let chunkIndex;
      for (const entry of chunk.leaves) {
        if (!Array.isArray(entry) || entry.length !== 3) return { ok: false, code: "tree_invalid" };
        const [slot, member, hash] = entry;
        if (!Number.isSafeInteger(slot) || slot <= previousSlot || slot >= leafCount || slots.has(slot)) return { ok: false, code: "tree_invalid" };
        const entryChunk = Math.floor(slot / 16);
        if (entryChunk <= previousChunkIndex || Math.floor(entryChunk / 256) !== page.index || chunkIndex !== void 0 && chunkIndex !== entryChunk) return { ok: false, code: "tree_invalid" };
        chunkIndex = entryChunk;
        previousSlot = slot;
        if (typeof member !== "string" || !HEX_PUBLIC_KEY.test(member) || seen.has(member) || typeof hash !== "string" || !HEX32.test(hash)) {
          return { ok: false, code: "tree_invalid" };
        }
        slots.add(slot);
        seen.add(member);
        members.push(member);
      }
      previousChunkIndex = chunkIndex;
    }
  }
  if (members.length === 0) return { ok: false, code: "tree_empty" };
  members.sort((a, b) => a < b ? -1 : a > b ? 1 : 0);
  return { ok: true, leafCount, members };
}
function rotateGroup(group, input, options) {
  const epoch = input.epoch;
  if (!Number.isSafeInteger(epoch) || epoch !== group.currentEpoch + 1) return { ok: false, code: "epoch_sequence_invalid" };
  const prevEntry = epoch > 0 ? group.epochs[String(epoch - 1)] || null : null;
  if (input.prev !== void 0 && (!prevEntry || !isChainLink(input.prev))) return { ok: false, code: "chain_link_invalid" };
  let entry;
  let suite;
  if (input.treeRef !== void 0) {
    if (!options.treeMember) return { ok: false, code: "tree_epoch_unsupported" };
    const header = epochHeader(input, group.policy, options.scopeLogId);
    if (!header.ok) return header;
    if (!isTreeSuite(header.suite)) return { ok: false, code: "suite_invalid" };
    if (typeof input.treeRef !== "string" || !CAS_REF.test(input.treeRef)) return { ok: false, code: "tree_ref_invalid" };
    const tree = readTreeMembers(input.treeRef, epoch, header.suite);
    if (!tree.ok) return tree;
    if (typeof options.prefetch === "function") options.prefetch(tree.members);
    for (const pk of tree.members) {
      if (!options.treeMember(pk)) return { ok: false, code: "tree_member_not_eligible", detail: pk };
    }
    const additional = validateBoxesMap(input.boxes || {}, { minSuite: group.policy.minSuite, recipient: options.recipient });
    if (!additional.ok) return additional;
    suite = header.suite;
    entry = {
      epoch,
      suite,
      scopeLogId: input.scopeLogId,
      keyCommitment: input.keyCommitment,
      ...input.mailboxVerifyKey ? { mailboxVerifyKey: input.mailboxVerifyKey } : {},
      ...input.recipientKey ? { recipientKey: input.recipientKey } : {},
      treeRef: input.treeRef,
      leafCount: tree.leafCount,
      activeMembers: tree.members,
      boxes: keyedMapFrom(Object.keys(additional.boxes).sort().map((pk) => [pk, additional.boxes[pk]]))
    };
  } else {
    const header = epochHeader(input, group.policy, options.scopeLogId);
    if (!header.ok) return header;
    if (isTreeSuite(header.suite)) return { ok: false, code: "suite_invalid" };
    let rawBoxes = input.boxes;
    if (input.boxesRef !== void 0) {
      if (input.boxes !== void 0) return { ok: false, code: "boxes_ref_invalid" };
      const set = readLockboxSet(input.boxesRef, epoch);
      if (!set.ok) return set;
      rawBoxes = set.boxes;
      if (typeof options.prefetch === "function") options.prefetch(Object.keys(rawBoxes));
    }
    const boxesRes = validateBoxesMap(rawBoxes, { minSuite: group.policy.minSuite, recipient: options.recipient });
    if (!boxesRes.ok) return boxesRes;
    suite = header.suite;
    entry = {
      epoch,
      suite,
      scopeLogId: input.scopeLogId,
      keyCommitment: input.keyCommitment,
      ...input.mailboxVerifyKey ? { mailboxVerifyKey: input.mailboxVerifyKey } : {},
      ...input.recipientKey ? { recipientKey: input.recipientKey } : {},
      // A CAS set stays named (hosts keep its nodes: control state references them) and the state
      // records only who holds the epoch (\`activeMembers\`, sorted); later grants are inline.
      ...input.boxesRef !== void 0 ? { boxesRef: input.boxesRef, activeMembers: Object.keys(boxesRes.boxes).sort(), boxes: {} } : { boxes: keyedMapFrom(Object.keys(boxesRes.boxes).sort().map((pk) => [pk, boxesRes.boxes[pk]])) }
    };
  }
  const holders = epochHolders(entry);
  const epochs = { ...group.epochs };
  if (input.prev !== void 0) {
    if (group.policy.history === "from-join") {
      const before = epochHolders(prevEntry);
      for (const pk of holders) if (!before.has(pk)) return { ok: false, code: "history_from_join", detail: pk };
    }
    entry = { ...entry, prev: { nonce: input.prev.nonce, ciphertext: input.prev.ciphertext } };
    epochs[String(epoch - 1)] = pruneEpoch(prevEntry, holders);
  }
  epochs[String(epoch)] = entry;
  return { ok: true, epoch, suite, group: { ...group, currentEpoch: epoch, epochs } };
}
var CHAIN_NONCE = /^[0-9a-f]{48}$/;
var CHAIN_CIPHERTEXT = /^[0-9a-f]{98}$/;
function isChainLink(link) {
  return Boolean(link) && typeof link === "object" && !Array.isArray(link) && Object.keys(link).length === 2 && typeof link.nonce === "string" && CHAIN_NONCE.test(link.nonce) && typeof link.ciphertext === "string" && CHAIN_CIPHERTEXT.test(link.ciphertext);
}
function pruneEpoch(entry, nextHolders) {
  const residualBoxes = keyedMapEntries(entry.boxes).filter((e) => !nextHolders.has(e[0]));
  const residualActive = Array.isArray(entry.activeMembers) ? entry.activeMembers.filter((pk) => !nextHolders.has(pk)) : [];
  const out = {
    epoch: entry.epoch,
    suite: entry.suite,
    scopeLogId: entry.scopeLogId,
    keyCommitment: entry.keyCommitment,
    ...entry.mailboxVerifyKey ? { mailboxVerifyKey: entry.mailboxVerifyKey } : {},
    ...entry.recipientKey ? { recipientKey: entry.recipientKey } : {},
    ...entry.prev ? { prev: entry.prev } : {},
    boxes: keyedMapFrom(residualBoxes)
  };
  if (residualActive.length > 0) {
    out.activeMembers = residualActive;
    if (entry.treeRef) {
      out.treeRef = entry.treeRef;
      out.leafCount = entry.leafCount;
    }
    if (entry.boxesRef) out.boxesRef = entry.boxesRef;
  }
  return out;
}
function grantGroup(group, input, options) {
  let epochBoxes = input.epochBoxes;
  let stored = null;
  if (input.epochBoxesRef !== void 0) {
    if (input.epochBoxes !== void 0 || typeof input.epochBoxesRef !== "string" || !CAS_REF.test(input.epochBoxesRef)) return { ok: false, code: "grant_boxes_invalid" };
    const node = readCasJson(input.epochBoxesRef);
    if (!node || node.format !== LOCKBOX_GRANT_FORMAT || node.member !== input.member) return { ok: false, code: "grant_boxes_invalid" };
    epochBoxes = node.boxes;
    stored = { ref: input.epochBoxesRef };
  }
  if (!HEX_PUBLIC_KEY.test(input.member || "") || !epochBoxes || typeof epochBoxes !== "object" || Array.isArray(epochBoxes)) {
    return { ok: false, code: "grant_boxes_invalid" };
  }
  const epochs = { ...group.epochs };
  const skipped = [];
  for (const [epKey, rawBox] of Object.entries(epochBoxes)) {
    const existing = epochs[epKey];
    if (!existing) return { ok: false, code: "epoch_missing" };
    if (existing.epoch !== group.currentEpoch && options.allowHistory !== true) {
      skipped.push(existing.epoch);
      continue;
    }
    const holds = keyedMapGet(existing.boxes, input.member) !== void 0 || Array.isArray(existing.activeMembers) && existing.activeMembers.includes(input.member);
    const res = validateBox(rawBox, group.policy.minSuite);
    if (!res.ok) return res;
    if (!recipientHoldsSuiteKey(options.memberRecord, res.suite)) return { ok: false, code: "box_recipient_key_missing", detail: input.member };
    if (holds && options.allowReplace !== true) {
      skipped.push(existing.epoch);
      continue;
    }
    epochs[epKey] = { ...existing, boxes: keyedMapPut(existing.boxes, input.member, stored || res.box) };
  }
  return { ok: true, group: { ...group, epochs }, skipped };
}
function epochHolders(entry) {
  const out = /* @__PURE__ */ new Set();
  if (!entry) return out;
  if (Array.isArray(entry.activeMembers)) for (const pk of entry.activeMembers) out.add(pk);
  for (const pk of keyedMapKeys(entry.boxes)) out.add(pk);
  return out;
}
function latestEpoch(group) {
  return group && group.currentEpoch >= 0 && group.epochs ? group.epochs[String(group.currentEpoch)] || null : null;
}
function memberEpochs(group, member) {
  const out = {};
  for (const [ep, entry] of Object.entries(group.epochs || {})) {
    const box = keyedMapGet(entry.boxes, member);
    const hasBox = Boolean(box);
    const inTree = Array.isArray(entry.activeMembers) && entry.activeMembers.includes(member);
    if (hasBox || inTree) {
      out[ep] = {
        epoch: entry.epoch,
        suite: entry.suite,
        scopeLogId: entry.scopeLogId,
        keyCommitment: entry.keyCommitment,
        ...hasBox ? { box } : {},
        ...entry.treeRef ? { treeRef: entry.treeRef } : {},
        ...entry.boxesRef && inTree ? { boxesRef: entry.boxesRef } : {}
      };
    }
  }
  return out;
}
function sortedKeys(list) {
  return Array.from(new Set(list.filter((k) => typeof k === "string" && HEX_PUBLIC_KEY.test(k)))).sort((a, b) => a < b ? -1 : a > b ? 1 : 0);
}
function isAdmin(ctx, author) {
  return ctx.can("administrator", author);
}
function isReader(ctx, author) {
  return ctx.can("reader", author);
}
function isGuardian(ctx, author) {
  return ctx.can("guardian", author);
}
function rosterOf(ctx, publicKeys, atMs) {
  const cache = /* @__PURE__ */ new Map();
  const atMsField = typeof atMs === "number" && Number.isFinite(atMs) ? { atMs } : {};
  const prefetch = (pks) => {
    const want = [];
    for (const pk of pks) if (typeof pk === "string" && !cache.has(pk) && !want.includes(pk)) want.push(pk);
    if (want.length === 0) return;
    const r = ctx.query("$admission", { kind: "members", publicKeys: want, ...atMsField });
    if (!r || typeof r !== "object" || want.some((pk) => !Object.prototype.hasOwnProperty.call(r, pk))) {
      const roster = ctx.query("$admission", { kind: "roster" });
      const readers = roster && Array.isArray(roster.readers) ? roster.readers : [];
      const list = roster && Array.isArray(roster.members) ? roster.members : [];
      for (const pk of want) {
        const m = list.find((x) => x && x.publicKey === pk) || null;
        cache.set(pk, { reader: readers.includes("*") || readers.includes(pk), member: m && typeof m === "object" ? m : null });
      }
      return;
    }
    for (const pk of want) {
      const e = r[pk];
      cache.set(pk, {
        reader: Boolean(e && e.reader === true),
        member: e && e.member && typeof e.member === "object" ? e.member : null
      });
    }
  };
  prefetch(Array.isArray(publicKeys) ? publicKeys : []);
  const entry = (pk) => {
    prefetch([pk]);
    return cache.get(pk) || { reader: false, member: null };
  };
  return {
    prefetch,
    isReader(pk) {
      return entry(pk).reader;
    },
    member(pk) {
      return entry(pk).member;
    },
    /** validateBoxesMap recipient callback: readers only. */
    recipient(pk) {
      const e = entry(pk);
      return e.reader ? e.member || true : null;
    }
  };
}
function boxKeys(input) {
  return input && input.boxes && typeof input.boxes === "object" && !Array.isArray(input.boxes) ? Object.keys(input.boxes) : [];
}
function canGrantFor(ctx, roster, author, member) {
  if (isAdmin(ctx, author)) return true;
  if (!isReader(ctx, author)) return false;
  if (author === member) return true;
  const rec = roster.member(member);
  return Boolean(rec && rec.admittedBy === author);
}
function keysState(state) {
  const s = state && typeof state === "object" && !Array.isArray(state) ? state : {};
  const groups = s.groups && typeof s.groups === "object" && !Array.isArray(s.groups) ? s.groups : {};
  return { ...s, groups: groups[DEFAULT_GROUP] ? groups : { ...groups, [DEFAULT_GROUP]: emptyGroup() } };
}
function groupIdOf(input) {
  return input.group === void 0 ? DEFAULT_GROUP : input.group;
}
function epochScope(tx) {
  return tx.importedFrom ? tx.importedFrom.logId : tx.logId;
}
function receiveBridgeValid(b) {
  const e = b?.sourceRecipient;
  return b && typeof b === "object" && Object.keys(b).sort().join(",") === "groups,id,source,sourceRecipient" && HEX32.test(b.id || "") && HEX32.test(b.source || "") && e && typeof e === "object" && HEX_PUBLIC_KEY.test(e.mailboxVerifyKey || "") && /^[0-9a-f]{2368}$/.test(e.recipientKey || "") && (Object.keys(e).sort().join(",") === "enrollment,mailboxVerifyKey,recipientKey" && HEX32.test(e.enrollment || "") || Object.keys(e).sort().join(",") === "epoch,group,keyCommitment,mailboxVerifyKey,recipientKey,rotateOnRemove,scopeLogId" && isPublicGroupId(e.group) && Number.isSafeInteger(e.epoch) && e.epoch >= 0 && HEX32.test(e.scopeLogId || "") && HEX32.test(e.keyCommitment || "") && e.rotateOnRemove === true) && Array.isArray(b.groups) && b.groups.length > 0 && b.groups.length <= 8 && b.groups.every((g, i) => isPublicGroupId(g) && (i === 0 || b.groups[i - 1] < g));
}
function receiveBridgeLive(row, ctx) {
  if (!row || row.revoked || !ctx.query("$admission", { kind: "authorityPolicy", source: row.bridge.source })) return false;
  const b = row.bridge;
  const projection = b.sourceRecipient.enrollment ? { kind: "query", topic: "$admission", input: { kind: "recoveryRecipient" } } : { kind: "query", topic: "$keys", input: { kind: "currentEpoch", group: b.sourceRecipient.group } };
  const r = ctx.observe(b.source, projection);
  return r?.status === "verified" && r.result?.present === true && r.result.value && Object.keys(b.sourceRecipient).every((k) => r.result.value[k] === b.sourceRecipient[k]) && Object.keys(r.result.value).length === Object.keys(b.sourceRecipient).length;
}
function receiveBridgeRecipients(cur, gid, ctx) {
  const result = {};
  for (const row of Object.values(cur.receiveBridges || {})) if (row.bridge.groups.includes(gid) && receiveBridgeLive(row, ctx)) {
    const e = row.bridge.sourceRecipient;
    result[e.mailboxVerifyKey] = { publicKey: e.mailboxVerifyKey, wrapKey: e.recipientKey };
  }
  return result;
}
var keyGroups = {
  reduce(state, tx, ctx) {
    const cur = keysState(state);
    const input = tx.payload;
    if (!input || typeof input !== "object") return { ok: false, code: "invalid_input" };
    if (input.action === "createReceiveBridge" || input.action === "revokeReceiveBridge") {
      if (!isAdmin(ctx, tx.author)) return { ok: false, code: "admin_required" };
      const bridges = cur.receiveBridges || {};
      if (input.action === "revokeReceiveBridge") {
        if (!HEX32.test(input.id || "") || !Object.hasOwn(bridges, input.id)) return { ok: false, code: "receive_bridge_missing" };
        return { ok: true, state: { ...cur, receiveBridges: { ...bridges, [input.id]: { ...bridges[input.id], revoked: true } } } };
      }
      const b = input.bridge;
      if (!receiveBridgeValid(b) || b.source === tx.logId) return { ok: false, code: "receive_bridge_invalid" };
      if (Object.hasOwn(bridges, b.id) || Object.keys(bridges).length >= 128) return { ok: false, code: "receive_bridge_exists_or_limit" };
      if (Object.values(bridges).some((row) => row.bridge.sourceRecipient.mailboxVerifyKey === b.sourceRecipient.mailboxVerifyKey && row.bridge.sourceRecipient.recipientKey !== b.sourceRecipient.recipientKey && row.bridge.groups.some((g) => b.groups.includes(g)))) return { ok: false, code: "receive_bridge_recipient_conflict" };
      if (b.groups.some((g) => !cur.groups[g] || cur.groups[g].policy?.history === "from-join")) return { ok: false, code: "receive_bridge_history_unsupported" };
      return { ok: true, state: { ...cur, receiveBridges: { ...bridges, [b.id]: { bridge: b, revoked: false } } } };
    }
    if (input.action === "setPolicy") {
      if (!isAdmin(ctx, tx.author)) return { ok: false, code: "admin_required" };
      const gid = groupIdOf(input);
      if (!isPublicGroupId(gid) || !cur.groups[gid]) return { ok: false, code: "group_not_found" };
      const group = groupView(cur.groups[gid]);
      const policy = normalizePolicy({ ...group.policy, ...input.policy || {} });
      if (!policy) return { ok: false, code: "invalid_keys_policy" };
      const distribution = input.distribution === void 0 ? group.distribution : normalizeDistribution(input.distribution);
      if (!distribution) return { ok: false, code: "invalid_keys_policy" };
      return {
        ok: true,
        state: { ...cur, groups: { ...cur.groups, [gid]: { ...group, distribution, policy } } },
        events: [{ topic: "$keys.policy_updated", payload: { group: gid, distribution, policy } }]
      };
    }
    if (input.action === "createGroup") {
      if (!isAdmin(ctx, tx.author)) return { ok: false, code: "admin_required" };
      const gid = input.group;
      if (typeof gid !== "string" || !HEX32.test(gid)) return { ok: false, code: "group_id_invalid" };
      if (cur.groups[gid]) return { ok: false, code: "group_exists" };
      const base = groupView(cur.groups[DEFAULT_GROUP]);
      const policy = input.policy === void 0 ? base.policy : normalizePolicy(input.policy);
      if (!policy) return { ok: false, code: "invalid_keys_policy" };
      const distribution = normalizeDistribution(input.distribution);
      if (!distribution) return { ok: false, code: "invalid_keys_policy" };
      const roster = rosterOf(ctx, boxKeys(input), tx.authorTimestampMs);
      const rotated = rotateGroup(emptyGroup(policy, distribution), input, { scopeLogId: epochScope(tx), recipient: roster.recipient, treeMember: roster.isReader, prefetch: roster.prefetch });
      if (!rotated.ok) return rotated;
      return {
        ok: true,
        state: { ...cur, groups: { ...cur.groups, [gid]: rotated.group } },
        events: [{ topic: "$keys.group_created", payload: { group: gid, distribution, suite: rotated.suite } }]
      };
    }
    if (input.action === "suspendGroupEpoch") {
      if (!isAdmin(ctx, tx.author)) return { ok: false, code: "admin_required" };
      const gid = groupIdOf(input), group = cur.groups[gid];
      if (!isPublicGroupId(gid) || !group || gid === DEFAULT_GROUP || input.epoch !== group.currentEpoch)
        return { ok: false, code: "epoch_sequence_invalid" };
      const holders = epochHolders(latestEpoch(group));
      if (!holders.has(input.member) || holders.has(tx.author)) return { ok: false, code: "rotation_required" };
      return { ok: true, state: { ...cur, groups: {
        ...cur.groups,
        [gid]: { ...group, minimumWriteEpoch: group.currentEpoch + 1 }
      } } };
    }
    if (input.action === "rotateGroupEpoch") {
      if (!isAdmin(ctx, tx.author)) return { ok: false, code: "admin_required" };
      const gid = groupIdOf(input);
      if (!isPublicGroupId(gid) || !cur.groups[gid]) return { ok: false, code: "group_not_found" };
      const roster = rosterOf(ctx, boxKeys(input), tx.authorTimestampMs);
      const previous = groupView(cur.groups[gid]);
      if (gid !== DEFAULT_GROUP && previous.currentEpoch >= 0 && !epochHolders(latestEpoch(previous)).has(tx.author)) return { ok: false, code: "group_holder_required" };
      if (previous.minimumWriteEpoch > previous.currentEpoch) {
        const old = latestEpoch(previous);
        if (input.keyCommitment === old.keyCommitment) return { ok: false, code: "fresh_group_key_required" };
      }
      const required = ctx.query("$publications", { kind: "retainedReleaseKeys", group: gid });
      const ids = [...new Set((Array.isArray(required) ? required : []).map((r) => r.epoch + "/" + r.id))].sort();
      const wraps = input.releaseKeys || {};
      if (!wraps || typeof wraps !== "object" || Array.isArray(wraps) || Object.keys(wraps).sort().join(",") !== ids.join(",") || ids.some((id) => !isChainLink(wraps[id]))) return { ok: false, code: "release_key_coverage_mismatch" };
      const bridges = receiveBridgeRecipients(cur, gid, ctx);
      const rotated = rotateGroup(groupView(cur.groups[gid]), input, { scopeLogId: epochScope(tx), recipient: (pk) => roster.recipient(pk) || bridges[pk] || null, treeMember: roster.isReader, prefetch: roster.prefetch });
      if (!rotated.ok) return rotated;
      return {
        ok: true,
        state: { ...cur, groups: { ...cur.groups, [gid]: { ...rotated.group, releaseKeys: wraps } } },
        events: [{ topic: "$keys.group_rotated", payload: { group: gid, epoch: rotated.epoch, suite: rotated.suite } }]
      };
    }
    if (input.action === "grantGroupBoxes") {
      const gid = groupIdOf(input);
      if (!isPublicGroupId(gid) || !cur.groups[gid]) return { ok: false, code: "group_not_found" };
      if (!HEX_PUBLIC_KEY.test(input.member || "")) return { ok: false, code: "grant_boxes_invalid" };
      const roster = rosterOf(ctx, [input.member], tx.authorTimestampMs);
      const bridge = receiveBridgeRecipients(cur, gid, ctx)[input.member];
      if (!roster.isReader(input.member) && !bridge) return { ok: false, code: "member_not_authorized" };
      const view = groupView(cur.groups[gid]);
      if (view.minimumWriteEpoch > view.currentEpoch) return { ok: false, code: "group_rotation_pending" };
      const holderGrant = gid !== DEFAULT_GROUP && isReader(ctx, tx.author) && epochHolders(latestEpoch(view)).has(tx.author);
      if (bridge ? !isAdmin(ctx, tx.author) : !holderGrant && !canGrantFor(ctx, roster, tx.author, input.member)) return { ok: false, code: "grant_not_authorized" };
      if (view.policy.history === "from-join" && !isAdmin(ctx, tx.author) && tx.author !== input.member) return { ok: false, code: "history_from_join" };
      const granted = grantGroup(view, input, {
        memberRecord: bridge || roster.member(input.member),
        allowReplace: input.replace === true && isAdmin(ctx, tx.author),
        allowHistory: isAdmin(ctx, tx.author)
      });
      if (!granted.ok) return granted;
      return {
        ok: true,
        state: { ...cur, groups: { ...cur.groups, [gid]: granted.group } },
        events: [{ topic: "$keys.group_granted", payload: { group: gid, member: input.member, ...granted.skipped.length > 0 ? { skipped: granted.skipped } : {} } }]
      };
    }
    if (input.action === "setRecoveryVault") {
      if (!isAdmin(ctx, tx.author)) return { ok: false, code: "admin_required" };
      const vault = input.vault;
      if (!vault || typeof vault.nonce !== "string" || typeof vault.ciphertext !== "string") {
        return { ok: false, code: "recovery_vault_invalid" };
      }
      if (!input.guardianShares || typeof input.guardianShares !== "object") {
        return { ok: false, code: "guardian_shares_invalid" };
      }
      const guardianShares = {};
      for (const [pk, item] of Object.entries(input.guardianShares)) {
        if (!HEX_PUBLIC_KEY.test(pk) || !item || !Number.isSafeInteger(item.index) || item.index < 1 || item.index > 255) {
          return { ok: false, code: "guardian_share_invalid" };
        }
        const res = validateBox(item.box, SUITE_MLKEM);
        if (!res.ok) return { ok: false, code: "guardian_share_invalid" };
        guardianShares[pk] = { index: item.index, box: res.box };
      }
      return {
        ok: true,
        state: { ...cur, recovery: { vault: { nonce: vault.nonce, ciphertext: vault.ciphertext }, guardianShares } },
        events: [{ topic: "$keys.recovery_vault_updated", payload: { guardians: Object.keys(guardianShares).length } }]
      };
    }
    if (input.action === "submitRecoveryShare") {
      if (!isGuardian(ctx, tx.author)) return { ok: false, code: "guardian_required" };
      const res = validateBox(input.box, SUITE_MLKEM);
      if (!HEX_PUBLIC_KEY.test(input.member || "") || !Number.isSafeInteger(input.index) || input.index < 1 || input.index > 255 || !res.ok) {
        return { ok: false, code: "recovery_share_invalid" };
      }
      const recoveryGrants = { ...cur.recoveryGrants || {} };
      const forMember = { ...recoveryGrants[input.member] || {} };
      forMember[tx.author] = { index: input.index, box: res.box };
      recoveryGrants[input.member] = forMember;
      return {
        ok: true,
        state: { ...cur, recoveryGrants },
        events: [{ topic: "$keys.recovery_share_submitted", payload: { member: input.member, guardian: tx.author } }]
      };
    }
    return { ok: false, code: "unknown_action" };
  },
  query(state, input, ctx) {
    const cur = keysState(state);
    if (!input || typeof input !== "object") return cur;
    if (input.kind === "receiveBridgeRecipients") return Object.values(receiveBridgeRecipients(cur, groupIdOf(input), ctx));
    if (input.kind === "receiveBridge") {
      const row = cur.receiveBridges?.[input.id];
      if (!row) return null;
      const live = receiveBridgeLive(row, ctx), b = row.bridge, epochs = [];
      for (const gid of b.groups) {
        const group = groupView(cur.groups[gid]), e = latestEpoch(group);
        if (group.minimumWriteEpoch > group.currentEpoch) return null;
        if (!e) continue;
        let box = keyedMapGet(e.boxes, b.sourceRecipient.mailboxVerifyKey);
        if (!box && e.boxesRef) box = readLockboxSet(e.boxesRef, e.epoch).boxes?.[b.sourceRecipient.mailboxVerifyKey];
        const chain = [];
        let chainCommitment = sha256("chronolog/receive-bridge-chain/v1");
        let link = e;
        while (link) {
          if (chain.length >= 1024) throw new Error("receive_bridge_chain_limit");
          chain.push({ epoch: link.epoch, scopeLogId: link.scopeLogId, keyCommitment: link.keyCommitment, mailboxHash: sha256(link.mailboxVerifyKey), ...link.prev ? { prev: link.prev } : {} });
          chainCommitment = sha256(chainCommitment + ":" + canonicalJson(chain[chain.length - 1]));
          if (!link.prev) break;
          link = group.epochs[String(link.epoch - 1)];
          if (!link) throw new Error("receive_bridge_chain_missing");
        }
        epochs.push({ group: gid, epoch: e.epoch, scopeLogId: e.scopeLogId, keyCommitment: e.keyCommitment, mailboxVerifyKey: e.mailboxVerifyKey, box: box || null, chainCommitment });
      }
      return { bridge: b, live, capability: ctx.query("$admission", { kind: "authorityPolicy", source: b.source })?.capability || "member", epochs };
    }
    if (input.kind === "policy") {
      const gid = groupIdOf(input);
      const g = cur.groups[gid] ? groupView(cur.groups[gid]) : null;
      return g ? { distribution: g.distribution, ...g.policy } : null;
    }
    if (input.kind === "group") {
      const gid = groupIdOf(input);
      return cur.groups[gid] ? groupView(cur.groups[gid]) : null;
    }
    if (input.kind === "releaseKeyAvailable") {
      const group = cur.groups[groupIdOf(input)];
      return !!group && !(group.minimumWriteEpoch > group.currentEpoch) && (group.currentEpoch === input.epoch || Object.hasOwn(group.releaseKeys || {}, input.epoch + "/" + input.id));
    }
    if (input.kind === "currentEpoch") {
      const gid = groupIdOf(input), g = cur.groups[gid] ? groupView(cur.groups[gid]) : null;
      const epoch = g ? latestEpoch(g) : null;
      return epoch && !(g.minimumWriteEpoch > g.currentEpoch) ? {
        group: gid,
        epoch: g.currentEpoch,
        keyCommitment: epoch.keyCommitment,
        recipientKey: epoch.recipientKey || null,
        mailboxVerifyKey: epoch.mailboxVerifyKey || null,
        scopeLogId: epoch.scopeLogId,
        rotateOnRemove: g.policy.rotateOnRemove === true
      } : null;
    }
    if (input.kind === "groups") return Object.keys(cur.groups).sort();
    if (input.kind === "needsRotation") {
      const stale = /* @__PURE__ */ new Set();
      const staleGroups = [];
      for (const gid of Object.keys(cur.groups).sort()) {
        let groupStale = false;
        const epoch = latestEpoch(groupView(cur.groups[gid]));
        const exposed = epoch && typeof ctx.keyExposures === "function" ? ctx.keyExposures(gid, epoch.keyCommitment, epoch.mailboxVerifyKey) : [];
        const recipients = /* @__PURE__ */ new Set([...epochHolders(epoch), ...exposed.map((r) => r.publicKey)]);
        const roster = rosterOf(ctx, [...recipients]);
        const bridges = receiveBridgeRecipients(cur, gid, ctx);
        const pending = (r) => r.wrapKey && (bridges[r.publicKey]?.wrapKey === r.wrapKey || ctx.query("$admission", {
          kind: "receiveAllowed",
          publicKey: r.publicKey,
          wrapKey: r.wrapKey,
          group: gid,
          epoch: epoch.epoch,
          scopeLogId: epoch.scopeLogId,
          keyCommitment: epoch.keyCommitment,
          mailboxVerifyKey: epoch.mailboxVerifyKey
        }) === true);
        for (const r of exposed) {
          const member = roster.member(r.publicKey);
          if (r.wrapKey && (!member || member.wrapKey !== r.wrapKey) && !pending(r)) {
            stale.add(r.publicKey);
            groupStale = true;
          }
        }
        for (const pk of recipients) {
          if (!isReader(ctx, pk) && !exposed.some((r) => r.publicKey === pk && pending(r))) {
            stale.add(pk);
            groupStale = true;
          }
        }
        if (groupStale) staleGroups.push(gid);
      }
      const staleMembers = Array.from(stale).sort();
      return { needsRotation: staleMembers.length > 0, staleMembers, staleGroups };
    }
    if (input.kind === "mailboxKeys") {
      const out = {};
      for (const [gid, raw] of Object.entries(cur.groups)) {
        const map = {};
        for (const [ep, entry] of Object.entries(groupView(raw).epochs)) {
          if (entry && typeof entry.mailboxVerifyKey === "string") map[ep] = entry.mailboxVerifyKey;
        }
        out[gid] = map;
      }
      return out;
    }
    if (typeof input.recoveryFor === "string") {
      const vault = cur.recovery ? cur.recovery.vault : null;
      const shares = cur.recoveryGrants && cur.recoveryGrants[input.recoveryFor] ? cur.recoveryGrants[input.recoveryFor] : {};
      return { vault, shares };
    }
    if (typeof input.guardianShareFor === "string") {
      return cur.recovery && cur.recovery.guardianShares ? cur.recovery.guardianShares[input.guardianShareFor] || null : null;
    }
    if (typeof input.member === "string") {
      const gid = groupIdOf(input);
      const g = cur.groups[gid] ? groupView(cur.groups[gid]) : emptyGroup();
      return { group: gid, currentEpoch: g.currentEpoch, memberEpochs: memberEpochs(g, input.member) };
    }
    return cur;
  }
};
function privateMinSuite(ctx) {
  try {
    const p = ctx.query("$keys", { kind: "policy" });
    if (p && typeof p === "object" && FLAT_SUITES.includes(p.minSuite)) return p.minSuite;
  } catch {
  }
  return SUITE_MLKEM;
}
function logMembers(ctx, publicKeys) {
  const roster = rosterOf(ctx, publicKeys);
  return { get: (pk) => roster.member(pk) };
}
function memberRecipient(memberSet, records) {
  return (pk) => memberSet.has(pk) ? records.get(pk) || true : null;
}
var privateGroups = {
  reduce(state, tx, ctx) {
    if (!ctx.can("writer")) return { ok: false, code: "writer_required" };
    const groups = state && typeof state === "object" && state.groups && typeof state.groups === "object" ? { ...state.groups } : {};
    const input = tx.payload;
    if (!input || typeof input !== "object") return { ok: false, code: "invalid_input" };
    const gid = isPrivateGroupId(input.group) ? input.group : null;
    if (!gid) return { ok: false, code: "group_id_invalid" };
    const minSuite = privateMinSuite(ctx);
    const done = (group2, event) => ({ ok: true, state: { groups: { ...groups, [gid]: group2 } }, events: [event] });
    if (input.action === "createGroup") {
      if (groups[gid]) return { ok: false, code: "group_exists" };
      const admins2 = sortedKeys([tx.author, ...Array.isArray(input.admins) ? input.admins : []]);
      const members2 = sortedKeys([...admins2, ...Array.isArray(input.members) ? input.members : []]);
      if (input.history !== void 0 && input.history !== "visible" && input.history !== "from-join") return { ok: false, code: "invalid_keys_policy" };
      const policy = { ...DEFAULT_POLICY, minSuite, ...input.history === "from-join" ? { history: "from-join" } : {} };
      const base = { ...emptyGroup(policy, "flat"), admins: admins2, members: members2 };
      const rotated = rotateGroup(base, { ...input, epoch: 0 }, { scopeLogId: epochScope(tx), recipient: memberRecipient(new Set(members2), logMembers(ctx, boxKeys(input))) });
      if (!rotated.ok) return rotated;
      return done(rotated.group, { topic: "groups.created", payload: { group: gid, members: members2.length } });
    }
    const raw = groups[gid];
    if (!raw) return { ok: false, code: "group_not_found" };
    const group = { ...groupView(raw), policy: { ...groupView(raw).policy, minSuite } };
    const admins = Array.isArray(raw.admins) ? raw.admins : [];
    const members = Array.isArray(raw.members) ? raw.members : [];
    const isGroupAdmin = admins.includes(tx.author);
    if (input.action === "addMember") {
      if (!isGroupAdmin) return { ok: false, code: "group_admin_required" };
      if (!HEX_PUBLIC_KEY.test(input.member || "")) return { ok: false, code: "invalid_member" };
      let next = { ...group, members: sortedKeys([...members, input.member]), admins: input.admin === true ? sortedKeys([...admins, input.member]) : admins };
      if (input.epochBoxes !== void 0 && Object.keys(input.epochBoxes || {}).length > 0) {
        if (group.policy.history === "from-join" && !members.includes(input.member)) return { ok: false, code: "history_from_join" };
        const granted = grantGroup(next, input, { memberRecord: logMembers(ctx, [input.member]).get(input.member), allowReplace: false, allowHistory: true });
        if (!granted.ok) return granted;
        next = granted.group;
      }
      return done(next, { topic: "groups.member_added", payload: { group: gid, member: input.member } });
    }
    if (input.action === "grantGroupBoxes") {
      if (!isGroupAdmin && !(members.includes(tx.author) && tx.author === input.member)) return { ok: false, code: "group_admin_required" };
      if (!members.includes(input.member)) return { ok: false, code: "member_not_in_group" };
      const granted = grantGroup(group, input, { memberRecord: logMembers(ctx, [input.member]).get(input.member), allowReplace: isGroupAdmin && input.replace === true, allowHistory: isGroupAdmin });
      if (!granted.ok) return granted;
      return done(granted.group, { topic: "groups.boxes_granted", payload: { group: gid, member: input.member } });
    }
    if (input.action === "removeMember" || input.action === "rotateGroupEpoch") {
      if (!isGroupAdmin) return { ok: false, code: "group_admin_required" };
      let nextMembers = members;
      let nextAdmins = admins;
      if (input.action === "removeMember") {
        if (!HEX_PUBLIC_KEY.test(input.member || "")) return { ok: false, code: "invalid_member" };
        nextMembers = members.filter((m) => m !== input.member);
        nextAdmins = admins.filter((a) => a !== input.member);
        if (nextAdmins.length === 0) return { ok: false, code: "last_group_admin_required" };
      }
      const rotated = rotateGroup(group, input, { scopeLogId: epochScope(tx), recipient: memberRecipient(new Set(nextMembers), logMembers(ctx, boxKeys(input))) });
      if (!rotated.ok) return rotated;
      return done({ ...rotated.group, admins: nextAdmins, members: nextMembers }, {
        topic: input.action === "removeMember" ? "groups.member_removed" : "groups.rotated",
        payload: { group: gid, epoch: rotated.epoch, ...input.member ? { member: input.member } : {} }
      });
    }
    return { ok: false, code: "unknown_action" };
  },
  query(state, input) {
    const groups = state && typeof state === "object" && state.groups && typeof state.groups === "object" ? state.groups : {};
    if (!input || typeof input !== "object") return { groups };
    if (input.kind === "list") return Object.keys(groups).sort();
    const g = typeof input.group === "string" ? groups[input.group] : void 0;
    if (input.kind === "group") return g || null;
    if (input.kind === "members") return g && Array.isArray(g.members) ? g.members : [];
    if (input.kind === "canAccess" && typeof input.actor === "string") return Boolean(g && Array.isArray(g.members) && g.members.includes(input.actor));
    if (input.kind === "isAdmin" && typeof input.actor === "string") return Boolean(g && Array.isArray(g.admins) && g.admins.includes(input.actor));
    return { groups };
  }
};
var MEMBER_SELECTOR = /^(?:owner|agents|home-recovery|role:(?:admin|writer|reader)|account:[A-Za-z0-9._:@+-]{1,128}|pk:[0-9a-f]{3904})$/;
var MAX_POLICY_SELECTORS = 256;
function normalizeMemberPolicy(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  if (raw.label !== void 0 && (typeof raw.label !== "string" || raw.label.length < 1 || raw.label.length > 64)) return null;
  if (!Array.isArray(raw.members) || raw.members.length > MAX_POLICY_SELECTORS) return null;
  for (const m of raw.members) if (typeof m !== "string" || !MEMBER_SELECTOR.test(m)) return null;
  if (raw.agents !== void 0 && typeof raw.agents !== "boolean") return null;
  const members = Array.from(new Set(raw.members)).sort((a, b) => a < b ? -1 : a > b ? 1 : 0);
  return { ...raw.label === void 0 ? {} : { label: raw.label }, members, ...raw.agents === false ? { agents: false } : {} };
}
var memberPolicy = {
  reduce(state, tx, ctx) {
    if (!isAdmin(ctx, tx.author)) return { ok: false, code: "admin_required" };
    const input = tx.payload;
    if (!input || typeof input !== "object" || input.action !== "setPolicy") return { ok: false, code: "unknown_action" };
    const policy = normalizeMemberPolicy(input.policy);
    if (!policy) return { ok: false, code: "member_policy_invalid" };
    const revision = (state && Number.isSafeInteger(state.revision) ? state.revision : -1) + 1;
    return { ok: true, state: { ...policy, revision }, events: [{ topic: "groups.policy_set", payload: { revision } }] };
  },
  query(state) {
    return state && typeof state === "object" ? state : null;
  }
};
var groupRequests = {
  reduce(state, tx, ctx) {
    if (!isAdmin(ctx, tx.author)) return { ok: false, code: "admin_required" };
    const input = tx.payload;
    const requests = state && typeof state === "object" && state.requests && typeof state.requests === "object" ? { ...state.requests } : {};
    if (!input || typeof input !== "object" || !HEX32.test(input.id || "")) return { ok: false, code: "invalid_input" };
    if (input.action === "put") {
      const box = input.box;
      if (!box || typeof box !== "object" || Array.isArray(box) || box.format !== "chronolog-sealed/v1" || !box.boxes || typeof box.boxes !== "object") {
        return { ok: false, code: "request_box_invalid" };
      }
      requests[input.id] = { box, author: tx.author, atMs: Number(tx.authorTimestampMs) };
      return { ok: true, state: { requests }, events: [{ topic: "groups.request_put", payload: { id: input.id } }] };
    }
    if (input.action === "resolve") {
      if (!requests[input.id]) return { ok: true, state: { requests }, events: [] };
      delete requests[input.id];
      return { ok: true, state: { requests }, events: [{ topic: "groups.request_resolved", payload: { id: input.id } }] };
    }
    return { ok: false, code: "unknown_action" };
  },
  query(state) {
    return state && typeof state === "object" && state.requests && typeof state.requests === "object" ? state.requests : {};
  }
};
export {
  DEFAULT_GROUP,
  emptyGroup,
  epochHolders,
  grantGroup,
  groupRequests,
  groupView,
  isPrivateGroupId,
  isPublicGroupId,
  keyGroups,
  latestEpoch,
  memberEpochs,
  memberPolicy,
  normalizeDistribution,
  normalizeMemberPolicy,
  normalizePolicy,
  privateGroups,
  rotateGroup
};
`,"chronolog/keybox":`/**
 * Standard \`chronolog/keybox\` module: the one shared definition of HPKE lockbox suites and lockbox
 * validation used by \`chronolog/groups\` (both the public \`$keys\` and private key-group registries).
 *
 * - The sole flat suite is \`hpke-mlkem768-aes256gcm\` (RFC 9180 with ML-KEM-768 KEM 0x0041).
 *   Every box names its suite explicitly; encapsulations are exactly 1088 bytes.
 *   Classical-only and unknown suites are rejected, never relabeled.
 * - Tree suites (\`hpke-tree-*\`) describe key-group tree epochs and are never valid for a single box.
 * - \`validateBoxesMap\` enforces that every recipient is eligible (callback) and holds a wrap key of
 *   the box's suite, so writers cannot address lockboxes to non-members.
 */
export const HEX32 = /^[0-9a-f]{64}$/;
export const HEX_PUBLIC_KEY = /^[0-9a-f]{3904}$/;
const HEX_WRAP_KEY = /^[0-9a-f]{2368}$/;
export const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/;
const LOWER_HEX = /^[0-9a-f]+$/;
const ANY_HEX = /^[0-9a-fA-F]*$/;
function isHexData(s) {
  return typeof s === 'string' && s.length >= 2 && (s.length & 1) === 0 && LOWER_HEX.test(s);
}

export const SUITE_MLKEM = 'hpke-mlkem768-aes256gcm';
export const TREE_SUITE_MLKEM = 'hpke-tree-mlkem768-aes256gcm';
export const FLAT_SUITES = [SUITE_MLKEM];
export const TREE_SUITES = [TREE_SUITE_MLKEM];
export const SUITE_RANK = {
  [SUITE_MLKEM]: 2,
  [TREE_SUITE_MLKEM]: 2,
};
const ENC_HEX_LENGTH = { [SUITE_MLKEM]: 2176 };

export function isTreeSuite(suite) {
  return TREE_SUITES.includes(suite);
}

/** Normalize an optional suite name: undefined/null -> fallback; unknown -> null. */
export function normalizeSuite(raw, fallback) {
  if (raw === undefined || raw === null) return fallback;
  if (typeof raw === 'string' && Object.prototype.hasOwnProperty.call(SUITE_RANK, raw)) return raw;
  return null;
}

export function suiteAtLeast(suite, minSuite) {
  return SUITE_RANK[suite] >= SUITE_RANK[minSuite || SUITE_MLKEM];
}

/**
 * Validate one flat lockbox. Returns { ok: true, box, suite } with the canonical stored form
 * (always carrying \`suite\`) or { ok: false, code }. \`minSuite\` is a floor, never a default.
 */
export function validateBox(box, minSuite) {
  if (!box || typeof box !== 'object' || Array.isArray(box)) return { ok: false, code: 'box_invalid' };
  const suite = box.suite;
  if (!FLAT_SUITES.includes(suite)) return { ok: false, code: 'box_suite_invalid' };
  if (typeof box.encapsulatedKey !== 'string' || box.encapsulatedKey.length !== ENC_HEX_LENGTH[suite] || !isHexData(box.encapsulatedKey)) {
    return { ok: false, code: 'box_invalid' };
  }
  if (typeof box.ciphertext !== 'string' || box.ciphertext.length < 32 || box.ciphertext.length > 8192 || !isHexData(box.ciphertext)) {
    return { ok: false, code: 'box_invalid' };
  }
  if (!suiteAtLeast(suite, minSuite)) return { ok: false, code: 'suite_below_minimum' };
  return { ok: true, suite, box: { suite, encapsulatedKey: box.encapsulatedKey, ciphertext: box.ciphertext } };
}

/** A recipient must hold a wrap key of the box's suite (when its member record is known). */
export function recipientHoldsSuiteKey(member, suite) {
  if (!member) return true;
  return suite === SUITE_MLKEM && typeof member.wrapKey === 'string' && HEX_WRAP_KEY.test(member.wrapKey);
}

/**
 * Validate a { [recipientPk]: box } map. \`recipient(pk)\` returns the recipient's member record,
 * \`true\` (eligible, record unknown), or a falsy value (not eligible -> 'box_recipient_not_eligible').
 */
export function validateBoxesMap(raw, options) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { ok: false, code: 'boxes_invalid' };
  const minSuite = options && options.minSuite;
  const recipient = options && typeof options.recipient === 'function' ? options.recipient : () => true;
  const out = {};
  for (const [pk, rawBox] of Object.entries(raw)) {
    if (!HEX_PUBLIC_KEY.test(pk)) return { ok: false, code: 'boxes_invalid' };
    const res = validateBox(rawBox, minSuite);
    if (!res.ok) return res;
    const rec = recipient(pk);
    if (!rec) return { ok: false, code: 'box_recipient_not_eligible', detail: pk };
    if (!recipientHoldsSuiteKey(rec === true ? null : rec, res.suite)) return { ok: false, code: 'box_recipient_key_missing', detail: pk };
    out[pk] = res.box;
  }
  return { ok: true, boxes: out };
}

/** Decode hex-encoded ASCII bytes (as returned by \`chronolog:cas\` get) and parse them as JSON, or null. */
export function parseHexJson(bytesHex) {
  if (typeof bytesHex !== 'string' || (bytesHex.length & 1) !== 0 || !ANY_HEX.test(bytesHex)) return null;
  let text = '';
  const CHUNK = 8192;
  for (let i = 0; i < bytesHex.length; i += CHUNK) {
    const end = Math.min(bytesHex.length, i + CHUNK);
    const codes = [];
    let j = i;
    const end4 = end - 7;
    for (; j < end4; j += 8) {
      const v = parseInt(bytesHex.substr(j, 8), 16);
      const b0 = v >>> 24, b1 = (v >>> 16) & 255, b2 = (v >>> 8) & 255, b3 = v & 255;
      if (b0 < 0x20 || b0 >= 0x7f || b1 < 0x20 || b1 >= 0x7f || b2 < 0x20 || b2 >= 0x7f || b3 < 0x20 || b3 >= 0x7f) return null;
      codes.push(b0, b1, b2, b3);
    }
    for (; j < end; j += 2) {
      const c = parseInt(bytesHex.substr(j, 2), 16);
      if (c < 0x20 || c >= 0x7f) return null;
      codes.push(c);
    }
    text += String.fromCharCode.apply(null, codes);
  }
  try { return JSON.parse(text); } catch { return null; }
}
`,"chronolog/publications":`// packages/protocol/src/standard-constants.ts
var MLDSA65_PUBLIC_KEY_BYTES = 1952;
var MLDSA65_SIGNATURE_BYTES = 3309;
var MLKEM768_PUBLIC_KEY_BYTES = 1184;
var LOG_AUTHORITY_ACTIONS = Object.freeze(["admin", "bind", "admit", "deliver_keys", "write", "read"]);
var LOG_PROGRAM_CAPABILITIES = Object.freeze({
  reader: Object.freeze(["read"]),
  member: Object.freeze(["read"]),
  writer: Object.freeze(["write"]),
  publisher: Object.freeze(["bind"]),
  administrator: Object.freeze(["bind", "admin"])
});
var LOG_PROGRAM_CAPABILITY_NAMES = /* @__PURE__ */ new Set([...Object.keys(LOG_PROGRAM_CAPABILITIES), "agent"]);
var LOG_CAPABILITIES = /* @__PURE__ */ new Set([...LOG_AUTHORITY_ACTIONS, ...LOG_PROGRAM_CAPABILITY_NAMES]);
var SIGNING_PUBLIC_KEY_HEX = new RegExp(\`^[0-9a-f]{\${MLDSA65_PUBLIC_KEY_BYTES * 2}}$\`, "u");
var SIGNATURE_HEX = new RegExp(\`^[0-9a-f]{\${MLDSA65_SIGNATURE_BYTES * 2}}$\`, "u");
var WRAP_KEY_HEX = new RegExp(\`^[0-9a-f]{\${MLKEM768_PUBLIC_KEY_BYTES * 2}}$\`, "u");

// packages/materializer/src/std/programs/shared/drv-node.mjs
import { get as casGet } from "chronolog:cas";

// packages/records/src/derivation-shape.ts
var DERIVATION_PROFILES = Object.freeze(["quickjs-inline", "wasi-cas-v1", "wasi-proc-v2", "wasi-proc-v3", "chronolog-replay-v1", "external"]);
var MAX_DERIVATION_INPUTS = 256;
var CAS_REF = /^cas:sha256-[0-9a-f]{64}$/u;
var HASH = /^[0-9a-f]{64}$/u;
var SEALED = /^[0-9a-f]{96}$/u;
var GROUP = /^(?:default|[0-9a-f]{64})$/u;
var isRecord = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
function derivationNodeShapeError(node) {
  if (!isRecord(node) || node.format !== "chronolog-drv/v2") return "DRV_FORMAT_INVALID";
  if (typeof node.profile !== "string" || !DERIVATION_PROFILES.includes(node.profile)) return \`DRV_PROFILE_INVALID:\${String(node.profile)}\`;
  if (typeof node.fn !== "string" || !CAS_REF.test(node.fn)) return \`CAS_REF_INVALID:\${String(node.fn)}\`;
  const inputs = node.inputs;
  if (!Array.isArray(inputs) || inputs.length > MAX_DERIVATION_INPUTS) return "DRV_INPUTS_INVALID";
  let previous = null;
  for (const input of inputs) {
    if (!isRecord(input) || typeof input.name !== "string" || input.name.length === 0 || input.name.length > 256 || previous !== null && !(previous < input.name)) {
      return \`DRV_INPUT_KEY_INVALID:\${String(isRecord(input) ? input.name : input)}\`;
    }
    previous = input.name;
    if ("salted" in input) {
      if (Object.keys(input).length !== 5 || typeof input.salted !== "string" || !HASH.test(input.salted) || typeof input.sealed !== "string" || !SEALED.test(input.sealed) || typeof input.group !== "string" || !GROUP.test(input.group) || !Number.isSafeInteger(input.epoch) || input.epoch < 0) return \`DRV_INPUT_SALT_INVALID:\${input.name}\`;
    } else if (Object.keys(input).length !== 2 || typeof input.ref !== "string" || !CAS_REF.test(input.ref)) {
      return \`DRV_INPUT_INVALID:\${input.name}\`;
    }
  }
  if (!isRecord(node.params)) return "DRV_PARAMS_INVALID";
  const limits = node.limits;
  if (!isRecord(limits) || !Number.isSafeInteger(limits.maxMemoryBytes) || limits.maxMemoryBytes <= 0 || !Number.isSafeInteger(limits.maxFuel) || limits.maxFuel <= 0) return "DRV_LIMITS_INVALID";
  if (typeof node.verifiable !== "boolean" || node.profile === "external" && node.verifiable) return "DRV_VERIFIABLE_INVALID";
  return null;
}

// packages/materializer/src/std/programs/shared/drv-node.mjs
var DRV_CAS_REF = /^cas:sha256-[0-9a-f]{64}$/;
var DRV_MAX_BYTES = 65536;
function drvHexBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || hex.length > DRV_MAX_BYTES * 2) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const v = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if (!(v >= 0 && v <= 255)) return null;
    out[i] = v;
  }
  return out;
}
function drvUtf8(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; ) {
    const b = bytes[i];
    let cp, n;
    if (b < 128) {
      cp = b;
      n = 1;
    } else if (b >= 194 && b < 224) {
      cp = b & 31;
      n = 2;
    } else if (b >= 224 && b < 240) {
      cp = b & 15;
      n = 3;
    } else if (b >= 240 && b < 245) {
      cp = b & 7;
      n = 4;
    } else throw new Error("utf8");
    if (i + n > bytes.length) throw new Error("utf8");
    for (let k = 1; k < n; k++) {
      const c = bytes[i + k];
      if ((c & 192) !== 128) throw new Error("utf8");
      cp = cp << 6 | c & 63;
    }
    out += String.fromCodePoint(cp);
    i += n;
  }
  return out;
}
function drvCbor(bytes, state, depth) {
  if (depth > 32 || state.i >= bytes.length) throw new Error("cbor");
  const head = bytes[state.i++];
  const major = head >> 5, info = head & 31;
  let arg;
  if (major === 7) {
    if (info === 20) return false;
    if (info === 21) return true;
    if (info === 22) return null;
    if (info === 27) {
      if (state.i + 8 > bytes.length) throw new Error("cbor");
      const view = new DataView(bytes.buffer, bytes.byteOffset + state.i, 8);
      state.i += 8;
      return view.getFloat64(0);
    }
    throw new Error("cbor");
  }
  if (info < 24) arg = info;
  else if (info >= 24 && info <= 27) {
    const len = 1 << info - 24;
    if (state.i + len > bytes.length) throw new Error("cbor");
    arg = 0;
    for (let k = 0; k < len; k++) arg = arg * 256 + bytes[state.i++];
    if (!Number.isSafeInteger(arg)) throw new Error("cbor");
  } else throw new Error("cbor");
  if (major === 0) return arg;
  if (major === 1) return -1 - arg;
  if (major === 2 || major === 3) {
    if (state.i + arg > bytes.length) throw new Error("cbor");
    const slice = bytes.subarray(state.i, state.i + arg);
    state.i += arg;
    return major === 3 ? drvUtf8(slice) : { bytes: slice };
  }
  if (major === 4) {
    if (arg > 4096) throw new Error("cbor");
    const list = [];
    for (let k = 0; k < arg; k++) list.push(drvCbor(bytes, state, depth + 1));
    return list;
  }
  if (major === 5) {
    if (arg > 4096) throw new Error("cbor");
    const obj = {};
    for (let k = 0; k < arg; k++) {
      const key = drvCbor(bytes, state, depth + 1);
      if (typeof key !== "string" || Object.prototype.hasOwnProperty.call(obj, key)) throw new Error("cbor");
      obj[key] = drvCbor(bytes, state, depth + 1);
    }
    return obj;
  }
  throw new Error("cbor");
}
function drvKeys(obj, keys) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return false;
  const own2 = Object.keys(obj).sort();
  return own2.length === keys.length && own2.every((k, i) => k === keys[i]);
}
function readDerivationNode(drvRef) {
  if (typeof drvRef !== "string" || !DRV_CAS_REF.test(drvRef)) return null;
  let raw;
  try {
    raw = JSON.parse(casGet(drvRef));
  } catch {
    return null;
  }
  const bytes = drvHexBytes(raw && raw.bytesHex);
  if (bytes === null) return null;
  let node;
  try {
    const state = { i: 0 };
    node = drvCbor(bytes, state, 0);
    if (state.i !== bytes.length) return null;
  } catch {
    return null;
  }
  if (!drvKeys(node, ["fn", "format", "inputs", "limits", "params", "profile", "verifiable"])) return null;
  if (!drvKeys(node.limits, ["maxFuel", "maxMemoryBytes"])) return null;
  if (derivationNodeShapeError(node) !== null) return null;
  return node;
}
function derivationVerifiable(drvRef) {
  const node = readDerivationNode(drvRef);
  return node !== null && node.verifiable === true;
}

// packages/protocol/src/branch-policy.ts
function branchAdmissionOf(ctx) {
  return {
    isAdministrator: (key) => typeof ctx?.can === "function" && ctx.can("administrator", key),
    member: () => void 0,
    visit: () => {
    }
  };
}
var own = (obj, key) => obj !== null && typeof obj === "object" && Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : void 0;
var strings = (value) => Array.isArray(value) ? value.filter((v) => typeof v === "string") : [];
var nonEmpty = (value) => typeof value === "string" && value.length > 0 ? value : null;
var objectOr = (value, fallback) => value !== null && typeof value === "object" && !Array.isArray(value) ? value : fallback;
function branchAttestedAccount(admission, author) {
  if (typeof author !== "string" || !SIGNING_PUBLIC_KEY_HEX.test(author)) return null;
  const accountId = admission.member(author)?.attested?.accountId;
  return typeof accountId === "string" ? accountId : null;
}
function branchAttestedGroups(admission, principal) {
  const held = /* @__PURE__ */ new Set();
  const keys = strings(principal.keys);
  const accountId = nonEmpty(principal.accountId);
  admission.visit((record, key) => {
    if (!SIGNING_PUBLIC_KEY_HEX.test(key) || record === null || typeof record !== "object") return false;
    const attested = record.attested;
    const payload = attested?.attestation?.payload;
    if (!payload || !Array.isArray(payload.groups) || payload.publicKey !== key) return false;
    if (keys.includes(key) || accountId !== null && attested?.accountId === accountId) {
      for (const g of payload.groups) if (typeof g === "string" && g) held.add(g.toLowerCase());
    }
    return false;
  });
  return held;
}
function evaluateBranchRead(state, branch, rawPrincipal, admission) {
  const entry = own(state.branches, branch);
  if (!entry || typeof entry !== "object") return { allowed: false, hidden: true };
  const policy = objectOr(entry.policy, { kind: "shared", read: { mode: "all" } });
  const read = objectOr(policy.read, { mode: "all" });
  const hidden = read.hidden === true;
  const p = objectOr(rawPrincipal, {});
  const keys = strings(p.keys);
  if (p.isOwner === true || keys.some((k) => admission.isAdministrator(k))) return { allowed: true, hidden };
  if (read.mode === "all") return { allowed: true, hidden };
  if (read.mode === "members") return { allowed: p.isAnonymous !== true, hidden };
  const accountId = nonEmpty(p.accountId);
  const owner = objectOr(policy.owner, null);
  if (accountId !== null && (owner?.accountId === accountId || strings(read.accounts).includes(accountId))) return { allowed: true, hidden };
  const links = strings(read.links);
  if (links.length > 0) {
    const linkId = nonEmpty(p.linkId);
    if (linkId !== null && links.includes(linkId)) return { allowed: true, hidden };
    for (const inv of strings(p.inviteIds)) if (inv && links.includes("invite:" + inv)) return { allowed: true, hidden };
  }
  const readKeys = strings(read.keys);
  if (keys.some((k) => owner?.publicKey === k || readKeys.includes(k))) return { allowed: true, hidden };
  const groups = strings(read.groups);
  if (groups.length > 0) {
    const held = branchAttestedGroups(admission, p);
    if (groups.some((g) => held.has(g.toLowerCase()))) return { allowed: true, hidden };
  }
  return { allowed: false, hidden };
}
function resolveBranchForPrincipal(state, rawPrincipal, admission, availableBranches) {
  const defaultBranch = nonEmpty(state.defaultBranch) ?? "main";
  const branches = objectOr(state.branches, {});
  const routes = objectOr(state.routes, {});
  const p = objectOr(rawPrincipal, {});
  const avail = availableBranches ? new Set(availableBranches) : null;
  const canRead = (name) => evaluateBranchRead(state, name, p, admission).allowed;
  const readable = Object.keys(branches).filter(canRead).sort((a, b) => a === defaultBranch ? -1 : b === defaultBranch ? 1 : a < b ? -1 : a > b ? 1 : 0);
  const tryBranch = (candidate) => {
    if (typeof candidate !== "string" || !candidate || !own(branches, candidate)) return null;
    if (!canRead(candidate)) return null;
    if (avail !== null && !avail.has(candidate)) return null;
    return candidate;
  };
  const landed = (branch) => ({ branch, defaultBranch, personalized: branch !== defaultBranch, readable });
  const accountId = nonEmpty(p.accountId);
  const routed = [
    ...accountId !== null ? ["account:" + accountId] : [],
    ...strings(p.keys).map((pk) => "pk:" + pk),
    ...strings(p.inviteIds).map((inv) => "invite:" + inv),
    ...nonEmpty(p.linkId) !== null ? ["link:" + p.linkId] : []
  ];
  for (const route of routed) {
    const branch = tryBranch(own(routes, route));
    if (branch !== null) return landed(branch);
  }
  if (accountId !== null) {
    for (const name of Object.keys(branches).sort()) {
      const policy = own(branches, name)?.policy;
      if (policy?.kind === "personal" && policy.owner?.accountId === accountId) {
        const branch = tryBranch(name);
        if (branch !== null) return landed(branch);
      }
    }
  }
  if (own(branches, defaultBranch) && !canRead(defaultBranch)) return { branch: null, defaultBranch, personalized: false, readable };
  return { branch: defaultBranch, defaultBranch, personalized: false, readable };
}
function branchWriteAllowed(ctx, admission, author, rawPolicy, isPublisher) {
  if (ctx.can("administrator", author)) return { ok: true };
  const policy = objectOr(rawPolicy, null);
  const write = objectOr(policy?.write, { mode: "publishers" });
  if (write.mode === "admins") return { ok: false, code: "admin_required" };
  if (write.mode !== "restricted") return isPublisher(author) ? { ok: true } : { ok: false, code: "publisher_required" };
  if (!ctx.can("writer", author)) return { ok: false, code: "branch_write_forbidden" };
  if (strings(write.keys).includes(author)) return { ok: true };
  for (const s of strings(write.scopes)) if (ctx.can(s.startsWith("scope:") ? s : "scope:" + s, author)) return { ok: true };
  const owner = objectOr(policy?.owner, null);
  if (owner?.publicKey === author) return { ok: true };
  if (typeof owner?.accountId === "string" && write.allowOwnerAccount !== false && branchAttestedAccount(admission, author) === owner.accountId) return { ok: true };
  return { ok: false, code: "branch_write_forbidden" };
}

// packages/materializer/src/std/programs/publications.mjs
import { verifyMLDSA65, canonicalJson } from "chronolog:crypto";
var branchOwn = (obj, key) => obj !== null && typeof obj === "object" && Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : void 0;
var HEX32 = /^[0-9a-f]{64}$/;
var CAS_REF2 = /^cas:sha256-[0-9a-f]{64}$/;
var BRANCH_NAME = /^[a-z0-9][a-z0-9_-]{0,47}$/;
var ROUTE_TARGET = /^(?:account:[A-Za-z0-9_.:-]{1,128}|pk:[0-9a-f]{3904}|invite:[0-9a-f]{32}|link:[A-Za-z0-9_.:-]{1,128})$/;
var SCOPE_NAME = /^[a-zA-Z0-9_.:-]{1,128}$/;
var OPAQUE_ID = /^[A-Za-z0-9_.:-]{1,128}$/;
var GROUP_ID = /^[a-z0-9][a-z0-9_.:/-]{0,191}$/;
var FORMAT_V2 = "chronolog-publications/v2";
var MAX_BRANCHES = 64;
var MAX_ROUTES = 512;
var MAX_HISTORY_DEFAULT = 128;
var MAX_HISTORY_BRANCH = 32;
var RETAIN_KEYS = 32;
var RETAIN_ROOTS = 1024;
var RETAIN_SETS = 3;
var CONTENT_REF_KEYS = /* @__PURE__ */ new Set(["profile", "applicationId", "id", "epoch", "bytes", "mediaType", "group", "releaseKey"]);
function buildersPolicy(ctx) {
  const b = ctx.topic("$builders");
  return b && typeof b === "object" && !Array.isArray(b) ? b : {};
}
function checkProvenance(input, tx, builders) {
  if (input.derivation === void 0) return null;
  if (typeof input.derivation !== "string" || !CAS_REF2.test(input.derivation) || typeof input.treeRoot !== "string") {
    return { ok: false, code: "invalid_publication_derivation" };
  }
  const c = input.claim;
  if (!c || typeof c !== "object" || !c.payload || typeof c.payload !== "object") return { ok: false, code: "publication_claim_required" };
  const p = c.payload;
  if (p.format !== "chronolog-attestation/v1" || p.kind !== "publication" || p.drvRef !== input.derivation || p.outputRef !== input.treeRoot || typeof p.runtime !== "string" || Object.keys(p).some((k) => !["format", "kind", "drvRef", "outputRef", "runtime", "context"].includes(k))) {
    return { ok: false, code: "publication_claim_mismatch" };
  }
  if (typeof c.signer !== "string" || !SIGNING_PUBLIC_KEY_HEX.test(c.signer) || typeof c.signature !== "string" || !SIGNATURE_HEX.test(c.signature) || !verifyMLDSA65(c.signer, "chronolog/attestation/v1:" + canonicalJson(p), c.signature)) {
    return { ok: false, code: "publication_claim_signature" };
  }
  const listed = Array.isArray(builders.builders) ? builders.builders : [];
  if (c.signer !== tx.author && !listed.includes(c.signer)) return { ok: false, code: "publication_claim_signer" };
  if (builders.distrusted && typeof builders.distrusted === "object" && Object.prototype.hasOwnProperty.call(builders.distrusted, c.signer)) {
    return { ok: false, code: "publication_claim_signer_distrusted" };
  }
  return null;
}
function defaultBranchPolicy(kind) {
  return kind === "personal" ? { kind: "personal", write: { mode: "restricted" }, read: { mode: "restricted" } } : { kind: "shared", write: { mode: "publishers" }, read: { mode: "all" } };
}
function cleanStringList(raw, re, max) {
  if (raw === void 0) return void 0;
  if (!Array.isArray(raw) || raw.length > max) return null;
  const out = [];
  for (const item of raw) {
    if (typeof item !== "string" || !re.test(item)) return null;
    if (!out.includes(item)) out.push(item);
  }
  out.sort();
  return out;
}
function cleanBranchPolicy(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const kind = raw.kind === void 0 ? "shared" : raw.kind;
  if (kind !== "shared" && kind !== "personal") return null;
  const out = { kind };
  if (raw.owner !== void 0 && raw.owner !== null) {
    if (typeof raw.owner !== "object" || Array.isArray(raw.owner)) return null;
    const owner = {};
    if (raw.owner.accountId !== void 0) {
      if (typeof raw.owner.accountId !== "string" || !OPAQUE_ID.test(raw.owner.accountId)) return null;
      owner.accountId = raw.owner.accountId;
    }
    if (raw.owner.publicKey !== void 0) {
      if (typeof raw.owner.publicKey !== "string" || !SIGNING_PUBLIC_KEY_HEX.test(raw.owner.publicKey)) return null;
      owner.publicKey = raw.owner.publicKey;
    }
    if (Object.keys(owner).length > 0) out.owner = owner;
  }
  if (raw.label !== void 0 && raw.label !== null) {
    if (typeof raw.label !== "string" || raw.label.length > 128) return null;
    if (raw.label.trim()) out.label = raw.label.trim();
  }
  if (raw.description !== void 0 && raw.description !== null) {
    if (typeof raw.description !== "string" || raw.description.length > 512) return null;
    if (raw.description.trim()) out.description = raw.description.trim();
  }
  const wIn = raw.write && typeof raw.write === "object" && !Array.isArray(raw.write) ? raw.write : defaultBranchPolicy(kind).write;
  if (!["admins", "publishers", "restricted"].includes(wIn.mode)) return null;
  const write = { mode: wIn.mode };
  const wKeys = cleanStringList(wIn.keys, SIGNING_PUBLIC_KEY_HEX, 64);
  if (wKeys === null) return null;
  if (wKeys && wKeys.length) write.keys = wKeys;
  const wScopes = cleanStringList(wIn.scopes, SCOPE_NAME, 32);
  if (wScopes === null) return null;
  if (wScopes && wScopes.length) write.scopes = wScopes;
  if (wIn.allowOwnerAccount === false) write.allowOwnerAccount = false;
  out.write = write;
  const rIn = raw.read && typeof raw.read === "object" && !Array.isArray(raw.read) ? raw.read : defaultBranchPolicy(kind).read;
  if (!["all", "members", "restricted"].includes(rIn.mode)) return null;
  const read = { mode: rIn.mode };
  const rKeys = cleanStringList(rIn.keys, SIGNING_PUBLIC_KEY_HEX, 128);
  if (rKeys === null) return null;
  if (rKeys && rKeys.length) read.keys = rKeys;
  const rAccounts = cleanStringList(rIn.accounts, OPAQUE_ID, 128);
  if (rAccounts === null) return null;
  if (rAccounts && rAccounts.length) read.accounts = rAccounts;
  const rLinks = cleanStringList(rIn.links, OPAQUE_ID, 128);
  if (rLinks === null) return null;
  if (rLinks && rLinks.length) read.links = rLinks;
  const rGroups = cleanStringList(Array.isArray(rIn.groups) ? rIn.groups.map((g) => typeof g === "string" ? g.toLowerCase() : g) : rIn.groups, GROUP_ID, 64);
  if (rGroups === null) return null;
  if (rGroups && rGroups.length) read.groups = rGroups;
  if (rIn.hidden === true) read.hidden = true;
  out.read = read;
  return out;
}
function canWriteBranch(ctx, author, policy) {
  return branchWriteAllowed(ctx, branchAdmissionOf(ctx), author, policy || defaultBranchPolicy("shared"), (a) => ctx.can("publisher", a));
}
function normalizeState(state) {
  if (state && typeof state === "object" && state.format === FORMAT_V2 && state.branches && typeof state.branches === "object" && !Array.isArray(state.branches)) {
    const defaultBranch = typeof state.defaultBranch === "string" && BRANCH_NAME.test(state.defaultBranch) ? state.defaultBranch : "main";
    const routes = state.routes && typeof state.routes === "object" && !Array.isArray(state.routes) ? state.routes : {};
    const retained = state.retained && typeof state.retained === "object" && !Array.isArray(state.retained) ? state.retained : {};
    return { defaultBranch, branches: state.branches, routes, retained };
  }
  return { defaultBranch: "main", branches: {}, routes: {}, retained: {} };
}
function buildState(defaultBranch, branches, routes, retained) {
  return { format: FORMAT_V2, defaultBranch, branches, routes, ...retained && Object.keys(retained).length > 0 ? { retained } : {} };
}
function stateView(cur) {
  const def = branchOwn(cur.branches, cur.defaultBranch) || null;
  return {
    format: FORMAT_V2,
    defaultBranch: cur.defaultBranch,
    revision: def ? def.revision : 0,
    current: def ? def.current : null,
    history: def && Array.isArray(def.history) ? def.history : [],
    branches: cur.branches,
    routes: cur.routes,
    ...Object.keys(cur.retained).length > 0 ? { retained: cur.retained } : {}
  };
}
function validPublicationPath(path, reservedRoots) {
  if (typeof path !== "string" || path.length === 0 || path.length > 512 || path.startsWith("/")) return false;
  for (let i = 0; i < path.length; i++) {
    const code = path.charCodeAt(i);
    if (code < 32 || code === 127 || code === 92) return false;
  }
  const parts = path.split("/");
  if (reservedRoots.some((rule) => rule.endsWith("*") ? parts[0].startsWith(rule.slice(0, -1)) : parts[0] === rule)) return false;
  return !parts.some((p) => p.length === 0 || p === "." || p === "..");
}
var signedReleases = {
  reduce(state, tx, ctx) {
    const builders = buildersPolicy(ctx);
    if (builders.distrusted && typeof builders.distrusted === "object" && Object.prototype.hasOwnProperty.call(builders.distrusted, tx.author)) {
      return { ok: false, code: "publisher_distrusted" };
    }
    const cur = normalizeState(state);
    const input = tx.payload;
    if (!input || typeof input !== "object" || Array.isArray(input)) return { ok: false, code: "invalid_publication" };
    const contentGroup = ctx.config && typeof ctx.config === "object" && typeof ctx.config.contentGroup === "string" ? ctx.config.contentGroup : null;
    if (input.action === "configureBranch") {
      if (typeof input.branch !== "string" || !BRANCH_NAME.test(input.branch)) return { ok: false, code: "invalid_branch" };
      const existing2 = branchOwn(cur.branches, input.branch) || null;
      const isAdmin = ctx.can("administrator", tx.author);
      if (!isAdmin) {
        if (!existing2 || !canWriteBranch(ctx, tx.author, existing2.policy).ok) return { ok: false, code: "admin_required" };
        const p = input.policy && typeof input.policy === "object" ? input.policy : null;
        if (!p || Object.keys(p).some((k) => k !== "label" && k !== "description")) return { ok: false, code: "admin_required" };
        const merged = cleanBranchPolicy({ ...existing2.policy, ...p });
        if (!merged) return { ok: false, code: "invalid_branch_policy" };
        const branches3 = { ...cur.branches, [input.branch]: { ...existing2, policy: merged } };
        return {
          ok: true,
          state: buildState(cur.defaultBranch, branches3, cur.routes, cur.retained),
          events: [{ topic: "$publications.branch_configured", payload: { branch: input.branch } }]
        };
      }
      if (!existing2 && Object.keys(cur.branches).length >= MAX_BRANCHES) return { ok: false, code: "too_many_branches" };
      const policy = cleanBranchPolicy(input.policy);
      if (!policy) return { ok: false, code: "invalid_branch_policy" };
      const nextEntry = existing2 ? { ...existing2, policy } : { name: input.branch, revision: 0, current: null, history: [], policy };
      const branches2 = { ...cur.branches, [input.branch]: nextEntry };
      return {
        ok: true,
        state: buildState(cur.defaultBranch, branches2, cur.routes, cur.retained),
        events: [{ topic: "$publications.branch_configured", payload: { branch: input.branch } }]
      };
    }
    if (input.action === "deleteBranch") {
      if (!ctx.can("administrator", tx.author)) return { ok: false, code: "admin_required" };
      if (typeof input.branch !== "string" || !BRANCH_NAME.test(input.branch)) return { ok: false, code: "invalid_branch" };
      if (input.branch === cur.defaultBranch) return { ok: false, code: "cannot_delete_default_branch" };
      if (!Object.prototype.hasOwnProperty.call(cur.branches, input.branch)) return { ok: false, code: "branch_not_found" };
      const branches2 = {};
      for (const k of Object.keys(cur.branches)) if (k !== input.branch) branches2[k] = cur.branches[k];
      const routes = {};
      for (const k of Object.keys(cur.routes)) if (cur.routes[k] !== input.branch) routes[k] = cur.routes[k];
      return {
        ok: true,
        state: buildState(cur.defaultBranch, branches2, routes, cur.retained),
        events: [{ topic: "$publications.branch_deleted", payload: { branch: input.branch } }]
      };
    }
    if (input.action === "setDefaultBranch") {
      if (!ctx.can("administrator", tx.author)) return { ok: false, code: "admin_required" };
      if (typeof input.branch !== "string" || !BRANCH_NAME.test(input.branch)) return { ok: false, code: "invalid_branch" };
      if (!Object.prototype.hasOwnProperty.call(cur.branches, input.branch)) return { ok: false, code: "branch_not_found" };
      return {
        ok: true,
        state: buildState(input.branch, cur.branches, cur.routes, cur.retained),
        events: [{ topic: "$publications.default_branch", payload: { branch: input.branch } }]
      };
    }
    if (input.action === "setRoute" || input.action === "deleteRoute") {
      if (!ctx.can("administrator", tx.author)) return { ok: false, code: "admin_required" };
      if (typeof input.target !== "string" || !ROUTE_TARGET.test(input.target)) return { ok: false, code: "invalid_route_target" };
      if (input.action === "deleteRoute") {
        const routes2 = {};
        for (const k of Object.keys(cur.routes)) if (k !== input.target) routes2[k] = cur.routes[k];
        return {
          ok: true,
          state: buildState(cur.defaultBranch, cur.branches, routes2, cur.retained),
          events: [{ topic: "$publications.route_updated", payload: { target: input.target, branch: null } }]
        };
      }
      if (typeof input.branch !== "string" || !BRANCH_NAME.test(input.branch)) return { ok: false, code: "invalid_branch" };
      if (!Object.prototype.hasOwnProperty.call(cur.branches, input.branch)) return { ok: false, code: "branch_not_found" };
      if (!Object.prototype.hasOwnProperty.call(cur.routes, input.target) && Object.keys(cur.routes).length >= MAX_ROUTES) {
        return { ok: false, code: "too_many_routes" };
      }
      const routes = { ...cur.routes, [input.target]: input.branch };
      return {
        ok: true,
        state: buildState(cur.defaultBranch, cur.branches, routes, cur.retained),
        events: [{ topic: "$publications.route_updated", payload: { target: input.target, branch: input.branch } }]
      };
    }
    if (input.action === "retain") {
      if (contentGroup !== null) return { ok: false, code: "retain_public_only" };
      if (!ctx.can("publisher", tx.author) && !ctx.can("administrator", tx.author)) return { ok: false, code: "publisher_required" };
      if (typeof input.key !== "string" || !HEX32.test(input.key)) return { ok: false, code: "invalid_retain_key" };
      const retained = { ...cur.retained };
      if (input.roots === null) {
        delete retained[input.key];
      } else {
        if (!Array.isArray(input.roots) || input.roots.length > RETAIN_ROOTS) return { ok: false, code: "invalid_retain_roots" };
        const roots = [];
        const seen = /* @__PURE__ */ new Set();
        for (const r of input.roots) {
          if (typeof r !== "string" || !HEX32.test(r)) return { ok: false, code: "invalid_retain_roots" };
          if (!seen.has(r)) {
            seen.add(r);
            roots.push(r);
          }
        }
        roots.sort();
        const prev = Object.prototype.hasOwnProperty.call(retained, input.key) ? retained[input.key] : null;
        if (!prev && Object.keys(retained).length >= RETAIN_KEYS) return { ok: false, code: "too_many_retain_keys" };
        const sets = (prev && Array.isArray(prev.sets) ? prev.sets : []).concat([roots]).slice(-RETAIN_SETS);
        const release2 = input.release;
        if (release2 !== void 0 && (!release2 || typeof release2 !== "object" || Object.keys(release2).sort().join(",") !== "epoch,group,id" || !HEX32.test(release2.id || "") || !Number.isSafeInteger(release2.epoch) || release2.epoch < 0 || release2.group !== "default" && !HEX32.test(release2.group || "") || !ctx.query("$keys", { kind: "releaseKeyAvailable", ...release2 }))) return { ok: false, code: "release_epoch_changed" };
        retained[input.key] = { sets, ...release2 ? { release: release2 } : {} };
      }
      return {
        ok: true,
        state: buildState(cur.defaultBranch, cur.branches, cur.routes, retained),
        events: [{ topic: "$publications.retained", payload: { key: input.key, roots: input.roots === null ? 0 : input.roots.length } }]
      };
    }
    const branch = input.branch === void 0 ? cur.defaultBranch : input.branch;
    if (typeof branch !== "string" || !BRANCH_NAME.test(branch)) return { ok: false, code: "invalid_branch" };
    const existing = branchOwn(cur.branches, branch) || null;
    if (!existing && Object.keys(cur.branches).length >= MAX_BRANCHES) return { ok: false, code: "too_many_branches" };
    const branchEntry = existing || { name: branch, revision: 0, current: null, history: [], policy: defaultBranchPolicy("shared") };
    const auth = canWriteBranch(ctx, tx.author, branchEntry.policy);
    if (!auth.ok) return auth;
    const maxHistory = branch === cur.defaultBranch ? MAX_HISTORY_DEFAULT : MAX_HISTORY_BRANCH;
    if (input.action === "rollback") {
      const hist = Array.isArray(branchEntry.history) ? branchEntry.history : [];
      const target = input.opId !== void 0 ? hist.find((r) => r.opId === input.opId) : Number.isSafeInteger(input.revision) ? hist.find((r) => r.revision === input.revision) : null;
      if (!target || !Array.isArray(target.files)) return { ok: false, code: "publication_not_found" };
      const revision2 = branchEntry.revision + 1;
      const release2 = {
        revision: revision2,
        branch,
        opId: tx.opId,
        author: tx.author,
        timestampMs: tx.authorTimestampMs,
        entry: target.entry,
        files: target.files,
        ...typeof target.treeRoot === "string" ? { treeRoot: target.treeRoot } : {},
        ...typeof target.derivation === "string" ? { derivation: target.derivation, claim: target.claim } : {},
        rollbackOf: target.revision
      };
      const history2 = hist.concat([release2]).slice(-maxHistory);
      const branches2 = { ...cur.branches, [branch]: { ...branchEntry, revision: revision2, current: release2, history: history2 } };
      return {
        ok: true,
        state: buildState(cur.defaultBranch, branches2, cur.routes, cur.retained),
        events: [{ topic: "$publications.published", payload: { branch, revision: revision2, opId: tx.opId, rollbackOf: target.revision } }]
      };
    }
    if (input.action !== "publish" || typeof input.entry !== "string" || !Array.isArray(input.files) || input.files.length === 0) {
      return { ok: false, code: "invalid_publication" };
    }
    if (input.expectedRevision !== void 0 && input.expectedRevision !== branchEntry.revision) {
      return { ok: false, code: "publication_revision_conflict" };
    }
    if (input.treeRoot === void 0) return { ok: false, code: "publication_tree_root_required" };
    if (typeof input.treeRoot !== "string" || !/^cas:sha256-[0-9a-f]{64}$/.test(input.treeRoot)) {
      return { ok: false, code: "invalid_publication_tree_root" };
    }
    const provenance = checkProvenance(input, tx, builders);
    if (provenance !== null) return provenance;
    const rv = builders.requireVerifiable && typeof builders.requireVerifiable === "object" ? builders.requireVerifiable : {};
    if (rv.publications === true) {
      if (input.derivation === void 0) return { ok: false, code: "publication_derivation_required" };
      if (!derivationVerifiable(input.derivation)) return { ok: false, code: "publication_derivation_not_verifiable" };
    }
    const publicBinding = contentGroup === null ? null : ctx.topic("$reducers")?.topics?.$publications;
    const reservedRoots = (contentGroup === null ? ctx.config : publicBinding?.config)?.reservedPathRoots ?? [];
    if (!Array.isArray(reservedRoots) || reservedRoots.some((rule) => typeof rule !== "string" || !rule.length || rule.includes("/") || rule.slice(0, -1).includes("*"))) {
      return { ok: false, code: "invalid_publication_path_policy" };
    }
    const files = [];
    const seenPaths = /* @__PURE__ */ new Set();
    for (const f of input.files) {
      if (!f || !validPublicationPath(f.path, reservedRoots) || seenPaths.has(f.path) || !HEX32.test(f.hash || "") || !Number.isSafeInteger(f.size) || f.size < 0 || typeof f.type !== "string" || f.type.length === 0) {
        return { ok: false, code: "invalid_publication_file" };
      }
      seenPaths.add(f.path);
      if (contentGroup === null) {
        if (f.content !== void 0) return { ok: false, code: "invalid_publication_file" };
        files.push({ path: f.path, hash: f.hash, size: f.size, type: f.type });
        continue;
      }
      const c = f.content;
      if (!c || typeof c !== "object" || Array.isArray(c) || c.profile !== "authored-content-v1" || !HEX32.test(c.applicationId || "") || !HEX32.test(c.releaseKey || "") || !HEX32.test(c.id || "") || !Number.isSafeInteger(c.epoch) || c.epoch < 0 || c.bytes !== f.size || typeof c.mediaType !== "string" || c.mediaType.length === 0 || c.mediaType.length > 256 || c.group !== void 0 && !HEX32.test(c.group || "") || Object.keys(c).some((k) => !CONTENT_REF_KEYS.has(k))) {
        return { ok: false, code: "invalid_publication_file" };
      }
      if ((c.group === void 0 ? "default" : c.group) !== contentGroup) return { ok: false, code: "publication_content_group_mismatch" };
      files.push({ path: f.path, hash: f.hash, size: f.size, type: f.type, content: { ...c } });
    }
    if (!files.some((f) => f.path === input.entry)) return { ok: false, code: "publication_entry_missing" };
    const revision = branchEntry.revision + 1;
    const release = {
      revision,
      branch,
      opId: tx.opId,
      author: tx.author,
      timestampMs: tx.authorTimestampMs,
      entry: input.entry,
      files,
      treeRoot: input.treeRoot,
      ...typeof input.derivation === "string" ? { derivation: input.derivation, claim: input.claim } : {}
    };
    const history = (Array.isArray(branchEntry.history) ? branchEntry.history : []).concat([release]).slice(-maxHistory);
    const branches = { ...cur.branches, [branch]: { ...branchEntry, revision, current: release, history } };
    return {
      ok: true,
      state: buildState(cur.defaultBranch, branches, cur.routes, cur.retained),
      events: [{ topic: "$publications.published", payload: { branch, revision, opId: tx.opId } }]
    };
  },
  query(state, input, ctx) {
    const cur = normalizeState(state);
    if (input && typeof input === "object") {
      if (input.kind === "retainedReleaseKeys") {
        return Object.values(cur.retained).map((r) => r.release).filter((r) => r && r.group === input.group);
      }
      if (input.kind === "canRead") {
        if (typeof input.branch !== "string") return { allowed: false, hidden: true };
        return evaluateBranchRead(cur, input.branch, input.principal, branchAdmissionOf(ctx));
      }
      if (input.kind === "resolveBranch") {
        return resolveBranchForPrincipal(cur, input.principal, branchAdmissionOf(ctx), Array.isArray(input.availableBranches) ? input.availableBranches : null);
      }
      if (input.kind === "branches") {
        const list = Object.keys(cur.branches).sort().map((name) => {
          const b = cur.branches[name];
          return { name: b.name, revision: b.revision, current: b.current, policy: b.policy };
        });
        return { defaultBranch: cur.defaultBranch, branches: list, routes: cur.routes };
      }
      if (typeof input.opId === "string") {
        const branchNames = typeof input.branch === "string" ? [input.branch] : [cur.defaultBranch, ...Object.keys(cur.branches).filter((n) => n !== cur.defaultBranch)];
        for (const name of branchNames) {
          const b = branchOwn(cur.branches, name);
          if (!b) continue;
          if (b.current && b.current.opId === input.opId) return b.current;
          const found = (Array.isArray(b.history) ? b.history : []).find((r) => r.opId === input.opId);
          if (found) return found;
        }
        return null;
      }
      const targetName = typeof input.branch === "string" ? input.branch : cur.defaultBranch;
      const entry = branchOwn(cur.branches, targetName) || null;
      const hist = entry && Array.isArray(entry.history) ? entry.history : [];
      if (Number.isSafeInteger(input.revision)) {
        if (entry && entry.current && entry.current.revision === input.revision) return entry.current;
        return hist.find((r) => r.revision === input.revision) || null;
      }
      if (input.history === true) return hist;
      if (typeof input.branch === "string") {
        return entry ? { defaultBranch: cur.defaultBranch, branch: targetName, revision: entry.revision, current: entry.current, history: hist, policy: entry.policy } : { defaultBranch: cur.defaultBranch, branch: targetName, revision: 0, current: null, history: [], policy: null };
      }
    }
    return stateView(cur);
  }
};
export {
  signedReleases
};
`,"chronolog/retention":`
import { sha256 } from 'chronolog:crypto';
const hash = /^[0-9a-f]{64}$/;
export function reduce(state, tx, ctx) {
  const input = tx.payload, entries = state || {};
  if (tx.guest === undefined && !ctx.can('writer') && !ctx.can('administrator')) return { ok: false, code: 'writer_required' };
  if (!input || !hash.test(input.id || '') || typeof input.id !== 'string') return { ok: false, code: 'invalid_attachment' };
  const existing = entries[input.id], owner = sha256(tx.author);
  if (input.action === 'release') {
    if (existing && existing.owner !== owner && !ctx.can('administrator')) return { ok: false, code: 'attachment_owner_required' };
    const next = { ...entries };
    delete next[input.id];
    return { ok: true, state: next };
  }
  if (input.action !== 'retain' || typeof input.root !== 'string' || !hash.test(input.root)) return { ok: false, code: 'invalid_attachment' };
  if (existing) return existing.owner === owner && existing.root === input.root ? { ok: true, state: entries } : { ok: false, code: 'attachment_conflict' };
  if (Object.keys(entries).length >= 4096) return { ok: false, code: 'attachment_limit' };
  return { ok: true, state: { ...entries, [input.id]: { owner, root: input.root } } };
}
export default { reduce };
`,"chronolog/rls":`function quoteIdent(name) {
  if (typeof name !== 'string' || !/^[A-Za-z][A-Za-z0-9_]*$/.test(name) || name.startsWith('_rls_') || name.startsWith('sqlite_')) {
    throw new Error('RLS_INVALID_IDENTIFIER:' + String(name));
  }
  return '"' + name + '"';
}

/**
 * Install Postgres-style write RLS triggers on tables inside a chronolog:sqlite database.
 * Each predicate is validated via db.validateExpr() (SQLite mode:'readonly', zero trailing tokens)
 * before wrapping in a BEFORE INSERT/UPDATE/DELETE trigger with RAISE(ABORT, ...).
 */
export function applyRls(db, policies) {
  if (!policies || typeof policies !== 'object') throw new Error('RLS_POLICIES_INVALID');
  const ops = [
    ['insert', 'INSERT'],
    ['update', 'UPDATE'],
    ['delete', 'DELETE'],
  ];
  for (const [table, rule] of Object.entries(policies)) {
    const qTable = quoteIdent(table);
    for (const [key, sqlOp] of ops) {
      const trigName = '_rls_' + table + '_' + key;
      db.exec('DROP TRIGGER IF EXISTS ' + '"' + trigName + '"', [], { mode: 'admin' });
      const expr = rule && rule[key];
      if (expr === undefined || expr === null) continue;
      if (typeof expr !== 'string' || expr.trim().length === 0) throw new Error('RLS_EXPR_INVALID');
      // Validate pure single read-only SQL expression using SQLite's own parser in mode:'readonly'
      db.validateExpr(table, sqlOp, expr);
      const triggerSql =
        'CREATE TRIGGER "' + trigName + '" BEFORE ' + sqlOp + ' ON ' + qTable +
        " BEGIN SELECT CASE WHEN NOT (" + expr + ") THEN RAISE(ABORT, 'rls_denied:" + table + ":" + key + "') END; END";
      db.exec(triggerSql, [], { mode: 'admin' });
    }
  }
}

export function ensureTableOwners(db) {
  db.exec(
    'CREATE TABLE IF NOT EXISTS _rls_table_owners (name TEXT PRIMARY KEY NOT NULL, owner TEXT NOT NULL)',
    [],
    { mode: 'admin' },
  );
}

export function getOwnedTables(db, owner) {
  ensureTableOwners(db);
  const res = db.query('SELECT name FROM _rls_table_owners WHERE owner = ? ORDER BY name', [owner]);
  return res.rows.map(r => r[0]);
}

export function recordTableOwners(db, createdTables, droppedTables, owner) {
  ensureTableOwners(db);
  for (const name of createdTables || []) {
    db.exec('INSERT OR IGNORE INTO _rls_table_owners (name, owner) VALUES (?, ?)', [name, owner], { mode: 'admin' });
  }
  for (const name of droppedTables || []) {
    db.exec('DELETE FROM _rls_table_owners WHERE name = ?', [name], { mode: 'admin' });
  }
}

/**
 * Install automatic row-version stamping triggers on tables that have '_last_op_id TEXT'
 * (and optional '_updated_at INTEGER') columns. Powers 1-line 'based_on_row' optimistic concurrency.
 */
export function stampRowOp(db, tables, options = {}) {
  const list = Array.isArray(tables) ? tables : [tables];
  const withUpdatedAt = options && options.updatedAt === true;
  for (const table of list) {
    const qTable = quoteIdent(table);
    const insName = '_rls_stamp_' + table + '_ins';
    const updName = '_rls_stamp_' + table + '_upd';
    db.exec('DROP TRIGGER IF EXISTS "' + insName + '"', [], { mode: 'admin' });
    db.exec('DROP TRIGGER IF EXISTS "' + updName + '"', [], { mode: 'admin' });
    const setClause = withUpdatedAt
      ? '_last_op_id = op_id(), _updated_at = op_time()'
      : '_last_op_id = op_id()';
    db.exec(
      'CREATE TRIGGER "' + insName + '" AFTER INSERT ON ' + qTable +
      ' WHEN NEW._last_op_id IS NOT op_id() BEGIN UPDATE ' + qTable +
      ' SET ' + setClause + ' WHERE rowid = NEW.rowid; END',
      [],
      { mode: 'admin' },
    );
    db.exec(
      'CREATE TRIGGER "' + updName + '" AFTER UPDATE ON ' + qTable +
      ' WHEN NEW._last_op_id IS NOT op_id() BEGIN UPDATE ' + qTable +
      ' SET ' + setClause + ' WHERE rowid = NEW.rowid; END',
      [],
      { mode: 'admin' },
    );
    db.exec(
      'UPDATE ' + qTable + ' SET ' + setClause + ' WHERE _last_op_id IS NULL',
      [],
      { mode: 'admin' },
    );
  }
}

export function ensureConflictsTable(db) {
  db.exec(
    'CREATE TABLE IF NOT EXISTS _chronolog_conflicts (' +
    'op_id TEXT PRIMARY KEY NOT NULL, ' +
    'author TEXT NOT NULL, ' +
    'author_time INTEGER NOT NULL, ' +
    'code TEXT NOT NULL, ' +
    'detail TEXT, ' +
    'payload_json TEXT NOT NULL, ' +
    'resolved INTEGER NOT NULL DEFAULT 0, ' +
    'resolution TEXT' +
    ')',
    [],
    { mode: 'admin' },
  );
}

export function recordConflict(db, tx, failure) {
  ensureConflictsTable(db);
  db.exec(
    'INSERT OR REPLACE INTO _chronolog_conflicts (op_id, author, author_time, code, detail, payload_json, resolved, resolution) VALUES (?, ?, ?, ?, ?, ?, 0, NULL)',
    [
      String(tx.opId),
      String(tx.author),
      Number(tx.authorTimestampMs || 0),
      String((failure && failure.code) || 'assumption:failed'),
      failure && failure.detail ? String(failure.detail) : null,
      JSON.stringify(tx.payload === undefined ? null : tx.payload),
    ],
    { mode: 'admin' },
  );
}

export function ensureAuditTable(db) {
  db.exec(
    'CREATE TABLE IF NOT EXISTS _chronolog_audit (' +
    'seq INTEGER PRIMARY KEY AUTOINCREMENT, ' +
    'table_name TEXT NOT NULL, ' +
    'row_rowid INTEGER NOT NULL, ' +
    'action TEXT NOT NULL, ' +
    'actor TEXT NOT NULL, ' +
    'op_id TEXT NOT NULL, ' +
    'op_time INTEGER NOT NULL, ' +
    'before_json TEXT, ' +
    'after_json TEXT' +
    ')',
    [],
    { mode: 'admin' },
  );
}

/**
 * Install deterministic AFTER INSERT/UPDATE/DELETE audit triggers on tables, recording
 * actor(), op_id(), op_time(), and JSON row snapshots into _chronolog_audit.
 */
export function enableAuditLog(db, tables) {
  ensureAuditTable(db);
  const list = Array.isArray(tables) ? tables : [tables];
  for (const table of list) {
    const qTable = quoteIdent(table);
    const info = db.query('SELECT * FROM ' + qTable + ' LIMIT 0', []);
    const cols = Array.isArray(info.columns) ? info.columns : [];
    const quoteCol = c => {
      if (typeof c !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(c)) {
        throw new Error('RLS_INVALID_COLUMN:' + String(c));
      }
      return '"' + c + '"';
    };
    const buildJsonObj = prefix => {
      if (cols.length === 0) return "'{}'";
      const pairs = cols.map(c => "'" + String(c).replace(/'/g, "''") + "', " + prefix + '.' + quoteCol(c));
      return 'json_object(' + pairs.join(', ') + ')';
    };
    const insTrig = '_rls_audit_' + table + '_ins';
    const updTrig = '_rls_audit_' + table + '_upd';
    const delTrig = '_rls_audit_' + table + '_del';
    db.exec('DROP TRIGGER IF EXISTS "' + insTrig + '"', [], { mode: 'admin' });
    db.exec('DROP TRIGGER IF EXISTS "' + updTrig + '"', [], { mode: 'admin' });
    db.exec('DROP TRIGGER IF EXISTS "' + delTrig + '"', [], { mode: 'admin' });
    db.exec(
      'CREATE TRIGGER "' + insTrig + '" AFTER INSERT ON ' + qTable +
      " BEGIN INSERT INTO _chronolog_audit (table_name, row_rowid, action, actor, op_id, op_time, before_json, after_json) VALUES ('" +
      table + "', NEW.rowid, 'insert', actor(), op_id(), op_time(), NULL, " + buildJsonObj('NEW') + '); END',
      [],
      { mode: 'admin' },
    );
    db.exec(
      'CREATE TRIGGER "' + updTrig + '" AFTER UPDATE ON ' + qTable +
      " BEGIN INSERT INTO _chronolog_audit (table_name, row_rowid, action, actor, op_id, op_time, before_json, after_json) VALUES ('" +
      table + "', NEW.rowid, 'update', actor(), op_id(), op_time(), " + buildJsonObj('OLD') + ', ' + buildJsonObj('NEW') + '); END',
      [],
      { mode: 'admin' },
    );
    db.exec(
      'CREATE TRIGGER "' + delTrig + '" AFTER DELETE ON ' + qTable +
      " BEGIN INSERT INTO _chronolog_audit (table_name, row_rowid, action, actor, op_id, op_time, before_json, after_json) VALUES ('" +
      table + "', OLD.rowid, 'delete', actor(), op_id(), op_time(), " + buildJsonObj('OLD') + ', NULL); END',
      [],
      { mode: 'admin' },
    );
  }
}

export function queryAuditHistory(db, options = {}) {
  const hasTable = db.query("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_chronolog_audit'", []);
  if (hasTable.rows.length === 0) return [];
  const limit = Number.isSafeInteger(options.limit) && options.limit > 0 ? Math.min(options.limit, 500) : 100;
  const where = [];
  const params = [];
  if (typeof options.table === 'string' && options.table.length > 0) {
    where.push('table_name = ?');
    params.push(options.table);
  }
  if (typeof options.opId === 'string' && options.opId.length > 0) {
    where.push('op_id = ?');
    params.push(options.opId);
  }
  const whereSql = where.length > 0 ? ' WHERE ' + where.join(' AND ') : '';
  params.push(limit);
  const res = db.query(
    'SELECT seq, table_name, row_rowid, action, actor, op_id, op_time, before_json, after_json FROM _chronolog_audit' +
    whereSql + ' ORDER BY seq DESC LIMIT ?',
    params,
  );
  return res.rows.map(r => ({
    seq: r[0],
    table: r[1],
    rowid: r[2],
    action: r[3],
    actor: r[4],
    opId: r[5],
    opTimeMs: r[6],
    before: r[7] ? JSON.parse(String(r[7])) : null,
    after: r[8] ? JSON.parse(String(r[8])) : null,
  }));
}

function quoteColIdent(name) {
  if (typeof name !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
    throw new Error('RLS_INVALID_COLUMN:' + String(name));
  }
  return '"' + name + '"';
}

/**
 * Build a deterministic SQLite write-RLS expression verifying that a column holds a valid
 * \`chronolog-sealed/v1\` box (\`session.sealFor\`) whose recipient keys are non-empty and
 * strictly a subset of \`allowedSubquerySql\` (e.g. \`"SELECT public_key FROM team_members WHERE team_id = NEW.team_id"\`).
 */
export function sealRecipientsPolicy(column, allowedSubquerySql, options = {}) {
  const col = 'NEW.' + quoteColIdent(column);
  if (typeof allowedSubquerySql !== 'string' || !allowedSubquerySql.trim()) {
    throw new Error('RLS_ALLOWED_SUBQUERY_REQUIRED');
  }
  const allowNull = options && options.allowNull === true;
  const check =
    '(json_valid(' + col + ') = 1' +
    " AND json_extract(" + col + ", '$.format') = 'chronolog-sealed/v1'" +
    " AND json_type(" + col + ", '$.nonce') = 'text'" +
    " AND json_type(" + col + ", '$.ciphertext') = 'text'" +
    " AND json_type(" + col + ", '$.boxes') = 'object'" +
    " AND (SELECT COUNT(*) FROM json_each(" + col + ", '$.boxes')) > 0" +
    " AND NOT EXISTS (SELECT 1 FROM json_each(" + col + ", '$.boxes') WHERE key NOT IN (" + allowedSubquerySql + ')))';
  return allowNull ? '(' + col + ' IS NULL OR ' + check + ')' : check;
}

/**
 * Build a deterministic SQLite write-RLS expression verifying that:
 * 1. \`NEW.<column>\` is a valid \`chronolog-group-box/v1\` payload sealed under the private key group
 *    named by \`NEW.<groupIdColumn>\` in the \`chronolog/groups:privateGroups\` registry \`groupsTopic\`, AND
 * 2. \`actor()\` is a member of that private group.
 */
export function groupBoxPolicy(column, groupIdColumn, groupsTopic = 'groups', options = {}) {
  const col = 'NEW.' + quoteColIdent(column);
  const gCol = 'NEW.' + quoteColIdent(groupIdColumn);
  if (typeof groupsTopic !== 'string' || !/^[A-Za-z0-9_.:/-]{1,64}$/.test(groupsTopic)) {
    throw new Error('RLS_INVALID_GROUPS_TOPIC');
  }
  const safeTopic = "'" + groupsTopic.replace(/'/g, "''") + "'";
  const allowNull = options && options.allowNull === true;
  const check =
    '(json_valid(' + col + ') = 1' +
    " AND json_extract(" + col + ", '$.format') = 'chronolog-group-box/v1'" +
    " AND json_extract(" + col + ", '$.registry') = " + safeTopic +
    " AND json_extract(" + col + ", '$.group') = " + gCol +
    " AND json_type(" + col + ", '$.epoch') = 'integer'" +
    " AND json_type(" + col + ", '$.nonce') = 'text'" +
    " AND json_type(" + col + ", '$.ciphertext') = 'text'" +
    " AND chronolog_topic_query(" + safeTopic + ", json_object('kind', 'canAccess', 'group', " + gCol + ", 'actor', actor())) = 'true')";
  return allowNull ? '(' + col + ' IS NULL OR ' + check + ')' : check;
}
`,"chronolog/sql":`// packages/materializer/src/std/programs/sql.mjs
import { componentProgram } from "chronolog/reducer";
import { openDb as openDb2 } from "chronolog:sqlite";

// packages/materializer/src/std/programs/shared/sqlite-db.mjs
import { openDb } from "chronolog:sqlite";
function rowsToObjects(res) {
  return (res.rows || []).map((row) => {
    const obj = {};
    for (let i = 0; i < res.columns.length; i++) obj[res.columns[i]] = row[i];
    return obj;
  });
}

// packages/materializer/src/std/programs/sql.mjs
import { applyRls, enableAuditLog, ensureConflictsTable, getOwnedTables, queryAuditHistory, recordConflict, recordTableOwners, stampRowOp } from "chronolog/rls";
function extractTouchedTables(sql) {
  const out = [];
  const re = /(?:INSERT\\s+(?:OR\\s+\\w+\\s+)?INTO|UPDATE\\s+(?:OR\\s+\\w+\\s+)?|DELETE\\s+FROM|CREATE\\s+(?:VIRTUAL\\s+)?TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?|ALTER\\s+TABLE|DROP\\s+TABLE\\s+(?:IF\\s+EXISTS\\s+)?)\\s+["']?([A-Za-z_][A-Za-z0-9_]*)["']?/gi;
  let m;
  while ((m = re.exec(String(sql))) !== null) {
    if (m[1] && !out.includes(m[1])) out.push(m[1]);
  }
  return out;
}
function hasCapability(ctx, capability, actor) {
  return ctx.can(capability, actor);
}
function normalizeSqlState(state, config) {
  const cfg = config && typeof config === "object" ? config : {};
  const s = state && typeof state === "object" ? state : {};
  return {
    dbRoot: typeof s.dbRoot === "string" ? s.dbRoot : null,
    schemaVersion: Number.isSafeInteger(s.schemaVersion) ? s.schemaVersion : 0,
    policies: s.policies && typeof s.policies === "object" && !Array.isArray(s.policies) ? { ...s.policies } : {},
    allowUserDdl: s.allowUserDdl !== void 0 ? Boolean(s.allowUserDdl) : cfg.allowUserDdl !== false
  };
}
function normalizeStatement(stmt) {
  if (typeof stmt === "string") return { sql: stmt, params: [] };
  if (stmt && typeof stmt === "object" && typeof stmt.sql === "string") {
    return { sql: stmt.sql, params: Array.isArray(stmt.params) ? stmt.params : [] };
  }
  return null;
}
function quoteSqlIdent(name) {
  if (typeof name !== "string" || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
    throw new Error("SQL_INVALID_IDENTIFIER:" + String(name));
  }
  return '"' + name + '"';
}
function buildWhereClause(whereObj) {
  if (!whereObj || typeof whereObj !== "object" || Array.isArray(whereObj)) {
    throw new Error("PRECONDITION_WHERE_INVALID");
  }
  const keys = Object.keys(whereObj).sort();
  if (keys.length === 0) throw new Error("PRECONDITION_WHERE_EMPTY");
  const clauses = [];
  const params = [];
  for (const k of keys) {
    const val = whereObj[k];
    if (val === null) {
      clauses.push(quoteSqlIdent(k) + " IS NULL");
    } else {
      clauses.push(quoteSqlIdent(k) + " = ?");
      params.push(val);
    }
  }
  return { clause: clauses.join(" AND "), params };
}
function checkPreconditions(db, preconditions) {
  if (!Array.isArray(preconditions)) return { ok: true };
  for (let i = 0; i < preconditions.length; i++) {
    const pre = preconditions[i];
    if (!pre || typeof pre !== "object") {
      return { ok: false, code: "sql:invalid_precondition", detail: "Precondition " + i + " invalid" };
    }
    const failCode = typeof pre.code === "string" && pre.code.length > 0 ? pre.code : "sql:precondition_failed";
    if (pre.kind === "based_on_row") {
      try {
        const qTable = quoteSqlIdent(pre.table);
        const { clause, params } = buildWhereClause(pre.where);
        const res2 = db.query("SELECT _last_op_id FROM " + qTable + " WHERE " + clause, params);
        if (pre.lastOpId === null) {
          if (res2.rows.length > 0) {
            return { ok: false, code: failCode === "sql:precondition_failed" ? "sql:row_already_exists" : failCode, detail: "Expected row to not exist in " + pre.table };
          }
          continue;
        }
        if (res2.rows.length !== 1) {
          return { ok: false, code: failCode === "sql:precondition_failed" ? "sql:row_missing" : failCode, detail: "Expected 1 row in " + pre.table + ", got " + res2.rows.length };
        }
        if (res2.rows[0][0] !== pre.lastOpId) {
          return { ok: false, code: failCode === "sql:precondition_failed" ? "sql:row_modified" : failCode, detail: "Row in " + pre.table + " modified (expected op " + pre.lastOpId + ", got " + String(res2.rows[0][0]) + ")" };
        }
        continue;
      } catch (err) {
        return { ok: false, code: failCode, detail: String(err && err.message ? err.message : err) };
      }
    }
    if (pre.kind === "row_matches") {
      try {
        const qTable = quoteSqlIdent(pre.table);
        const { clause, params } = buildWhereClause(pre.where);
        const expectObj = pre.expect && typeof pre.expect === "object" && !Array.isArray(pre.expect) ? pre.expect : null;
        if (!expectObj) return { ok: false, code: "sql:invalid_precondition", detail: "row_matches requires expect object" };
        const cols = Object.keys(expectObj).sort();
        if (cols.length === 0) return { ok: false, code: "sql:invalid_precondition", detail: "row_matches expect empty" };
        const sel = cols.map(quoteSqlIdent).join(", ");
        const res2 = db.query("SELECT " + sel + " FROM " + qTable + " WHERE " + clause, params);
        if (res2.rows.length !== 1) {
          return { ok: false, code: failCode, detail: "Expected 1 matching row in " + pre.table + ", got " + res2.rows.length };
        }
        for (let c = 0; c < cols.length; c++) {
          const actual = res2.rows[0][c];
          const expected = expectObj[cols[c]];
          if (JSON.stringify(actual) !== JSON.stringify(expected)) {
            return { ok: false, code: failCode, detail: "Column " + cols[c] + " expected " + JSON.stringify(expected) + ", got " + JSON.stringify(actual) };
          }
        }
        continue;
      } catch (err) {
        return { ok: false, code: failCode, detail: String(err && err.message ? err.message : err) };
      }
    }
    if (typeof pre.sql !== "string") {
      return { ok: false, code: "sql:invalid_precondition", detail: "Precondition " + i + " missing sql" };
    }
    let res;
    try {
      res = db.query(pre.sql, Array.isArray(pre.params) ? pre.params : []);
    } catch (err) {
      return { ok: false, code: failCode, detail: String(err && err.message ? err.message : err) };
    }
    const exp = pre.expect;
    if (exp === void 0 || exp === null) {
      const ok = res.rows.length > 0 && Boolean(res.rows[0][0]);
      if (!ok) return { ok: false, code: failCode, detail: "Precondition " + i + " evaluated falsy" };
      continue;
    }
    if (typeof exp !== "object") {
      return { ok: false, code: "sql:invalid_precondition", detail: "Precondition " + i + " expect must be an object" };
    }
    if (exp.exists !== void 0) {
      const hasRows = res.rows.length > 0;
      if (hasRows !== Boolean(exp.exists)) {
        return { ok: false, code: failCode, detail: "Expected exists=" + Boolean(exp.exists) + ", got " + hasRows };
      }
    }
    if (exp.rowCount !== void 0 && res.rows.length !== exp.rowCount) {
      return { ok: false, code: failCode, detail: "Expected rowCount " + exp.rowCount + ", got " + res.rows.length };
    }
    if (exp.minRows !== void 0 && res.rows.length < exp.minRows) {
      return { ok: false, code: failCode, detail: "Expected minRows " + exp.minRows + ", got " + res.rows.length };
    }
    if (exp.maxRows !== void 0 && res.rows.length > exp.maxRows) {
      return { ok: false, code: failCode, detail: "Expected maxRows " + exp.maxRows + ", got " + res.rows.length };
    }
    if (exp.firstValue !== void 0) {
      const actual = res.rows.length > 0 ? res.rows[0][0] : void 0;
      if (JSON.stringify(actual) !== JSON.stringify(exp.firstValue)) {
        return { ok: false, code: failCode, detail: "Expected firstValue " + JSON.stringify(exp.firstValue) + ", got " + JSON.stringify(actual) };
      }
    }
    if (exp.equals !== void 0) {
      if (JSON.stringify(res.rows) !== JSON.stringify(exp.equals)) {
        return { ok: false, code: failCode, detail: "Precondition " + i + " rows mismatch" };
      }
    }
  }
  return { ok: true };
}
function extractSqlErrorCode(err) {
  const msg = String(err && err.message ? err.message : err);
  const rls = /rls_denied:[A-Za-z0-9_]+:(?:insert|update|delete)/.exec(msg);
  if (rls) return rls[0];
  if (/not authorized|AUTHORIZER/i.test(msg)) return "sql:not_authorized";
  if (/UNIQUE constraint|PRIMARY KEY/i.test(msg)) return "sql:constraint_unique";
  if (/FOREIGN KEY constraint/i.test(msg)) return "sql:constraint_fk";
  if (/CHECK constraint/i.test(msg)) return "sql:constraint_check";
  if (/NOT NULL constraint/i.test(msg)) return "sql:constraint_not_null";
  return "sql:error";
}
function normalizeEvents(events) {
  if (!Array.isArray(events)) return [];
  const out = [];
  for (const ev of events) {
    if (ev && typeof ev === "object" && typeof ev.topic === "string" && ev.topic.length > 0) {
      out.push({ topic: ev.topic, payload: ev.payload === void 0 ? null : ev.payload });
    }
  }
  return out;
}
function mergeRlsPolicies(existing, incoming) {
  const next = { ...existing };
  const toApply = {};
  for (const [table, rule] of Object.entries(incoming)) {
    if (rule === null) {
      delete next[table];
      toApply[table] = { insert: null, update: null, delete: null };
      continue;
    }
    if (!rule || typeof rule !== "object" || Array.isArray(rule)) {
      throw new Error("RLS_POLICIES_INVALID");
    }
    const merged = { ...existing[table] || {}, ...rule };
    const clean = {};
    for (const op of ["insert", "update", "delete"]) {
      if (merged[op] !== void 0 && merged[op] !== null) clean[op] = merged[op];
    }
    if (Object.keys(clean).length === 0) delete next[table];
    else next[table] = clean;
    toApply[table] = {
      insert: merged.insert ?? null,
      update: merged.update ?? null,
      delete: merged.delete ?? null
    };
  }
  return { nextPolicies: next, toApply };
}
var sqlDatabaseComponent = {
  reduce(state, tx, ctx) {
    const cur = normalizeSqlState(state, ctx.config);
    const input = tx.payload;
    if (!input || typeof input !== "object" || Array.isArray(input)) {
      return { ok: false, code: "invalid_input" };
    }
    const cfg = ctx.config && typeof ctx.config === "object" ? ctx.config : {};
    const allowPublicWrite = cfg.allowPublicWrite === true;
    const isAdmin = hasCapability(ctx, "administrator", tx.author);
    const isWriter = tx.guest !== void 0 || allowPublicWrite || isAdmin || hasCapability(ctx, "writer", tx.author);
    const action = typeof input.action === "string" ? input.action : "exec";
    if (action === "setConfig") {
      if (!isAdmin) return { ok: false, code: "admin_required" };
      const next = {
        ...cur,
        ...input.allowUserDdl === void 0 ? {} : { allowUserDdl: Boolean(input.allowUserDdl) }
      };
      return { ok: true, state: next, events: normalizeEvents(input.events) };
    }
    if (action === "setRls" || action === "setPolicies") {
      if (!isAdmin) return { ok: false, code: "admin_required" };
      if (!input.policies || typeof input.policies !== "object" || Array.isArray(input.policies)) {
        return { ok: false, code: "rls:invalid_policies" };
      }
      const db = openDb2(cur.dbRoot);
      try {
        const { nextPolicies, toApply } = mergeRlsPolicies(cur.policies, input.policies);
        applyRls(db, toApply);
        const dbRoot = db.commit();
        return {
          ok: true,
          state: { ...cur, dbRoot, policies: nextPolicies },
          events: normalizeEvents(input.events).concat([{ topic: "sql.rls_updated", payload: { tables: Object.keys(input.policies) } }])
        };
      } catch (err) {
        return { ok: false, code: extractSqlErrorCode(err), detail: String(err && err.message ? err.message : err) };
      } finally {
        db.close();
      }
    }
    if (action === "migrate") {
      if (!isAdmin) return { ok: false, code: "admin_required" };
      const statements = Array.isArray(input.statements) ? input.statements : [];
      const db = openDb2(cur.dbRoot);
      try {
        const preCheck = checkPreconditions(db, input.preconditions);
        if (!preCheck.ok) {
          if (input.onPreconditionFailed === "record_conflict") {
            recordConflict(db, tx, preCheck);
            const dbRoot2 = db.commit();
            return {
              ok: true,
              state: { ...cur, dbRoot: dbRoot2 },
              events: [{ topic: "sql.conflict_recorded", payload: { opId: tx.opId, code: preCheck.code, detail: preCheck.detail || null } }]
            };
          }
          return preCheck;
        }
        for (const rawStmt of statements) {
          const stmt = normalizeStatement(rawStmt);
          if (!stmt) return { ok: false, code: "sql:invalid_statement" };
          db.exec(stmt.sql, stmt.params, { mode: "admin" });
        }
        let nextPolicies = cur.policies;
        if (input.policies && typeof input.policies === "object" && !Array.isArray(input.policies)) {
          const merged = mergeRlsPolicies(cur.policies, input.policies);
          applyRls(db, merged.toApply);
          nextPolicies = merged.nextPolicies;
        }
        if (Array.isArray(input.stampTables) && input.stampTables.length > 0) {
          stampRowOp(db, input.stampTables, { updatedAt: input.stampUpdatedAt === true });
        }
        if (Array.isArray(input.auditTables) && input.auditTables.length > 0) {
          enableAuditLog(db, input.auditTables);
        }
        const postCheck = checkPreconditions(db, input.postconditions);
        if (!postCheck.ok) return postCheck;
        const dbRoot = db.commit();
        const schemaVersion = Number.isSafeInteger(input.schemaVersion) ? input.schemaVersion : cur.schemaVersion + 1;
        const allowUserDdl = input.allowUserDdl === void 0 ? cur.allowUserDdl : Boolean(input.allowUserDdl);
        return {
          ok: true,
          state: { ...cur, dbRoot, schemaVersion, policies: nextPolicies, allowUserDdl },
          events: normalizeEvents(input.events).concat([{ topic: "sql.migrated", payload: { schemaVersion } }])
        };
      } catch (err) {
        return { ok: false, code: extractSqlErrorCode(err), detail: String(err && err.message ? err.message : err) };
      } finally {
        db.close();
      }
    }
    if (action === "applyFrom") {
      const self = Array.isArray(tx.updates) && Number.isSafeInteger(tx.updateIndex) ? tx.updates[tx.updateIndex] : null;
      const source = typeof input.topic === "string" && typeof ctx.topic === "function" ? ctx.topic(input.topic) : null;
      const staged = source && typeof source === "object" ? source.staged : null;
      if (!self || typeof self.topic !== "string" || !staged || staged.opId !== tx.opId || !staged.topics || typeof staged.topics !== "object") {
        return { ok: false, code: "sql:nothing_to_apply" };
      }
      const commands = staged.topics[self.topic] ?? [];
      if (!Array.isArray(commands)) return { ok: false, code: "invalid_input" };
      let next = state;
      const events = [];
      for (const c of commands) {
        if (!c || typeof c.command !== "string" || c.command === "applyFrom") return { ok: false, code: "invalid_input" };
        const out = sqlDatabaseComponent.reduce(next, { ...tx, payload: { ...c.arguments || {}, action: c.command } }, ctx);
        if (!out || out.ok !== true) return out || { ok: false, code: "sql:rejected" };
        next = out.state;
        if (Array.isArray(out.events)) for (const e of out.events) events.push(e);
      }
      return { ok: true, state: next === null || next === void 0 ? cur : next, events };
    }
    if (action === "exec") {
      if (!isWriter) return { ok: false, code: "writer_required" };
      if (!isAdmin && typeof input.requiredScope === "string" && input.requiredScope.length > 0) {
        if (!hasCapability(ctx, "scope:" + input.requiredScope, tx.author)) {
          return { ok: false, code: "scope_required", detail: input.requiredScope };
        }
      }
      const mode = input.mode === "admin" ? "admin" : "user";
      if (mode === "admin" && !isAdmin) return { ok: false, code: "admin_required" };
      const statements = Array.isArray(input.statements) ? input.statements : typeof input.sql === "string" ? [{ sql: input.sql, params: Array.isArray(input.params) ? input.params : [] }] : null;
      if (!statements || statements.length === 0 && !Array.isArray(input.preconditions)) {
        return { ok: false, code: "sql:statements_required" };
      }
      const db = openDb2(cur.dbRoot);
      try {
        const preCheck = checkPreconditions(db, input.preconditions);
        if (!preCheck.ok) {
          if (input.onPreconditionFailed === "record_conflict") {
            recordConflict(db, tx, preCheck);
            const dbRoot2 = db.commit();
            return {
              ok: true,
              state: { ...cur, dbRoot: dbRoot2 },
              events: [{ topic: "sql.conflict_recorded", payload: { opId: tx.opId, code: preCheck.code, detail: preCheck.detail || null } }]
            };
          }
          return preCheck;
        }
        let owned = mode === "user" && cur.allowUserDdl ? getOwnedTables(db, tx.author) : null;
        const touchedSet = /* @__PURE__ */ new Set();
        for (const rawStmt of statements) {
          const stmt = normalizeStatement(rawStmt);
          if (!stmt) return { ok: false, code: "sql:invalid_statement" };
          for (const tbl of extractTouchedTables(stmt.sql)) touchedSet.add(tbl);
          const execOpts = mode === "admin" ? { mode: "admin" } : cur.allowUserDdl ? {
            mode: "user",
            ddl: {
              createTable: true,
              alterTable: owned,
              dropTable: owned,
              indexOn: owned,
              createView: true,
              dropView: owned
            }
          } : { mode: "user" };
          const res = db.exec(stmt.sql, stmt.params, execOpts);
          const created = (res.createdTables || []).concat(res.createdViews || []);
          const dropped = (res.droppedTables || []).concat(res.droppedViews || []);
          for (const tbl of created) touchedSet.add(tbl);
          for (const tbl of dropped) touchedSet.add(tbl);
          if (mode === "user" && cur.allowUserDdl && (created.length > 0 || dropped.length > 0)) {
            recordTableOwners(db, created, dropped, tx.author);
            owned = getOwnedTables(db, tx.author);
          }
        }
        const postCheck = checkPreconditions(db, input.postconditions);
        if (!postCheck.ok) return postCheck;
        const dbRoot = db.commit();
        const touchedTables = Array.from(touchedSet).sort();
        const baseEvents = normalizeEvents(input.events);
        const events = touchedTables.length > 0 ? baseEvents.concat([{ topic: "sql.tables_changed", payload: { tables: touchedTables, dbRoot } }]) : baseEvents;
        return {
          ok: true,
          state: { ...cur, dbRoot },
          events
        };
      } catch (err) {
        return { ok: false, code: extractSqlErrorCode(err), detail: String(err && err.message ? err.message : err) };
      } finally {
        db.close();
      }
    }
    if (action === "resolveConflict") {
      if (!isWriter) return { ok: false, code: "writer_required" };
      if (typeof input.opId !== "string" || input.opId.length === 0) return { ok: false, code: "sql:invalid_conflict_id" };
      const db = openDb2(cur.dbRoot);
      try {
        ensureConflictsTable(db);
        const existing = db.query("SELECT author FROM _chronolog_conflicts WHERE op_id = ?", [input.opId]);
        if (existing.rows.length === 0) return { ok: false, code: "sql:conflict_not_found" };
        if (!isAdmin && existing.rows[0][0] !== tx.author) return { ok: false, code: "conflict_owner_or_admin_required" };
        db.exec(
          "UPDATE _chronolog_conflicts SET resolved = 1, resolution = ? WHERE op_id = ?",
          [typeof input.resolution === "string" ? input.resolution : "resolved", input.opId],
          { mode: "admin" }
        );
        const dbRoot = db.commit();
        return {
          ok: true,
          state: { ...cur, dbRoot },
          events: normalizeEvents(input.events).concat([{ topic: "sql.conflict_resolved", payload: { opId: input.opId } }])
        };
      } catch (err) {
        return { ok: false, code: extractSqlErrorCode(err), detail: String(err && err.message ? err.message : err) };
      } finally {
        db.close();
      }
    }
    return { ok: false, code: "unknown_action" };
  },
  onConflict(state, tx, ctx, failure) {
    const cur = normalizeSqlState(state, ctx.config);
    const cfg = ctx.config && typeof ctx.config === "object" ? ctx.config : {};
    const allowPublicWrite = cfg.allowPublicWrite === true;
    const isAdmin = hasCapability(ctx, "administrator", tx.author);
    const isWriter = tx.guest !== void 0 || allowPublicWrite || isAdmin || hasCapability(ctx, "writer", tx.author);
    if (!isWriter) return { ok: false, code: "writer_required" };
    const db = openDb2(cur.dbRoot);
    try {
      recordConflict(db, tx, failure);
      const dbRoot = db.commit();
      return {
        ok: true,
        state: { ...cur, dbRoot },
        events: [{ topic: "sql.conflict_recorded", payload: { opId: tx.opId, code: failure && failure.code || "assumption:failed", detail: failure && failure.detail || null } }]
      };
    } catch (err) {
      return { ok: false, code: extractSqlErrorCode(err), detail: String(err && err.message ? err.message : err) };
    } finally {
      db.close();
    }
  },
  query(state, input, ctx) {
    const cur = normalizeSqlState(state, ctx.config);
    if (input === null || input === void 0) {
      return {
        dbRoot: cur.dbRoot,
        schemaVersion: cur.schemaVersion,
        policies: cur.policies,
        allowUserDdl: cur.allowUserDdl
      };
    }
    const kind = typeof input === "object" ? typeof input.query === "string" ? input.query : typeof input.sql === "string" ? "sql" : null : null;
    if (kind === "sql" && typeof input.sql === "string") {
      const db = openDb2(cur.dbRoot);
      try {
        const res = db.query(input.sql, Array.isArray(input.params) ? input.params : []);
        return input.format === "objects" ? { columns: res.columns, rows: rowsToObjects(res) } : res;
      } finally {
        db.close();
      }
    }
    if (kind === "audit") {
      const db = openDb2(cur.dbRoot);
      try {
        return { dbRoot: cur.dbRoot, audit: queryAuditHistory(db, input || {}) };
      } finally {
        db.close();
      }
    }
    if (kind === "conflicts") {
      const db = openDb2(cur.dbRoot);
      try {
        const hasTable = db.query("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = '_chronolog_conflicts'", []);
        if (hasTable.rows.length === 0) return { dbRoot: cur.dbRoot, conflicts: [] };
        const unresolvedOnly = input && input.unresolvedOnly !== false;
        if (input.opId !== void 0 && (typeof input.opId !== "string" || !/^[0-9a-f]{64}$/.test(input.opId))) ctx.reject("sql:invalid_conflict_id");
        const clauses = [];
        const params = [];
        if (unresolvedOnly) clauses.push("resolved = 0");
        if (input.opId !== void 0) {
          clauses.push("op_id = ?");
          params.push(input.opId);
        }
        const sql = "SELECT op_id, author, author_time, code, detail, payload_json, resolved, resolution FROM _chronolog_conflicts" + (clauses.length ? " WHERE " + clauses.join(" AND ") : "") + " ORDER BY author_time DESC";
        const res = db.query(sql, params);
        return {
          dbRoot: cur.dbRoot,
          conflicts: res.rows.map((r) => ({
            opId: r[0],
            author: r[1],
            authorTimeMs: r[2],
            code: r[3],
            detail: r[4],
            payload: JSON.parse(String(r[5] || "null")),
            resolved: Boolean(r[6]),
            resolution: r[7]
          }))
        };
      } finally {
        db.close();
      }
    }
    if (kind === "tables") {
      const db = openDb2(cur.dbRoot);
      try {
        const res = db.query("SELECT name, type FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_rls_%' ORDER BY name", []);
        return { dbRoot: cur.dbRoot, tables: res.rows.map((r) => ({ name: r[0], type: r[1] })) };
      } finally {
        db.close();
      }
    }
    if (kind === "schema") {
      const db = openDb2(cur.dbRoot);
      try {
        const res = db.query("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name", []);
        const objects = res.rows.map((r) => ({ type: r[0], name: r[1], table: r[2], sql: r[3] }));
        const owners = {};
        const hasOwners = objects.some((o) => o.type === "table" && o.name === "_rls_table_owners");
        if (hasOwners) {
          const ownRes = db.query("SELECT name, owner FROM _rls_table_owners ORDER BY name", []);
          for (const row of ownRes.rows) owners[String(row[0])] = String(row[1]);
        }
        const tables = [];
        for (const obj of objects) {
          if (obj.type !== "table" && obj.type !== "view" || String(obj.name).startsWith("_rls_")) continue;
          const quoted = '"' + String(obj.name).replace(/"/g, '""') + '"';
          let columns = [];
          try {
            const info = db.query("SELECT * FROM " + quoted + " LIMIT 0", []);
            columns = Array.isArray(info.columns) ? info.columns.slice() : [];
          } catch {
          }
          tables.push({
            name: obj.name,
            type: obj.type,
            owner: Object.prototype.hasOwnProperty.call(owners, obj.name) ? owners[obj.name] : null,
            columns,
            rls: Object.prototype.hasOwnProperty.call(cur.policies, obj.name) ? cur.policies[obj.name] : null
          });
        }
        return {
          dbRoot: cur.dbRoot,
          schemaVersion: cur.schemaVersion,
          policies: cur.policies,
          allowUserDdl: cur.allowUserDdl,
          userOwnedObjects: owners,
          tables,
          objects
        };
      } finally {
        db.close();
      }
    }
    return {
      dbRoot: cur.dbRoot,
      schemaVersion: cur.schemaVersion,
      policies: cur.policies,
      allowUserDdl: cur.allowUserDdl
    };
  },
  describe() {
    const text = { type: "string" };
    const boolean = { type: "boolean" };
    const integer = { type: "integer", minimum: 0 };
    const scalar = { anyOf: [text, { type: "number" }, boolean, { type: "null" }] };
    const nullableText = { anyOf: [text, { type: "null" }] };
    const hash = { type: "string", pattern: "^[0-9a-f]{64}$" };
    const object = (properties, required = []) => ({ type: "object", properties, required });
    const array = (items) => ({ type: "array", items });
    const row = { ...object({}), additionalProperties: scalar };
    const params = array(scalar);
    const statements = array({ anyOf: [text, object({ sql: text, params }, ["sql"])] });
    const events = array(object({ topic: text, payload: true }, ["topic"]));
    const policies = { ...object({}), additionalProperties: { anyOf: [
      object({ insert: nullableText, update: nullableText, delete: nullableText }),
      { type: "null" }
    ] } };
    const expectation = object({ exists: boolean, rowCount: integer, minRows: integer, maxRows: integer, firstValue: scalar, equals: array(array(scalar)) });
    const condition = { anyOf: [
      object({ sql: text, params, code: text, expect: expectation }, ["sql"]),
      object({ kind: { type: "string", enum: ["based_on_row"] }, table: text, where: row, lastOpId: nullableText, code: text }, ["kind", "table", "where", "lastOpId"]),
      object({ kind: { type: "string", enum: ["row_matches"] }, table: text, where: row, expect: row, code: text }, ["kind", "table", "where", "expect"])
    ] };
    const transaction = {
      statements,
      preconditions: array(condition),
      postconditions: array(condition),
      events,
      onPreconditionFailed: { type: "string", enum: ["record_conflict"] }
    };
    return {
      commands: [
        {
          name: "exec",
          description: "Execute a deterministic SQL transaction with atomic guards and write RLS.",
          input: object({ ...transaction, mode: { type: "string", enum: ["user", "admin"] }, sql: text, params, requiredScope: text })
        },
        {
          name: "migrate",
          description: "Run administrator DDL, RLS policy, audit and row-stamp migrations atomically.",
          input: object({ ...transaction, policies, schemaVersion: integer, allowUserDdl: boolean, stampTables: array(text), stampUpdatedAt: boolean, auditTables: array(text) })
        },
        { name: "setRls", description: "Update table write policies as an administrator.", input: object({ policies, events }, ["policies"]) },
        { name: "setConfig", description: "Update SQL topic configuration as an administrator.", input: object({ allowUserDdl: boolean, events }) },
        { name: "resolveConflict", description: "Resolve a recorded conflict as its author or an administrator.", input: object({ opId: hash, resolution: text, events }, ["opId"]) },
        { name: "applyFrom", description: "Apply the writes another topic of this domain staged for this operation (a machine command's)", input: object({ topic: text }, ["topic"]) }
      ],
      queries: [
        { name: "sql", description: "Execute a read-only SQL query.", input: object({ sql: text, params, format: { type: "string", enum: ["rows", "objects"] } }, ["sql"]) },
        { name: "tables", description: "List user tables and views.", input: object({}) },
        { name: "schema", description: "Inspect schema objects, roots and active write policies.", input: object({}) },
        { name: "audit", description: "Read the persisted SQL audit trail.", input: object({ table: text, opId: hash, limit: { type: "integer", minimum: 1, maximum: 500 } }) },
        { name: "conflicts", description: "Read recorded conflicts, optionally by exact operation identity.", input: object({ opId: hash, unresolvedOnly: boolean }) }
      ]
    };
  }
};
var sqlDatabase = componentProgram(sqlDatabaseComponent);
var sql_default = sqlDatabase;
export {
  sql_default as default,
  sqlDatabase,
  sqlDatabaseComponent
};
`,"chronolog/sqlite-helpers":`// packages/materializer/src/std/programs/sqlite-helpers.mjs
import { componentProgram } from "chronolog/reducer";
import { openDb as openDb2 } from "chronolog:sqlite";
import { applyRls } from "chronolog/rls";

// packages/materializer/src/std/programs/shared/sqlite-db.mjs
import { openDb } from "chronolog:sqlite";
function withDb(dbRoot, fn, options) {
  const db = openDb(dbRoot || null);
  try {
    const value = fn(db);
    if (options && options.commit === true) return { value, dbRoot: db.commit() };
    return value;
  } finally {
    db.close();
  }
}
function rowsToObjects(res) {
  return (res.rows || []).map((row) => {
    const obj = {};
    for (let i = 0; i < res.columns.length; i++) obj[res.columns[i]] = row[i];
    return obj;
  });
}

// packages/materializer/src/std/programs/sqlite-helpers.mjs
function defineSqlComponent(spec) {
  const commands = spec && spec.commands || {};
  const queries = spec && spec.queries || {};
  const setup = typeof (spec && spec.setup) === "function" ? spec.setup : null;
  const policies = spec && spec.policies || null;
  const allowPublicWrite = Boolean(spec && spec.allowPublicWrite);
  function checkCap(ctx, cap, actor) {
    return ctx.can(cap, actor);
  }
  return {
    reduce(state, tx, ctx) {
      const cur = state && typeof state === "object" ? state : { dbRoot: null, initialized: false };
      const input = tx.payload;
      if (!input || typeof input !== "object" || Array.isArray(input)) {
        return { ok: false, code: "invalid_input" };
      }
      const action = typeof input.action === "string" ? input.action : null;
      const handler = action && Object.prototype.hasOwnProperty.call(commands, action) ? commands[action] : null;
      if (!handler) return { ok: false, code: "unknown_action" };
      const reqAdmin = Boolean(handler.adminOnly);
      if (reqAdmin) {
        if (!checkCap(ctx, "administrator", tx.author)) return { ok: false, code: "admin_required" };
      } else if (tx.guest === void 0 && !allowPublicWrite && !checkCap(ctx, "writer", tx.author)) {
        return { ok: false, code: "writer_required" };
      }
      const db = openDb2(cur.dbRoot ?? null);
      try {
        if (!cur.initialized) {
          if (setup) setup(db);
          if (policies) applyRls(db, policies);
        }
        const run = typeof handler === "function" ? handler : handler.run;
        const out = run(db, input, tx, ctx);
        if (out && out.ok === false) return out;
        const dbRoot = db.commit();
        return {
          ok: true,
          state: { ...cur, dbRoot, initialized: true },
          ...out && Array.isArray(out.events) ? { events: out.events } : {}
        };
      } catch (err) {
        if (err && err.__chronologReject === true) {
          return { ok: false, code: err.code || "rejected", ...err.detail !== void 0 ? { detail: err.detail } : {} };
        }
        const msg = String(err && err.message ? err.message : err);
        const rls = /rls_denied:[A-Za-z0-9_]+:(?:insert|update|delete)/.exec(msg);
        return { ok: false, code: rls ? rls[0] : "sql:error", detail: msg };
      } finally {
        db.close();
      }
    },
    query(state, input, ctx) {
      const cur = state && typeof state === "object" ? state : { dbRoot: null, initialized: false };
      const qObj = input && typeof input === "object" && !Array.isArray(input) ? input : {};
      const qName = typeof qObj.query === "string" ? qObj.query : typeof qObj.sql === "string" ? "sql" : null;
      if (qName && Object.prototype.hasOwnProperty.call(queries, qName)) {
        const qHandler = queries[qName];
        const run = typeof qHandler === "function" ? qHandler : qHandler.run;
        return withDb(cur.dbRoot, (db) => run(db, qObj, ctx));
      }
      if (qName === "sql" && typeof qObj.sql === "string") {
        return withDb(cur.dbRoot, (db) => {
          const res = db.query(qObj.sql, Array.isArray(qObj.params) ? qObj.params : []);
          return qObj.format === "objects" ? { columns: res.columns, rows: rowsToObjects(res) } : res;
        });
      }
      if (qName === "tables") {
        return withDb(cur.dbRoot, (db) => {
          const res = db.query("SELECT name, type FROM sqlite_master WHERE type IN ('table','view') AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_rls_%' ORDER BY name", []);
          return { dbRoot: cur.dbRoot, tables: res.rows.map((r) => ({ name: r[0], type: r[1] })) };
        });
      }
      if (qName === "schema") {
        return withDb(cur.dbRoot, (db) => {
          const res = db.query("SELECT type, name, tbl_name, sql FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' ORDER BY type, name", []);
          const objects = res.rows.map((r) => ({ type: r[0], name: r[1], table: r[2], sql: r[3] }));
          const tables = [];
          for (const obj of objects) {
            if (obj.type !== "table" && obj.type !== "view" || String(obj.name).startsWith("_rls_")) continue;
            let columns = [];
            try {
              const info = db.query('SELECT * FROM "' + String(obj.name).replace(/"/g, '""') + '" LIMIT 0', []);
              columns = Array.isArray(info.columns) ? info.columns.slice() : [];
            } catch {
            }
            tables.push({ name: obj.name, type: obj.type, owner: null, columns, rls: policies && policies[obj.name] ? policies[obj.name] : null });
          }
          return { dbRoot: cur.dbRoot, schemaVersion: 1, policies: policies || {}, allowUserDdl: false, userOwnedObjects: {}, tables, objects };
        });
      }
      return { dbRoot: cur.dbRoot, initialized: Boolean(cur.initialized) };
    },
    describe() {
      return {
        commands: Object.entries(commands).map(([name, entry]) => ({
          name,
          description: entry && entry.description || "",
          input: entry && entry.input || { type: "object", properties: {} }
        })),
        queries: [
          ...Object.entries(queries).map(([name, entry]) => ({
            name,
            description: entry && entry.description || "",
            input: entry && entry.input || { type: "object", properties: {} }
          })),
          // The built-in introspection queries, unless the application defines its own of that name.
          ...[
            { name: "sql", description: "Execute a read-only SQL query.", input: { type: "object", properties: { sql: { type: "string" }, params: { type: "array", items: { anyOf: [{ type: "string" }, { type: "number" }, { type: "boolean" }, { type: "null" }] } }, format: { type: "string", enum: ["rows", "objects"] } }, required: ["sql"] } },
            { name: "schema", description: "Inspect SQLite-CAS schema tables and RLS policies.", input: { type: "object", properties: {} } },
            { name: "tables", description: "List user tables and views.", input: { type: "object", properties: {} } }
          ].filter((entry) => !Object.prototype.hasOwnProperty.call(queries, entry.name))
        ]
      };
    }
  };
}
function defineSqlReducer(spec) {
  return componentProgram(defineSqlComponent(spec));
}
export {
  defineSqlComponent,
  defineSqlReducer,
  rowsToObjects,
  withDb
};
`,"chronolog/crdt":`import { componentProgram } from 'chronolog/reducer';
function canWrite(ctx, tx) {
  if (tx.guest !== undefined) return true;
  const cfg = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
  if (cfg.allowPublicWrite === true) return true;
  return ctx.can('writer', tx.author);
}

function compareStamp(a, b) {
  if (a.ts !== b.ts) return a.ts < b.ts ? -1 : 1;
  if (a.author !== b.author) return a.author < b.author ? -1 : 1;
  if (a.opId !== b.opId) return a.opId < b.opId ? -1 : 1;
  return 0;
}

/**
 * Out-of-order-safe Last-Write-Wins Map CRDT.
 * Each key resolves deterministically by (authorTimestampMs, author, opId).
 */
export const lwwMapComponent = {
  reduce(state, tx, ctx) {
    if (!canWrite(ctx, tx)) return { ok: false, code: 'writer_required' };
    const cur = state && typeof state === 'object' && state.entries && typeof state.entries === 'object'
      ? state
      : { entries: {} };
    const input = tx.payload;
    if (!input || typeof input !== 'object' || Array.isArray(input)) return { ok: false, code: 'invalid_input' };
    const stamp = { ts: Number(tx.authorTimestampMs || 0), author: tx.author, opId: tx.opId };
    const nextEntries = { ...cur.entries };
    const action = typeof input.action === 'string' ? input.action : 'set';

    if (action === 'set') {
      if (typeof input.key !== 'string' || input.key.length === 0) return { ok: false, code: 'crdt:invalid_key' };
      const existing = nextEntries[input.key];
      if (!existing || compareStamp(stamp, existing) >= 0) {
        nextEntries[input.key] = { value: input.value === undefined ? null : input.value, deleted: false, ...stamp };
      }
      return { ok: true, state: { entries: nextEntries }, events: [{ topic: 'crdt.map.set', payload: { key: input.key } }] };
    }

    if (action === 'delete') {
      if (typeof input.key !== 'string' || input.key.length === 0) return { ok: false, code: 'crdt:invalid_key' };
      const existing = nextEntries[input.key];
      if (!existing || compareStamp(stamp, existing) >= 0) {
        nextEntries[input.key] = { value: null, deleted: true, ...stamp };
      }
      return { ok: true, state: { entries: nextEntries }, events: [{ topic: 'crdt.map.delete', payload: { key: input.key } }] };
    }

    if (action === 'merge') {
      if (!input.values || typeof input.values !== 'object' || Array.isArray(input.values)) {
        return { ok: false, code: 'crdt:invalid_values' };
      }
      const keys = Object.keys(input.values).sort();
      for (const k of keys) {
        const existing = nextEntries[k];
        if (!existing || compareStamp(stamp, existing) >= 0) {
          nextEntries[k] = { value: input.values[k], deleted: false, ...stamp };
        }
      }
      return { ok: true, state: { entries: nextEntries }, events: [{ topic: 'crdt.map.merge', payload: { keys } }] };
    }

    return { ok: false, code: 'unknown_action' };
  },
  query(state, input) {
    const entries = state && state.entries && typeof state.entries === 'object' ? state.entries : {};
    if (input && typeof input === 'object' && typeof input.key === 'string') {
      const e = entries[input.key];
      return !e || e.deleted ? null : e.value;
    }
    const out = {};
    for (const k of Object.keys(entries).sort()) {
      const e = entries[k];
      if (e && !e.deleted) out[k] = e.value;
    }
    return out;
  },
  describe() {
    const anyValue = true;
    return {
      commands: [
        { name: 'set', description: 'Set a key in the LWW map.', input: { type: 'object', properties: { key: { type: 'string' }, value: anyValue }, required: ['key'] } },
        { name: 'delete', description: 'Tombstone a key in the LWW map.', input: { type: 'object', properties: { key: { type: 'string' } }, required: ['key'] } },
        { name: 'merge', description: 'Merge multiple key-value pairs into the LWW map.', input: { type: 'object', properties: { values: { type: 'object', properties: {}, additionalProperties: true } }, required: ['values'] } },
      ],
      queries: [
        { name: 'get', description: 'Read all live entries or a single key.', input: { type: 'object', properties: { key: { type: 'string' } } } },
      ],
    };
  },
};

/**
 * Observed-Remove Set (OR-Set) CRDT.
 * Each add receives a unique opId tag; remove clears either explicitly observed tags or all tags present at replay time.
 */
export const orSetComponent = {
  reduce(state, tx, ctx) {
    if (!canWrite(ctx, tx)) return { ok: false, code: 'writer_required' };
    const cur = state && typeof state === 'object' && state.tags && typeof state.tags === 'object'
      ? state
      : { tags: {}, removed: {} };
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const action = typeof input.action === 'string' ? input.action : 'add';
    const value = typeof input.value === 'string' ? input.value : null;
    if (value === null || value.length === 0) return { ok: false, code: 'crdt:invalid_value' };

    const nextTags = { ...cur.tags };
    const nextRemoved = { ...cur.removed };

    if (action === 'add') {
      const tag = tx.opId;
      if (!nextRemoved[tag]) {
        const list = Array.isArray(nextTags[value]) ? nextTags[value].slice() : [];
        if (!list.includes(tag)) list.push(tag);
        list.sort();
        nextTags[value] = list;
      }
      return { ok: true, state: { tags: nextTags, removed: nextRemoved }, events: [{ topic: 'crdt.set.add', payload: { value } }] };
    }

    if (action === 'remove') {
      const existing = Array.isArray(nextTags[value]) ? nextTags[value] : [];
      const toRemove = Array.isArray(input.observedTags) ? input.observedTags.filter(t => typeof t === 'string') : existing;
      for (const t of toRemove) nextRemoved[t] = true;
      const remaining = existing.filter(t => !nextRemoved[t]);
      if (remaining.length === 0) delete nextTags[value];
      else nextTags[value] = remaining;
      return { ok: true, state: { tags: nextTags, removed: nextRemoved }, events: [{ topic: 'crdt.set.remove', payload: { value } }] };
    }

    return { ok: false, code: 'unknown_action' };
  },
  query(state, input) {
    const tags = state && state.tags && typeof state.tags === 'object' ? state.tags : {};
    const values = Object.keys(tags).filter(k => Array.isArray(tags[k]) && tags[k].length > 0).sort();
    if (input && typeof input === 'object' && typeof input.has === 'string') {
      return values.includes(input.has);
    }
    return { values, tags };
  },
  describe() {
    return {
      commands: [
        { name: 'add', description: 'Add a value with a unique op tag.', input: { type: 'object', properties: { value: { type: 'string' } }, required: ['value'] } },
        { name: 'remove', description: 'Remove observed tags for a value.', input: { type: 'object', properties: { value: { type: 'string' }, observedTags: { type: 'array', items: { type: 'string' } } }, required: ['value'] } },
      ],
      queries: [
        { name: 'values', description: 'List live set values or check membership.', input: { type: 'object', properties: { has: { type: 'string' } } } },
      ],
    };
  },
};

/**
 * Positive-Negative Counter (PN-Counter) CRDT.
 */
export const pnCounterComponent = {
  reduce(state, tx, ctx) {
    if (!canWrite(ctx, tx)) return { ok: false, code: 'writer_required' };
    const cur = state && typeof state === 'object' && state.p && state.n ? state : { p: {}, n: {} };
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const action = typeof input.action === 'string' ? input.action : 'add';
    const amount = Number(input.amount === undefined ? 1 : input.amount);
    if (!Number.isSafeInteger(amount) || amount < 0) return { ok: false, code: 'crdt:invalid_amount' };

    const p = { ...cur.p };
    const n = { ...cur.n };
    if (action === 'increment' || action === 'add') {
      p[tx.author] = (Number(p[tx.author]) || 0) + amount;
      return { ok: true, state: { p, n }, events: [{ topic: 'crdt.counter.increment', payload: { amount } }] };
    }
    if (action === 'decrement' || action === 'sub') {
      n[tx.author] = (Number(n[tx.author]) || 0) + amount;
      return { ok: true, state: { p, n }, events: [{ topic: 'crdt.counter.decrement', payload: { amount } }] };
    }
    return { ok: false, code: 'unknown_action' };
  },
  query(state) {
    const p = state && state.p && typeof state.p === 'object' ? state.p : {};
    const n = state && state.n && typeof state.n === 'object' ? state.n : {};
    let total = 0;
    for (const v of Object.values(p)) total += Number(v) || 0;
    for (const v of Object.values(n)) total -= Number(v) || 0;
    return { value: total, p, n };
  },
  describe() {
    return {
      commands: [
        { name: 'increment', description: 'Increment the counter.', input: { type: 'object', properties: { amount: { type: 'integer', minimum: 0 } } } },
        { name: 'decrement', description: 'Decrement the counter.', input: { type: 'object', properties: { amount: { type: 'integer', minimum: 0 } } } },
      ],
      queries: [
        { name: 'value', description: 'Read the converged total and per-author vectors.', input: { type: 'object', properties: {} } },
      ],
    };
  },
};

function linearizeOrderedNodes(nodes) {
  const byParent = {};
  for (const id of Object.keys(nodes)) {
    const node = nodes[id];
    const parentKey = node.afterId && nodes[node.afterId] ? node.afterId : '__root__';
    if (!byParent[parentKey]) byParent[parentKey] = [];
    byParent[parentKey].push(node);
  }
  for (const key of Object.keys(byParent)) {
    // RGA tie-break: newer (higher ts/author/opId) concurrent siblings come FIRST right after their parent
    byParent[key].sort((a, b) => compareStamp(b, a));
  }
  const result = [];
  const visited = Object.create(null);
  const stack = [];
  const rootChildren = byParent['__root__'];
  if (rootChildren) {
    for (let i = rootChildren.length - 1; i >= 0; i--) stack.push(rootChildren[i]);
  }
  while (stack.length > 0) {
    const child = stack.pop();
    if (visited[child.id]) continue;
    visited[child.id] = true;
    if (!child.deleted) result.push(child);
    const next = byParent[child.id];
    if (next) {
      for (let i = next.length - 1; i >= 0; i--) stack.push(next[i]);
    }
  }
  return result;
}

/**
 * RGA Ordered List CRDT with deterministic concurrent insert and move support (Kanban / checklists).
 */
export const orderedListComponent = {
  reduce(state, tx, ctx) {
    if (!canWrite(ctx, tx)) return { ok: false, code: 'writer_required' };
    const cur = state && typeof state === 'object' && state.nodes && typeof state.nodes === 'object'
      ? state
      : { nodes: {} };
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const action = typeof input.action === 'string' ? input.action : 'insert';
    const stamp = { ts: Number(tx.authorTimestampMs || 0), author: tx.author, opId: tx.opId };
    const nextNodes = { ...cur.nodes };

    if (action === 'insert') {
      const id = typeof input.id === 'string' && input.id.length > 0 ? input.id : tx.opId;
      if (nextNodes[id]) return { ok: false, code: 'crdt:duplicate_id' };
      const afterId = typeof input.afterId === 'string' && input.afterId.length > 0 ? input.afterId : null;
      nextNodes[id] = { id, afterId, value: input.value === undefined ? null : input.value, deleted: false, ...stamp };
      return { ok: true, state: { nodes: nextNodes }, events: [{ topic: 'crdt.list.insert', payload: { id } }] };
    }

    if (action === 'move') {
      const id = typeof input.id === 'string' ? input.id : '';
      const existing = nextNodes[id];
      if (!existing || existing.deleted) return { ok: false, code: 'crdt:item_not_found' };
      const afterId = typeof input.afterId === 'string' && input.afterId.length > 0 ? input.afterId : null;
      if (afterId === id) return { ok: false, code: 'crdt:cycle_forbidden' };
      // Prevent cycle by walking ancestors of afterId
      let cursor = afterId;
      let guard = 0;
      while (cursor && nextNodes[cursor] && guard++ < 10000) {
        if (cursor === id) return { ok: false, code: 'crdt:cycle_forbidden' };
        cursor = nextNodes[cursor].afterId;
      }
      nextNodes[id] = { ...existing, afterId, ...stamp };
      return { ok: true, state: { nodes: nextNodes }, events: [{ topic: 'crdt.list.move', payload: { id, afterId } }] };
    }

    if (action === 'update') {
      const id = typeof input.id === 'string' ? input.id : '';
      const existing = nextNodes[id];
      if (!existing || existing.deleted) return { ok: false, code: 'crdt:item_not_found' };
      nextNodes[id] = { ...existing, value: input.value === undefined ? null : input.value };
      return { ok: true, state: { nodes: nextNodes }, events: [{ topic: 'crdt.list.update', payload: { id } }] };
    }

    if (action === 'delete') {
      const id = typeof input.id === 'string' ? input.id : '';
      const existing = nextNodes[id];
      if (!existing) return { ok: false, code: 'crdt:item_not_found' };
      nextNodes[id] = { ...existing, deleted: true };
      return { ok: true, state: { nodes: nextNodes }, events: [{ topic: 'crdt.list.delete', payload: { id } }] };
    }

    return { ok: false, code: 'unknown_action' };
  },
  query(state) {
    const nodes = state && state.nodes && typeof state.nodes === 'object' ? state.nodes : {};
    const items = linearizeOrderedNodes(nodes).map(n => ({ id: n.id, value: n.value }));
    return { items };
  },
  describe() {
    const anyValue = true;
    const optStr = { anyOf: [{ type: 'string' }, { type: 'null' }] };
    return {
      commands: [
        { name: 'insert', description: 'Insert an item after an anchor ID (or null for head).', input: { type: 'object', properties: { id: { type: 'string' }, afterId: optStr, value: anyValue } } },
        { name: 'move', description: 'Move an existing item after another anchor ID.', input: { type: 'object', properties: { id: { type: 'string' }, afterId: optStr }, required: ['id'] } },
        { name: 'update', description: 'Update an item value.', input: { type: 'object', properties: { id: { type: 'string' }, value: anyValue }, required: ['id'] } },
        { name: 'delete', description: 'Tombstone an item.', input: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] } },
      ],
      queries: [
        { name: 'items', description: 'Return the converged ordered list.', input: { type: 'object', properties: {} } },
      ],
    };
  },
};

export const lwwMap = componentProgram(lwwMapComponent);
export const orSet = componentProgram(orSetComponent);
export const pnCounter = componentProgram(pnCounterComponent);
export const orderedList = componentProgram(orderedListComponent);
`,"chronolog/text":`import { componentProgram } from 'chronolog/reducer';
function canWrite(ctx, tx) {
  if (tx.guest !== undefined) return true;
  const cfg = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
  if (cfg.allowPublicWrite === true) return true;
  return ctx.can('writer', tx.author);
}

function compareStamp(a, b) {
  if (a.ts !== b.ts) return a.ts < b.ts ? -1 : 1;
  if (a.author !== b.author) return a.author < b.author ? -1 : 1;
  if (a.opId !== b.opId) return a.opId < b.opId ? -1 : 1;
  if (a.seq !== b.seq) return a.seq < b.seq ? -1 : 1;
  return 0;
}

/**
 * Linearize RGA character/token nodes deterministically.
 * Each character node has a stable ID "<opId>:<offset>" so concurrent edits merge cleanly
 * without index drift under arbitrary out-of-order replay.
 */
function linearize(nodes) {
  const byParent = {};
  for (const id of Object.keys(nodes)) {
    const n = nodes[id];
    const parent = n.afterId && nodes[n.afterId] ? n.afterId : '__root__';
    if (!byParent[parent]) byParent[parent] = [];
    byParent[parent].push(n);
  }
  for (const key of Object.keys(byParent)) {
    byParent[key].sort((a, b) => compareStamp(b, a));
  }
  const ordered = [];
  const visited = Object.create(null);
  const stack = [];
  const rootChildren = byParent['__root__'];
  if (rootChildren) {
    for (let i = rootChildren.length - 1; i >= 0; i--) stack.push(rootChildren[i]);
  }
  while (stack.length > 0) {
    const child = stack.pop();
    if (visited[child.id]) continue;
    visited[child.id] = true;
    ordered.push(child);
    const next = byParent[child.id];
    if (next) {
      for (let i = next.length - 1; i >= 0; i--) stack.push(next[i]);
    }
  }
  return ordered;
}

function visibleNodes(nodes) {
  return linearize(nodes).filter(n => !n.deleted);
}

/**
 * Deterministic RGA Collaborative Text CRDT for prose, notes, and code co-editing.
 * Supports stable node-anchored edits (insert/delete) and index convenience helpers (insertAt/deleteRange).
 */
export const collaborativeTextComponent = {
  reduce(state, tx, ctx) {
    if (!canWrite(ctx, tx)) return { ok: false, code: 'writer_required' };
    const cur = state && typeof state === 'object' && state.nodes && typeof state.nodes === 'object'
      ? state
      : { nodes: {}, anchors: {} };
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const action = typeof input.action === 'string' ? input.action : 'insert';
    const nextNodes = { ...cur.nodes };
    const nextAnchors = { ...(cur.anchors || {}) };
    const baseTs = Number(tx.authorTimestampMs || 0);

    if (action === 'insert' || action === 'insertAt') {
      if (typeof input.text !== 'string' || input.text.length === 0) {
        return { ok: false, code: 'text:empty_insert' };
      }
      if (input.text.length > 4096) return { ok: false, code: 'text:insert_too_large' };
      let afterId;
      if (action === 'insert') {
        afterId = typeof input.afterId === 'string' && input.afterId.length > 0 ? input.afterId : null;
      } else {
        const vis = visibleNodes(nextNodes);
        const idx = Number.isSafeInteger(input.index) ? Math.max(0, Math.min(input.index, vis.length)) : vis.length;
        afterId = idx === 0 ? null : vis[idx - 1].id;
      }
      const chars = Array.from(input.text);
      let prevId = afterId;
      const insertedIds = [];
      for (let i = 0; i < chars.length; i++) {
        const id = tx.opId + ':' + i;
        nextNodes[id] = {
          id,
          afterId: prevId,
          ch: chars[i],
          deleted: false,
          ts: baseTs,
          author: tx.author,
          opId: tx.opId,
          seq: i,
        };
        insertedIds.push(id);
        prevId = id;
      }
      return {
        ok: true,
        state: { nodes: nextNodes, anchors: nextAnchors },
        events: [{ topic: 'text.insert', payload: { count: chars.length, firstId: insertedIds[0], lastId: insertedIds[insertedIds.length - 1] } }],
      };
    }

    if (action === 'delete') {
      if (!Array.isArray(input.ids) || input.ids.length === 0) return { ok: false, code: 'text:ids_required' };
      let deletedCount = 0;
      for (const id of input.ids) {
        if (typeof id === 'string' && nextNodes[id] && !nextNodes[id].deleted) {
          nextNodes[id] = { ...nextNodes[id], deleted: true };
          deletedCount++;
        }
      }
      return {
        ok: true,
        state: { nodes: nextNodes, anchors: nextAnchors },
        events: [{ topic: 'text.delete', payload: { count: deletedCount } }],
      };
    }

    if (action === 'deleteRange') {
      const vis = visibleNodes(nextNodes);
      const index = Number(input.index);
      const length = Number(input.length);
      if (!Number.isSafeInteger(index) || !Number.isSafeInteger(length) || index < 0 || length < 0) {
        return { ok: false, code: 'text:invalid_range' };
      }
      const slice = vis.slice(index, index + length);
      for (const node of slice) {
        nextNodes[node.id] = { ...node, deleted: true };
      }
      return {
        ok: true,
        state: { nodes: nextNodes, anchors: nextAnchors },
        events: [{ topic: 'text.delete', payload: { count: slice.length } }],
      };
    }

    if (action === 'setAnchor') {
      if (typeof input.name !== 'string' || input.name.length === 0) return { ok: false, code: 'text:invalid_anchor' };
      const nodeId = typeof input.nodeId === 'string' && input.nodeId.length > 0 ? input.nodeId : null;
      nextAnchors[input.name] = { nodeId, updatedBy: tx.author, updatedAtMs: baseTs };
      return { ok: true, state: { nodes: nextNodes, anchors: nextAnchors } };
    }

    return { ok: false, code: 'unknown_action' };
  },

  query(state, input) {
    const nodes = state && state.nodes && typeof state.nodes === 'object' ? state.nodes : {};
    const anchors = state && state.anchors && typeof state.anchors === 'object' ? state.anchors : {};
    const vis = visibleNodes(nodes);
    const kind = input && typeof input === 'object' ? input.query : 'text';
    if (kind === 'nodes') {
      return { nodes: vis.map(n => ({ id: n.id, ch: n.ch })) };
    }
    if (kind === 'anchors') {
      const idxById = {};
      for (let i = 0; i < vis.length; i++) idxById[vis[i].id] = i;
      const resolved = {};
      for (const name of Object.keys(anchors).sort()) {
        const a = anchors[name];
        resolved[name] = {
          ...a,
          index: a.nodeId && Object.prototype.hasOwnProperty.call(idxById, a.nodeId) ? idxById[a.nodeId] + 1 : 0,
        };
      }
      return { anchors: resolved };
    }
    const text = vis.map(n => n.ch).join('');
    if (kind === 'stats') {
      return { length: vis.length, totalNodes: Object.keys(nodes).length, text };
    }
    return { text, length: vis.length, lastNodeId: vis.length > 0 ? vis[vis.length - 1].id : null };
  },

  describe() {
    const optStr = { anyOf: [{ type: 'string' }, { type: 'null' }] };
    return {
      commands: [
        { name: 'insert', description: 'Insert text anchored after a stable node ID (or null for start).', input: { type: 'object', properties: { afterId: optStr, text: { type: 'string' } }, required: ['text'] } },
        { name: 'insertAt', description: 'Insert text at a character index.', input: { type: 'object', properties: { index: { type: 'integer', minimum: 0 }, text: { type: 'string' } }, required: ['text'] } },
        { name: 'delete', description: 'Delete characters by stable node IDs.', input: { type: 'object', properties: { ids: { type: 'array', items: { type: 'string' } } }, required: ['ids'] } },
        { name: 'deleteRange', description: 'Delete a visible character range.', input: { type: 'object', properties: { index: { type: 'integer', minimum: 0 }, length: { type: 'integer', minimum: 0 } }, required: ['index', 'length'] } },
        { name: 'setAnchor', description: 'Save a named cursor/comment anchor on a stable node ID.', input: { type: 'object', properties: { name: { type: 'string' }, nodeId: optStr }, required: ['name'] } },
      ],
      queries: [
        { name: 'text', description: 'Read the converged string and tail node ID.', input: { type: 'object', properties: {} } },
        { name: 'nodes', description: 'Read visible character nodes with stable IDs.', input: { type: 'object', properties: {} } },
        { name: 'anchors', description: 'Resolve saved anchors to current character indices.', input: { type: 'object', properties: {} } },
      ],
    };
  },
};

export const collaborativeText = componentProgram(collaborativeTextComponent);
`,"chronolog/ledger":`import { componentProgram } from 'chronolog/reducer';
function hasCap(ctx, cap, author) {
  return ctx.can(cap, author);
}

function normalizeState(state) {
  const s = state && typeof state === 'object' ? state : {};
  return {
    accounts: s.accounts && typeof s.accounts === 'object' ? { ...s.accounts } : {},
    holds: s.holds && typeof s.holds === 'object' ? { ...s.holds } : {},
    allowances: s.allowances && typeof s.allowances === 'object' ? { ...s.allowances } : {},
    entries: Array.isArray(s.entries) ? s.entries.slice() : [],
  };
}

function reservedAmount(state, accountId, nowMs) {
  let reserved = 0;
  for (const h of Object.values(state.holds)) {
    if (h.status === 'active' && h.from === accountId && (h.expiresAtMs === null || nowMs <= h.expiresAtMs)) {
      reserved += h.amount;
    }
  }
  for (const a of Object.values(state.allowances)) {
    if (a.status === 'active' && a.fromAccount === accountId && (a.expiresAtMs === null || nowMs <= a.expiresAtMs)) {
      reserved += a.remaining;
    }
  }
  return reserved;
}

function availableBalance(state, accountId, nowMs) {
  const acct = state.accounts[accountId];
  if (!acct) return 0;
  return acct.balance - reservedAmount(state, accountId, nowMs);
}

/**
 * Deterministic Double-Entry Ledger with:
 * - Balanced integer postings (sum === 0) and per-account non-negative invariants
 * - Expiring holds/escrows (automatically release when authorTimestampMs > expiresAtMs)
 * - Offline Escrow CRDT allowances (grantee spends autonomously offline up to reserved quota)
 */
export const doubleEntryLedgerComponent = {
  reduce(state, tx, ctx) {
    const cur = normalizeState(state);
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const isAdmin = hasCap(ctx, 'administrator', tx.author);
    const isWriter = tx.guest !== undefined || isAdmin || hasCap(ctx, 'writer', tx.author);
    const nowMs = Number(tx.authorTimestampMs || 0);
    const action = typeof input.action === 'string' ? input.action : 'post';

    if (action === 'createAccount') {
      if (!isWriter) return { ok: false, code: 'writer_required' };
      const id = typeof input.id === 'string' && input.id.length > 0 ? input.id : null;
      if (!id) return { ok: false, code: 'ledger:invalid_account_id' };
      if (cur.accounts[id]) return { ok: false, code: 'ledger:account_exists' };
      const allowNegative = input.allowNegative === true;
      if (allowNegative && !isAdmin) return { ok: false, code: 'admin_required' };
      cur.accounts[id] = {
        id,
        currency: typeof input.currency === 'string' && input.currency.length > 0 ? input.currency : 'USD',
        balance: 0,
        allowNegative,
        owner: typeof input.owner === 'string' ? input.owner : tx.author,
      };
      return { ok: true, state: cur, events: [{ topic: 'ledger.account_created', payload: { id } }] };
    }

    if (action === 'post') {
      if (!isWriter) return { ok: false, code: 'writer_required' };
      if (!Array.isArray(input.postings) || input.postings.length < 2) return { ok: false, code: 'ledger:postings_required' };
      let sum = 0;
      const currencies = new Set();
      const deltas = {};
      for (const p of input.postings) {
        if (!p || typeof p.account !== 'string' || !Number.isSafeInteger(p.delta) || p.delta === 0) {
          return { ok: false, code: 'ledger:invalid_posting' };
        }
        const acct = cur.accounts[p.account];
        if (!acct) return { ok: false, code: 'ledger:account_not_found', detail: p.account };
        currencies.add(acct.currency);
        sum += p.delta;
        deltas[p.account] = (deltas[p.account] || 0) + p.delta;
      }
      if (currencies.size !== 1) return { ok: false, code: 'ledger:currency_mismatch' };
      if (sum !== 0) return { ok: false, code: 'ledger:unbalanced' };
      for (const [acctId, delta] of Object.entries(deltas)) {
        const acct = cur.accounts[acctId];
        if (delta < 0 && !isAdmin && acct.owner !== tx.author) {
          return { ok: false, code: 'ledger:owner_required', detail: acctId };
        }
        const nextBalance = acct.balance + delta;
        if (!Number.isSafeInteger(nextBalance)) return { ok: false, code: 'ledger:balance_overflow', detail: acctId };
        if (!acct.allowNegative && availableBalance(cur, acctId, nowMs) + delta < 0) {
          return { ok: false, code: 'ledger:insufficient_funds', detail: acctId };
        }
      }
      for (const [acctId, delta] of Object.entries(deltas)) {
        cur.accounts[acctId] = { ...cur.accounts[acctId], balance: cur.accounts[acctId].balance + delta };
      }
      const entry = {
        opId: tx.opId,
        author: tx.author,
        ts: nowMs,
        memo: typeof input.memo === 'string' ? input.memo : '',
        postings: input.postings.map(p => ({ account: p.account, delta: p.delta })),
      };
      cur.entries = cur.entries.concat([entry]).slice(-512);
      return { ok: true, state: cur, events: [{ topic: 'ledger.posted', payload: { opId: tx.opId } }] };
    }

    if (action === 'hold') {
      if (!isWriter) return { ok: false, code: 'writer_required' };
      const holdId = typeof input.holdId === 'string' && input.holdId.length > 0 ? input.holdId : tx.opId;
      if (cur.holds[holdId]) return { ok: false, code: 'ledger:hold_exists' };
      const amount = Number(input.amount);
      if (!Number.isSafeInteger(amount) || amount <= 0) return { ok: false, code: 'ledger:invalid_amount' };
      const fromAcct = cur.accounts[input.from];
      const toAcct = cur.accounts[input.to];
      if (!fromAcct || !toAcct) return { ok: false, code: 'ledger:account_not_found' };
      if (!isAdmin && fromAcct.owner !== tx.author) return { ok: false, code: 'ledger:owner_required', detail: fromAcct.id };
      if (fromAcct.currency !== toAcct.currency) return { ok: false, code: 'ledger:currency_mismatch' };
      if (!fromAcct.allowNegative && availableBalance(cur, fromAcct.id, nowMs) < amount) {
        return { ok: false, code: 'ledger:insufficient_funds', detail: fromAcct.id };
      }
      const expiresAtMs = input.expiresAtMs === undefined || input.expiresAtMs === null ? null : Number(input.expiresAtMs);
      if (expiresAtMs !== null && !Number.isSafeInteger(expiresAtMs)) return { ok: false, code: 'ledger:invalid_expiry' };
      if (expiresAtMs !== null && !Number.isSafeInteger(expiresAtMs)) return { ok: false, code: 'ledger:invalid_expiry' };
      cur.holds[holdId] = {
        holdId,
        from: fromAcct.id,
        to: toAcct.id,
        amount,
        expiresAtMs,
        status: 'active',
        createdBy: tx.author,
        createdAtMs: nowMs,
      };
      return { ok: true, state: cur, events: [{ topic: 'ledger.hold_created', payload: { holdId, amount } }] };
    }

    if (action === 'captureHold') {
      if (!isWriter) return { ok: false, code: 'writer_required' };
      const h = cur.holds[input.holdId];
      if (!h || h.status !== 'active') return { ok: false, code: 'ledger:hold_not_active' };
      if (!isAdmin && h.createdBy !== tx.author) return { ok: false, code: 'admin_or_creator_required' };
      if (h.expiresAtMs !== null && nowMs > h.expiresAtMs) return { ok: false, code: 'ledger:hold_expired' };
      const captureAmt = input.amount === undefined ? h.amount : Number(input.amount);
      if (!Number.isSafeInteger(captureAmt) || captureAmt <= 0 || captureAmt > h.amount) {
        return { ok: false, code: 'ledger:invalid_amount' };
      }
      cur.accounts[h.from] = { ...cur.accounts[h.from], balance: cur.accounts[h.from].balance - captureAmt };
      cur.accounts[h.to] = { ...cur.accounts[h.to], balance: cur.accounts[h.to].balance + captureAmt };
      cur.holds[h.holdId] = { ...h, status: 'captured', capturedAmount: captureAmt };
      cur.entries = cur.entries.concat([{
        opId: tx.opId,
        author: tx.author,
        ts: nowMs,
        memo: 'capture:' + h.holdId,
        postings: [{ account: h.from, delta: -captureAmt }, { account: h.to, delta: captureAmt }],
      }]).slice(-512);
      return { ok: true, state: cur, events: [{ topic: 'ledger.hold_captured', payload: { holdId: h.holdId, amount: captureAmt } }] };
    }

    if (action === 'releaseHold') {
      if (!isWriter) return { ok: false, code: 'writer_required' };
      const h = cur.holds[input.holdId];
      if (!h || h.status !== 'active') return { ok: false, code: 'ledger:hold_not_active' };
      if (!isAdmin && h.createdBy !== tx.author) return { ok: false, code: 'admin_or_creator_required' };
      cur.holds[h.holdId] = { ...h, status: 'released' };
      return { ok: true, state: cur, events: [{ topic: 'ledger.hold_released', payload: { holdId: h.holdId } }] };
    }

    if (action === 'grantAllowance') {
      if (!isAdmin) return { ok: false, code: 'admin_required' };
      const allowanceId = typeof input.allowanceId === 'string' && input.allowanceId.length > 0 ? input.allowanceId : tx.opId;
      if (cur.allowances[allowanceId]) return { ok: false, code: 'ledger:allowance_exists' };
      const amount = Number(input.amount);
      if (!Number.isSafeInteger(amount) || amount <= 0) return { ok: false, code: 'ledger:invalid_amount' };
      const fromAcct = cur.accounts[input.fromAccount];
      if (!fromAcct) return { ok: false, code: 'ledger:account_not_found' };
      if (typeof input.grantee !== 'string' || input.grantee.length === 0) return { ok: false, code: 'ledger:invalid_grantee' };
      if (!fromAcct.allowNegative && availableBalance(cur, fromAcct.id, nowMs) < amount) {
        return { ok: false, code: 'ledger:insufficient_funds', detail: fromAcct.id };
      }
      const expiresAtMs = input.expiresAtMs === undefined || input.expiresAtMs === null ? null : Number(input.expiresAtMs);
      if (expiresAtMs !== null && !Number.isSafeInteger(expiresAtMs)) return { ok: false, code: 'ledger:invalid_expiry' };
      cur.allowances[allowanceId] = {
        allowanceId,
        fromAccount: fromAcct.id,
        grantee: input.grantee,
        granted: amount,
        remaining: amount,
        expiresAtMs,
        status: 'active',
        grantedBy: tx.author,
        grantedAtMs: nowMs,
      };
      return { ok: true, state: cur, events: [{ topic: 'ledger.allowance_granted', payload: { allowanceId, grantee: input.grantee, amount } }] };
    }

    if (action === 'spendFromAllowance') {
      const al = cur.allowances[input.allowanceId];
      if (!al || al.status !== 'active') return { ok: false, code: 'ledger:allowance_not_active' };
      if (al.grantee !== tx.author && !isAdmin) return { ok: false, code: 'ledger:grantee_required' };
      if (al.expiresAtMs !== null && nowMs > al.expiresAtMs) return { ok: false, code: 'ledger:allowance_expired' };
      const amount = Number(input.amount);
      if (!Number.isSafeInteger(amount) || amount <= 0 || amount > al.remaining) {
        return { ok: false, code: 'ledger:allowance_exceeded' };
      }
      const toAcct = cur.accounts[input.toAccount];
      const fromAcct = cur.accounts[al.fromAccount];
      if (!toAcct || !fromAcct) return { ok: false, code: 'ledger:account_not_found' };
      if (toAcct.id === fromAcct.id) return { ok: false, code: 'ledger:self_transfer_forbidden' };
      if (fromAcct.currency !== toAcct.currency) return { ok: false, code: 'ledger:currency_mismatch' };
      if (!Number.isSafeInteger(fromAcct.balance - amount) || !Number.isSafeInteger(toAcct.balance + amount)) {
        return { ok: false, code: 'ledger:balance_overflow' };
      }
      cur.accounts[fromAcct.id] = { ...fromAcct, balance: fromAcct.balance - amount };
      cur.accounts[toAcct.id] = { ...toAcct, balance: toAcct.balance + amount };
      cur.allowances[al.allowanceId] = { ...al, remaining: al.remaining - amount };
      cur.entries = cur.entries.concat([{
        opId: tx.opId,
        author: tx.author,
        ts: nowMs,
        memo: typeof input.memo === 'string' ? input.memo : ('allowance:' + al.allowanceId),
        postings: [{ account: fromAcct.id, delta: -amount }, { account: toAcct.id, delta: amount }],
      }]).slice(-512);
      return { ok: true, state: cur, events: [{ topic: 'ledger.allowance_spent', payload: { allowanceId: al.allowanceId, amount, remaining: al.remaining - amount } }] };
    }

    if (action === 'reclaimAllowance') {
      if (!isAdmin) return { ok: false, code: 'admin_required' };
      const al = cur.allowances[input.allowanceId];
      if (!al || al.status !== 'active') return { ok: false, code: 'ledger:allowance_not_active' };
      cur.allowances[al.allowanceId] = { ...al, status: 'reclaimed', remaining: 0 };
      return { ok: true, state: cur, events: [{ topic: 'ledger.allowance_reclaimed', payload: { allowanceId: al.allowanceId } }] };
    }

    return { ok: false, code: 'unknown_action' };
  },

  query(state, input) {
    const cur = normalizeState(state);
    const q = input && typeof input === 'object' ? input : {};
    const atMs = Number.isSafeInteger(q.atMs) ? q.atMs : 0;
    const kind = q.query || 'balances';
    if (kind === 'account' && typeof q.id === 'string') {
      const a = cur.accounts[q.id];
      if (!a) return null;
      return { ...a, available: availableBalance(cur, a.id, atMs) };
    }
    if (kind === 'holds') return { holds: Object.values(cur.holds) };
    if (kind === 'allowances') {
      const list = Object.values(cur.allowances);
      return { allowances: typeof q.grantee === 'string' ? list.filter(a => a.grantee === q.grantee) : list };
    }
    if (kind === 'entries') return { entries: cur.entries };
    const balances = {};
    for (const id of Object.keys(cur.accounts).sort()) {
      const a = cur.accounts[id];
      balances[id] = { currency: a.currency, balance: a.balance, available: availableBalance(cur, id, atMs) };
    }
    return { balances };
  },

  describe() {
    const optInt = { anyOf: [{ type: 'integer' }, { type: 'null' }] };
    const postingItem = { type: 'object', properties: { account: { type: 'string' }, delta: { type: 'integer' } }, required: ['account', 'delta'] };
    return {
      commands: [
        { name: 'createAccount', description: 'Create a ledger account.', input: { type: 'object', properties: { id: { type: 'string' }, currency: { type: 'string' }, allowNegative: { type: 'boolean' }, owner: { type: 'string' } }, required: ['id'] } },
        { name: 'post', description: 'Submit balanced double-entry postings.', input: { type: 'object', properties: { postings: { type: 'array', items: postingItem }, memo: { type: 'string' } }, required: ['postings'] } },
        { name: 'hold', description: 'Reserve funds in an expiring hold/escrow.', input: { type: 'object', properties: { holdId: { type: 'string' }, from: { type: 'string' }, to: { type: 'string' }, amount: { type: 'integer' }, expiresAtMs: optInt }, required: ['from', 'to', 'amount'] } },
        { name: 'captureHold', description: 'Settle an active hold.', input: { type: 'object', properties: { holdId: { type: 'string' }, amount: { type: 'integer' } }, required: ['holdId'] } },
        { name: 'releaseHold', description: 'Release an active hold.', input: { type: 'object', properties: { holdId: { type: 'string' } }, required: ['holdId'] } },
        { name: 'grantAllowance', description: 'Reserve an offline Escrow CRDT spending allowance for a peer or agent.', input: { type: 'object', properties: { allowanceId: { type: 'string' }, fromAccount: { type: 'string' }, grantee: { type: 'string' }, amount: { type: 'integer' }, expiresAtMs: optInt }, required: ['fromAccount', 'grantee', 'amount'] } },
        { name: 'spendFromAllowance', description: 'Spend offline from a granted allowance without global consensus.', input: { type: 'object', properties: { allowanceId: { type: 'string' }, toAccount: { type: 'string' }, amount: { type: 'integer' }, memo: { type: 'string' } }, required: ['allowanceId', 'toAccount', 'amount'] } },
        { name: 'reclaimAllowance', description: 'Reclaim unused funds from an allowance.', input: { type: 'object', properties: { allowanceId: { type: 'string' } }, required: ['allowanceId'] } },
      ],
      queries: [
        { name: 'account', description: 'Read one account and its available balance.', input: { type: 'object', properties: { id: { type: 'string' }, atMs: { type: 'integer' } }, required: ['id'] } },
        { name: 'balances', description: 'Read posted and available balances.', input: { type: 'object', properties: { atMs: { type: 'integer' } } } },
        { name: 'allowances', description: 'List active offline spending allowances.', input: { type: 'object', properties: { grantee: { type: 'string' } } } },
        { name: 'holds', description: 'List holds and escrows.', input: { type: 'object', properties: {} } },
        { name: 'entries', description: 'Read ledger entry history.', input: { type: 'object', properties: {} } },
      ],
    };
  },
};

export const doubleEntryLedger = componentProgram(doubleEntryLedgerComponent);
`,"chronolog/workflow":`import { componentProgram } from 'chronolog/reducer';
function hasCap(ctx, cap, author) {
  return ctx.can(cap, author);
}

function normalizeWorkflow(state, config) {
  const cfg = config && typeof config === 'object' ? config : {};
  const s = state && typeof state === 'object' ? state : {};
  const def = s.definition && typeof s.definition === 'object'
    ? s.definition
    : (cfg.definition && typeof cfg.definition === 'object' ? cfg.definition : {
        initialState: 'proposed',
        states: ['proposed', 'approved', 'rejected', 'expired'],
        transitions: [
          { name: 'approve', from: 'proposed', to: 'approved', roles: ['administrator'], distinctFromCreator: false, requiredApprovals: 1 },
          { name: 'reject', from: 'proposed', to: 'rejected', roles: ['administrator'], distinctFromCreator: false, requiredApprovals: 1 },
        ],
      });
  return {
    definition: def,
    items: s.items && typeof s.items === 'object' ? { ...s.items } : {},
  };
}

/**
 * Deterministic Workflow / State-Machine & Approval Queue Reducer.
 * Supports role guards, separation of duties (reviewer !== creator), M-of-N item sign-offs,
 * SLA expiry, and AI-agent proposal review queues.
 */
export const stateMachineComponent = {
  reduce(state, tx, ctx) {
    const cur = normalizeWorkflow(state, ctx.config);
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const isAdmin = hasCap(ctx, 'administrator', tx.author);
    const isWriter = isAdmin || hasCap(ctx, 'writer', tx.author);
    const nowMs = Number(tx.authorTimestampMs || 0);
    const action = typeof input.action === 'string' ? input.action : 'create';

    if (action === 'configure') {
      if (!isAdmin) return { ok: false, code: 'admin_required' };
      const def = input.definition;
      if (!def || typeof def !== 'object' || !Array.isArray(def.states) || !Array.isArray(def.transitions) || typeof def.initialState !== 'string') {
        return { ok: false, code: 'workflow:invalid_definition' };
      }
      return { ok: true, state: { ...cur, definition: def }, events: [{ topic: 'workflow.configured', payload: { states: def.states } }] };
    }

    if (action === 'create') {
      if (tx.guest === undefined && !isWriter) return { ok: false, code: 'writer_required' };
      const id = typeof input.id === 'string' && input.id.length > 0 ? input.id : tx.opId;
      if (cur.items[id]) return { ok: false, code: 'workflow:item_exists' };
      const initialState = (isAdmin && typeof input.initialState === 'string') ? input.initialState : cur.definition.initialState;
      if (!cur.definition.states.includes(initialState)) return { ok: false, code: 'workflow:invalid_state' };
      cur.items[id] = {
        id,
        title: typeof input.title === 'string' ? input.title : '',
        state: initialState,
        createdBy: tx.author,
        createdAtMs: nowMs,
        enteredAtMs: nowMs,
        payload: input.payload === undefined ? null : input.payload,
        approvals: {},
        history: [{ state: initialState, actor: tx.author, ts: nowMs, opId: tx.opId }],
      };
      return { ok: true, state: cur, events: [{ topic: 'workflow.created', payload: { id, state: initialState } }] };
    }

    if (action === 'transition') {
      const id = typeof input.id === 'string' ? input.id : '';
      const item = cur.items[id];
      if (!item) return { ok: false, code: 'workflow:item_not_found' };
      const tName = typeof input.transition === 'string' ? input.transition : '';
      const rule = cur.definition.transitions.find(r =>
        r.name === tName && (Array.isArray(r.from) ? r.from.includes(item.state) : r.from === item.state),
      );
      if (!rule) return { ok: false, code: 'workflow:transition_not_allowed' };
      if (rule.slaMs !== undefined && rule.slaMs !== null && nowMs > item.enteredAtMs + Number(rule.slaMs)) {
        return { ok: false, code: 'workflow:sla_expired' };
      }
      if (rule.distinctFromCreator === true && tx.author === item.createdBy) {
        return { ok: false, code: 'workflow:separation_of_duties' };
      }
      // Each role is a capability (\`ctx.can\`'s grammar): \`administrator\`, \`writer\`, \`reader\`, ...
      const roles = Array.isArray(rule.roles) && rule.roles.length > 0 ? rule.roles : ['writer'];
      const authorized = (rule.roles === undefined && tx.guest !== undefined) || roles.some(role => {
        if (role === 'administrator') return isAdmin;
        if (role === 'writer') return isWriter;
        return typeof role === 'string' && ctx.can(role, tx.author);
      });
      if (!authorized) return { ok: false, code: 'workflow:role_required' };

      const required = Number.isSafeInteger(rule.requiredApprovals) && rule.requiredApprovals > 0 ? rule.requiredApprovals : 1;
      const nextApprovals = { ...(item.approvals || {}) };
      const currentSigners = Array.isArray(nextApprovals[tName]) ? nextApprovals[tName].slice() : [];
      if (!currentSigners.includes(tx.author)) currentSigners.push(tx.author);
      currentSigners.sort();
      nextApprovals[tName] = currentSigners;

      if (currentSigners.length < required) {
        cur.items[id] = { ...item, approvals: nextApprovals };
        return {
          ok: true,
          state: cur,
          events: [{ topic: 'workflow.approval_recorded', payload: { id, transition: tName, count: currentSigners.length, required } }],
        };
      }

      const nextHistory = item.history.concat([{
        transition: tName,
        from: item.state,
        state: rule.to,
        actor: tx.author,
        ts: nowMs,
        opId: tx.opId,
        ...(typeof input.note === 'string' && input.note.length > 0 ? { note: input.note } : {}),
      }]);
      cur.items[id] = {
        ...item,
        state: rule.to,
        enteredAtMs: nowMs,
        approvals: {},
        ...(input.payload !== undefined ? { payload: input.payload } : {}),
        history: nextHistory,
      };
      return {
        ok: true,
        state: cur,
        events: [{ topic: 'workflow.transitioned', payload: { id, transition: tName, from: item.state, to: rule.to } }],
      };
    }

    if (action === 'expire') {
      const id = typeof input.id === 'string' ? input.id : '';
      const item = cur.items[id];
      if (!item) return { ok: false, code: 'workflow:item_not_found' };
      const rule = cur.definition.transitions.find(r =>
        r.slaMs !== undefined && r.slaMs !== null && r.expiredTo &&
        (Array.isArray(r.from) ? r.from.includes(item.state) : r.from === item.state),
      );
      if (!rule) return { ok: false, code: 'workflow:no_sla_rule' };
      if (nowMs <= item.enteredAtMs + Number(rule.slaMs)) return { ok: false, code: 'workflow:not_yet_expired' };
      cur.items[id] = {
        ...item,
        state: rule.expiredTo,
        enteredAtMs: nowMs,
        approvals: {},
        history: item.history.concat([{ transition: 'expire', from: item.state, state: rule.expiredTo, actor: tx.author, ts: nowMs, opId: tx.opId }]),
      };
      return { ok: true, state: cur, events: [{ topic: 'workflow.expired', payload: { id, to: rule.expiredTo } }] };
    }

    return { ok: false, code: 'unknown_action' };
  },

  query(state, input) {
    const cur = normalizeWorkflow(state, null);
    const q = input && typeof input === 'object' ? input : {};
    const kind = q.query || 'list';
    if (kind === 'config') return cur.definition;
    if (kind === 'item' && typeof q.id === 'string') return cur.items[q.id] || null;
    const all = Object.values(cur.items);
    const filtered = typeof q.state === 'string' ? all.filter(i => i.state === q.state) : all;
    filtered.sort((a, b) => (a.createdAtMs !== b.createdAtMs ? a.createdAtMs - b.createdAtMs : (a.id < b.id ? -1 : 1)));
    return { items: filtered };
  },

  describe() {
    const anyPayload = true;
    return {
      commands: [
        { name: 'configure', description: 'Configure states, transitions, role guards, and SLA rules.', input: { type: 'object', properties: { definition: { type: 'object', properties: {}, additionalProperties: true } }, required: ['definition'] } },
        { name: 'create', description: 'Create a workflow item or AI proposal.', input: { type: 'object', properties: { id: { type: 'string' }, title: { type: 'string' }, initialState: { type: 'string' }, payload: anyPayload } } },
        { name: 'transition', description: 'Approve or execute a state transition.', input: { type: 'object', properties: { id: { type: 'string' }, transition: { type: 'string' }, note: { type: 'string' }, payload: anyPayload }, required: ['id', 'transition'] } },
        { name: 'expire', description: 'Transition an item past its SLA deadline.', input: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] } },
      ],
      queries: [
        { name: 'list', description: 'List workflow items (optionally filtered by state).', input: { type: 'object', properties: { state: { type: 'string' } } } },
        { name: 'item', description: 'Inspect one workflow item and its history.', input: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] } },
        { name: 'config', description: 'Inspect active state machine definition.', input: { type: 'object', properties: {} } },
      ],
    };
  },
};

export const stateMachine = componentProgram(stateMachineComponent);
`,"chronolog/vfs":`import { read as blobRead, size as blobSize } from 'chronolog:blob';
import { open as openPageFile } from 'chronolog:pages';
import {
  createEmpty as prollyEmpty,
  get as prollyGet,
  mutate as prollyMutate,
  range as prollyRange,
  spliceTree as prollySpliceTree,
} from 'chronolog:prolly';
import { sha256 } from 'chronolog:crypto';
import { componentProgram } from 'chronolog/reducer';

const VFS_FORMAT = 'chronolog-vfs/v2';
const VFS_PROLLY_DOMAIN = 'chronolog/vfs/dentry/v1';
const VALID_CONCURRENCY = new Set(['conflict-fork', 'strict-cas', 'append-only', 'lww']);
const TREE_ROOT_REF = /^cas:sha256-[0-9a-f]{64}$/;
/** Bytes copied per read when a file stored by reference moves into pages. */
const REF_COPY_BYTES = 1024 * 1024;

function canWrite(ctx, tx) {
  if (tx.guest !== undefined) return true;
  const cfg = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
  if (cfg.allowPublicWrite === true) return true;
  return ctx.can('writer', tx.author);
}

function normalizePath(raw) {
  if (typeof raw !== 'string' || !raw.startsWith('/') || raw.includes('\\0') || raw.includes('\\\\')) return null;
  const parts = raw.split('/').filter(Boolean);
  if (parts.length === 0) return '/';
  for (const p of parts) {
    if (p === '.' || p === '..' || p.length > 255) return null;
  }
  return '/' + parts.join('/');
}

function beneath(path, prefix) {
  return prefix === '/' || path === prefix || path.startsWith(prefix + '/');
}

function pathPolicy(ctx) {
  const policy = ctx.config?.policy;
  if (policy === undefined) return {};
  if (!policy || typeof policy !== 'object' || Array.isArray(policy)) return null;
  const home = policy.homePrefix === undefined ? undefined : normalizePath(policy.homePrefix);
  if (home === null || home === '/' || (home !== undefined && typeof policy.accountsTopic !== 'string')) return null;
  const admins = policy.adminPaths === undefined ? [] : Array.isArray(policy.adminPaths) ? policy.adminPaths.map(normalizePath) : null;
  if (!admins || admins.includes(null)) return null;
  const locks = [];
  if (policy.lockedPaths !== undefined) {
    if (!Array.isArray(policy.lockedPaths)) return null;
    for (const entry of policy.lockedPaths) {
      const prefix = normalizePath(entry?.prefix);
      if (!prefix || typeof entry.topic !== 'string' || !entry.topic || typeof entry.flag !== 'string' || !entry.flag) return null;
      locks.push({ prefix, topic: entry.topic, flag: entry.flag });
    }
  }
  const max = policy.maxFileBytes;
  if (max !== undefined && (!Number.isSafeInteger(max) || max < 0)) return null;
  return { home, accountsTopic: policy.accountsTopic, admins, locks, max };
}

function pathDenial(policy, path, tx, ctx, action) {
  if (policy.admins === undefined || ctx.can('administrator', tx.author)) return null;
  // Removing or moving a directory also touches every protected prefix below it.
  const subtree = action === 'delete' || action === 'move';
  const touches = prefix => beneath(path, prefix) || (subtree && beneath(prefix, path));
  if (policy.admins.some(touches)) return 'vfs:admin_only';
  if (policy.locks.some(({ prefix, topic, flag }) => {
    if (!touches(prefix)) return false;
    const source = ctx.topic(topic);
    return source != null && Object.hasOwn(source, flag) && Boolean(source[flag]);
  })) return 'vfs:path_locked';
  if (policy.home && touches(policy.home)) {
    if (path === policy.home && action === 'mkdir') return null;
    const id = typeof tx.account === 'string' && tx.account !== '' ? tx.account : String(tx.author);
    const principal = /^[A-Za-z0-9_.-]{1,128}$/.test(id) ? id : 'sha256-' + sha256(id);
    const accounts = ctx.topic(policy.accountsTopic)?.accounts;
    const user = accounts && Object.hasOwn(accounts, principal) ? accounts[principal]?.user : null;
    if (typeof user !== 'string' || !user || normalizePath('/' + user) !== '/' + user || user.includes('/') ||
        !beneath(path, policy.home + '/' + user)) return 'vfs:home_denied';
  }
  return null;
}

function parentPath(p) {
  if (p === '/') return null;
  const idx = p.lastIndexOf('/');
  return idx <= 0 ? '/' : p.slice(0, idx);
}

function conflictPathFor(path, author, opId) {
  const slash = path.lastIndexOf('/');
  const dir = path.slice(0, slash + 1);
  const name = path.slice(slash + 1);
  const dot = name.lastIndexOf('.');
  const tag = ' (conflict-' + String(author).slice(0, 8) + '-' + String(opId).slice(0, 6) + ')';
  if (dot > 0) return dir + name.slice(0, dot) + tag + name.slice(dot);
  return dir + name + tag;
}

function getEntry(treeRoot, path) {
  if (!treeRoot) return null;
  const raw = prollyGet(treeRoot, path);
  return raw === null ? null : JSON.parse(raw);
}

function normalizeState(state, readOnly) {
  if (state && typeof state === 'object' && typeof state.treeRoot === 'string' && TREE_ROOT_REF.test(state.treeRoot)) {
    return {
      format: VFS_FORMAT,
      treeRoot: state.treeRoot,
      nextIno: Number.isSafeInteger(state.nextIno) && state.nextIno > 1 ? state.nextIno : 2,
    };
  }
  if (readOnly) {
    return { format: VFS_FORMAT, treeRoot: null, nextIno: 2 };
  }
  const emptyRoot = prollyEmpty({ keyMode: 'order-keyed', domain: VFS_PROLLY_DOMAIN });
  const rootEntry = { kind: 'dir', ino: 1, path: '/', mode: 0o755, version: 1, createdAtMs: 0, updatedAtMs: 0 };
  const treeRoot = prollyMutate(emptyRoot, [{ type: 'set', key: '/', value: JSON.stringify(rootEntry) }]);
  return { format: VFS_FORMAT, treeRoot, nextIno: 2 };
}

function planEnsureParents(cur, path, nowMs, author, ops) {
  let p = parentPath(path);
  const missing = [];
  while (p) {
    const existing = getEntry(cur.treeRoot, p);
    if (existing) {
      if (existing.kind !== 'dir') return false;
      break;
    }
    missing.push(p);
    p = parentPath(p);
  }
  for (let i = missing.length - 1; i >= 0; i--) {
    const dirPath = missing[i];
    const entry = {
      kind: 'dir',
      ino: cur.nextIno++,
      path: dirPath,
      mode: 0o755,
      version: 1,
      createdBy: author,
      createdAtMs: nowMs,
      updatedBy: author,
      updatedAtMs: nowMs,
    };
    ops.push({ type: 'set', key: dirPath, value: JSON.stringify(entry) });
  }
  return true;
}

/** True when \`path\` has at least one entry below it. */
function hasChildren(treeRoot, path) {
  return prollyRange(treeRoot, { prefix: path + '/', limit: 1 }).length > 0;
}

/**
 * The bytes an input carries: \`base64\` (any size), \`bytes\` (an array of byte values, or
 * \`{ base64 }\` / \`{ text }\`), or \`text\` (UTF-8). \`null\` when it carries none. A numeric \`bytes\` is
 * the \`chronolog/fs\` size of a \`ref\` write, not content.
 */
function inputData(input) {
  if (typeof input.base64 === 'string') return { base64: input.base64 };
  if (input.bytes !== undefined && input.bytes !== null && typeof input.bytes !== 'number') return input.bytes;
  if (typeof input.text === 'string') return input.text;
  return null;
}

// The explicit assertion fails closed. Keep older commands' read-set parsing unchanged.
function validAssertion(reads) {
  if (!reads || typeof reads !== 'object' || Array.isArray(reads)) return false;
  const paths = Object.keys(reads);
  if (!paths.length) return false;
  for (const path of paths) {
    if (normalizePath(path) !== path) return false;
    const token = reads[path];
    if (token === null || (typeof token === 'string' && token) || (Number.isSafeInteger(token) && token > 0)) continue;
    if (!token || typeof token !== 'object' || Array.isArray(token)) return false;
    const keys = Object.keys(token);
    if (!keys.length) return false;
    for (const key of keys) {
      if (key === 'version' && Number.isSafeInteger(token.version) && token.version > 0) continue;
      if (key === 'pageRoot' && typeof token.pageRoot === 'string' && TREE_ROOT_REF.test(token.pageRoot)) continue;
      if (key === 'opId' && typeof token.opId === 'string' && token.opId) continue;
      return false;
    }
  }
  return true;
}

function checkReadSet(treeRoot, basedOnReads) {
  if (!basedOnReads || typeof basedOnReads !== 'object') return null;
  for (const rawPath of Object.keys(basedOnReads)) {
    const path = normalizePath(rawPath);
    if (!path) return rawPath;
    const expected = basedOnReads[rawPath];
    // Match stat('/') before the first write, without creating the directory tree.
    const current = treeRoot === null && path === '/' ? { version: 1 } : getEntry(treeRoot, path);
    if (expected === null) {
      if (current !== null) return path;
      continue;
    }
    if (current === null) return path;
    if (typeof expected === 'string') {
      if (current.pageRoot !== expected && current.opId !== expected) return path;
    } else if (typeof expected === 'number') {
      if (current.version !== expected) return path;
    } else if (expected && typeof expected === 'object') {
      if (expected.version !== undefined && current.version !== expected.version) return path;
      if (expected.pageRoot !== undefined && current.pageRoot !== expected.pageRoot) return path;
      if (expected.opId !== undefined && current.opId !== expected.opId) return path;
    }
  }
  return null;
}

/**
 * Unified Prolly-tree + Merkle-paged POSIX Virtual Filesystem Reducer (\`chronolog/vfs\`).
 *
 * - Directory metadata lives in an \`order-keyed\` Prolly tree (\`chronolog:prolly\`), keeping topic
 *   state O(1) (~120 bytes) regardless of file count and enabling O(k + log N) prefix \`readdir\` scans.
 * - Sparse binary file contents live in \`chronolog:pages\` (\`MerklePageFile\`) or external \`ref\`.
 *   The tree root and every file's \`pageRoot\` are \`cas:sha256-\` references, and directory entries
 *   link the references they hold, so the topic state's CAS closure is the whole filesystem (GC,
 *   snapshots and sync keep every file body a live tree names).
 * - File content crosses as \`base64\`, \`text\` (UTF-8) or \`bytes\` (byte arrays, small writes);
 *   \`readRange\` answers base64 (or \`text\` with \`encoding: 'utf8'\`), so files of any size round-trip.
 * - Mode bits are metadata only (projected to Git as 100644/100755 and to guests); the reducer never
 *   enforces them. The optional binding policy constrains admitted writes by path and file size.
 * - Speaks the \`chronolog/fs\` queries (\`list\`, \`conflicts\`, \`resolveConflict\`, \`tree\`) and projects
 *   to/from \`chronolog/source\` Git remotes without requiring Linux.
 */
export const vfsComponent = {
  reduce(state, tx, ctx) {
    if (!canWrite(ctx, tx)) return { ok: false, code: 'writer_required' };
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const nowMs = Number(tx.authorTimestampMs || 0);
    const action = typeof input.action === 'string' ? input.action : 'writeRange';

    if (action === 'assertReads') {
      if (!validAssertion(input.basedOnReads)) return { ok: false, code: 'vfs:invalid_read_set' };
      const mismatch = checkReadSet(normalizeState(state, true).treeRoot, input.basedOnReads);
      if (mismatch !== null) return { ok: false, code: 'vfs:stale_read', detail: mismatch };
      return { ok: true, state };
    }

    const cur = normalizeState(state, false);
    if (action === 'applyFrom') {
      // The drive writes another topic of this domain produced for this same operation (a machine
      // command's: \`{ driveOutput: { opId, commands: [{ command, arguments }] } }\`), applied in
      // order as this operation's own writes, all or none.
      const source = typeof input.topic === 'string' && typeof ctx.topic === 'function' ? ctx.topic(input.topic) : null;
      const staged = source && typeof source === 'object' ? source.driveOutput : null;
      if (!staged || staged.opId !== tx.opId || !Array.isArray(staged.commands)) return { ok: false, code: 'vfs:nothing_to_apply' };
      if (staged.topics !== undefined) {
        const target = tx.updates?.[tx.updateIndex]?.topic;
        if (!Array.isArray(staged.topics) || typeof target !== 'string' || !staged.topics.includes(target)) {
          return { ok: false, code: 'vfs:topic_denied' };
        }
      }
      let next = cur;
      const events = [];
      for (const c of staged.commands) {
        if (!c || typeof c.command !== 'string' || c.command === 'applyFrom') return { ok: false, code: 'vfs:invalid_input' };
        const out = vfsComponent.reduce(next, { ...tx, payload: { ...(c.arguments || {}), action: c.command } }, ctx);
        if (!out || out.ok !== true) return out || { ok: false, code: 'vfs:rejected' };
        next = out.state;
        if (Array.isArray(out.events)) for (const e of out.events) events.push(e);
      }
      return { ok: true, state: next, events };
    }

    const stalePath = checkReadSet(cur.treeRoot, input.basedOnReads);
    if (stalePath !== null) {
      return { ok: false, code: 'vfs:stale_read', detail: stalePath };
    }

    const policy = pathPolicy(ctx);
    if (policy === null) return { ok: false, code: 'vfs:invalid_policy' };
    const denied = path => {
      const code = pathDenial(policy, path, tx, ctx, action);
      return code === null ? null : { ok: false, code };
    };
    const ops = [];

    if (action === 'mkdir') {
      const path = normalizePath(input.path);
      if (!path || path === '/') return { ok: false, code: 'vfs:invalid_path' };
      const refusal = denied(path);
      if (refusal) return refusal;
      const existing = getEntry(cur.treeRoot, path);
      if (existing) {
        if (existing.kind !== 'dir') return { ok: false, code: 'vfs:path_is_file' };
        return { ok: true, state: cur };
      }
      if (!planEnsureParents(cur, path, nowMs, tx.author, ops)) return { ok: false, code: 'vfs:parent_not_dir' };
      ops.push({
        type: 'set',
        key: path,
        value: JSON.stringify({
          kind: 'dir',
          ino: cur.nextIno++,
          path,
          mode: Number.isSafeInteger(input.mode) ? input.mode : 0o755,
          label: typeof input.label === 'string' ? input.label : null,
          version: 1,
          createdBy: tx.author,
          createdAtMs: nowMs,
          updatedBy: tx.author,
          updatedAtMs: nowMs,
        }),
      });
      cur.treeRoot = prollyMutate(cur.treeRoot, ops);
      return { ok: true, state: cur, events: [{ type: 'vfs.mkdir', payload: { path, treeRoot: cur.treeRoot } }] };
    }

    if (action === 'writeTree') {
      // Many files by reference in one write: each file of the list \`tree\` names becomes
      // \`path/<its path>\`, holding the blob the list names, as a \`writeFile { ref, size }\` would.
      // Uses the native host \`chronolog:prolly\` \`spliceTree\` builtin for O(log N + K) subtree
      // insertion without QuickJS per-file bytecode overhead (so 1,000-10,000+ file installs
      // commit in 1 fact well within the default 1M fuel budget).
      const path = normalizePath(input.path);
      if (!path || path === '/') return { ok: false, code: 'vfs:invalid_path' };
      if (typeof input.tree !== 'string' || !TREE_ROOT_REF.test(input.tree)) return { ok: false, code: 'vfs:invalid_ref' };
      const refusal = denied(path);
      if (refusal) return refusal;
      const isAdmin = policy.admins === undefined || ctx.can('administrator', tx.author);
      const adminPrefixes = isAdmin ? [] : policy.admins.filter(p => beneath(p, path));
      const lockedPrefixes = isAdmin ? [] : policy.locks
        .filter(({ prefix, topic, flag }) => {
          if (!beneath(prefix, path)) return false;
          const source = ctx.topic(topic);
          return source != null && Object.hasOwn(source, flag) && Boolean(source[flag]);
        })
        .map(l => l.prefix);
      let homePrefix = null;
      let homeUserPrefix = null;
      if (!isAdmin && policy.home !== undefined && beneath(policy.home, path)) {
        homePrefix = policy.home;
        const id = typeof tx.account === 'string' && tx.account !== '' ? tx.account : String(tx.author);
        const principal = /^[A-Za-z0-9_.-]{1,128}$/.test(id) ? id : 'sha256-' + sha256(id);
        const accounts = ctx.topic(policy.accountsTopic)?.accounts;
        const user = accounts && Object.hasOwn(accounts, principal) ? accounts[principal]?.user : null;
        if (typeof user === 'string' && user && normalizePath('/' + user) === '/' + user && !user.includes('/')) {
          homeUserPrefix = policy.home + '/' + user;
        }
      }
      const res = prollySpliceTree(cur.treeRoot, {
        path,
        tree: input.tree,
        nextIno: cur.nextIno,
        author: tx.author,
        opId: tx.opId,
        nowMs,
        ...(policy.max !== undefined ? { maxFileBytes: policy.max } : {}),
        ...(adminPrefixes.length > 0 ? { adminPrefixes } : {}),
        ...(lockedPrefixes.length > 0 ? { lockedPrefixes } : {}),
        ...(homePrefix !== null ? { homePrefix, homeUserPrefix } : {}),
      });
      if (!res || !res.ok) {
        return { ok: false, code: res?.code ?? 'vfs:invalid_tree', ...(res?.detail !== undefined ? { detail: res.detail } : {}) };
      }
      cur.treeRoot = res.treeRoot;
      cur.nextIno = res.nextIno;
      return { ok: true, state: cur, events: [{ type: 'vfs.write_tree', payload: { path, tree: input.tree, files: res.files, treeRoot: cur.treeRoot } }] };
    }

    if (action === 'writeFile' || action === 'writeRange' || action === 'append' || action === 'truncate') {
      const path = normalizePath(input.path);
      if (!path || path === '/') return { ok: false, code: 'vfs:invalid_path' };
      const refusal = denied(path);
      if (refusal) return refusal;
      const existing = getEntry(cur.treeRoot, path);
      if (existing && existing.kind === 'dir') return { ok: false, code: 'vfs:path_is_dir' };
      if (!planEnsureParents(cur, path, nowMs, tx.author, ops)) return { ok: false, code: 'vfs:parent_not_dir' };

      const concurrency = VALID_CONCURRENCY.has(input.concurrency)
        ? input.concurrency
        : (existing && VALID_CONCURRENCY.has(existing.concurrency) ? existing.concurrency : 'conflict-fork');

      const expectedVersion = input.expectedVersion;
      const expectedPageRoot = input.expectedPageRoot;
      const expectedOpId = input.expectedOpId;
      const versionMismatch = expectedVersion !== undefined &&
        ((existing && existing.version !== expectedVersion) || (!existing && expectedVersion !== 0 && expectedVersion !== null));
      const rootMismatch = expectedPageRoot !== undefined &&
        ((existing && existing.pageRoot !== expectedPageRoot) || (!existing && expectedPageRoot !== null));
      const opMismatch = expectedOpId !== undefined &&
        ((existing && existing.opId !== expectedOpId) || (!existing && expectedOpId !== null));
      const hasConflict = versionMismatch || rootMismatch || opMismatch;

      if (hasConflict && (concurrency === 'strict-cas' || input.onConflict === 'reject')) {
        return { ok: false, code: 'vfs:version_conflict', detail: path };
      }

      const forkTarget = hasConflict && concurrency === 'conflict-fork';
      const targetPath = forkTarget ? conflictPathFor(path, tx.author, tx.opId) : path;
      if (forkTarget) {
        if (normalizePath(targetPath) !== targetPath) return { ok: false, code: 'vfs:invalid_path' };
        const refusal = denied(targetPath);
        if (refusal) return refusal;
      }
      const baseEntry = forkTarget ? null : existing;
      const baseRoot = action === 'writeFile' && input.replace !== false
        ? null
        : (baseEntry?.pageRoot ?? null);

      let pageRoot;
      let size;
      let pageSize = Number.isSafeInteger(input.pageSize) ? input.pageSize : (baseEntry?.pageSize ?? 4096);
      const data = inputData(input);
      if ((input.casRef !== undefined && (typeof input.casRef !== 'string' || !TREE_ROOT_REF.test(input.casRef) || input.ref !== undefined)) ||
          ((input.casRef !== undefined || (policy.max !== undefined && input.ref !== undefined)) && (data !== null || action !== 'writeFile'))) {
        return { ok: false, code: 'vfs:invalid_ref' };
      }
      const ref = input.casRef ?? input.ref;
      if (input.pageRoot !== undefined && (typeof input.pageRoot !== 'string' || !TREE_ROOT_REF.test(input.pageRoot) ||
          action !== 'writeFile' || input.replace === false || ref !== undefined || data !== null)) {
        return { ok: false, code: 'vfs:invalid_ref' };
      }

      if (input.pageRoot !== undefined) {
        // A copy by reference: the file becomes the pages another file (or an earlier version) holds,
        // and its size and page size are the ones those pages record. No byte crosses again.
        const pf = openPageFile(input.pageRoot, { readOnly: true });
        try {
          size = pf.size();
          if (Number.isSafeInteger(input.pageSize) && input.pageSize !== pf.pageSize()) {
            return { ok: false, code: 'vfs:page_size_mismatch', detail: path };
          }
          pageSize = pf.pageSize();
        } finally {
          pf.close();
        }
        if (policy.max !== undefined && size > policy.max) return { ok: false, code: 'vfs:file_too_large' };
        pageRoot = input.pageRoot;
      } else if (action === 'writeFile' && ref !== undefined && data === null) {
        // Support external \`ref\` (compatible with \`chronolog/fs\`) OR paged binary contents via \`chronolog:pages\`
        pageRoot = null;
        size = Number.isSafeInteger(input.size) ? input.size : (Number.isSafeInteger(input.bytes) ? input.bytes : 0);
        if (typeof ref === 'string' && TREE_ROOT_REF.test(ref) && (policy.max !== undefined || input.casRef !== undefined)) size = blobSize(ref) ?? size;
        if (size < 0) return { ok: false, code: 'vfs:invalid_size' };
        if (policy.max !== undefined && size > policy.max) return { ok: false, code: 'vfs:file_too_large' };
      } else {
        // A file stored by reference keeps its bytes: an append, an offset write or a truncate
        // starts from its blob, which moves into pages. The blob must be the size the entry records.
        const fromRef = baseRoot === null && !!baseEntry && !baseEntry.pageRoot && typeof baseEntry.ref === 'string' &&
          !(action === 'writeFile' && input.replace !== false) && (baseEntry.size ?? 0) > 0;
        if (fromRef) {
          const have = TREE_ROOT_REF.test(baseEntry.ref) ? blobSize(baseEntry.ref) : null;
          if (typeof have !== 'number') return { ok: false, code: 'vfs:ref_unreadable', detail: path };
          if (have !== baseEntry.size) return { ok: false, code: 'vfs:ref_size_mismatch', detail: path };
        }
        // An existing file keeps the page size its root records.
        const pf = openPageFile(baseRoot, baseRoot === null ? { pageSize } : {});
        try {
          if (fromRef) {
            for (let at = 0; at < baseEntry.size; at += REF_COPY_BYTES) {
              pf.write(at, blobRead(baseEntry.ref, at, Math.min(REF_COPY_BYTES, baseEntry.size - at)));
            }
          }
          if (baseRoot !== null) {
            if (Number.isSafeInteger(input.pageSize) && input.pageSize !== pf.pageSize()) {
              return { ok: false, code: 'vfs:page_size_mismatch', detail: path };
            }
            pageSize = pf.pageSize();
          }
          if (action === 'truncate') {
            const nextSize = Number(input.size ?? 0);
            if (!Number.isSafeInteger(nextSize) || nextSize < 0) return { ok: false, code: 'vfs:invalid_size' };
            pf.truncate(nextSize);
          } else if (action === 'append' || concurrency === 'append-only') {
            if (data !== null) pf.write(pf.size(), data);
          } else if (action === 'writeFile') {
            if (data !== null) pf.write(0, data);
          } else {
            const offset = Number(input.offset ?? 0);
            if (!Number.isSafeInteger(offset) || offset < 0) return { ok: false, code: 'vfs:invalid_offset' };
            if (data !== null) pf.write(offset, data);
          }
          size = pf.size();
          if (policy.max !== undefined && size > policy.max) return { ok: false, code: 'vfs:file_too_large' };
          pageRoot = pf.commit();
        } finally {
          pf.close();
        }
      }

      const nextVersion = (baseEntry ? Number(baseEntry.version) || 0 : 0) + 1;
      const entry = {
        kind: 'file',
        ino: baseEntry ? baseEntry.ino : cur.nextIno++,
        path: targetPath,
        ...(forkTarget ? { conflictOf: path } : {}),
        ...(ref !== undefined ? { ref } : {}),
        pageRoot,
        pageSize,
        size,
        mode: Number.isSafeInteger(input.mode) ? input.mode : (baseEntry?.mode ?? 0o644),
        concurrency,
        label: typeof input.label === 'string' ? input.label : (baseEntry?.label ?? null),
        mediaType: typeof input.mediaType === 'string' ? input.mediaType : (baseEntry?.mediaType ?? 'application/octet-stream'),
        version: nextVersion,
        opId: tx.opId,
        createdBy: baseEntry ? baseEntry.createdBy : tx.author,
        createdAtMs: baseEntry ? baseEntry.createdAtMs : nowMs,
        updatedBy: tx.author,
        updatedAtMs: nowMs,
      };
      ops.push({ type: 'set', key: targetPath, value: JSON.stringify(entry) });
      cur.treeRoot = prollyMutate(cur.treeRoot, ops);
      return {
        ok: true,
        state: cur,
        events: [{
          type: forkTarget ? 'vfs.conflict_fork' : 'vfs.write',
          payload: { path: targetPath, ...(forkTarget ? { conflictOf: path } : {}), pageRoot, size, version: nextVersion, treeRoot: cur.treeRoot },
        }],
      };
    }

    if (action === 'symlink') {
      const path = normalizePath(input.path);
      const target = typeof input.target === 'string' ? input.target : '';
      if (!path || path === '/' || target.length === 0) return { ok: false, code: 'vfs:invalid_path' };
      const refusal = denied(path);
      if (refusal) return refusal;
      const existing = getEntry(cur.treeRoot, path);
      // Replacing a directory entry would orphan everything below it.
      if (existing && existing.kind === 'dir') return { ok: false, code: 'vfs:path_is_dir', detail: path };
      if (!planEnsureParents(cur, path, nowMs, tx.author, ops)) return { ok: false, code: 'vfs:parent_not_dir' };
      ops.push({
        type: 'set',
        key: path,
        value: JSON.stringify({
          kind: 'symlink',
          ino: existing ? existing.ino : cur.nextIno++,
          path,
          target,
          mode: 0o777,
          version: (existing ? Number(existing.version) || 0 : 0) + 1,
          opId: tx.opId,
          createdBy: existing ? existing.createdBy : tx.author,
          createdAtMs: existing ? existing.createdAtMs : nowMs,
          updatedBy: tx.author,
          updatedAtMs: nowMs,
        }),
      });
      cur.treeRoot = prollyMutate(cur.treeRoot, ops);
      return { ok: true, state: cur, events: [{ type: 'vfs.symlink', payload: { path, target } }] };
    }

    if (action === 'chmod') {
      const path = normalizePath(input.path);
      if (!path) return { ok: false, code: 'vfs:invalid_path' };
      const refusal = denied(path);
      if (refusal) return refusal;
      const e = getEntry(cur.treeRoot, path);
      if (!e) return { ok: false, code: 'vfs:not_found' };
      if (!Number.isSafeInteger(input.mode)) return { ok: false, code: 'vfs:invalid_mode' };
      ops.push({
        type: 'set',
        key: path,
        value: JSON.stringify({ ...e, mode: input.mode, version: (Number(e.version) || 0) + 1, updatedBy: tx.author, updatedAtMs: nowMs }),
      });
      cur.treeRoot = prollyMutate(cur.treeRoot, ops);
      return { ok: true, state: cur, events: [{ type: 'vfs.chmod', payload: { path, mode: input.mode } }] };
    }

    if (action === 'move') {
      const from = normalizePath(input.from);
      const to = normalizePath(input.to);
      if (!from || !to || from === '/' || to === '/') return { ok: false, code: 'vfs:invalid_path' };
      const refusal = denied(from) || denied(to);
      if (refusal) return refusal;
      const entry = getEntry(cur.treeRoot, from);
      if (!entry) return { ok: false, code: 'vfs:not_found' };
      if (entry.kind === 'dir' && (to === from || to.startsWith(from + '/'))) {
        return { ok: false, code: 'vfs:cycle_detected', detail: from + '->' + to };
      }
      const destination = to === from ? null : getEntry(cur.treeRoot, to);
      if (destination && input.overwrite !== true) {
        return { ok: false, code: 'vfs:destination_exists' };
      }
      // Overwriting replaces the entry; a directory with entries below it is never merged into or
      // orphaned (POSIX \`rename\` refuses ENOTEMPTY the same way), an empty one is replaced.
      if (destination && destination.kind === 'dir' && hasChildren(cur.treeRoot, to)) {
        return { ok: false, code: 'vfs:destination_not_empty', detail: to };
      }
      if (!planEnsureParents(cur, to, nowMs, tx.author, ops)) return { ok: false, code: 'vfs:parent_not_dir' };
      if (entry.kind !== 'dir') {
        ops.push({ type: 'delete', key: from });
        ops.push({
          type: 'set',
          key: to,
          value: JSON.stringify({ ...entry, path: to, version: (Number(entry.version) || 0) + 1, updatedBy: tx.author, updatedAtMs: nowMs }),
        });
      } else {
        ops.push({ type: 'delete', key: from });
        ops.push({
          type: 'set',
          key: to,
          value: JSON.stringify({ ...entry, path: to, version: (Number(entry.version) || 0) + 1, updatedBy: tx.author, updatedAtMs: nowMs }),
        });
        const children = prollyRange(cur.treeRoot, { prefix: from + '/' });
        for (const item of children) {
          const parsed = JSON.parse(item.value);
          const nextP = to + item.key.slice(from.length);
          const refusal = denied(item.key) || denied(nextP);
          if (refusal) return refusal;
          ops.push({ type: 'delete', key: item.key });
          ops.push({
            type: 'set',
            key: nextP,
            value: JSON.stringify({ ...parsed, path: nextP, version: (Number(parsed.version) || 0) + 1, updatedBy: tx.author, updatedAtMs: nowMs }),
          });
        }
      }
      cur.treeRoot = prollyMutate(cur.treeRoot, ops);
      return { ok: true, state: cur, events: [{ type: 'vfs.move', payload: { from, to } }] };
    }

    if (action === 'delete') {
      const path = normalizePath(input.path);
      if (!path || path === '/') return { ok: false, code: 'vfs:invalid_path' };
      const refusal = denied(path);
      if (refusal) return refusal;
      const entry = getEntry(cur.treeRoot, path);
      if (!entry) return { ok: false, code: 'vfs:not_found' };
      ops.push({ type: 'delete', key: path });
      if (entry.kind === 'dir') {
        for (const item of prollyRange(cur.treeRoot, { prefix: path + '/' })) {
          ops.push({ type: 'delete', key: item.key });
        }
      }
      cur.treeRoot = prollyMutate(cur.treeRoot, ops);
      return { ok: true, state: cur, events: [{ type: 'vfs.delete', payload: { path } }] };
    }

    if (action === 'resolveConflict') {
      const conflictPath = normalizePath(input.conflictPath);
      if (!conflictPath) return { ok: false, code: 'vfs:invalid_path' };
      const refusal = denied(conflictPath);
      if (refusal) return refusal;
      const conflictEntry = getEntry(cur.treeRoot, conflictPath);
      if (!conflictEntry || !conflictEntry.conflictOf) return { ok: false, code: 'vfs:conflict_not_found' };
      const originalPath = conflictEntry.conflictOf;
      const strategy = input.strategy || 'keep_original';
      if (strategy === 'keep_original') {
        ops.push({ type: 'delete', key: conflictPath });
      } else if (strategy === 'replace_original') {
        if (normalizePath(originalPath) !== originalPath) return { ok: false, code: 'vfs:invalid_path' };
        const refusal = denied(originalPath);
        if (refusal) return refusal;
        const prev = getEntry(cur.treeRoot, originalPath);
        if (prev?.kind === 'dir') return { ok: false, code: 'vfs:path_is_dir' };
        const nextVersion = prev ? (Number(prev.version) || 0) + 1 : 1;
        const { conflictOf: _drop, ...clean } = conflictEntry;
        ops.push({ type: 'delete', key: conflictPath });
        ops.push({
          type: 'set',
          key: originalPath,
          value: JSON.stringify({ ...clean, path: originalPath, version: nextVersion, opId: tx.opId, updatedBy: tx.author, updatedAtMs: nowMs }),
        });
      } else if (strategy === 'keep_both') {
        const { conflictOf: _drop, ...clean } = conflictEntry;
        ops.push({ type: 'set', key: conflictPath, value: JSON.stringify(clean) });
      } else {
        return { ok: false, code: 'vfs:invalid_strategy' };
      }
      cur.treeRoot = prollyMutate(cur.treeRoot, ops);
      return { ok: true, state: cur, events: [{ type: 'vfs.conflict_resolved', payload: { conflictPath, originalPath, strategy } }] };
    }

    return { ok: false, code: 'vfs:unknown_action' };
  },

  query(state, req) {
    const cur = normalizeState(state, true);
    const q = req && typeof req === 'object' ? req : {};
    const qKind = q.query ?? q.kind;
    if (qKind === 'describe') return { supportsAssertReads: true };
    if (qKind === 'treeRoot') return cur.treeRoot;
    if (qKind === 'stat') {
      const path = normalizePath(q.path);
      if (!path) return null;
      if (cur.treeRoot === null) {
        return path === '/' ? { kind: 'dir', ino: 1, path: '/', mode: 0o755, version: 1, createdAtMs: 0, updatedAtMs: 0 } : null;
      }
      return getEntry(cur.treeRoot, path);
    }
    if (qKind === 'readRange') {
      const path = normalizePath(q.path);
      const entry = path && cur.treeRoot !== null ? getEntry(cur.treeRoot, path) : null;
      if (!entry || entry.kind !== 'file') return null;
      // Content written by \`ref\` lives outside the pages: the answer names the ref, never fake bytes.
      if (!entry.pageRoot) return { size: entry.size ?? 0, offset: 0, length: 0, pageRoot: null, ref: entry.ref ?? null, version: entry.version };
      const pf = openPageFile(entry.pageRoot, { readOnly: true });
      try {
        const size = pf.size();
        const offset = Number.isSafeInteger(q.offset) && q.offset >= 0 ? Math.min(q.offset, size) : 0;
        const wanted = Number.isSafeInteger(q.length) && q.length >= 0 ? q.length : size - offset;
        const length = Math.min(wanted, size - offset);
        const base = { size, offset, length, pageRoot: entry.pageRoot, version: entry.version };
        if (q.encoding === 'utf8' || q.encoding === 'text') return { ...base, text: pf.readText(offset, length) };
        return { ...base, base64: pf.readBase64(offset, length) };
      } finally {
        pf.close();
      }
    }
    if (qKind === 'readdir' || qKind === 'list') {
      const dir = normalizePath(q.path ?? '/');
      if (!dir || cur.treeRoot === null) return qKind === 'list' ? { path: dir ?? '/', entries: [] } : [];
      const prefix = dir === '/' ? '/' : dir + '/';
      const items = prollyRange(cur.treeRoot, { prefix });
      const out = [];
      for (const item of items) {
        if (item.key === dir) continue;
        const rest = item.key.slice(prefix.length);
        if (!rest.includes('/')) out.push(JSON.parse(item.value));
      }
      return qKind === 'list' ? { path: dir, entries: out } : out;
    }
    if (qKind === 'conflicts') {
      if (cur.treeRoot === null) return { conflicts: [] };
      const conflicts = [];
      for (const item of prollyRange(cur.treeRoot, {})) {
        const e = JSON.parse(item.value);
        if (e.kind === 'file' && e.conflictOf) conflicts.push(e);
      }
      return { conflicts };
    }
    if (qKind === 'tree') {
      if (cur.treeRoot === null) return { entries: [] };
      const entries = prollyRange(cur.treeRoot, {}).map(item => JSON.parse(item.value));
      return { entries, treeRoot: cur.treeRoot };
    }
    if (qKind === 'treeDigest') {
      return cur.treeRoot ? sha256(cur.treeRoot) : sha256('empty');
    }
    return cur;
  },

  describe() {
    const anyObj = { type: 'object', properties: {}, additionalProperties: true };
    return {
      commands: [
        { name: 'assertReads', description: 'Check basedOnReads against the named paths without changing the filesystem', input: anyObj },
        { name: 'mkdir', description: 'Create a directory (with parent creation)', input: anyObj },
        { name: 'writeFile', description: 'Write/replace a Merkle-paged file (base64, text or bytes) with concurrency policy and read-set guards', input: anyObj },
        { name: 'writeRange', description: 'Write a sparse byte range (base64, text or bytes) into a Merkle-paged file', input: anyObj },
        { name: 'append', description: 'Atomically append bytes to EOF of a Merkle-paged file', input: anyObj },
        { name: 'truncate', description: 'Truncate or extend a Merkle-paged file', input: anyObj },
        { name: 'writeTree', description: 'Write many files by reference: { path, tree } puts each file of the chronolog-file-list/v1 blob \`tree\` below path', input: anyObj },
        { name: 'symlink', description: 'Create a symbolic link', input: anyObj },
        { name: 'chmod', description: 'Update POSIX mode bits (metadata only: projected to Git and guests, never enforced)', input: anyObj },
        { name: 'move', description: 'Cycle-checked move/rename of file or directory (overwrite: true replaces a file or empty directory, never a non-empty one)', input: anyObj },
        { name: 'delete', description: 'Remove a file or directory subtree', input: anyObj },
        { name: 'resolveConflict', description: 'Resolve an auto-forked conflict file', input: anyObj },
        { name: 'applyFrom', description: 'Apply the drive writes another topic of this domain staged for this operation (a machine command)', input: anyObj },
      ],
      queries: [
        { name: 'describe', description: 'Report supported VFS features', input: anyObj },
        { name: 'stat', description: 'Read entry metadata for a path', input: anyObj },
        { name: 'readRange', description: 'Read a byte range: { base64, size, length } (or { text } with encoding: utf8)', input: anyObj },
        { name: 'readdir', description: 'List direct children of a directory (O(k + log N) Prolly prefix scan)', input: anyObj },
        { name: 'list', description: 'Compatibility alias for chronolog/fs list query', input: anyObj },
        { name: 'conflicts', description: 'List unresolved conflict forks', input: anyObj },
        { name: 'tree', description: 'List directory entries and Prolly tree root', input: anyObj },
        { name: 'treeDigest', description: 'Compute canonical SHA-256 digest of the VFS Prolly root', input: anyObj },
        { name: 'treeRoot', description: 'Return the order-keyed Prolly tree root (a cas:sha256- reference)', input: anyObj },
      ],
    };
  },
};

export default componentProgram(vfsComponent);
`,"chronolog/proc":`import { sha256 } from 'chronolog:crypto';
import { componentProgram } from 'chronolog/reducer';

function canWrite(ctx, tx) {
  if (tx.guest !== undefined) return true;
  const cfg = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
  if (cfg.allowPublicWrite === true) return true;
  return ctx.can('writer', tx.author);
}

/** Consumed continuation steps and fork descriptors a process remembers (the oldest are forgotten first). */
const MAX_REMEMBERED = 256;

/**
 * Remember a consumed continuation step. Each is numbered in the order it was consumed, and the
 * oldest beyond \`max\` are forgotten by that number (then by id), never by the order an object's
 * keys come in: a state kept in memory and the same state read back from storage list its keys
 * differently, and must forget the same steps. A step remembered as \`true\` (older states) is
 * older than every numbered one.
 */
function rememberConsumedStep(steps, id, max) {
  let last = 0;
  for (const key of Object.keys(steps)) if (typeof steps[key] === 'number' && steps[key] > last) last = steps[key];
  steps[id] = last + 1;
  const keys = Object.keys(steps);
  if (keys.length <= max) return;
  const order = key => (typeof steps[key] === 'number' ? steps[key] : 0);
  keys.sort((a, b) => order(a) - order(b) || (a < b ? -1 : a > b ? 1 : 0));
  for (let i = 0; i < keys.length - max; i++) delete steps[keys[i]];
}

/** Whether a step was consumed (\`true\` in older states, its number since). */
function consumedStep(steps, id) {
  return Object.hasOwn(steps, id) && steps[id] !== false && steps[id] != null;
}

function normalizeProc(state) {
  if (!state || typeof state !== 'object') {
    return {
      status: 'uninitialized',
      pid: null,
      profileId: null,
      programRef: null,
      parentTopic: null,
      branchId: 'main',
      incarnation: 0,
      step: 0,
      stateRoot: null,
      checkpointRoot: null,
      ramRoot: null,
      outputRoot: null,
      resultValue: null,
      exitCode: null,
      lastSignal: null,
      monotonicTime: true,
      lastTimeMs: 0,
      nextDeadlineMs: null,
      pendingContinuation: null,
      consumedSteps: {},
      children: [],
      vmgenid: null,
      label: null,
      owner: null,
    };
  }
  return {
    ...state,
    consumedSteps: state.consumedSteps && typeof state.consumedSteps === 'object' ? { ...state.consumedSteps } : {},
    children: Array.isArray(state.children) ? state.children.slice() : [],
  };
}

function computeProcStateRoot(cur) {
  return sha256(JSON.stringify({
    status: cur.status,
    pid: cur.pid,
    profileId: cur.profileId,
    programRef: cur.programRef,
    branchId: cur.branchId,
    incarnation: cur.incarnation,
    step: cur.step,
    checkpointRoot: cur.checkpointRoot,
    ramRoot: cur.ramRoot,
    outputRoot: cur.outputRoot,
    exitCode: cur.exitCode,
    pendingStepId: cur.pendingContinuation?.stepId ?? null,
  }));
}

/**
 * Deterministic Process Topic Reducer (\`chronolog/proc\`).
 *
 * Manages lifecycle, linear assumption guards (\`expectedStateRoot\` -> \`proc:state_diverged\`,
 * \`monotonicTime\` -> \`proc:clock_regression\`), durable continuation fencing
 * (\`{ incarnation, branchId, expectedCheckpointRoot, consumedStepId }\` -> \`proc:continuation_fenced\`),
 * and fork activation (\`vmgenid\` derived from \`tx.opId\`, zero inherited secrets).
 */
export const procComponent = {
  reduce(state, tx, ctx) {
    if (!canWrite(ctx, tx)) return { ok: false, code: 'writer_required' };
    const cur = normalizeProc(state);
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const nowMs = Number(tx.authorTimestampMs || 0);
    const action = typeof input.action === 'string' ? input.action : 'step';

    // Linear assumption guard: monotonic time
    if (cur.status !== 'uninitialized' && cur.monotonicTime === true && nowMs < cur.lastTimeMs) {
      return { ok: false, code: 'proc:clock_regression', detail: String(nowMs) + '<' + String(cur.lastTimeMs) };
    }

    // Linear assumption guard: expected prior stateRoot
    if (input.expectedStateRoot !== undefined && cur.stateRoot !== input.expectedStateRoot) {
      return { ok: false, code: 'proc:state_diverged', detail: String(cur.stateRoot) };
    }

    if (action === 'spawn') {
      if (cur.status !== 'uninitialized') return { ok: false, code: 'proc:already_spawned' };
      if (typeof input.programRef !== 'string' || input.programRef.length === 0) {
        return { ok: false, code: 'proc:program_ref_required' };
      }
      cur.status = 'running';
      cur.owner = tx.author;
      cur.pid = typeof input.pid === 'string' && input.pid.length > 0 ? input.pid : tx.opId.slice(0, 16);
      cur.profileId = typeof input.profileId === 'string' ? input.profileId : 'wasi-proc-v2';
      cur.programRef = input.programRef;
      cur.parentTopic = typeof input.parentTopic === 'string' ? input.parentTopic : null;
      cur.branchId = typeof input.branchId === 'string' && input.branchId.length > 0 ? input.branchId : 'main';
      cur.incarnation = Number.isSafeInteger(input.incarnation) && input.incarnation >= 1 ? input.incarnation : 1;
      cur.monotonicTime = input.monotonicTime !== false;
      cur.checkpointRoot = typeof input.checkpointRoot === 'string' ? input.checkpointRoot : null;
      cur.ramRoot = typeof input.ramRoot === 'string' ? input.ramRoot : null;
      cur.label = typeof input.label === 'string' ? input.label : null;
      cur.vmgenid = sha256('vmgenid:' + cur.pid + ':' + cur.branchId + ':' + String(cur.incarnation) + ':' + tx.opId);
      cur.lastTimeMs = nowMs;
      cur.nextDeadlineMs = null;
      cur.step = 1;
      cur.stateRoot = computeProcStateRoot(cur);
      return {
        ok: true,
        state: cur,
        events: [{ type: 'proc.spawned', payload: { pid: cur.pid, profileId: cur.profileId, stateRoot: cur.stateRoot } }],
      };
    }

    if (cur.status === 'uninitialized') {
      return { ok: false, code: 'proc:not_spawned' };
    }

    if (action === 'yield') {
      if (cur.status !== 'running') return { ok: false, code: 'proc:not_running' };
      const stepId = typeof input.stepId === 'string' && input.stepId.length > 0 ? input.stepId : tx.opId;
      if (typeof input.checkpointRoot !== 'string' || input.checkpointRoot.length === 0) {
        return { ok: false, code: 'proc:checkpoint_required' };
      }
      cur.status = 'yielded';
      cur.checkpointRoot = input.checkpointRoot;
      if (typeof input.ramRoot === 'string') cur.ramRoot = input.ramRoot;
      cur.pendingContinuation = {
        stepId,
        incarnation: cur.incarnation,
        branchId: cur.branchId,
        checkpointRoot: cur.checkpointRoot,
        reason: typeof input.reason === 'string' ? input.reason : 'yield',
        wakeAtMs: Number.isSafeInteger(input.wakeAtMs) ? input.wakeAtMs : null,
      };
      cur.lastTimeMs = nowMs;
      cur.step += 1;
      cur.stateRoot = computeProcStateRoot(cur);
      return {
        ok: true,
        state: cur,
        events: [{ type: 'proc.yielded', payload: { pid: cur.pid, stepId, checkpointRoot: cur.checkpointRoot, stateRoot: cur.stateRoot } }],
      };
    }

    if (action === 'resume') {
      const fence = input.fence;
      if (!fence || typeof fence !== 'object') {
        return { ok: false, code: 'proc:continuation_fence_required' };
      }
      if (
        cur.status !== 'yielded' ||
        !cur.pendingContinuation ||
        fence.incarnation !== cur.incarnation ||
        fence.branchId !== cur.branchId ||
        fence.expectedCheckpointRoot !== cur.checkpointRoot ||
        fence.consumedStepId !== cur.pendingContinuation.stepId ||
        consumedStep(cur.consumedSteps, fence.consumedStepId)
      ) {
        return { ok: false, code: 'proc:continuation_fenced', detail: String(fence.consumedStepId ?? '') };
      }
      rememberConsumedStep(cur.consumedSteps, fence.consumedStepId, MAX_REMEMBERED);
      cur.pendingContinuation = null;
      cur.status = input.exited === true ? 'exited' : 'running';
      if (typeof input.checkpointRoot === 'string') cur.checkpointRoot = input.checkpointRoot;
      if (typeof input.ramRoot === 'string') cur.ramRoot = input.ramRoot;
      if (typeof input.outputRoot === 'string') cur.outputRoot = input.outputRoot;
      if (input.exited === true) {
        cur.exitCode = Number.isSafeInteger(input.exitCode) ? input.exitCode : 0;
      }
      cur.lastTimeMs = nowMs;
      cur.step += 1;
      cur.stateRoot = computeProcStateRoot(cur);
      return {
        ok: true,
        state: cur,
        events: [{
          type: cur.status === 'exited' ? 'proc.exited' : 'proc.resumed',
          payload: { pid: cur.pid, consumedStepId: fence.consumedStepId, exitCode: cur.exitCode, stateRoot: cur.stateRoot },
        }],
      };
    }

    if (action === 'step') {
      if (cur.status !== 'running') return { ok: false, code: 'proc:not_running' };
      if (typeof input.checkpointRoot === 'string') cur.checkpointRoot = input.checkpointRoot;
      if (typeof input.ramRoot === 'string') cur.ramRoot = input.ramRoot;
      if (typeof input.outputRoot === 'string') cur.outputRoot = input.outputRoot;
      cur.lastTimeMs = nowMs;
      cur.step += 1;
      cur.stateRoot = computeProcStateRoot(cur);
      return { ok: true, state: cur, events: [{ type: 'proc.stepped', payload: { pid: cur.pid, step: cur.step, stateRoot: cur.stateRoot } }] };
    }

    if (action === 'fork') {
      if (cur.status === 'exited' || cur.status === 'killed') return { ok: false, code: 'proc:terminated' };
      const childBranchId = typeof input.branchId === 'string' && input.branchId.length > 0
        ? input.branchId
        : cur.branchId + '/fork-' + tx.opId.slice(0, 8);
      const childTopic = typeof input.childTopic === 'string' && input.childTopic.length > 0
        ? input.childTopic
        : 'proc/' + cur.pid + '/' + tx.opId.slice(0, 8);
      const childVmgenid = sha256('vmgenid:fork:' + childTopic + ':' + childBranchId + ':' + tx.opId);
      const childDescriptor = {
        childTopic,
        branchId: childBranchId,
        incarnation: cur.incarnation + 1,
        checkpointRoot: cur.checkpointRoot,
        ramRoot: cur.ramRoot,
        vmgenid: childVmgenid,
        createdAtMs: nowMs,
      };
      cur.children.push(childDescriptor);
      if (cur.children.length > MAX_REMEMBERED) cur.children.splice(0, cur.children.length - MAX_REMEMBERED);
      cur.lastTimeMs = nowMs;
      cur.step += 1;
      cur.stateRoot = computeProcStateRoot(cur);
      return { ok: true, state: cur, events: [{ type: 'proc.forked', payload: childDescriptor }] };
    }

    if (action === 'exit') {
      if (cur.status === 'exited' || cur.status === 'killed') return { ok: false, code: 'proc:already_terminated' };
      cur.status = 'exited';
      cur.exitCode = Number.isSafeInteger(input.exitCode) ? input.exitCode : 0;
      if (typeof input.outputRoot === 'string') cur.outputRoot = input.outputRoot;
      if (typeof input.checkpointRoot === 'string') cur.checkpointRoot = input.checkpointRoot;
      cur.pendingContinuation = null;
      cur.lastTimeMs = nowMs;
      cur.step += 1;
      cur.stateRoot = computeProcStateRoot(cur);
      return { ok: true, state: cur, events: [{ type: 'proc.exited', payload: { pid: cur.pid, exitCode: cur.exitCode, outputRoot: cur.outputRoot } }] };
    }

    if (action === 'signal') {
      // A process is signalled by the device that spawned it, or an administrator
      if (tx.author !== cur.owner && !ctx.can('administrator', tx.author)) return { ok: false, code: 'proc:not_owner' };
      // An exited or killed process keeps its exit code
      if (cur.status === 'exited' || cur.status === 'killed') return { ok: false, code: 'proc:already_terminated' };
      const sig = typeof input.signal === 'string' ? input.signal : 'SIGTERM';
      cur.lastSignal = sig;
      if (sig === 'SIGKILL' || sig === 'SIGTERM') {
        cur.status = 'killed';
        cur.exitCode = sig === 'SIGKILL' ? 137 : 143;
        cur.pendingContinuation = null;
      }
      cur.lastTimeMs = nowMs;
      cur.step += 1;
      cur.stateRoot = computeProcStateRoot(cur);
      return { ok: true, state: cur, events: [{ type: 'proc.signal', payload: { pid: cur.pid, signal: sig, status: cur.status } }] };
    }

    return { ok: false, code: 'proc:unknown_action' };
  },

  query(state, req) {
    const cur = normalizeProc(state);
    const q = req && typeof req === 'object' ? req : {};
    const qKind = q.query ?? q.kind;
    if (qKind === 'status') {
      return {
        status: cur.status,
        pid: cur.pid,
        profileId: cur.profileId,
        branchId: cur.branchId,
        incarnation: cur.incarnation,
        step: cur.step,
        stateRoot: cur.stateRoot,
        checkpointRoot: cur.checkpointRoot,
        outputRoot: cur.outputRoot,
        exitCode: cur.exitCode,
      };
    }
    if (qKind === 'continuation') {
      return cur.pendingContinuation;
    }
    if (qKind === 'describe') {
      return {
        format: 'chronolog-tool/v1',
        kind: 'wasm-proc',
        profile: cur.profileId ?? 'wasi-proc-v3',
        status: cur.status,
        pid: cur.pid,
        supportsBranchPreview: true,
        supportsContinuations: true,
        supportsCowFork: true,
      };
    }
    return cur;
  },

  describe() {
    const anyObj = { type: 'object', properties: {}, additionalProperties: true };
    return {
      commands: [
        { name: 'spawn', description: 'Initialize a deterministic process topic', input: anyObj },
        { name: 'step', description: 'Advance checkpoint/RAM roots with linear stateRoot & clock guards', input: anyObj },
        { name: 'yield', description: 'Suspend execution with a durable continuation fence', input: anyObj },
        { name: 'resume', description: 'Atomically consume a fenced durable continuation', input: anyObj },
        { name: 'fork', description: 'Allocate a secret-free child branch descriptor with fresh vmgenid', input: anyObj },
        { name: 'exit', description: 'Terminate process with exitCode and optional outputRoot', input: anyObj },
        { name: 'signal', description: 'Deliver a deterministic POSIX signal', input: anyObj },
      ],
      queries: [
        { name: 'status', description: 'Read current process lifecycle state & roots', input: anyObj },
        { name: 'continuation', description: 'Read pending durable continuation fence if yielded', input: anyObj },
        { name: 'describe', description: 'Unified chronolog-tool/v1 process contract descriptor', input: anyObj },
      ],
    };
  },
};

export default componentProgram(procComponent);
`,"chronolog/proc-tree":`import { canonicalJson, sha256 } from 'chronolog:crypto';
import { derive } from 'chronolog:derive';
import { componentProgram } from 'chronolog/reducer';

/**
 * \`chronolog/proc-tree\` (\`chronolog-proc-spec/v1\`): Declarative Process Tree Reducer.
 *
 * Manages an entire tree of ephemeral and resident Wasm/WASI processes inside ONE topic
 * (no per-child authority \`bindTopic\` required!), with:
 * - Declarative \`spawn\` specifying \`lifecycle\` (\`ephemeral\` | \`resident\`), deterministic \`halt\`
 *   policy (\`runToCompletion\` | \`quantum\` with \`quantumFuel\`, \`maxFuel\`, \`fuelPolicy\`, \`onSuspend\`),
 *   and fine-grained per-process \`permissions\` (\`compute\`, \`deliver\`, \`signal\`, \`fork\`), each one
 *   of \`owner\`, \`writers\` (members and guests that may write), \`members\` (members only, never a
 *   guest), \`admins\`, \`anyone\` or \`{ principals }\`; the process owner or an administrator changes
 *   them on a running process (\`setPermissions\`), for its child processes too.
 * - Deterministic \`deliver\` inbox (\`stdin\` | \`message\`) driving incoming information into a
 *   suspended continuation (with optional immediate \`step: true\` in the same fact).
 * - A process's typed input is a stream: \`lastInput\` names the fact of the last input that reached
 *   it (a \`stdin\` or \`message\` delivery, an interrupt key). Typed input is an append and names
 *   nothing; a \`deliver\` naming \`inputAfter\` (that fact, or null for none) lands only right after
 *   it (\`proc:input_moved\` otherwise), for input whose meaning depends on the prompt it was typed
 *   at. A resize, a step, or any other process's write moves nothing it names.
 * - A non-HTTP delivery, signal or resize may name \`expectedProcess\` (the addressed PID's
 *   stateRoot and incarnation). Check it after permissions, before forwarding or stepping.
 * - Catchable interrupts & hard kills via \`signal\` (\`SIGINT\`, \`SIGTERM\`, \`SIGUSR1\`, \`SIGHUP\`, \`SIGKILL\`); the
 *   interrupt keys' signals (\`SIGINT\`, \`SIGQUIT\`) follow the \`deliver\` rule as well, like typed input.
 * - Permissioned continuation stepping (\`step\`) with continuation fencing and 4 KiB Merkle-paged
 *   \`ramRoot\` + \`checkpointRoot\` + optional atomic \`vfs.applyFrom\` (\`driveOutput\`).
 * - O(1) CoW \`fork\` cloning a child PID sharing \`checkpointRoot\` & \`ramRoot\` with zero bytes copied.
 * - Optional \`spawn\` \`packages\` (name -> content ref): mounted read-only at \`/pkg/<name>\` over the
 *   descriptor's own, as for a one-shot run. They are part of the process (\`stateRoot\`) and of
 *   every step's inputs, and a fork keeps them.
 * - Child processes: a job compiled with \`polls: 'io+fuel'\` that spawns a package command with a
 *   stoppable build gets a process \`<pid>.<child pid>\` of its own (\`command\`), which runs in fuel
 *   slices like its parent. Its budget comes out of what the parent has left, its parent's
 *   \`waitpid\` waits for it, and its parent goes on in the fact where it ends. Input and signals
 *   sent to a job reach its foreground chain: the children it waits for.
 * - Pipes between processes (\`pipes\`): a child process's standard streams may be pipe ends. Each
 *   pipe holds up to 64 KiB and knows which processes hold its read and write ends. A read of an
 *   empty pipe, or a write to a full one, waits (\`waitReason: 'pipe'\`) while another process holds
 *   the other end, and the processes holding a pipe go on in the fact that changes it. A process
 *   that ends lets go of its ends: its readers then read end of file.
 */

export const PROC_TREE_FORMAT = 'chronolog-proc-tree/v1';
export const PROC_SPEC_FORMAT = 'chronolog-proc-spec/v1';
const MAX_PROCS = 256;
const MAX_INBOX = 128;
const MAX_REMEMBERED = 128;

/**
 * Remember a consumed continuation step. Each is numbered in the order it was consumed, and the
 * oldest beyond \`max\` are forgotten by that number (then by id), never by the order an object's
 * keys come in: a state kept in memory and the same state read back from storage list its keys
 * differently, and must forget the same steps. A step remembered as \`true\` (older states) is
 * older than every numbered one.
 */
function rememberConsumedStep(steps, id, max) {
  let last = 0;
  for (const key of Object.keys(steps)) if (typeof steps[key] === 'number' && steps[key] > last) last = steps[key];
  steps[id] = last + 1;
  const keys = Object.keys(steps);
  if (keys.length <= max) return;
  const order = key => (typeof steps[key] === 'number' ? steps[key] : 0);
  keys.sort((a, b) => order(a) - order(b) || (a < b ? -1 : a > b ? 1 : 0));
  for (let i = 0; i < keys.length - max; i++) delete steps[keys[i]];
}

/** Whether a step was consumed (\`true\` in older states, its number since). */
function consumedStep(steps, id) {
  return Object.hasOwn(steps, id) && steps[id] !== false && steps[id] != null;
}
const PID_RE = /^[A-Za-z0-9._-]{1,64}$/u;
/** The PID past the last one a job's tree gives (Linux's \`PID_MAX_LIMIT\`). */
const PID_MAX = 4194304;
/** Descriptors beyond its standard streams a process child can be passed. */
const MAX_PASSED_FDS = 16;
// Quanta one fact may run beyond its first: children started and parents woken by a child's end.
const MAX_CHAINED_QUANTA = 8;
const MAX_PIPES = 64;
const PIPE_ID_RE = /^[A-Za-z0-9._-]{1,64}:[0-9]{1,6}$/u;
const CAS_REF_RE = /^cas:sha256-[a-f0-9]{64}$/;
const PIPE_CAPACITY = 65536;
const SIGXCPU = 24;
const PERMISSION_KINDS = ['compute', 'deliver', 'signal', 'fork'];

// The signals a terminal's keys raise (^C, ^\\): typed input the tty turns into a signal, so whoever
// may type into a process may send them, as the line discipline does for its own ISIG characters.
const TERMINAL_SIGNALS = new Set(['SIGINT', 'SIGQUIT']);

/** The process with \`tx\`'s input last in its stream (\`lastInput\`). */
const withInput = (proc, tx) => ({ ...proc, lastInput: tx.opId });

const SIGNAL_NUMBERS = {
  SIGHUP: 1,
  SIGINT: 2,
  SIGQUIT: 3,
  SIGKILL: 9,
  SIGUSR1: 10,
  SIGUSR2: 12,
  SIGTERM: 15,
  SIGWINCH: 28,
};

function parseTty(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const cols = Number.isSafeInteger(raw.cols) && raw.cols > 0 ? Math.min(512, raw.cols) : 80;
  const rows = Number.isSafeInteger(raw.rows) && raw.rows > 0 ? Math.min(256, raw.rows) : 24;
  return {
    cols,
    rows,
    ...(raw.raw === true ? { raw: true } : {}),
    ...(raw.echo === true ? { echo: true } : {}),
    ...(raw.blockingStdin === false ? { blockingStdin: false } : {}),
  };
}

// The guest owns its terminal mode: publish what the last quantum left so terminals can follow it.
function withMode(tty, mode) {
  if (!tty || !mode || typeof mode !== 'object') return tty;
  return parseTty({ cols: tty.cols, rows: tty.rows, raw: mode.raw === true, echo: mode.echo === true,
    ...(tty.blockingStdin === false ? { blockingStdin: false } : {}) });
}

function normalizeState(state) {
  if (!state || typeof state !== 'object' || state.format !== PROC_TREE_FORMAT) {
    return {
      format: PROC_TREE_FORMAT,
      drive: 'vfs',
      procs: {},
      order: [],
      driveOutput: null,
    };
  }
  return {
    format: PROC_TREE_FORMAT,
    drive: typeof state.drive === 'string' ? state.drive : 'vfs',
    procs: { ...(state.procs || {}) },
    order: Array.isArray(state.order) ? state.order.slice() : [],
    driveOutput: null,
    // Only a tree with pipes between processes keeps them.
    ...(state.pipes && typeof state.pipes === 'object' && Object.keys(state.pipes).length > 0 ? { pipes: { ...state.pipes } } : {}),
  };
}

function principalOf(tx) {
  return typeof tx.account === 'string' && tx.account !== '' ? tx.account : String(tx.author);
}

function canWrite(ctx, tx) {
  if (tx.guest !== undefined) return true;
  const cfg = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
  if (cfg.allowPublicWrite === true) return true;
  return ctx.can('writer', tx.author);
}

function parseRule(raw, fallback) {
  if (raw === undefined || raw === null) return fallback;
  if (raw === 'owner' || raw === 'writers' || raw === 'members' || raw === 'admins' || raw === 'anyone') return raw;
  if (typeof raw === 'object' && !Array.isArray(raw) && Array.isArray(raw.principals)) {
    const list = raw.principals.filter(p => typeof p === 'string' && p.length > 0).slice(0, 64);
    return { principals: list };
  }
  return null;
}

function checkPermission(rule, proc, tx, ctx) {
  if (ctx.can('administrator', tx.author)) return true;
  const who = principalOf(tx);
  if (rule === 'anyone') return true;
  if (rule === 'owner') return who === proc.owner || tx.author === proc.ownerKey;
  if (rule === 'writers') return canWrite(ctx, tx);
  // A member that may write: never a guest, whatever the log lets guests write
  if (rule === 'members') return tx.guest === undefined && ctx.can('writer', tx.author);
  if (rule === 'admins') return false;
  if (rule && typeof rule === 'object' && Array.isArray(rule.principals)) {
    return rule.principals.includes(who) || rule.principals.includes(String(tx.author));
  }
  return false;
}

function resolveDescriptor(ctx, requested) {
  const list = ctx.config && ctx.config.derive && Array.isArray(ctx.config.derive.descriptors)
    ? ctx.config.derive.descriptors
    : [];
  if (typeof requested === 'string' && requested.length > 0) {
    return list.includes(requested) ? requested : null;
  }
  return typeof list[0] === 'string' ? list[0] : null;
}

function parseHalt(raw) {
  const h = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const mode = h.mode === 'runToCompletion' ? 'runToCompletion' : 'quantum';
  const fuelPolicy = h.fuelPolicy === 'per-transition' ? 'per-transition' : 'lifetime';
  const maxFuel = Number.isSafeInteger(h.maxFuel) && h.maxFuel > 0 ? h.maxFuel : 1_000_000;
  const quantumFuel = mode === 'runToCompletion'
    ? maxFuel
    : (Number.isSafeInteger(h.quantumFuel) && h.quantumFuel > 0 ? Math.min(h.quantumFuel, maxFuel) : Math.min(50_000, maxFuel));
  const onSuspend = h.onSuspend === 'abort' ? 'abort' : 'checkpoint';
  return { mode, fuelPolicy, maxFuel, quantumFuel, onSuspend };
}

// Missing fields inherit the ceiling. Empty arrays revoke a capability.
// Treat paths as complete segments so /mnt/bot cannot match /mnt/bot-2.
function attenuate(ceiling, request) {
  if (request === undefined) return ceiling;
  if (!request || typeof request !== 'object' || Array.isArray(request) ||
      Object.keys(request).some(k => !['vfsAllow', 'topicWrites', 'fuelBudget'].includes(k))) return null;
  const result = { ...ceiling };
  for (const kind of ['vfsAllow', 'topicWrites']) {
    if (request[kind] === undefined) continue;
    const list = request[kind];
    if (!Array.isArray(list) || list.length > 64) return null;
    const values = [];
    for (let value of list) {
      if (typeof value !== 'string' || !value || value.length > 1024) return null;
      if (kind === 'vfsAllow') {
        value = value.replace(/\\/$/u, '');
        if (!(value === '/mnt' || value.startsWith('/mnt/')) || value.includes('\\0') || value.includes('\\\\') ||
            value.slice(1).split('/').some(p => !p || p === '.' || p === '..' || p.length > 255)) return null;
        if (ceiling.vfsAllow && !ceiling.vfsAllow.some(p => value === p || value.startsWith(p + '/'))) return null;
      } else if (!/^[A-Za-z0-9_.-]+(?:\\/[A-Za-z0-9_.-]+)*$/u.test(value) ||
                 (ceiling.topicWrites && !ceiling.topicWrites.includes(value))) return null;
      if (!values.includes(value)) values.push(value);
    }
    result[kind] = values.sort();
  }
  if (request.fuelBudget !== undefined) {
    if (!Number.isSafeInteger(request.fuelBudget) || request.fuelBudget < 1 ||
        (ceiling.fuelBudget !== undefined && request.fuelBudget > ceiling.fuelBudget)) return null;
    result.fuelBudget = request.fuelBudget;
  }
  return result;
}

// Read-only \`/pkg/<name>\` mounts, as a one-shot run's input packages: name -> content ref.
const PKG_NAME_RE = /^[A-Za-z0-9._+-]{1,64}$/u;
const MAX_PACKAGES = 256;

function parsePackages(raw) {
  if (raw === undefined) return null;
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined;
  const names = Object.keys(raw).sort();
  if (names.length > MAX_PACKAGES) return undefined;
  const out = {};
  for (const name of names) {
    if (!PKG_NAME_RE.test(name) || typeof raw[name] !== 'string' || !CHECKPOINT_REF.test(raw[name])) return undefined;
    out[name] = raw[name];
  }
  return names.length > 0 ? out : null;
}

const STEP_HISTORY_LIMIT = 64;
const STEP_STDOUT_LIMIT = 8192;
const CHECKPOINT_REF = /^cas:sha256-[a-f0-9]{64}$/;

function boundedStdout(raw) {
  if (typeof raw !== 'string') return '';
  return raw.length > STEP_STDOUT_LIMIT ? raw.slice(-STEP_STDOUT_LIMIT) : raw;
}

function stepRecord(proc, tx) {
  return { step: proc.step, stepId: tx.opId, checkpointRoot: proc.checkpointRoot,
    ramRoot: proc.ramRoot, frame: proc.frame, stdout: boundedStdout(proc.stdout), timeMs: proc.lastTimeMs };
}

function rememberStep(proc, tx) {
  proc.stepHistory = [...(proc.stepHistory ?? []).slice(1 - STEP_HISTORY_LIMIT), stepRecord(proc, tx)];
}

/** A drive write a process may stage: within its scope, \`writeTree\`'s files all below its path, a \`move\`'s both ends. */
function canStageDriveCommand(c, allowed) {
  const args = c?.arguments;
  const paths = c?.command === 'move' ? [args?.from, args?.to]
    : ['writeFile', 'writeTree', 'delete', 'mkdir'].includes(c?.command) ? [args?.path] : null;
  return paths !== null && paths.every(path => typeof path === 'string' &&
    path.startsWith('/') && !path.includes('\\0') && !path.includes('\\\\') &&
    !path.slice(1).split('/').some(part => !part || part === '.' || part === '..' || part.length > 255) &&
    (allowed === undefined || allowed.some(prefix => '/mnt' + path === prefix || ('/mnt' + path).startsWith(prefix + '/'))));
}

function stageWrites(cur, ran, tx) {
  const topics = ran.proc.capabilities?.topicWrites;
  // Several processes may run in one fact (a job and its children): their writes apply in order.
  if (ran.driveCommands.length > 0) {
    const before = cur.driveOutput?.opId === tx.opId ? cur.driveOutput.commands : [];
    cur.driveOutput = { opId: tx.opId, commands: [...before, ...ran.driveCommands], ...(topics ? { topics } : {}) };
  }
  if (ran.writes) {
    const before = cur.staged?.opId === tx.opId ? cur.staged.topics : {};
    const merged = { ...before };
    for (const [topic, list] of Object.entries(ran.writes)) merged[topic] = [...(merged[topic] ?? []), ...list];
    cur.staged = { opId: tx.opId, topics: merged };
  }
}

function computeProcRoot(p) {
  return sha256(JSON.stringify({
    pid: p.pid,
    status: p.status,
    lifecycle: p.lifecycle,
    incarnation: p.incarnation,
    step: p.step,
    checkpointRoot: p.checkpointRoot,
    ramRoot: p.ramRoot,
    exitCode: p.exitCode,
    inboxLen: p.inbox.length,
    waitReason: p.waitReason,
    httpRequest: p.httpRequest ?? null,
    capabilities: p.capabilities ?? {},
    ...(p.packages ? { packages: p.packages } : {}),
  }));
}

// The caller chooses whether it needs this exact process state. A plain key
// still appends, and inputAfter independently constrains the typed stream.
function checkExpectedProcess(proc, expected) {
  if (expected === undefined) return null;
  if (!expected || typeof expected !== 'object' || Array.isArray(expected) ||
      !Number.isSafeInteger(expected.incarnation) || expected.incarnation < 1 ||
      typeof expected.stateRoot !== 'string' || !/^[a-f0-9]{64}$/.test(expected.stateRoot)) {
    return { ok: false, code: 'proc:invalid_process_expectation' };
  }
  if (expected.incarnation !== proc.incarnation || expected.stateRoot !== proc.stateRoot) {
    return { ok: false, code: 'proc:state_moved' };
  }
  return null;
}

function matchesFence(proc, fence) {
  return proc.pendingContinuation && fence && typeof fence === 'object' &&
    fence.incarnation === proc.incarnation &&
    fence.expectedCheckpointRoot === proc.checkpointRoot &&
    fence.consumedStepId === proc.pendingContinuation.stepId &&
    !consumedStep(proc.consumedSteps, fence.consumedStepId);
}

// Only the process owner releases its HTTP request: their own tab asks them,
// fetches, and records the decision and the observation in one receipt. The
// receipt is signed by the fact that delivers it and names that device as its
// \`signer\`. Administrators get no special standing here, so no device runs
// requests on behalf of other members.
export const HTTP_RECEIPT_FORMAT = 'chronolog-http-response/v2';
const HTTP_RECEIPT_KEYS = ['format', 'id', 'requestDigest', 'origin', 'approval', 'via', 'fetchedAtMs', 'signer', 'logId',
  'status', 'sha256', 'headers', 'base64', 'bodyRef', 'content', 'error'];
// A refusal is the owner's \`denied\` or the gateway's \`invalid\` (a request it
// would not show); fetch errors follow an approval.
const HTTP_REFUSALS = ['denied', 'invalid'];
const HTTP_FETCH_ERRORS = ['blocked', 'network', 'timeout', 'redirect', 'too_large', 'rate_limited', 'uncertain'];

/** The lower-cased scheme and authority of an \`https:\` request URL, as the gateway shows it in its prompt. */
export function httpRequestOrigin(url) {
  const m = typeof url === 'string' ? /^https:\\/\\/([^/?#\\\\]+)/u.exec(url) : null;
  return m ? 'https://' + m[1].toLowerCase() : null;
}

function receiptData(input, request, tx, ctx) {
  try {
    const receipt = typeof input.data === 'string' ? JSON.parse(input.data) : input.data;
    if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt) ||
        Object.keys(receipt).some(k => !HTTP_RECEIPT_KEYS.includes(k)) ||
        receipt.format !== HTTP_RECEIPT_FORMAT || receipt.id !== input.requestId ||
        receipt.signer !== tx.author || receipt.logId !== ctx.logId || typeof ctx.logId !== 'string' ||
        receipt.requestDigest !== sha256('chronolog/http/request/v2:' + canonicalJson(request)) ||
        receipt.origin === null || receipt.origin !== httpRequestOrigin(request.url) ||
        !Number.isSafeInteger(receipt.fetchedAtMs) || receipt.fetchedAtMs < 0) return null;
    const observed = ['status', 'sha256', 'headers', 'base64', 'bodyRef', 'content'].filter(k => receipt[k] !== undefined);
    if (receipt.approval === 'denied') {
      if (!HTTP_REFUSALS.includes(receipt.error) || receipt.via !== undefined || observed.length > 0) return null;
    } else if (receipt.approval === 'once' || receipt.approval === 'origin') {
      if (receipt.via !== 'direct' && receipt.via !== 'tendriller-relay') return null;
      if (receipt.error !== undefined) {
        if (!HTTP_FETCH_ERRORS.includes(receipt.error) || observed.length > 0) return null;
      } else {
        if (!Number.isSafeInteger(receipt.status) || receipt.status < 100 || receipt.status > 599 ||
            !/^[a-f0-9]{64}$/u.test(receipt.sha256) ||
            (receipt.headers !== undefined && (!receipt.headers || typeof receipt.headers !== 'object' || Array.isArray(receipt.headers) ||
              Object.values(receipt.headers).some(v => typeof v !== 'string')))) return null;
        if (receipt.bodyRef !== undefined) {
          if (receipt.base64 !== undefined || !/^cas:sha256-[0-9a-f]{64}$/u.test(receipt.bodyRef) ||
              receipt.bodyRef !== 'cas:sha256-' + (receipt.content?.hash ?? receipt.content?.id)) return null;
        } else if (typeof receipt.base64 !== 'string' || receipt.base64.length > 5464 || receipt.content !== undefined) return null;
      }
    } else return null;
    return canonicalJson(receipt, { maxBytes: 16384, maxNodes: 65536, maxDepth: 32 });
  } catch { return null; }
}

function ended(proc) {
  return proc.status === 'exited' || proc.status === 'killed';
}

function reservedFuel(proc) {
  return BigInt(proc.reserved ?? '0');
}

// The fuel a process may use over its life, or null when each step renews it (\`per-transition\`).
function lifetimeLimit(proc) {
  const budget = proc.capabilities?.fuelBudget;
  if (budget !== undefined) return BigInt(budget);
  return proc.halt.fuelPolicy === 'lifetime' && reservedFuel(proc) > 0n ? BigInt(proc.halt.maxFuel) : null;
}

function stderrDelta(proc, out) {
  const before = typeof proc.stderr === 'string' ? proc.stderr : '';
  return typeof out.stderr === 'string' && out.stderr.startsWith(before) ? out.stderr.slice(before.length) : '';
}

// A process and the children it waits for, down to the one that runs: the foreground chain that
// terminal input and signals sent to a job reach.
function foreground(cur, proc) {
  const chain = [proc];
  let p = proc;
  for (let i = 0; i < 16 && p.status === 'waiting' && p.waitReason === 'child' && Number.isSafeInteger(p.waitPid); i++) {
    const child = cur.procs[p.pid + '.' + p.waitPid];
    if (!child || ended(child)) break;
    chain.push(child);
    p = child;
  }
  return chain;
}

function queueSignal(proc, sig, signo, tx, nowMs) {
  const next = {
    ...proc,
    lastSignal: sig,
    inbox: [{ kind: 'signal', signal: sig, signo, author: principalOf(tx), opId: tx.opId, timestampMs: nowMs }, ...proc.inbox].slice(0, MAX_INBOX),
    lastTimeMs: nowMs,
  };
  next.stateRoot = computeProcRoot(next);
  return next;
}

function killProc(existing, sig, signo, nowMs) {
  const killed = {
    ...existing,
    status: 'killed',
    waitReason: null,
    waitPid: null,
    httpRequest: null,
    openFds: [],
    lastSignal: sig,
    signal: signo,
    exitCode: 128 + signo,
    pendingContinuation: null,
    nextDeadlineMs: null,
    checkpointRoot: null,
    ...(existing.lifecycle === 'ephemeral' ? { stepHistory: [] } : {}),
    lastTimeMs: nowMs,
    step: existing.step + 1,
  };
  killed.stateRoot = computeProcRoot(killed);
  return killed;
}

// Kill a process and the child processes below it; its parent, if it waits, learns how it ended.
function killGroup(cur, pid, sig, signo, tx, ctx, events, chain) {
  const nowMs = Number(tx.authorTimestampMs || 0);
  const changed = new Set();
  const kill = p => {
    cur.procs[p.pid] = killProc(p, sig, signo, nowMs);
    events.push({ type: 'proc.killed', payload: { pid: p.pid, signal: sig, exitCode: 128 + signo } });
    // It lets go of its pipe ends.
    for (const id of applyPipes(cur, cur.procs[p.pid], null)) changed.add(id);
    for (const c of p.children) {
      const child = cur.procs[c];
      if (child && child.command && !ended(child)) kill(child);
    }
  };
  kill(cur.procs[pid]);
  const woke = wakePipes(cur, [...changed].sort(), pid, tx, ctx, events, chain);
  if (!woke.ok) return woke;
  return reap(cur, cur.procs[pid], tx, ctx, events, chain);
}

// Run a quantum of a process the fact did not name (a child it started, a parent it woke) and
// what follows from it. A child that used its budget ends with SIGXCPU, as an inline child does.
function runChained(cur, proc, tx, ctx, events, chain) {
  if (chain.left <= 0) return { ok: true };
  chain.left--;
  return runAndSettle(cur, proc, tx, ctx, {}, events, chain);
}

// Run a quantum of a stored process and settle what follows from it in the same fact.
function runAndSettle(cur, proc, tx, ctx, opts, events, chain) {
  const ran = runOneQuantum(cur, proc, tx, ctx, opts);
  if (!ran.ok) {
    if (proc.command && (ran.code === 'proc:fuel_budget' || ran.code === 'proc:wasi:wasm_continuation_fuel_exhausted')) {
      return killGroup(cur, proc.pid, 'SIGXCPU', SIGXCPU, tx, ctx, events, chain);
    }
    return ran;
  }
  cur.procs[proc.pid] = ran.proc;
  events.push(ran.event);
  stageWrites(cur, ran, tx);
  return afterQuantum(cur, ran, tx, ctx, events, chain);
}

// What a process's quantum leads to in the same fact: its output reaches its parent, terminal
// signals reach the chain that waits on it, the children it started run, and its end wakes the
// parent waiting for it.
function afterQuantum(cur, ran, tx, ctx, events, chain) {
  const self = ran.proc;
  const out = ran.out;
  // A step given up changed no pipe and started nothing.
  if (out.rewound === true) return { ok: true };
  const pipesChanged = applyPipes(cur, self, out);
  numberPids(cur, self, out);
  const nowMs = Number(tx.authorTimestampMs || 0);
  if (self.command && self.parentPid !== null && cur.procs[self.parentPid] && !ended(cur.procs[self.parentPid])) {
    const shown = typeof out.stdoutDelta === 'string' ? out.stdoutDelta : '';
    if (shown || ran.stderrDelta) forwardOutput(cur, self, shown, ran.stderrDelta, tx);
  }
  const signals = Array.isArray(out.ttySignals) ? out.ttySignals.filter(n => Number.isSafeInteger(n) && n > 0 && n < 65) : [];
  for (let p = self, i = 0; signals.length > 0 && p.command && p.parentPid !== null && i < 16; i++) {
    const parent = cur.procs[p.parentPid];
    if (!parent || ended(parent) || parent.waitReason !== 'child' || parent.waitPid !== p.guestPid) break;
    let next = parent;
    for (const signo of signals) next = queueSignal(next, signalName(signo), signo, tx, nowMs);
    cur.procs[parent.pid] = next;
    p = next;
  }
  // Every child it started holds its pipe ends before any of them runs.
  const children = [];
  for (const spawn of Array.isArray(out.spawned) ? out.spawned : []) {
    const started = startChild(cur, cur.procs[self.pid], spawn, tx, ctx, events, chain);
    if (!started.ok) return started;
    if (started.pid !== undefined) children.push(started.pid);
  }
  for (const pid of children) {
    const child = cur.procs[pid];
    if (!child || ended(child) || child.step !== 0) continue;
    const ran = runChained(cur, child, tx, ctx, events, chain);
    if (!ran.ok) return ran;
  }
  const woke = wakePipes(cur, pipesChanged, self.pid, tx, ctx, events, chain);
  if (!woke.ok) return woke;
  if (ended(cur.procs[self.pid])) return reap(cur, cur.procs[self.pid], tx, ctx, events, chain);
  return { ok: true };
}

// A fork joins every pipe between processes its process holds an end of, at the same ends.
function holdPipesOf(cur, from, to) {
  for (const id of Object.keys(cur.pipes ?? {}).sort()) {
    const pipe = cur.pipes[id];
    const add = list => list.includes(from) && !list.includes(to) ? [...list, to].sort() : list;
    cur.pipes[id] = { ...pipe, readers: add(pipe.readers), writers: add(pipe.writers) };
  }
}

// A process of a job's tree sees the PIDs the tree numbers: its own (1 for the job), its parent's
// (0 for the job) and the next one the tree gives, past every PID its processes have given.
function procIdsFor(cur, proc) {
  const leader = cur.procs[proc.group ?? proc.pid];
  const floor = leader?.nextGuestPid;
  if (proc.guestPid === undefined && floor === undefined) return null;
  const pid = proc.guestPid ?? 1;
  const ppid = proc.guestPid === undefined ? 0 : (cur.procs[proc.parentPid]?.guestPid ?? 1);
  return { pid, ppid, nextPid: Math.max(floor ?? 2, pid + 1) };
}

// The tree's next PID once a process's quantum has given some.
function numberPids(cur, self, out) {
  if (!Number.isSafeInteger(out.nextPid) || out.nextPid < 2 || out.nextPid > PID_MAX) return;
  const leaderPid = self.group ?? self.pid;
  const leader = cur.procs[leaderPid];
  if (!leader || (leader.nextGuestPid ?? 2) >= out.nextPid) return;
  cur.procs[leaderPid] = { ...leader, nextGuestPid: out.nextPid };
}

function signalName(signo) {
  return Object.keys(SIGNAL_NUMBERS).find(name => SIGNAL_NUMBERS[name] === signo) ?? 'SIG' + signo;
}

// A child's output joins its parent's streams: shown at once, and kept when the parent next runs.
function forwardOutput(cur, child, shown, err, tx) {
  const p = cur.procs[child.parentPid];
  const inbox = p.inbox.slice();
  for (const [fd, data] of [[1, shown], [2, err]]) {
    if (!data) continue;
    const last = inbox.length > 0 ? inbox[inbox.length - 1] : null;
    if (last && last.kind === 'output' && last.fd === fd) inbox[inbox.length - 1] = { ...last, data: last.data + data };
    else inbox.push({ kind: 'output', fd, data });
  }
  const parent = { ...p, inbox };
  parent.stateRoot = computeProcRoot(parent);
  cur.procs[p.pid] = parent;
  // Every process above it that waits shows it too: a terminal follows the job it started.
  for (let c = child, i = 0; shown && c.parentPid !== null && i < 16; i++) {
    const a = cur.procs[c.parentPid];
    if (!a || ended(a)) break;
    cur.procs[a.pid] = { ...a, stdoutDelta: (a.deltaOp === tx.opId ? a.stdoutDelta : '') + shown, deltaOp: tx.opId };
    c = cur.procs[a.pid];
  }
}

// Start a child a quantum spawned as a process. Its budget is its package's when less than what
// the parent has left, else the rest; a parent with a lifetime budget sets it aside until the
// child ends and then pays what the child used.
function startChild(cur, parent, spawn, tx, ctx, events, chain) {
  if (!spawn || typeof spawn !== 'object' || !Number.isSafeInteger(spawn.pid) || spawn.pid < 2 ||
      typeof spawn.command !== 'string' || !PKG_NAME_RE.test(spawn.command) || !Array.isArray(spawn.argv) ||
      typeof spawn.cwd !== 'string' || !spawn.env || typeof spawn.env !== 'object' ||
      (spawn.maxFuel !== undefined && !(Number.isSafeInteger(spawn.maxFuel) && spawn.maxFuel > 0))) {
    return { ok: false, code: 'proc:invalid_spawn' };
  }
  // Its descriptors that are pipe ends (standard streams, or passed from 4 on): ends of pipes its parent holds.
  const stdio = spawn.stdio === undefined ? [] : spawn.stdio;
  if (!Array.isArray(stdio) || stdio.length > 3 + MAX_PASSED_FDS || !stdio.every((s, i) => s && typeof s === 'object' &&
      Number.isSafeInteger(s.fd) && ((s.fd >= 0 && s.fd <= 2) || (s.fd >= 4 && s.fd < 1024)) && stdio.findIndex(o => o.fd === s.fd) === i &&
      (s.end === 'read' || s.end === 'write') && typeof s.pipe === 'string' && cur.pipes?.[s.pipe] !== undefined &&
      (cur.pipes[s.pipe].readers.includes(parent.pid) || cur.pipes[s.pipe].writers.includes(parent.pid) || s.pipe.startsWith(parent.pid + ':')))) {
    return { ok: false, code: 'proc:invalid_spawn' };
  }
  const pid = parent.pid + '.' + spawn.pid;
  if (!PID_RE.test(pid)) return { ok: false, code: 'proc:invalid_pid' };
  if (cur.procs[pid] !== undefined) return { ok: false, code: 'proc:pid_exists' };
  const nowMs = Number(tx.authorTimestampMs || 0);
  const limit = lifetimeLimit(parent) ?? (parent.halt.fuelPolicy === 'lifetime' ? BigInt(parent.halt.maxFuel) : null);
  const left = limit === null ? BigInt(parent.halt.maxFuel) : limit - BigInt(parent.fuelUsed) - reservedFuel(parent);
  const own = spawn.maxFuel !== undefined && BigInt(spawn.maxFuel) < left;
  const budget = own ? BigInt(spawn.maxFuel) : left;
  let child = {
    specFormat: PROC_SPEC_FORMAT,
    pid,
    parentPid: parent.pid,
    children: [],
    owner: parent.owner,
    ownerKey: parent.ownerKey,
    descriptorRef: parent.descriptorRef,
    programRef: null,
    command: spawn.command,
    guestPid: spawn.pid,
    group: parent.group ?? parent.pid,
    ownBudget: own,
    // What the parent sets aside for it: nothing when the parent's budget renews each step.
    reservation: limit === null || budget <= 0n ? '0' : budget.toString(),
    reserved: '0',
    lifecycle: parent.lifecycle,
    halt: { mode: 'quantum', fuelPolicy: 'lifetime', maxFuel: Math.max(1, Number(budget)),
      quantumFuel: Math.max(1, Math.min(parent.halt.quantumFuel, Number(budget))), onSuspend: 'checkpoint' },
    capabilities: { ...(parent.capabilities ?? {}), fuelBudget: Math.max(0, Number(budget)) },
    ...(parent.packages ? { packages: parent.packages } : {}),
    permissions: parent.permissions,
    entry: '_start',
    wasi: true,
    args: [],
    argv: spawn.argv.map(String),
    env: Object.fromEntries(Object.entries(spawn.env).map(([k, v]) => [k, String(v)])),
    cwd: spawn.cwd.startsWith('/') ? spawn.cwd : '/mnt',
    tty: parent.tty,
    initialStdin: '',
    ...(stdio.length > 0 ? { stdio: stdio.map(s => ({ fd: s.fd, pipe: s.pipe, end: s.end })) } : {}),
    status: 'running',
    waitReason: null,
    waitPid: null,
    httpRequest: null,
    fuelUsed: '0',
    openFds: [],
    incarnation: 1,
    step: 0,
    checkpointRoot: null,
    ramRoot: null,
    stepHistory: [],
    pendingContinuation: null,
    consumedSteps: {},
    inbox: [],
    stdout: '',
    stdoutDelta: '',
    stderr: '',
    frame: null,
    resultValue: null,
    exitCode: null,
    signal: null,
    lastSignal: null,
    nextDeadlineMs: null,
    vmgenid: sha256('vmgenid:' + pid + ':' + tx.opId),
    createdAtMs: nowMs,
    lastTimeMs: nowMs,
    stateRoot: null,
  };
  rememberStep(child, tx);
  child.stateRoot = computeProcRoot(child);
  cur.procs[parent.pid] = { ...parent, children: [...parent.children, pid],
    reserved: (reservedFuel(parent) + BigInt(child.reservation)).toString() };
  cur.procs[pid] = child;
  cur.order.push(pid);
  for (const s of stdio) {
    const pipe = cur.pipes[s.pipe];
    const list = s.end === 'read' ? pipe.readers : pipe.writers;
    if (!list.includes(pid)) putPipe(cur, s.pipe, { ...pipe, [s.end === 'read' ? 'readers' : 'writers']: [...list, pid].sort() });
  }
  events.push({ type: 'proc.spawned', payload: { pid, parentPid: parent.pid, lifecycle: child.lifecycle, haltMode: 'quantum', command: spawn.command } });
  // Nothing left for it: it ends before it starts, as a program over its budget does.
  if (budget <= 0n) return killGroup(cur, pid, 'SIGXCPU', SIGXCPU, tx, ctx, events, chain);
  return { ok: true, pid };
}

// A child process ended: its parent learns how (a wait status, as \`waitpid\` reports it), gets
// back what it set aside and pays what the child used. A child that used a budget it shared with
// its parent leaves the parent none: the parent ends with it. A parent waiting for it goes on.
function reap(cur, child, tx, ctx, events, chain) {
  if (!child.command || child.parentPid === null) return { ok: true };
  const parent = cur.procs[child.parentPid];
  if (!parent || ended(parent)) return { ok: true };
  const nowMs = Number(tx.authorTimestampMs || 0);
  const signo = Number.isSafeInteger(child.signal) && child.signal > 0 ? child.signal : 0;
  const status = signo > 0 ? signo & 0x7f : ((child.exitCode ?? 0) & 255) << 8;
  let next = {
    ...parent,
    inbox: [...parent.inbox, { kind: 'child', pid: child.guestPid, status, opId: tx.opId, timestampMs: nowMs }],
    reserved: (reservedFuel(parent) - BigInt(child.reservation ?? '0')).toString(),
    fuelUsed: (BigInt(parent.fuelUsed) + BigInt(child.fuelUsed)).toString(),
    lastTimeMs: nowMs,
  };
  next.stateRoot = computeProcRoot(next);
  cur.procs[parent.pid] = next;
  if (signo === SIGXCPU && !child.ownBudget) return killGroup(cur, parent.pid, 'SIGXCPU', SIGXCPU, tx, ctx, events, chain);
  if (next.status === 'waiting' && next.waitReason === 'child' && next.waitPid === child.guestPid) {
    return runChained(cur, next, tx, ctx, events, chain);
  }
  return { ok: true };
}

// Store a process changed by an action, and with \`step: true\` run its quantum in the same fact.
function stepIf(cur, proc, input, tx, ctx, events) {
  if (input.step === true) {
    if (!checkPermission(proc.permissions.compute, proc, tx, ctx)) {
      return { ok: false, code: 'proc:compute_denied' };
    }
    cur.procs[proc.pid] = proc;
    const ran = runAndSettle(cur, proc, tx, ctx, input, events, { left: MAX_CHAINED_QUANTA });
    if (!ran.ok) return ran;
    return { ok: true, state: cur, events };
  }
  cur.procs[proc.pid] = proc;
  return { ok: true, state: cur, events };
}

// Terminal input or a message for a job, delivered to the child process in its foreground.
function deliverTo(cur, target, kind, input, tx, ctx, nowMs) {
  if (target.httpRequest && input.step === true) return { ok: false, code: 'proc:http_pending' };
  if (target.inbox.length >= MAX_INBOX) return { ok: false, code: 'proc:inbox_full' };
  const data = typeof input.data === 'string' ? input.data : JSON.stringify(input.data ?? '');
  const proc = {
    ...target,
    inbox: [...target.inbox, { kind, data, author: principalOf(tx), opId: tx.opId, timestampMs: nowMs }],
    lastTimeMs: nowMs,
  };
  proc.stateRoot = computeProcRoot(proc);
  return stepIf(cur, proc, input, tx, ctx, [{ type: 'proc.delivered', payload: { pid: target.pid, kind, bytes: data.length } }]);
}

// The pipes between processes \`pid\` holds an end of, as its next step sees them.
function pipesFor(cur, pid) {
  const list = [];
  for (const id of Object.keys(cur.pipes ?? {}).sort()) {
    const pipe = cur.pipes[id];
    if (!pipe.readers.includes(pid) && !pipe.writers.includes(pid)) continue;
    list.push({ id, dataRef: pipe.data, readersElsewhere: pipe.readers.some(p => p !== pid), writersElsewhere: pipe.writers.some(p => p !== pid) });
  }
  return list;
}

// Store a pipe's next state: gone once no process holds an end of it (unless \`keep\`: a child
// started in this step is about to).
function putPipe(cur, id, pipe, keep = false) {
  const pipes = { ...(cur.pipes ?? {}) };
  if (!keep && pipe.readers.length === 0 && pipe.writers.length === 0) delete pipes[id];
  else pipes[id] = pipe;
  if (Object.keys(pipes).length > 0) cur.pipes = pipes;
  else delete cur.pipes;
}

// What a step of \`proc\` left of its pipes: their bytes, and the ends it still holds (none once it
// ended). The ids of the pipes whose bytes or holders changed.
function applyPipes(cur, proc, out) {
  const reported = Array.isArray(out?.pipes) ? out.pipes : [];
  const done = ended(proc);
  const seen = new Set();
  const changed = [];
  // The pipes children it started in this step get ends of.
  const passed = new Set((Array.isArray(out?.spawned) ? out.spawned : [])
    .flatMap(sp => Array.isArray(sp?.stdio) ? sp.stdio.map(st => st?.pipe) : []));
  const update = (id, data, bytes, read, write) => {
    const before = cur.pipes?.[id] ?? { data: null, bytes: 0, readers: [], writers: [] };
    const without = list => list.filter(p => p !== proc.pid);
    const next = {
      data,
      bytes,
      readers: read && !done ? [...without(before.readers), proc.pid].sort() : without(before.readers),
      writers: write && !done ? [...without(before.writers), proc.pid].sort() : without(before.writers),
    };
    if (canonicalJson(next) === canonicalJson(before) && cur.pipes?.[id] !== undefined) return;
    putPipe(cur, id, next, passed.has(id));
    changed.push(id);
  };
  for (const p of reported) {
    if (!p || typeof p !== 'object' || typeof p.id !== 'string' || !PIPE_ID_RE.test(p.id) || seen.has(p.id) ||
        !(p.dataRef === null || (typeof p.dataRef === 'string' && CAS_REF_RE.test(p.dataRef))) ||
        !Number.isSafeInteger(p.bytes) || p.bytes < 0 || p.bytes > PIPE_CAPACITY || (p.bytes === 0) !== (p.dataRef === null)) continue;
    // A process names only the pipes it holds, or new ones in its own scope.
    const held = cur.pipes?.[p.id] !== undefined && (cur.pipes[p.id].readers.includes(proc.pid) || cur.pipes[p.id].writers.includes(proc.pid));
    if (!held && !p.id.startsWith(proc.pid + ':')) continue;
    if (!held && Object.keys(cur.pipes ?? {}).length >= MAX_PIPES) continue;
    seen.add(p.id);
    update(p.id, p.dataRef, p.bytes, p.read === true, p.write === true);
  }
  for (const id of Object.keys(cur.pipes ?? {}).sort()) {
    const pipe = cur.pipes[id];
    if (!seen.has(id) && (pipe.readers.includes(proc.pid) || pipe.writers.includes(proc.pid))) update(id, pipe.data, pipe.bytes, false, false);
  }
  return changed;
}

// The processes holding a changed pipe that wait on one go on, in the same fact; past the chain's
// limit they are left ready to step.
function wakePipes(cur, changed, except, tx, ctx, events, chain) {
  const holders = new Set();
  for (const id of changed) {
    const pipe = cur.pipes?.[id];
    if (pipe) for (const pid of [...pipe.readers, ...pipe.writers]) if (pid !== except) holders.add(pid);
  }
  for (const pid of [...holders].sort()) {
    const proc = cur.procs[pid];
    if (!proc || proc.status !== 'waiting' || proc.waitReason !== 'pipe') continue;
    if (chain.left <= 0) {
      const ready = { ...proc, status: 'yielded', waitReason: 'quantum' };
      ready.stateRoot = computeProcRoot(ready);
      cur.procs[pid] = ready;
      continue;
    }
    const ran = runChained(cur, proc, tx, ctx, events, chain);
    if (!ran.ok) return ran;
  }
  return { ok: true };
}

function runOneQuantum(cur, proc, tx, ctx, opts) {
  const nowMs = Number(tx.authorTimestampMs || 0);
  const requestedFuel = Number.isSafeInteger(opts?.quantumFuel) && opts.quantumFuel > 0
    ? Math.min(opts.quantumFuel, proc.halt.maxFuel)
    : proc.halt.quantumFuel;
  const capabilities = proc.capabilities ?? {};
  const budget = capabilities.fuelBudget;
  // Fuel set aside for running child processes is not this process's to use.
  const limit = lifetimeLimit(proc);
  const quantumFuel = limit === null ? requestedFuel : Math.min(requestedFuel, Number(limit - BigInt(proc.fuelUsed) - reservedFuel(proc)));
  if (!(quantumFuel > 0)) return { ok: false, code: 'proc:fuel_budget' };
  const deliveries = proc.inbox.slice();
  const pipes = pipesFor(cur, proc.pid);
  const procIds = procIdsFor(cur, proc);
  const driveState = typeof ctx.topic === 'function' ? ctx.topic(cur.drive) : undefined;
  const context = driveState != null ? { drive: driveState } : {};
  const out = derive({
    fn: proc.descriptorRef,
    inputs: {
      quantum: {
        inspect: true,
        ...capabilities,
        entry: proc.entry,
        args: proc.args,
        ...(proc.command ? { command: proc.command } : {}),
        ...(proc.wasi ? { wasi: true, argv: proc.argv, env: proc.env, cwd: proc.cwd, ...(proc.tty ? { tty: proc.tty } : {}), ...(proc.checkpointRoot === null && proc.initialStdin ? { stdin: proc.initialStdin } : {}) } : {}),
        // What names the pipes it shares with its children, the pipes it holds, and a new child's pipe streams.
        ...(proc.wasi ? { pipeScope: proc.pid } : {}),
        ...(pipes.length > 0 ? { pipes } : {}),
        // Its PID and its parent's as the job's tree numbers them, and the next PID the tree gives.
        ...(procIds !== null ? { procIds } : {}),
        ...(proc.checkpointRoot === null && Array.isArray(proc.stdio) && proc.stdio.length > 0 ? { stdio: proc.stdio } : {}),
        fuelPolicy: proc.halt.fuelPolicy,
        maxFuel: proc.halt.maxFuel,
        quantumFuel,
        ...(proc.checkpointRoot !== null ? { checkpointRoot: proc.checkpointRoot } : {}),
        ...(deliveries.length > 0 ? { deliveries } : {}),
      },
      // The packages are inputs: a replay or a fork reads the same \`/pkg\` bytes.
      ...(proc.packages ? { packages: proc.packages } : {}),
      timeMs: nowMs,
      intentId: tx.opId,
    },
    context,
  });
  if (!out || out.rejected !== undefined) {
    return { ok: false, code: 'proc:' + String(out?.rejected ?? 'quantum_failed') };
  }
  if (typeof out.cumulativeFuelUsed !== 'string' || !/^[0-9]+$/.test(out.cumulativeFuelUsed) ||
      !Number.isSafeInteger(out.quantumFuelUsed) || out.quantumFuelUsed < 0) return { ok: false, code: 'proc:invalid_fuel' };
  const actual = BigInt(out.cumulativeFuelUsed);
  const accounted = BigInt(proc.fuelUsed) + BigInt(out.quantumFuelUsed);
  // Checkpoint rewind restores memory, not the process capability's fuel ledger.
  const fuelUsed = actual > accounted ? actual : accounted;
  if (budget !== undefined && fuelUsed > BigInt(budget)) return { ok: false, code: 'proc:fuel_budget' };
  const next = {
    ...proc,
    inbox: [],
    httpRequest: null,
    fuelUsed: fuelUsed.toString(),
    openFds: out.status === 'suspended' && Array.isArray(out.openFds) ? out.openFds : [],
    step: proc.step + 1,
    lastTimeMs: nowMs,
    ramRoot: typeof out.memoryRoot === 'string' ? out.memoryRoot : proc.ramRoot,
    stdout: typeof out.stdout === 'string' ? out.stdout : proc.stdout,
    // What a terminal shows of this fact: also what processes before it in the fact showed here.
    stdoutDelta: (proc.deltaOp === tx.opId ? proc.stdoutDelta : '') + (typeof out.stdoutDelta === 'string' ? out.stdoutDelta : ''),
    deltaOp: tx.opId,
    stderr: typeof out.stderr === 'string' ? out.stderr : proc.stderr,
    frame: out.frame !== undefined ? out.frame : (proc.frame ?? null),
    tty: withMode(proc.tty, out.tty),
  };
  const driveCommands = out.commands ?? [];
  // Check even trusted claim outputs and unrestricted processes before staging them.
  if (!Array.isArray(driveCommands) || !driveCommands.every(c => canStageDriveCommand(c, capabilities.vfsAllow))) {
    return { ok: false, code: 'proc:path_denied' };
  }
  if (out.writes && Object.keys(out.writes).some(topic => !capabilities.topicWrites?.includes(topic))) {
    return { ok: false, code: 'proc:topic_denied' };
  }

  if (out.status === 'suspended') {
    if (proc.halt.mode === 'runToCompletion' || proc.halt.onSuspend === 'abort') {
      return { ok: false, code: 'proc:halt_budget_exceeded' };
    }
    // A child inside the step would have waited on a pipe between processes: the step was given
    // up, and the process waits as it was before it, its input kept, until the pipe changes.
    if (out.rewound === true) {
      if (out.waitReason !== 'pipe' || (out.checkpointRoot ?? null) !== proc.checkpointRoot) return { ok: false, code: 'proc:invalid_rewind' };
      Object.assign(next, { inbox: proc.inbox, openFds: proc.openFds, ramRoot: proc.ramRoot, stdout: proc.stdout, stderr: proc.stderr,
        frame: proc.frame ?? null, tty: proc.tty });
    }
    const http = out.httpRequest && out.waitReason === 'http:' + out.httpRequest.id;
    const waitReason = http || out.waitReason === 'stdin' || out.waitReason === 'input' || out.waitReason === 'pipe' ||
      (out.waitReason === 'child' && Number.isSafeInteger(out.waitPid)) ? out.waitReason : 'quantum';
    const wakeAtMs = http ? null : Number.isSafeInteger(out.waitTimeoutMs) && out.waitTimeoutMs > 0
      ? nowMs + out.waitTimeoutMs
      : (Number.isSafeInteger(opts?.wakeAtMs) ? opts.wakeAtMs : null);
    if (wakeAtMs !== null && !Number.isSafeInteger(wakeAtMs)) return { ok: false, code: 'proc:invalid_deadline' };
    next.status = waitReason === 'quantum' ? 'yielded' : 'waiting';
    next.httpRequest = http ? out.httpRequest : null;
    next.waitReason = waitReason;
    next.waitPid = waitReason === 'child' ? out.waitPid : null;
    next.checkpointRoot = out.rewound === true ? proc.checkpointRoot : out.checkpointRoot;
    next.nextDeadlineMs = wakeAtMs;
    next.pendingContinuation = {
      stepId: tx.opId,
      incarnation: next.incarnation,
      checkpointRoot: next.checkpointRoot,
      reason: waitReason,
      wakeAtMs,
    };
    rememberStep(next, tx);
    next.stateRoot = computeProcRoot(next);
    return {
      ok: true,
      proc: next,
      out,
      stderrDelta: stderrDelta(proc, out),
      driveCommands,
      event: { type: 'proc.suspended', payload: { pid: next.pid, status: next.status, waitReason, stepId: tx.opId, checkpointRoot: next.checkpointRoot, ramRoot: next.ramRoot } },
    };
  }

  next.status = 'exited';
  next.waitReason = null;
  next.waitPid = null;
  next.exitCode = Number.isSafeInteger(out.exitCode) ? out.exitCode : 0;
  // Ended by a signal's default action (WIFSIGNALED), with \`exitCode\` 128 + it.
  next.signal = Number.isSafeInteger(out.signal) ? out.signal : null;
  next.resultValue = out.value ?? null;
  next.pendingContinuation = null;
  next.nextDeadlineMs = null;
  if (next.lifecycle === 'ephemeral') {
    // Ephemeral processes drop checkpoints on exit to stay zero-bloat
    next.checkpointRoot = null;
    next.stepHistory = [];
  } else {
    // An exited step has no resumable checkpoint; do not pair its frame with an older one.
    next.stepHistory = [...(next.stepHistory ?? []).slice(1 - STEP_HISTORY_LIMIT), { ...stepRecord(next, tx), checkpointRoot: null }];
  }
  next.stateRoot = computeProcRoot(next);
  return {
    ok: true,
    proc: next,
    out,
    stderrDelta: stderrDelta(proc, out),
    driveCommands,
    writes: out.writes,
    event: { type: 'proc.exited', payload: { pid: next.pid, exitCode: next.exitCode, value: next.resultValue, ramRoot: next.ramRoot } },
  };
}

export const procTreeComponent = {
  reduce(state, tx, ctx) {
    const input = tx.payload;
    if (!input || typeof input !== 'object') return { ok: false, code: 'invalid_input' };
    const action = typeof input.action === 'string' ? input.action : 'step';
    const cur = normalizeState(state);
    const nowMs = Number(tx.authorTimestampMs || 0);

    if (action === 'spawn') {
      if (!canWrite(ctx, tx)) return { ok: false, code: 'writer_required' };
      const pid = typeof input.pid === 'string' && input.pid.length > 0 ? input.pid : tx.opId.slice(0, 16);
      if (!PID_RE.test(pid)) return { ok: false, code: 'proc:invalid_pid' };
      if (cur.procs[pid] !== undefined) return { ok: false, code: 'proc:pid_exists' };
      const descriptorRef = resolveDescriptor(ctx, input.descriptorRef);
      if (descriptorRef === null) return { ok: false, code: 'proc:no_descriptor' };

      const lifecycle = input.lifecycle === 'ephemeral' ? 'ephemeral' : 'resident';
      const halt = parseHalt(input.halt);
      const rawPerms = input.permissions && typeof input.permissions === 'object' ? input.permissions : {};
      const permissions = {
        compute: parseRule(rawPerms.compute, 'writers'),
        deliver: parseRule(rawPerms.deliver, 'owner'),
        signal: parseRule(rawPerms.signal, 'owner'),
        fork: parseRule(rawPerms.fork, 'owner'),
      };
      if (!permissions.compute || !permissions.deliver || !permissions.signal || !permissions.fork) {
        return { ok: false, code: 'proc:invalid_permissions' };
      }
      const parentPid = typeof input.parentPid === 'string' && input.parentPid.length > 0 ? input.parentPid : null;
      if (parentPid !== null && !Object.hasOwn(cur.procs, parentPid)) {
        return { ok: false, code: 'proc:unknown_parent' };
      }
      if (parentPid !== null && !checkPermission(cur.procs[parentPid].permissions.fork, cur.procs[parentPid], tx, ctx)) {
        return { ok: false, code: 'proc:fork_denied' };
      }
      const ceiling = parentPid === null ? attenuate({}, ctx.config?.capabilities) : cur.procs[parentPid].capabilities ?? {};
      const capabilities = ceiling && attenuate(ceiling, input.capabilities);
      if (!capabilities) return { ok: false, code: 'proc:invalid_capabilities' };
      if (capabilities.fuelBudget !== undefined) {
        halt.maxFuel = Math.min(halt.maxFuel, capabilities.fuelBudget);
        halt.quantumFuel = Math.min(halt.maxFuel, halt.quantumFuel);
        halt.fuelPolicy = 'lifetime';
      }

      for (const root of [input.initialCheckpointRoot, input.initialRamRoot]) {
        if (root !== undefined && root !== null && (typeof root !== 'string' || !CHECKPOINT_REF.test(root))) {
          return { ok: false, code: 'proc:invalid_initial_root' };
        }
      }
      if (input.initialStdout !== undefined && (typeof input.initialStdout !== 'string' || input.initialStdout.length > STEP_STDOUT_LIMIT)) {
        return { ok: false, code: 'proc:invalid_initial_stdout' };
      }
      const packages = parsePackages(input.packages);
      if (packages === undefined) return { ok: false, code: 'proc:invalid_packages' };
      const entry = typeof input.entry === 'string' && input.entry.length > 0 ? input.entry : '_start';
      const wasi = input.wasi === true || entry === '_start';
      let proc = {
        specFormat: PROC_SPEC_FORMAT,
        pid,
        parentPid,
        children: [],
        owner: principalOf(tx),
        ownerKey: String(tx.author),
        descriptorRef,
        programRef: typeof input.programRef === 'string' ? input.programRef : null,
        lifecycle,
        halt,
        capabilities,
        ...(packages !== null ? { packages } : {}),
        permissions,
        entry,
        wasi,
        args: Array.isArray(input.args) ? input.args : [],
        argv: Array.isArray(input.argv) ? input.argv.map(String) : [pid],
        env: input.env && typeof input.env === 'object' && !Array.isArray(input.env) ? input.env : {},
        cwd: typeof input.cwd === 'string' && input.cwd.startsWith('/') ? input.cwd : '/mnt',
        tty: parseTty(input.tty),
        initialStdin: typeof input.stdin === 'string' ? input.stdin : '',
        status: 'running',
        waitReason: null,
        httpRequest: null,
        fuelUsed: '0',
        openFds: [],
        incarnation: 1,
        step: 0,
        checkpointRoot: input.initialCheckpointRoot !== undefined ? input.initialCheckpointRoot : (typeof input.checkpointRoot === 'string' ? input.checkpointRoot : null),
        ramRoot: input.initialRamRoot !== undefined ? input.initialRamRoot : (typeof input.ramRoot === 'string' ? input.ramRoot : null),
        stepHistory: [],
        pendingContinuation: null,
        consumedSteps: {},
        inbox: [],
        stdout: typeof input.initialStdout === 'string' ? input.initialStdout : '',
        stdoutDelta: '',
        stderr: '',
        frame: input.initialFrame ?? null,
        resultValue: null,
        exitCode: null,
        lastSignal: null,
        nextDeadlineMs: null,
        vmgenid: sha256('vmgenid:' + pid + ':' + tx.opId),
        createdAtMs: nowMs,
        lastTimeMs: nowMs,
        stateRoot: null,
      };
      rememberStep(proc, tx);
      proc.stateRoot = computeProcRoot(proc);

      const events = [{ type: 'proc.spawned', payload: { pid, parentPid, lifecycle, haltMode: halt.mode } }];
      const runFirst = input.runFirstQuantum !== false;
      let ran = null;
      if (runFirst) {
        ran = runOneQuantum(cur, proc, tx, ctx, input);
        if (!ran.ok) return ran;
        proc = ran.proc;
        events.push(ran.event);
        stageWrites(cur, ran, tx);
      }

      if (parentPid !== null) {
        const parent = cur.procs[parentPid];
        cur.procs[parentPid] = { ...parent, children: [...parent.children, pid] };
      }
      cur.procs[pid] = proc;
      cur.order.push(pid);
      if (ran !== null) {
        const after = afterQuantum(cur, ran, tx, ctx, events, { left: MAX_CHAINED_QUANTA });
        if (!after.ok) return after;
      }
      while (cur.order.length > MAX_PROCS) {
        const oldest = cur.order.shift();
        if (oldest && cur.procs[oldest]?.status === 'exited') delete cur.procs[oldest];
      }
      return { ok: true, state: cur, events };
    }

    const pid = typeof input.pid === 'string' ? input.pid : '';
    const existing = Object.hasOwn(cur.procs, pid) ? cur.procs[pid] : null;
    if (!existing) return { ok: false, code: 'proc:unknown_pid' };

    if (action === 'setPermissions') {
      // The owner or an administrator, on a process that has not ended; its child processes follow
      if (!checkPermission('owner', existing, tx, ctx)) {
        return { ok: false, code: 'proc:permissions_denied' };
      }
      if (ended(existing)) return { ok: false, code: 'proc:terminated' };
      const raw = input.permissions && typeof input.permissions === 'object' && !Array.isArray(input.permissions) ? input.permissions : null;
      if (raw === null || Object.keys(raw).some(k => !PERMISSION_KINDS.includes(k))) return { ok: false, code: 'proc:invalid_permissions' };
      const permissions = { ...existing.permissions };
      for (const k of Object.keys(raw)) {
        const rule = parseRule(raw[k], null);
        if (!rule) return { ok: false, code: 'proc:invalid_permissions' };
        permissions[k] = rule;
      }
      const events = [];
      const apply = p => {
        cur.procs[p.pid] = { ...p, permissions };
        events.push({ type: 'proc.permissions', payload: { pid: p.pid, permissions } });
        for (const c of p.children) if (cur.procs[c] && cur.procs[c].command && !ended(cur.procs[c])) apply(cur.procs[c]);
      };
      apply(existing);
      return { ok: true, state: cur, events };
    }

    if (action === 'step') {
      if (!checkPermission(existing.permissions.compute, existing, tx, ctx)) {
        return { ok: false, code: 'proc:compute_denied' };
      }
      if (existing.status === 'exited' || existing.status === 'killed') {
        return { ok: false, code: 'proc:terminated' };
      }
      let proc = { ...existing, consumedSteps: { ...existing.consumedSteps } };
      if (proc.httpRequest) return { ok: false, code: 'proc:http_pending' };
      if (input.deadlineMs !== undefined) {
        if (!matchesFence(proc, input.fence)) return { ok: false, code: 'proc:continuation_fenced' };
        if (!Number.isSafeInteger(input.deadlineMs) || input.deadlineMs !== proc.nextDeadlineMs || nowMs < input.deadlineMs) {
          return { ok: false, code: 'proc:deadline_not_due' };
        }
        if (proc.waitReason === 'input') {
          proc.inbox = [...proc.inbox, { kind: 'timer', timestampMs: nowMs, deadlineMs: input.deadlineMs }];
        }
      } else if (proc.status === 'waiting' && proc.inbox.length === 0) {
        return { ok: false, code: 'proc:input_pending' };
      }
      if (input.fence && typeof input.fence === 'object') {
        const fence = input.fence;
        if (!matchesFence(proc, fence)) {
          return { ok: false, code: 'proc:continuation_fenced' };
        }
        rememberConsumedStep(proc.consumedSteps, fence.consumedStepId, MAX_REMEMBERED);
      }
      const events = [];
      cur.procs[pid] = proc;
      const ran = runAndSettle(cur, proc, tx, ctx, input, events, { left: MAX_CHAINED_QUANTA });
      if (!ran.ok) return ran;
      return { ok: true, state: cur, events };
    }

    if (action === 'deliver') {
      const kind = input.kind === 'http' ? 'http' : input.kind === 'message' ? 'message' : 'stdin';
      // The deliver rule governs stdin and messages. An HTTP observation comes
      // only from the account that owns the process, whatever its role.
      if (kind === 'http' ? principalOf(tx) !== existing.owner : !checkPermission(existing.permissions.deliver, existing, tx, ctx)) {
        return { ok: false, code: kind === 'http' ? 'proc:http_owner_required' : 'proc:deliver_denied' };
      }
      if (existing.status === 'exited' || existing.status === 'killed') {
        return { ok: false, code: 'proc:terminated' };
      }
      if (kind !== 'http' && input.inputAfter !== undefined) {
        if (input.inputAfter !== null && typeof input.inputAfter !== 'string') return { ok: false, code: 'proc:invalid_input_position' };
        // Right after the input its author saw last, or not at all
        if (input.inputAfter !== (existing.lastInput ?? null)) return { ok: false, code: 'proc:input_moved' };
      }
      // Input to a job reaches the process in its foreground: the child it waits for, if any.
      if (kind !== 'http') {
        const refused = checkExpectedProcess(existing, input.expectedProcess);
        if (refused) return refused;
        const target = foreground(cur, existing).at(-1);
        if (target !== existing) {
          cur.procs[pid] = withInput(existing, tx);
          return deliverTo(cur, target, kind, input, tx, ctx, nowMs);
        }
      }
      if (kind === 'http') {
        if (!matchesFence(existing, input.fence) || !existing.httpRequest ||
            input.requestId !== existing.httpRequest.id || input.step !== true) {
          return { ok: false, code: 'proc:continuation_fenced' };
        }
      } else {
        if (existing.httpRequest && input.step === true) return { ok: false, code: 'proc:http_pending' };
        if (existing.inbox.length >= MAX_INBOX) return { ok: false, code: 'proc:inbox_full' };
      }
      const data = kind === 'http' ? receiptData(input, existing.httpRequest, tx, ctx) :
        typeof input.data === 'string' ? input.data : JSON.stringify(input.data ?? '');
      if (data === null) return { ok: false, code: 'proc:invalid_receipt' };
      const proc = {
        ...(kind === 'http' ? existing : withInput(existing, tx)),
        inbox: [...existing.inbox, { kind, data, ...(kind === 'http' ? { requestId: input.requestId } : {}),
          author: principalOf(tx), opId: tx.opId, timestampMs: nowMs }],
        lastTimeMs: nowMs,
      };
      proc.stateRoot = computeProcRoot(proc);
      const events = [{ type: 'proc.delivered', payload: { pid, kind, bytes: data.length } }];
      return stepIf(cur, proc, input, tx, ctx, events);
    }

    if (action === 'resize') {
      if (!checkPermission(existing.permissions.deliver, existing, tx, ctx) && !checkPermission(existing.permissions.signal, existing, tx, ctx)) {
        return { ok: false, code: 'proc:resize_denied' };
      }
      if (existing.status === 'exited' || existing.status === 'killed') {
        return { ok: false, code: 'proc:terminated' };
      }
      const refused = checkExpectedProcess(existing, input.expectedProcess);
      if (refused) return refused;
      if (existing.httpRequest && input.step === true) return { ok: false, code: 'proc:http_pending' };
      const nextTty = parseTty({ ...(existing.tty ?? {}), cols: input.cols, rows: input.rows });
      if (!nextTty) return { ok: false, code: 'proc:invalid_tty' };
      const sendSig = input.signal !== false;
      const proc = {
        ...existing,
        tty: nextTty,
        inbox: sendSig
          ? [{ kind: 'signal', signal: 'SIGWINCH', signo: SIGNAL_NUMBERS.SIGWINCH, author: principalOf(tx), opId: tx.opId, timestampMs: nowMs }, ...existing.inbox].slice(0, MAX_INBOX)
          : existing.inbox,
        lastTimeMs: nowMs,
      };
      proc.stateRoot = computeProcRoot(proc);
      const events = [{ type: 'proc.resized', payload: { pid, cols: nextTty.cols, rows: nextTty.rows } }];
      return stepIf(cur, proc, input, tx, ctx, events);
    }

    if (action === 'signal') {
      const sig = typeof input.signal === 'string' && Object.hasOwn(SIGNAL_NUMBERS, input.signal) ? input.signal : 'SIGTERM';
      // An interrupt key follows the deliver rule too; ending a process from outside (SIGTERM,
      // SIGKILL, an immediate signal) stays with the signal rule.
      const typed = TERMINAL_SIGNALS.has(sig) && input.immediate !== true;
      if (!checkPermission(existing.permissions.signal, existing, tx, ctx) &&
          !(typed && checkPermission(existing.permissions.deliver, existing, tx, ctx))) {
        return { ok: false, code: 'proc:signal_denied' };
      }
      if (existing.status === 'exited' || existing.status === 'killed') {
        return { ok: false, code: 'proc:already_terminated' };
      }
      const refused = checkExpectedProcess(existing, input.expectedProcess);
      if (refused) return refused;
      const signo = SIGNAL_NUMBERS[sig];
      if (sig === 'SIGKILL' || input.immediate === true) {
        // Its child processes end with it; a parent waiting for it goes on.
        const events = [];
        const killed = killGroup(cur, pid, sig, signo, tx, ctx, events, { left: MAX_CHAINED_QUANTA });
        if (!killed.ok) return killed;
        return { ok: true, state: cur, events };
      }
      // Catchable interrupt: queued for the job's whole foreground chain, each process taking it
      // at its next quantum boundary; \`step\` runs the one in front in the same fact.
      const chain = foreground(cur, existing);
      const front = chain[chain.length - 1];
      if (front.httpRequest && input.step === true) return { ok: false, code: 'proc:http_pending' };
      for (const p of chain) cur.procs[p.pid] = queueSignal(cur.procs[p.pid], sig, signo, tx, nowMs);
      // An interrupt key is typed input: it moves the prompt as a line would
      if (typed) cur.procs[pid] = withInput(cur.procs[pid], tx);
      const events = chain.map(p => ({ type: 'proc.signaled', payload: { pid: p.pid, signal: sig, signo } }));
      return stepIf(cur, cur.procs[front.pid], input, tx, ctx, events);
    }

    if (action === 'fork') {
      if (!checkPermission(existing.permissions.fork, existing, tx, ctx)) {
        return { ok: false, code: 'proc:fork_denied' };
      }
      const historical = input.fromStep !== undefined || input.fromCheckpointRoot !== undefined;
      if (!historical && (existing.status === 'exited' || existing.status === 'killed')) {
        return { ok: false, code: 'proc:terminated' };
      }
      if ((input.fromStep !== undefined && (!Number.isSafeInteger(input.fromStep) || input.fromStep < 0)) ||
          (input.fromCheckpointRoot !== undefined && (typeof input.fromCheckpointRoot !== 'string' || !CHECKPOINT_REF.test(input.fromCheckpointRoot)))) {
        return { ok: false, code: 'proc:invalid_checkpoint_selector' };
      }
      let source = existing;
      if (historical) {
        const records = existing.stepHistory ?? [];
        let selected = null;
        for (let i = records.length - 1; i >= 0; i--) {
          const record = records[i];
          if (record.checkpointRoot !== null && (input.fromStep === undefined || input.fromStep === record.step) &&
              (input.fromCheckpointRoot === undefined || input.fromCheckpointRoot === record.checkpointRoot)) {
            selected = record;
            break;
          }
        }
        if (!selected && existing.status !== 'exited' && existing.status !== 'killed' && existing.checkpointRoot !== null &&
            (input.fromStep === undefined || input.fromStep === existing.step) &&
            (input.fromCheckpointRoot === undefined || input.fromCheckpointRoot === existing.checkpointRoot)) selected = existing;
        if (!selected) return { ok: false, code: 'proc:unknown_checkpoint' };
        if (selected.step !== existing.step || selected.checkpointRoot !== existing.checkpointRoot) {
          source = { ...existing, step: selected.step, checkpointRoot: selected.checkpointRoot, ramRoot: selected.ramRoot,
            frame: selected.frame, stdout: typeof selected.stdout === 'string' ? selected.stdout : '',
            status: 'yielded', waitReason: null, httpRequest: null, nextDeadlineMs: null,
            openFds: [], stdoutDelta: '', resultValue: null, exitCode: null, lastSignal: null };
        }
      }
      const childPid = typeof input.childPid === 'string' && PID_RE.test(input.childPid)
        ? input.childPid
        : \`\${pid}-\${tx.opId.slice(0, 8)}\`;
      if (cur.procs[childPid] !== undefined) return { ok: false, code: 'proc:pid_exists' };
      const capabilities = attenuate(existing.capabilities ?? {}, input.capabilities);
      if (!capabilities || capabilities.fuelBudget <= Number(existing.fuelUsed ?? 0)) {
        return { ok: false, code: 'proc:invalid_capabilities' };
      }

      // A fork of a process of a job's tree is a process of that tree with a PID of its own.
      const leaderPid = existing.group ?? pid;
      const guestPid = existing.guestPid !== undefined ? Math.max(cur.procs[leaderPid]?.nextGuestPid ?? 2, existing.guestPid + 1) : undefined;
      if (guestPid !== undefined && guestPid >= PID_MAX) return { ok: false, code: 'proc:pid_exhausted' };
      const child = {
        ...source,
        capabilities,
        pid: childPid,
        parentPid: pid,
        children: [],
        ...(guestPid !== undefined ? { guestPid } : {}),
        // It has no children of its own yet, and nothing set aside for them.
        ...(source.reserved !== undefined ? { reserved: '0' } : {}),
        ...(source.reservation !== undefined ? { reservation: '0' } : {}),
        owner: principalOf(tx),
        ownerKey: String(tx.author),
        incarnation: existing.incarnation + 1,
        consumedSteps: {},
        inbox: [],
        vmgenid: sha256('vmgenid:fork:' + childPid + ':' + tx.opId),
        createdAtMs: nowMs,
        lastTimeMs: nowMs,
        stepHistory: [],
        pendingContinuation: source.checkpointRoot !== null ? {
          stepId: tx.opId,
          incarnation: existing.incarnation + 1,
          checkpointRoot: source.checkpointRoot,
          reason: source.waitReason ?? 'forked',
          wakeAtMs: source.nextDeadlineMs,
        } : null,
      };
      rememberStep(child, tx);
      child.stateRoot = computeProcRoot(child);
      cur.procs[pid] = { ...existing, children: [...existing.children, childPid] };
      if (guestPid !== undefined && cur.procs[leaderPid] !== undefined) cur.procs[leaderPid] = { ...cur.procs[leaderPid], nextGuestPid: guestPid + 1 };
      cur.procs[childPid] = child;
      cur.order.push(childPid);
      // It holds the ends of pipes between processes its process holds now, as after fork(2). A
      // fork of an earlier step holds none: the ends in its checkpoint read end of file.
      if (source === existing) holdPipesOf(cur, pid, childPid);
      return {
        ok: true,
        state: cur,
        events: [{ type: 'proc.forked', payload: { parentPid: pid, childPid, checkpointRoot: child.checkpointRoot, ramRoot: child.ramRoot } }],
      };
    }

    return { ok: false, code: 'proc:unknown_action' };
  },

  query(state, req) {
    const cur = normalizeState(state);
    const q = req && typeof req === 'object' ? req : {};
    const kind = q.query ?? q.kind ?? 'list';
    if (kind === 'get') {
      return typeof q.pid === 'string' ? (cur.procs[q.pid] ?? null) : null;
    }
    if (kind === 'pipes') {
      // Each pipe between processes: the bytes it holds and the processes holding each end.
      const pipes = cur.pipes ?? {};
      return Object.keys(pipes).sort().map(id => ({ id, bytes: pipes[id].bytes, readers: pipes[id].readers, writers: pipes[id].writers }));
    }
    if (kind === 'tree') {
      return Object.values(cur.procs).map(p => ({
        pid: p.pid,
        parentPid: p.parentPid,
        children: p.children,
        status: p.status,
        lifecycle: p.lifecycle,
        waitReason: p.waitReason,
        ...(p.command ? { command: p.command, group: p.group } : {}),
        ...(p.waitPid != null ? { waitPid: p.waitPid } : {}),
        ...(p.signal != null ? { signal: p.signal } : {}),
        step: p.step,
        exitCode: p.exitCode,
        nextDeadlineMs: p.nextDeadlineMs,
        inboxLen: p.inbox.length,
        pendingContinuation: p.pendingContinuation,
        openFds: p.openFds ?? [],
        fuelUsed: p.fuelUsed ?? '0',
        maxFuel: Math.min(p.halt.maxFuel, p.capabilities?.fuelBudget ?? p.halt.maxFuel),
        capabilities: p.capabilities ?? {},
      }));
    }
    if (kind === 'describe') {
      return {
        format: 'chronolog-tool/v1',
        specFormat: PROC_SPEC_FORMAT,
        kind: 'wasm-proc-tree',
        profile: 'wasi-proc-v3',
        drive: cur.drive,
        processCount: Object.keys(cur.procs).length,
        capabilities: ['spawn', 'step', 'deliver', 'resize', 'signal', 'fork', 'setPermissions', 'vfs', 'tty', 'canvas-frame', 'await_http', 'timers'],
        supportsBranchPreview: true,
        supportsContinuations: true,
        supportsCowFork: true,
        supportsInterrupts: true,
        supportsExpectedProcess: true,
        commands: {
          spawn: { description: 'Start an ephemeral or resident process with deterministic halt, tty & permission policies' },
          step: { description: 'Advance a suspended process by one bounded quantum (enforces permissions.compute)' },
          deliver: { description: 'Send stdin or message payload into a suspended process inbox (optional immediate step; \`inputAfter\`: only right after that input)' },
          resize: { description: 'Resize virtual TTY dimensions (cols, rows) and optionally deliver SIGWINCH + step' },
          signal: { description: 'Send SIGKILL or enqueue a catchable interrupt (SIGINT/SIGTERM/SIGUSR1/SIGHUP/SIGWINCH)' },
          fork: { description: 'O(1) CoW fork a live process into a child PID sharing checkpointRoot and ramRoot' },
          setPermissions: { description: 'Change a running process\\'s permissions (its owner or an administrator), its child processes too' },
        },
      };
    }
    return {
      format: cur.format,
      drive: cur.drive,
      procs: cur.procs,
      order: cur.order,
    };
  },

  describe() {
    const anyObj = { type: 'object', properties: {}, additionalProperties: true };
    return {
      commands: [
        { name: 'spawn', description: 'Start an ephemeral or resident process with halt & permission policies', input: anyObj },
        { name: 'step', description: 'Advance a suspended process by one bounded quantum', input: anyObj },
        { name: 'deliver', description: 'Deliver stdin or message event into a suspended process inbox', input: anyObj },
        { name: 'resize', description: 'Resize virtual TTY dimensions (cols, rows) and optionally deliver SIGWINCH', input: anyObj },
        { name: 'signal', description: 'Deliver SIGKILL or catchable interrupt signal', input: anyObj },
        { name: 'fork', description: 'O(1) CoW fork a live process into a child PID', input: anyObj },
        { name: 'setPermissions', description: 'Change a running process\\'s permissions (owner or administrator)', input: anyObj },
      ],
      queries: [
        { name: 'list', description: 'List all processes in the tree', input: anyObj },
        { name: 'get', description: 'Read one process by pid', input: anyObj },
        { name: 'tree', description: 'Read process hierarchy and lifecycle statuses', input: anyObj },
        { name: 'pipes', description: 'Read the pipes between processes: bytes held and the processes holding each end', input: anyObj },
        { name: 'describe', description: 'Unified chronolog-tool/v1 descriptor', input: anyObj },
      ],
    };
  },
};

export default componentProgram(procTreeComponent);
`,"chronolog/source":`// packages/materializer/src/std/programs/source.mjs
import { canonicalJson, sha256, verifyMLDSA65 } from "chronolog:crypto";

// packages/protocol/src/standard-constants.ts
var MLDSA65_PUBLIC_KEY_BYTES = 1952;
var MLDSA65_SIGNATURE_BYTES = 3309;
var MLKEM768_PUBLIC_KEY_BYTES = 1184;
var LOG_AUTHORITY_ACTIONS = Object.freeze(["admin", "bind", "admit", "deliver_keys", "write", "read"]);
var LOG_PROGRAM_CAPABILITIES = Object.freeze({
  reader: Object.freeze(["read"]),
  member: Object.freeze(["read"]),
  writer: Object.freeze(["write"]),
  publisher: Object.freeze(["bind"]),
  administrator: Object.freeze(["bind", "admin"])
});
var LOG_PROGRAM_CAPABILITY_NAMES = /* @__PURE__ */ new Set([...Object.keys(LOG_PROGRAM_CAPABILITIES), "agent"]);
var LOG_CAPABILITIES = /* @__PURE__ */ new Set([...LOG_AUTHORITY_ACTIONS, ...LOG_PROGRAM_CAPABILITY_NAMES]);
var SIGNING_PUBLIC_KEY_HEX = new RegExp(\`^[0-9a-f]{\${MLDSA65_PUBLIC_KEY_BYTES * 2}}$\`, "u");
var SIGNATURE_HEX = new RegExp(\`^[0-9a-f]{\${MLDSA65_SIGNATURE_BYTES * 2}}$\`, "u");
var WRAP_KEY_HEX = new RegExp(\`^[0-9a-f]{\${MLKEM768_PUBLIC_KEY_BYTES * 2}}$\`, "u");

// packages/protocol/src/branch-policy.ts
function branchAdmissionOf(ctx) {
  return {
    isAdministrator: (key) => typeof ctx?.can === "function" && ctx.can("administrator", key),
    member: () => void 0,
    visit: () => {
    }
  };
}
var strings = (value) => Array.isArray(value) ? value.filter((v) => typeof v === "string") : [];
var objectOr = (value, fallback) => value !== null && typeof value === "object" && !Array.isArray(value) ? value : fallback;
function branchAttestedAccount(admission, author) {
  if (typeof author !== "string" || !SIGNING_PUBLIC_KEY_HEX.test(author)) return null;
  const accountId = admission.member(author)?.attested?.accountId;
  return typeof accountId === "string" ? accountId : null;
}
function branchWriteAllowed(ctx, admission, author, rawPolicy, isPublisher) {
  if (ctx.can("administrator", author)) return { ok: true };
  const policy = objectOr(rawPolicy, null);
  const write = objectOr(policy?.write, { mode: "publishers" });
  if (write.mode === "admins") return { ok: false, code: "admin_required" };
  if (write.mode !== "restricted") return isPublisher(author) ? { ok: true } : { ok: false, code: "publisher_required" };
  if (!ctx.can("writer", author)) return { ok: false, code: "branch_write_forbidden" };
  if (strings(write.keys).includes(author)) return { ok: true };
  for (const s of strings(write.scopes)) if (ctx.can(s.startsWith("scope:") ? s : "scope:" + s, author)) return { ok: true };
  const owner = objectOr(policy?.owner, null);
  if (owner?.publicKey === author) return { ok: true };
  if (typeof owner?.accountId === "string" && write.allowOwnerAccount !== false && branchAttestedAccount(admission, author) === owner.accountId) return { ok: true };
  return { ok: false, code: "branch_write_forbidden" };
}

// packages/materializer/src/std/programs/shared/sqlite-db.mjs
import { openDb } from "chronolog:sqlite";
function withDb(dbRoot, fn, options) {
  const db = openDb(dbRoot || null);
  try {
    const value = fn(db);
    if (options && options.commit === true) return { value, dbRoot: db.commit() };
    return value;
  } finally {
    db.close();
  }
}

// packages/materializer/src/std/programs/source.mjs
var FORMAT = "chronolog-source/v2";
var SHA1_HEX = /^[0-9a-f]{40}$/;
var HEX64 = /^[0-9a-f]{64}$/;
var B64 = /^[A-Za-z0-9+/]*={0,2}$/;
var MAX_COMMITS_PER_PUSH = 64;
var MAX_COMMIT_BYTES = 256 * 1024;
var MAX_TREE_FILES = 1e5;
var MAX_TREE_BYTES = 4 * 1024 * 1024 * 1024;
var MAX_REFS = 4096;
var MAX_PAGE = 256;
var MAX_LIST = 1024;
var CONFLICT_PREFIX = "refs/conflicts/";
function isPublisherOrAdmin(ctx, author) {
  const cfg = ctx.config && typeof ctx.config === "object" ? ctx.config : {};
  if (cfg.allowPublicPush === true) return true;
  return ctx.can("publisher", author) || ctx.can("administrator", author);
}
function mayPush(ctx, author) {
  return isPublisherOrAdmin(ctx, author) || ctx.can("writer", author);
}
function branchOfRef(ref) {
  if (typeof ref !== "string") return null;
  if (ref.startsWith("refs/heads/")) return ref.slice("refs/heads/".length);
  if (ref.startsWith(CONFLICT_PREFIX)) {
    const rest = ref.slice(CONFLICT_PREFIX.length);
    const slash = rest.lastIndexOf("/");
    if (slash > 0) return rest.slice(0, slash);
  }
  return null;
}
function safeCan(ctx, cap, author, target) {
  try {
    return target !== void 0 ? Boolean(ctx.can(cap, author, target)) : Boolean(ctx.can(cap, author));
  } catch {
    return false;
  }
}
function checkRefWriteAuth(ctx, tx, ref) {
  const author = tx.author;
  const cfg = ctx && ctx.config && typeof ctx.config === "object" ? ctx.config : {};
  if (cfg.releaseTopic && typeof ref === "string" && /^(?:refs\\/(?:heads|releases)\\/(?:staging|production)$|refs\\/tags\\/v)/.test(ref)) {
    const staged = ctx.topic(cfg.releaseTopic)?.staged;
    const plannedRefs = staged?.topics?.source;
    if (staged?.opId !== tx.opId || !Array.isArray(plannedRefs) || !plannedRefs.some((c) => c.arguments.ref === ref && c.arguments.newSha === tx.payload.newSha)) {
      return { ok: false, code: "source:release_approval_required" };
    }
  }
  const pub = ref === void 0 ? null : ctx.topic("$publications");
  const branches = pub && typeof pub === "object" && pub.branches && typeof pub.branches === "object" ? pub.branches : null;
  const branch = branchOfRef(ref);
  if (branch && branches && branches[branch] && branches[branch].policy) {
    return branchWriteAllowed(ctx, branchAdmissionOf(ctx), author, branches[branch].policy, (a) => isPublisherOrAdmin(ctx, a));
  }
  const protectedBranches = cfg.protectedBranches && typeof cfg.protectedBranches === "object" ? cfg.protectedBranches : null;
  if (branch && protectedBranches && protectedBranches[branch]) {
    const reqCap = protectedBranches[branch];
    if (typeof reqCap === "string" && reqCap.length > 0) {
      if (isPublisherOrAdmin(ctx, author) || safeCan(ctx, reqCap, author, "branch:" + branch) || safeCan(ctx, "scope:" + reqCap, author)) {
        return { ok: true };
      }
      return { ok: false, code: "branch_protected" };
    }
  }
  if (typeof ref === "string" && ref.startsWith("refs/releases/")) {
    return isPublisherOrAdmin(ctx, author) ? { ok: true } : { ok: false, code: "publisher_required" };
  }
  return tx.guest !== void 0 || mayPush(ctx, author) ? { ok: true } : { ok: false, code: "writer_required" };
}
function conflictRefFor(ref, opId) {
  const shortId = String(opId || "").slice(0, 12);
  let candidate;
  if (ref.startsWith("refs/heads/")) candidate = CONFLICT_PREFIX + ref.slice("refs/heads/".length) + "/" + shortId;
  else if (ref.startsWith("refs/tags/")) candidate = CONFLICT_PREFIX + "tags/" + ref.slice("refs/tags/".length) + "/" + shortId;
  else candidate = CONFLICT_PREFIX + opId;
  return validRefName(candidate) ? candidate : CONFLICT_PREFIX + opId;
}
function configuredDefaultBranch(ctx) {
  const cfg = ctx && ctx.config && typeof ctx.config === "object" ? ctx.config : {};
  return typeof cfg.defaultBranch === "string" && validRefName("refs/heads/" + cfg.defaultBranch) ? cfg.defaultBranch : "main";
}
function validRefName(ref) {
  if (typeof ref !== "string" || ref.length === 0 || ref.length > 256) return false;
  if (!ref.startsWith("refs/heads/") && !ref.startsWith("refs/tags/") && !ref.startsWith("refs/proposals/") && !ref.startsWith("refs/releases/") && !ref.startsWith("refs/notes/") && !ref.startsWith(CONFLICT_PREFIX)) return false;
  if (ref.includes("..") || ref.includes("@{") || ref.endsWith(".") || ref.endsWith("/")) return false;
  for (let i = 0; i < ref.length; i++) {
    const c = ref.charCodeAt(i);
    if (c <= 32 || c === 127 || c === 126 || c === 94 || c === 58 || c === 63 || c === 42 || c === 91 || c === 92) return false;
  }
  return !ref.split("/").some((part) => !part || part.startsWith(".") || part.endsWith(".lock"));
}
var B64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
var B64_INDEX = (() => {
  const t = new Array(128).fill(-1);
  for (let i = 0; i < 64; i++) t[B64_ALPHABET.charCodeAt(i)] = i;
  return t;
})();
function base64Bytes(text) {
  if (typeof text !== "string" || text.length % 4 !== 0 || !B64.test(text)) return null;
  const pad = text.endsWith("==") ? 2 : text.endsWith("=") ? 1 : 0;
  const out = new Uint8Array(text.length / 4 * 3 - pad);
  let o = 0;
  for (let i = 0; i < text.length; i += 4) {
    const a = B64_INDEX[text.charCodeAt(i)], b = B64_INDEX[text.charCodeAt(i + 1)];
    const c = text[i + 2] === "=" ? 0 : B64_INDEX[text.charCodeAt(i + 2)];
    const d = text[i + 3] === "=" ? 0 : B64_INDEX[text.charCodeAt(i + 3)];
    const n = a << 18 | b << 12 | c << 6 | d;
    if (o < out.length) out[o++] = n >>> 16 & 255;
    if (o < out.length) out[o++] = n >>> 8 & 255;
    if (o < out.length) out[o++] = n & 255;
  }
  return out;
}
function sha1Hex(bytes) {
  const len = bytes.length;
  const padded = new Uint8Array(len + 9 + 63 >>> 6 << 6);
  padded.set(bytes);
  padded[len] = 128;
  const bits = len * 8;
  const end = padded.length;
  padded[end - 4] = bits >>> 24 & 255;
  padded[end - 3] = bits >>> 16 & 255;
  padded[end - 2] = bits >>> 8 & 255;
  padded[end - 1] = bits & 255;
  padded[end - 5] = Math.floor(bits / 4294967296) & 255;
  let h0 = 1732584193, h1 = 4023233417, h2 = 2562383102, h3 = 271733878, h4 = 3285377520;
  const w = new Int32Array(80);
  for (let off = 0; off < end; off += 64) {
    for (let i = 0; i < 16; i++) {
      const j = off + i * 4;
      w[i] = padded[j] << 24 | padded[j + 1] << 16 | padded[j + 2] << 8 | padded[j + 3];
    }
    for (let i = 16; i < 80; i++) {
      const v = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
      w[i] = v << 1 | v >>> 31;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4;
    for (let i = 0; i < 80; i++) {
      const f = i < 20 ? (b & c | ~b & d) + 1518500249 : i < 40 ? (b ^ c ^ d) + 1859775393 : i < 60 ? (b & c | b & d | c & d) + 2400959708 : (b ^ c ^ d) + 3395469782;
      const t = (a << 5 | a >>> 27) + f + e + w[i] | 0;
      e = d;
      d = c;
      c = b << 30 | b >>> 2;
      b = a;
      a = t;
    }
    h0 = h0 + a | 0;
    h1 = h1 + b | 0;
    h2 = h2 + c | 0;
    h3 = h3 + d | 0;
    h4 = h4 + e | 0;
  }
  let hex = "";
  for (const h of [h0, h1, h2, h3, h4]) hex += (h >>> 0).toString(16).padStart(8, "0");
  return hex;
}
function asciiPrefix(text) {
  const out = new Uint8Array(text.length);
  for (let i = 0; i < text.length; i++) out[i] = text.charCodeAt(i);
  return out;
}
function parseCommit(raw) {
  if (raw.length === 0 || raw.length > MAX_COMMIT_BYTES) return null;
  const header = asciiPrefix("commit " + raw.length + "\\0");
  const full = new Uint8Array(header.length + raw.length);
  full.set(header);
  full.set(raw, header.length);
  const sha = sha1Hex(full);
  let headerEnd = -1;
  for (let i2 = 0; i2 + 1 < raw.length; i2++) if (raw[i2] === 10 && raw[i2 + 1] === 10) {
    headerEnd = i2;
    break;
  }
  if (headerEnd < 0) return null;
  let text = "";
  for (let i2 = 0; i2 < headerEnd; i2++) text += String.fromCharCode(raw[i2]);
  const lines = text.split("\\n");
  const tree = /^tree ([0-9a-f]{40})$/.exec(lines[0] || "");
  if (!tree) return null;
  const parents = [];
  let i = 1;
  for (; i < lines.length && lines[i].startsWith("parent "); i++) {
    const p = lines[i].slice(7);
    if (!SHA1_HEX.test(p) || parents.includes(p)) return null;
    parents.push(p);
  }
  if (parents.length > 64) return null;
  if (!(lines[i] || "").startsWith("author ")) return null;
  const committer = /^committer [^\\n<>]*<[^\\n<>]*> (\\d{1,12}) [+-]\\d{4}$/.exec(lines[i + 1] || "");
  if (!committer) return null;
  return { sha, treeSha: tree[1], parents, committedAt: Number(committer[1]) };
}
function parseTag(raw) {
  if (raw.length === 0 || raw.length > MAX_COMMIT_BYTES) return null;
  const header = asciiPrefix("tag " + raw.length + "\\0");
  const full = new Uint8Array(header.length + raw.length);
  full.set(header);
  full.set(raw, header.length);
  const sha = sha1Hex(full);
  let headerEnd = raw.length;
  for (let i = 0; i + 1 < raw.length; i++) if (raw[i] === 10 && raw[i + 1] === 10) {
    headerEnd = i;
    break;
  }
  let text = "";
  for (let i = 0; i < headerEnd; i++) text += String.fromCharCode(raw[i]);
  const lines = text.split("\\n");
  const obj = /^object ([0-9a-f]{40})$/.exec(lines[0] || "");
  const type = /^type (commit|tag|tree|blob)$/.exec(lines[1] || "");
  const tag = /^tag (.+)$/.exec(lines[2] || "");
  if (!obj || !type || !tag) return null;
  return { sha, targetSha: obj[1], targetType: type[1] };
}
function cleanTreeRef(ref) {
  if (!ref || typeof ref !== "object" || Array.isArray(ref)) return null;
  const keys = Object.keys(ref).sort().join(",");
  const okBytes = Number.isSafeInteger(ref.bytes) && ref.bytes > 0 && ref.bytes <= 16 * 1024 * 1024;
  const okType = typeof ref.mediaType === "string" && ref.mediaType.length > 0 && ref.mediaType.length <= 256;
  if (ref.profile === "chronolog-blob-v2" && keys === "bytes,hash,mediaType,profile,visibility" && ref.visibility === "public" && HEX64.test(ref.hash) && okBytes && okType) {
    return { profile: ref.profile, visibility: "public", hash: ref.hash, bytes: ref.bytes, mediaType: ref.mediaType };
  }
  const hasGroup = ref.group !== void 0;
  const okPrivateKeys = hasGroup ? keys === "applicationId,bytes,epoch,group,id,mediaType,profile" && typeof ref.group === "string" && HEX64.test(ref.group) : keys === "applicationId,bytes,epoch,id,mediaType,profile";
  if (ref.profile === "authored-content-v1" && okPrivateKeys && HEX64.test(ref.applicationId) && HEX64.test(ref.id) && Number.isSafeInteger(ref.epoch) && ref.epoch >= 0 && okBytes && okType) {
    return { profile: ref.profile, applicationId: ref.applicationId, id: ref.id, epoch: ref.epoch, ...hasGroup ? { group: ref.group } : {}, bytes: ref.bytes, mediaType: ref.mediaType };
  }
  return null;
}
function ensureSchema(db) {
  db.exec(\`
    CREATE TABLE IF NOT EXISTS commits (
      sha TEXT PRIMARY KEY,
      raw TEXT NOT NULL,
      tree_sha TEXT NOT NULL,
      tree_ref TEXT NOT NULL,
      tree_hash TEXT NOT NULL,
      files INTEGER NOT NULL,
      bytes INTEGER NOT NULL,
      committed_at INTEGER NOT NULL,
      generation INTEGER NOT NULL,
      op_id TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS commits_time ON commits(committed_at DESC, sha DESC);
    CREATE TABLE IF NOT EXISTS parents (
      child TEXT NOT NULL,
      idx INTEGER NOT NULL,
      parent TEXT NOT NULL,
      PRIMARY KEY (child, idx)
    );
    CREATE INDEX IF NOT EXISTS parents_parent ON parents(parent);
    CREATE TABLE IF NOT EXISTS tags (
      sha TEXT PRIMARY KEY,
      raw TEXT NOT NULL,
      target_sha TEXT NOT NULL,
      target_type TEXT NOT NULL,
      op_id TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS refs (
      name TEXT PRIMARY KEY,
      sha TEXT NOT NULL,
      op_id TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS requests (
      author TEXT NOT NULL,
      operation_id TEXT NOT NULL,
      op_id TEXT NOT NULL,
      ref TEXT,
      sha TEXT,
      outcome TEXT NOT NULL,
      conflict_ref TEXT,
      PRIMARY KEY (author, operation_id)
    );
    CREATE TABLE IF NOT EXISTS settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );
  \`, [], { mode: "admin" });
}
function rootOf(state) {
  return state && typeof state === "object" && state.format === FORMAT && typeof state.dbRoot === "string" ? state.dbRoot : null;
}
var one = (db, sql, params) => {
  const r = db.query(sql, params);
  return r.rows.length ? r.rows[0] : null;
};
var setting = (db, key) => {
  const row = one(db, "SELECT value FROM settings WHERE key = ?", [key]);
  return row ? row[0] : null;
};
var refSha = (db, name) => {
  const row = one(db, "SELECT sha FROM refs WHERE name = ?", [name]);
  return row ? row[0] : null;
};
var generationOf = (db, sha) => {
  const row = one(db, "SELECT generation FROM commits WHERE sha = ?", [sha]);
  return row ? row[0] : null;
};
var tagRowOf = (db, sha) => one(db, "SELECT sha, raw, target_sha, target_type FROM tags WHERE sha = ?", [sha]);
var objectExists = (db, sha) => generationOf(db, sha) !== null || tagRowOf(db, sha) !== null;
function peelToCommit(db, sha) {
  let cur = sha;
  for (let i = 0; i < 8 && cur; i++) {
    if (generationOf(db, cur) !== null) return cur;
    const tag = tagRowOf(db, cur);
    if (!tag) return null;
    cur = tag[2];
  }
  return null;
}
function isAncestor(db, ancestor, descendant) {
  if (ancestor === descendant) return true;
  const gen = generationOf(db, ancestor);
  const top = generationOf(db, descendant);
  if (gen === null || top === null || gen >= top) return false;
  return one(db, \`WITH RECURSIVE walk(sha) AS (
      SELECT ? UNION
      SELECT p.parent FROM parents p JOIN walk w ON p.child = w.sha JOIN commits c ON c.sha = p.parent WHERE c.generation >= ?
    ) SELECT 1 FROM walk WHERE sha = ? LIMIT 1\`, [descendant, gen, ancestor]) !== null;
}
function defaultBranch(db, ctx) {
  return setting(db, "defaultBranch") || configuredDefaultBranch(ctx);
}
function resolve(db, ctx, name, peel) {
  let sha = null;
  if (name === void 0 || name === null || name === "" || name === "HEAD") sha = refSha(db, "refs/heads/" + defaultBranch(db, ctx));
  else if (typeof name === "string" && name.length <= 256) {
    for (const candidate of [name, "refs/heads/" + name, "refs/tags/" + name]) {
      const found = refSha(db, candidate);
      if (found) {
        sha = found;
        break;
      }
    }
    if (!sha && SHA1_HEX.test(name) && objectExists(db, name)) sha = name;
  }
  if (!sha) return null;
  return peel ? peelToCommit(db, sha) : sha;
}
var COMMIT_COLUMNS = "c.sha, c.raw, c.tree_sha, c.tree_ref, c.tree_hash, c.files, c.bytes, c.committed_at, c.generation";
function commitRow(db, row) {
  const parents = db.query("SELECT parent FROM parents WHERE child = ? ORDER BY idx", [row[0]]).rows.map((r) => r[0]);
  return { sha: row[0], raw: row[1], treeSha: row[2], treeRef: JSON.parse(row[3]), treeHash: row[4], files: row[5], bytes: row[6], committedAt: row[7], generation: row[8], parents };
}
function boundedLimit(value, fallback) {
  return Number.isSafeInteger(value) && value > 0 ? Math.min(value, MAX_PAGE) : fallback;
}
function push(db, ctx, tx, input) {
  const batch = input.commits === void 0 ? [] : input.commits;
  if (!Array.isArray(batch) || batch.length > MAX_COMMITS_PER_PUSH) return { ok: false, code: "source:batch_too_large" };
  const added = [];
  for (const item of batch) {
    if (!item || typeof item !== "object" || Array.isArray(item)) return { ok: false, code: "source:invalid_commit" };
    const raw = base64Bytes(item.raw);
    const parsed = raw && parseCommit(raw);
    if (!parsed) return { ok: false, code: "source:invalid_commit" };
    if (item.sha !== void 0 && item.sha !== parsed.sha) return { ok: false, code: "source:commit_hash_mismatch", detail: parsed.sha };
    const treeRef = cleanTreeRef(item.treeRef);
    if (!treeRef) return { ok: false, code: "source:invalid_tree_ref", detail: parsed.sha };
    if (typeof item.treeHash !== "string" || !HEX64.test(item.treeHash)) return { ok: false, code: "source:invalid_tree_ref", detail: parsed.sha };
    if (!Number.isSafeInteger(item.files) || item.files < 0 || item.files > MAX_TREE_FILES) return { ok: false, code: "source:tree_too_large", detail: parsed.sha };
    if (!Number.isSafeInteger(item.bytes) || item.bytes < 0 || item.bytes > MAX_TREE_BYTES) return { ok: false, code: "source:tree_too_large", detail: parsed.sha };
    if (one(db, "SELECT 1 FROM commits WHERE sha = ?", [parsed.sha])) continue;
    let generation = 1;
    for (const p of parsed.parents) {
      const g = generationOf(db, p);
      if (g === null) return { ok: false, code: "source:missing_parent", detail: p };
      if (g + 1 > generation) generation = g + 1;
    }
    db.exec(
      "INSERT INTO commits(sha, raw, tree_sha, tree_ref, tree_hash, files, bytes, committed_at, generation, op_id) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
      [parsed.sha, item.raw, parsed.treeSha, JSON.stringify(treeRef), item.treeHash, item.files, item.bytes, parsed.committedAt, generation, tx.opId],
      { mode: "admin" }
    );
    parsed.parents.forEach((p, idx) => db.exec("INSERT INTO parents(child, idx, parent) VALUES(?, ?, ?)", [parsed.sha, idx, p], { mode: "admin" }));
    added.push(parsed.sha);
  }
  const tagBatch = input.tags === void 0 ? [] : input.tags;
  if (!Array.isArray(tagBatch) || tagBatch.length > MAX_COMMITS_PER_PUSH) return { ok: false, code: "source:batch_too_large" };
  for (const item of tagBatch) {
    if (!item || typeof item !== "object" || Array.isArray(item)) return { ok: false, code: "source:invalid_tag" };
    const raw = base64Bytes(item.raw);
    const parsed = raw && parseTag(raw);
    if (!parsed) return { ok: false, code: "source:invalid_tag" };
    if (item.sha !== void 0 && item.sha !== parsed.sha) return { ok: false, code: "source:tag_hash_mismatch", detail: parsed.sha };
    if (tagRowOf(db, parsed.sha)) continue;
    if (parsed.targetType !== "commit" && parsed.targetType !== "tag") return { ok: false, code: "source:unsupported_tag_target", detail: parsed.targetSha };
    if (parsed.targetType === "commit" && generationOf(db, parsed.targetSha) === null || parsed.targetType === "tag" && !tagRowOf(db, parsed.targetSha)) {
      return { ok: false, code: "source:missing_tag_target", detail: parsed.targetSha };
    }
    db.exec(
      "INSERT INTO tags(sha, raw, target_sha, target_type, op_id) VALUES(?, ?, ?, ?, ?)",
      [parsed.sha, item.raw, parsed.targetSha, parsed.targetType, tx.opId],
      { mode: "admin" }
    );
    added.push(parsed.sha);
  }
  if (input.ref === void 0) return { ok: true, ref: null, sha: null, outcome: "stored", conflictRef: null, oldSha: null, added };
  const ref = input.ref;
  if (!validRefName(ref) || ref.startsWith(CONFLICT_PREFIX)) return { ok: false, code: "source:invalid_ref" };
  const newSha = input.newSha;
  const allowTagTarget = ref.startsWith("refs/tags/");
  if (!SHA1_HEX.test(newSha || "") || (allowTagTarget ? !objectExists(db, newSha) : generationOf(db, newSha) === null)) {
    return { ok: false, code: "source:missing_target_commit", detail: newSha };
  }
  const expected = input.expectedOldSha === void 0 ? null : input.expectedOldSha;
  if (expected !== null && !SHA1_HEX.test(expected)) return { ok: false, code: "source:invalid_sha" };
  const force = input.force === true;
  const cas = input.cas === true;
  if (force && ref === "refs/heads/" + defaultBranch(db, ctx) && !ctx.can("administrator", tx.author)) {
    return { ok: false, code: "source:admin_required_for_force" };
  }
  const current = refSha(db, ref);
  if (ctx.config?.releaseTopic && ref.startsWith("refs/tags/v") && current !== null && current !== newSha) {
    return { ok: false, code: "source:immutable_release_tag" };
  }
  let outcome;
  if (current === newSha) outcome = "unchanged";
  else if (cas && current !== expected) outcome = "conflict";
  else if (current === expected || force) {
    if (!force && current !== null && !isAncestor(db, current, newSha)) return { ok: false, code: "non_fast_forward", detail: ref };
    outcome = "updated";
  } else outcome = current === null || isAncestor(db, current, newSha) ? "updated" : "conflict";
  let conflictRef = null;
  const target = outcome === "conflict" ? conflictRef = conflictRefFor(ref, tx.opId) : ref;
  if (outcome !== "unchanged") {
    if (!refSha(db, target) && one(db, "SELECT COUNT(*) FROM refs", [])[0] >= MAX_REFS) {
      if (outcome !== "conflict") return { ok: false, code: "source:too_many_refs" };
      conflictRef = null;
    } else {
      db.exec("INSERT INTO refs(name, sha, op_id) VALUES(?, ?, ?) ON CONFLICT(name) DO UPDATE SET sha = excluded.sha, op_id = excluded.op_id", [target, newSha, tx.opId], { mode: "admin" });
    }
  }
  return { ok: true, ref, sha: newSha, outcome, conflictRef, oldSha: current, added };
}
function requestOf(db, author, operationId) {
  if (typeof operationId !== "string" || operationId.length === 0 || operationId.length > 512) return null;
  return one(db, "SELECT op_id, ref, sha, outcome, conflict_ref FROM requests WHERE author = ? AND operation_id = ?", [author, operationId]);
}
function recordRequest(db, tx, result) {
  if (typeof tx.operationId !== "string" || tx.operationId.length === 0 || tx.operationId.length > 512) return;
  db.exec(
    "INSERT OR REPLACE INTO requests(author, operation_id, op_id, ref, sha, outcome, conflict_ref) VALUES(?, ?, ?, ?, ?, ?, ?)",
    [tx.author, tx.operationId, tx.opId, result.ref, result.sha, result.outcome, result.conflictRef],
    { mode: "admin" }
  );
}
function cleanMirrorUrl(url) {
  if (typeof url !== "string" || url.length === 0 || url.length > 2048 || /[\\s\\u0000-\\u001f\\u007f?#]/.test(url)) return null;
  const scheme = /^([a-z][a-z0-9+.-]*):\\/\\/([^/]*)/i.exec(url);
  return scheme && scheme[2].includes("@") ? null : url;
}
var MAIN = "refs/heads/main";
var KEY = /^[0-9a-f]{3904}$/;
var protection = (db) => JSON.parse(setting(db, "mainApproval") || "null");
function distinctKeys(...keys) {
  return keys.every((k) => typeof k === "string" && KEY.test(k)) && new Set(keys).size === keys.length;
}
function recoveryReview(ctx, policy, topic, owner, server, recovery) {
  if (!policy || !ctx.logId || topic !== policy.topic || !distinctKeys(owner, server, recovery) || !distinctKeys(policy.owner, policy.server, policy.recovery, recovery) || [policy.recovery, policy.server].includes(owner) || [policy.recovery, policy.owner].includes(server)) return null;
  const body = {
    log: ctx.logId,
    topic,
    mode: policy.mode,
    revision: policy.revision,
    previous: sha256(policy.recovery),
    owner: sha256(owner),
    server: sha256(server),
    recovery: sha256(recovery)
  };
  return { body, message: "chronolog/source/recover/v1:" + sha256(canonicalJson(body)) };
}
function mergeReview(db, ctx, policy, topic, from, author) {
  if (!policy || !ctx.logId || topic !== policy.topic || !validRefName(from) || !from.startsWith("refs/heads/") || from === MAIN || typeof author !== "string" || !KEY.test(author) || policy.mode === "dual" && author !== policy.owner) return null;
  const tip = (name) => one(db, "SELECT sha, op_id FROM refs WHERE name = ?", [name]);
  const source = tip(from);
  const target = tip(MAIN);
  if (!source || target && (source[0] === target[0] || !isAncestor(db, target[0], source[0]))) return null;
  const tree = one(db, "SELECT tree_hash, tree_ref FROM commits WHERE sha = ?", [source[0]]);
  if (!tree) return null;
  const body = {
    log: ctx.logId,
    topic,
    from,
    source,
    target,
    to: MAIN,
    treeHash: tree[0],
    content: sha256(tree[1]),
    author: sha256(author),
    mode: policy.mode,
    revision: policy.revision,
    server: sha256(policy.server)
  };
  return {
    from,
    head: source[0],
    base: target?.[0] ?? null,
    treeHash: tree[0],
    mode: policy.mode,
    server: policy.server,
    body,
    message: "chronolog/source/merge/v1:" + sha256(canonicalJson(body))
  };
}
function approvedMerge(db, ctx, tx, policy, input) {
  const review = mergeReview(db, ctx, policy, tx.updates?.[tx.updateIndex]?.topic, input.from, tx.author);
  if (!review || input.message !== review.message) return { ok: false, code: "source:review_changed" };
  const age = tx.authorTimestampMs - input.issued;
  if (!Number.isSafeInteger(input.issued) || age < 0 || age > 3e5 || typeof input.signature !== "string" || !/^[0-9a-f]{6618}$/.test(input.signature) || !verifyMLDSA65(policy.server, review.message + ":" + input.issued, input.signature)) {
    return { ok: false, code: "source:invalid_approval" };
  }
  return push(db, ctx, tx, { ref: MAIN, expectedOldSha: review.base, newSha: review.head, cas: true });
}
var sourceRepo = {
  reduce(state, tx, ctx) {
    const input = tx.payload;
    if (!input || typeof input !== "object" || Array.isArray(input)) return { ok: false, code: "source:invalid_input" };
    const action = typeof input.action === "string" ? input.action : typeof input.command === "string" ? input.command : typeof tx.intent === "string" ? tx.intent : "";
    if (action === "applyFrom") {
      const self = Array.isArray(tx.updates) && Number.isSafeInteger(tx.updateIndex) ? tx.updates[tx.updateIndex] : null;
      const fromTopic = typeof input.topic === "string" ? input.topic : input.arguments && typeof input.arguments.topic === "string" ? input.arguments.topic : null;
      const source = fromTopic !== null && typeof ctx.topic === "function" ? ctx.topic(fromTopic) : null;
      const staged = source && typeof source === "object" ? source.staged : null;
      if (!self || typeof self.topic !== "string" || !staged || staged.opId !== tx.opId || !staged.topics || typeof staged.topics !== "object") {
        return { ok: false, code: "source:nothing_to_apply" };
      }
      const commands = staged.topics[self.topic] ?? [];
      if (!Array.isArray(commands)) return { ok: false, code: "source:invalid_input" };
      let next = state;
      const events = [];
      for (let i = 0; i < commands.length; i++) {
        const c = commands[i];
        if (!c || typeof c.command !== "string" || c.command === "applyFrom") return { ok: false, code: "source:invalid_input" };
        const subOpId = typeof tx.operationId === "string" && tx.operationId.length > 0 ? \`\${tx.operationId}:\${i}\` : tx.operationId;
        const out = sourceRepo.reduce(next, { ...tx, operationId: subOpId, payload: { ...c.arguments || {}, action: c.command } }, ctx);
        if (!out || out.ok !== true) return out || { ok: false, code: "source:rejected" };
        next = out.state;
        if (Array.isArray(out.events)) for (const e of out.events) events.push(e);
      }
      return { ok: true, state: next, events };
    }
    if (!["protectMain", "recoverMain", "mergeMain", "push", "deleteRef", "setDefaultBranch", "setMirror"].includes(action)) return { ok: false, code: "source:unknown_action" };
    if (action === "mergeMain" && (input.ref !== MAIN || tx.updates?.length !== 1 || tx.updates[0].input?.action !== "mergeMain")) {
      return { ok: false, code: "source:invalid_input" };
    }
    if (action === "setDefaultBranch" || action === "protectMain" || action === "recoverMain") {
      if (!ctx.can("administrator", tx.author)) return { ok: false, code: "admin_required" };
    } else if (action === "setMirror") {
      if (!isPublisherOrAdmin(ctx, tx.author)) return { ok: false, code: "publisher_required" };
    } else {
      const auth = checkRefWriteAuth(ctx, tx, input.ref);
      if (!auth.ok) return auth;
    }
    return withDb(rootOf(state), (db) => {
      ensureSchema(db);
      if ((action === "push" || action === "deleteRef") && rootOf(state) !== null && requestOf(db, tx.author, tx.operationId) !== null) {
        return { ok: true, state };
      }
      let events;
      const policy = protection(db);
      if (policy && (action === "setDefaultBranch" || (action === "push" || action === "deleteRef") && input.ref === MAIN)) {
        return { ok: false, code: "source:approval_required" };
      }
      if (action === "protectMain") {
        const topic = tx.updates?.[tx.updateIndex]?.topic;
        if (policy || !ctx.logId || defaultBranch(db, ctx) !== "main" || typeof topic !== "string" || !["dual", "server"].includes(input.mode) || !distinctKeys(tx.author, input.server, input.recovery)) {
          return { ok: false, code: "source:invalid_policy" };
        }
        const enrolled = { topic, mode: input.mode, server: input.server, recovery: input.recovery, owner: tx.author, revision: tx.opId };
        db.exec("INSERT INTO settings(key, value) VALUES(?, ?)", ["mainApproval", JSON.stringify(enrolled)], { mode: "admin" });
        events = [{ topic: "source.protected", payload: { mode: input.mode } }];
      } else if (action === "recoverMain") {
        const review = recoveryReview(ctx, policy, tx.updates?.[tx.updateIndex]?.topic, tx.author, input.server, input.recovery);
        if (!review || tx.updates.length !== 1 || typeof input.signature !== "string" || !/^[0-9a-f]{6618}$/.test(input.signature) || !verifyMLDSA65(policy.recovery, review.message, input.signature)) {
          return { ok: false, code: "source:invalid_recovery" };
        }
        const nextPolicy = { ...policy, owner: tx.author, server: input.server, recovery: input.recovery, revision: tx.opId };
        db.exec("UPDATE settings SET value = ? WHERE key = ?", [JSON.stringify(nextPolicy), "mainApproval"], { mode: "admin" });
        events = [{ topic: "source.recovered", payload: review.body }];
      } else if (action === "push" || action === "mergeMain") {
        const result = action === "push" ? push(db, ctx, tx, input) : approvedMerge(db, ctx, tx, policy, input);
        if (!result.ok) return result;
        if (ctx.config?.releaseTopic && result.outcome === "conflict" && ctx.topic(ctx.config.releaseTopic)?.staged?.opId === tx.opId) return { ok: false, code: "source:release_conflict" };
        recordRequest(db, tx, result);
        events = [{ topic: "source.push", payload: { ref: result.ref, oldSha: result.oldSha, newSha: result.sha, outcome: result.outcome, conflictRef: result.conflictRef, added: result.added.length } }];
      } else if (action === "deleteRef") {
        const ref = input.ref;
        if (!validRefName(ref)) return { ok: false, code: "source:invalid_ref" };
        if (ref === "refs/heads/" + defaultBranch(db, ctx)) return { ok: false, code: "source:cannot_delete_default_branch" };
        const current = refSha(db, ref);
        if (!current) return { ok: false, code: "source:ref_not_found" };
        if (input.expectedOldSha !== void 0 && input.expectedOldSha !== current) return { ok: false, code: "non_fast_forward", detail: ref };
        db.exec("DELETE FROM refs WHERE name = ?", [ref], { mode: "admin" });
        recordRequest(db, tx, { ref, sha: null, outcome: "deleted", conflictRef: null });
        events = [{ topic: "source.delete_ref", payload: { ref, oldSha: current } }];
      } else if (action === "setDefaultBranch") {
        if (typeof input.branch !== "string" || !validRefName("refs/heads/" + input.branch)) return { ok: false, code: "source:invalid_branch" };
        db.exec("INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)", ["defaultBranch", input.branch], { mode: "admin" });
        events = [{ topic: "source.default_branch", payload: { branch: input.branch } }];
      } else {
        const mirror = {};
        if (input.url !== null) {
          const url = cleanMirrorUrl(input.url);
          if (!url) return { ok: false, code: "source:invalid_mirror" };
          if (input.lastSha !== void 0 && !SHA1_HEX.test(input.lastSha)) return { ok: false, code: "source:invalid_mirror" };
          mirror.url = url;
          if (input.lastSha !== void 0) mirror.lastSha = input.lastSha;
          db.exec("INSERT OR REPLACE INTO settings(key, value) VALUES(?, ?)", ["mirror", JSON.stringify(mirror)], { mode: "admin" });
        } else db.exec("DELETE FROM settings WHERE key = ?", ["mirror"], { mode: "admin" });
        events = [{ topic: "source.mirror", payload: mirror }];
      }
      return { ok: true, state: { format: FORMAT, dbRoot: db.commit() }, events };
    });
  },
  /**
   * Bounded, paginated reads (every listing takes \\\`limit\\\` up to 256 and returns \\\`cursor\\\`):
   * summary | refs | resolve | commits | log | ancestry | has | request.
   */
  query(state, query, ctx) {
    const q = query && typeof query === "object" ? query : {};
    const kind = typeof q.kind === "string" ? q.kind : "summary";
    const root = rootOf(state);
    if (!root) {
      const branch = configuredDefaultBranch(ctx);
      if (kind === "summary") return { format: FORMAT, defaultBranch: branch, head: null, refCount: 0, commitCount: 0, mirror: null };
      if (kind === "refs") return { defaultBranch: branch, refs: [], cursor: null };
      if (kind === "log" || kind === "commits") return { head: null, commits: [], cursor: null };
      if (kind === "tags") return { tags: [] };
      if (kind === "has") return { present: [] };
      return null;
    }
    return withDb(root, (db) => {
      if (kind === "mainApproval") return protection(db);
      if (kind === "recoveryReview") return recoveryReview(ctx, protection(db), q.topic, q.owner, q.server, q.recovery);
      if (kind === "mergeReview") return mergeReview(db, ctx, protection(db), q.topic, q.from, q.author);
      if (kind === "summary") {
        const mirror = setting(db, "mirror");
        return {
          format: FORMAT,
          defaultBranch: defaultBranch(db, ctx),
          head: resolve(db, ctx, null),
          refCount: one(db, "SELECT COUNT(*) FROM refs", [])[0],
          commitCount: one(db, "SELECT COUNT(*) FROM commits", [])[0],
          mirror: mirror ? JSON.parse(mirror) : null
        };
      }
      if (kind === "refs") {
        const limit = boundedLimit(q.limit, MAX_PAGE);
        const after = typeof q.cursor === "string" ? q.cursor : "";
        const prefix = typeof q.prefix === "string" ? q.prefix : "refs/";
        const rows = db.query("SELECT name, sha, op_id FROM refs WHERE name > ? AND substr(name, 1, ?) = ? ORDER BY name LIMIT ?", [after, prefix.length, prefix, limit + 1]).rows;
        const page = rows.slice(0, limit);
        return { defaultBranch: defaultBranch(db, ctx), refs: page.map((r) => ({ name: r[0], sha: r[1], opId: r[2] })), cursor: rows.length > limit ? page[page.length - 1][0] : null };
      }
      if (kind === "resolve") return { sha: resolve(db, ctx, q.ref, q.peel === true) };
      if (kind === "commits") {
        const shas = Array.isArray(q.shas) ? q.shas.filter((s) => typeof s === "string" && SHA1_HEX.test(s)).slice(0, MAX_PAGE) : [];
        const commits = [];
        for (const sha of shas) {
          const row = one(db, "SELECT " + COMMIT_COLUMNS + " FROM commits c WHERE c.sha = ?", [sha]);
          if (row) commits.push(commitRow(db, row));
        }
        return { commits };
      }
      if (kind === "tags") {
        const shas = Array.isArray(q.shas) ? q.shas.filter((s) => typeof s === "string" && SHA1_HEX.test(s)).slice(0, MAX_PAGE) : [];
        const tags = [];
        for (const sha of shas) {
          const row = tagRowOf(db, sha);
          if (row) tags.push({ sha: row[0], raw: row[1], targetSha: row[2], targetType: row[3] });
        }
        return { tags };
      }
      if (kind === "log") {
        const head = resolve(db, ctx, q.ref, true);
        const limit = boundedLimit(q.limit, 32);
        if (!head) return { head: null, commits: [], cursor: null };
        const cursor = typeof q.cursor === "string" && /^\\d{1,12}:[0-9a-f]{40}$/.test(q.cursor) ? q.cursor.split(":") : null;
        const rows = db.query(
          \`WITH RECURSIVE walk(sha) AS (
            SELECT ? UNION SELECT p.parent FROM parents p JOIN walk w ON p.child = w.sha
          ) SELECT \${COMMIT_COLUMNS} FROM commits c JOIN walk w ON w.sha = c.sha
          \${cursor ? "WHERE (c.committed_at < ? OR (c.committed_at = ? AND c.sha < ?))" : ""}
          ORDER BY c.committed_at DESC, c.sha DESC LIMIT ?\`,
          cursor ? [head, Number(cursor[0]), Number(cursor[0]), cursor[1], limit + 1] : [head, limit + 1]
        ).rows;
        const page = rows.slice(0, limit).map((row) => commitRow(db, row));
        const last = page[page.length - 1];
        return { head, commits: page, cursor: rows.length > limit ? last.committedAt + ":" + last.sha : null };
      }
      if (kind === "ancestry") {
        const ancestor = resolve(db, ctx, q.ancestor, true), descendant = resolve(db, ctx, q.descendant, true);
        return { ancestor, descendant, isAncestor: Boolean(ancestor && descendant && isAncestor(db, ancestor, descendant)) };
      }
      if (kind === "has") {
        const shas = Array.isArray(q.shas) ? q.shas.filter((s) => typeof s === "string" && SHA1_HEX.test(s)).slice(0, MAX_LIST) : [];
        return { present: shas.filter((sha) => objectExists(db, sha)) };
      }
      if (kind === "request") {
        if (typeof q.author !== "string" || typeof q.operationId !== "string") return null;
        const row = requestOf(db, q.author, q.operationId);
        return row ? { opId: row[0], ref: row[1], sha: row[2], outcome: row[3], conflictRef: row[4] } : null;
      }
      return null;
    });
  }
};
export {
  sourceRepo
};
`,"chronolog/observations":`/** Relationships consume kernel-verified computations; producers have no trust role. */
const HEX = /^[0-9a-f]{64}$/;
const NAME = /^[a-z][a-z0-9_-]{0,63}$/;
const own = (o,k) => Object.prototype.hasOwnProperty.call(o,k);
export default {
  reduce(state, tx, ctx) {
    const input = tx.payload;
    if (!input || !NAME.test(input.name || '')) return {ok:false,code:'observation_name_invalid'};
    const rows = state && typeof state === 'object' ? state : {};
    const row = own(rows,input.name) ? rows[input.name] : null;
    if (input.action === 'configure') {
      if (!ctx.can('administrator')) return {ok:false,code:'admin_required'};
      const p = input.projection;
      const valid = p && (p.kind === 'json-path'
        ? typeof p.topic === 'string' && Array.isArray(p.path) && p.path.length <= 32 && p.path.every(k => (typeof k === 'string' && k.length <= 256) || (Number.isSafeInteger(k) && k >= 0))
        : p.kind === 'outbox-message' ? HEX.test(p.requestKey||'') && Number.isInteger(p.index) && p.index>=0 && p.index<256
        : p.kind === 'sequence' ? p.program && JSON.stringify(p.program).length <= 16384
        : p.kind === 'query' ? typeof p.topic==='string' && p.input!==undefined && JSON.stringify(p.input).length<=16384
        : p.kind === 'authority' && p.query && JSON.stringify(p.query).length<=16384);
      if (!HEX.test(input.source || '') || !valid || (input.exportName !== undefined && !NAME.test(input.exportName))) return {ok:false,code:'observation_policy_invalid'};
      if (!row && Object.keys(rows).length >= 64) return {ok:false,code:'observation_relationship_limit'};
      return {ok:true,state:{...rows,[input.name]:{source:input.source,projection:p,enabled:true,...(input.exportName === undefined ? {} : {exportName:input.exportName})}}};
    }
    if (input.action === 'disable') {
      if (!ctx.can('administrator')) return {ok:false,code:'admin_required'};
      if (!row) return {ok:false,code:'observation_relationship_missing'};
      return {ok:true,state:{...rows,[input.name]:{...row,enabled:false}}};
    }
    return {ok:false,code:'observation_action_invalid'};
  },
  query(state, input, ctx) {
    if (!input || !NAME.test(input.name || '') || !state || !own(state,input.name)) return null;
    const row = state[input.name];
    if (!row.enabled) return {source:row.source,projection:row.projection,enabled:false,status:'disabled',permitted:false,result:null};
    const observation = ctx.observe(row.source, row.projection);
    const permitted = row.exportName === undefined || observation.disclosures?.some(d => d.permitted && d.target === ctx.logId && d.exportName === row.exportName);
    return {source:row.source,projection:row.projection,enabled:row.enabled,...observation,permitted,
      ...(!permitted ? {status:'not-permitted',result:null} : {})};
  }
};
`,"chronolog/exports":`/** Explicit source consent to disclose a complete replay closure to a named target. */
const HEX = /^[0-9a-f]{64}$/;
const stable=v=>v && typeof v==='object' ? Array.isArray(v)?v.map(stable):Object.fromEntries(Object.keys(v).sort().map(k=>[k,stable(v[k])])) : v;
const NAME = /^[a-z][a-z0-9_-]{0,63}$/;
export default {
  reduce(state, tx, ctx) {
    if (!ctx.can('administrator')) return {ok:false,code:'administrator_required'};
    const p = tx.payload;
    if (!p || !NAME.test(p.name || '')) return {ok:false,code:'export_name_invalid'};
    const rows = state && typeof state === 'object' ? state : {};
    if (p.action === 'withdraw') {
      if (!Object.prototype.hasOwnProperty.call(rows,p.name)) return {ok:false,code:'export_missing'};
      return {ok:true,state:{...rows,[p.name]:{...rows[p.name],enabled:false}}};
    }
    const projection=p.projection;
    const validProjection=projection && typeof projection.topic==='string' && (projection.kind==='query' ? projection.input!==undefined && JSON.stringify(projection.input).length<=16384 : projection.kind==='json-path' && Array.isArray(projection.path) && projection.path.length<=32 && projection.path.every(k=>(typeof k==='string' && k.length<=256)||(Number.isSafeInteger(k)&&k>=0)));
    if (p.action !== 'define' || p.disclosure !== 'full-replay' || !validProjection ||
        !Array.isArray(p.recipients) || !p.recipients.length || p.recipients.length > 64 || p.recipients.some(v => typeof v !== 'string' || !HEX.test(v))) return {ok:false,code:'export_policy_invalid'};
    const previous=rows[p.name],recipients=[...new Set(p.recipients)].sort();
    if (previous && (!previous.enabled || JSON.stringify(stable(previous.projection))!==JSON.stringify(stable(p.projection)) || JSON.stringify(previous.recipients)!==JSON.stringify(recipients))) return {ok:false,code:'export_definition_immutable'};
    if (!Object.prototype.hasOwnProperty.call(rows,p.name) && Object.keys(rows).length >= 1024) return {ok:false,code:'export_limit'};
    return {ok:true,state:{...rows,[p.name]:{projection:p.projection,recipients:[...new Set(p.recipients)].sort(),disclosure:'full-replay',enabled:true}}};
  },
  query(state, input) { return input && state && Object.prototype.hasOwnProperty.call(state,input.name) ? state[input.name] : null; }
};
`,"chronolog/builders":`import { verifyMLDSA65, canonicalJson, sha256 } from 'chronolog:crypto';

/**
 * \`chronolog/builders\`: derivation governance for a log (\`$builders\`).
 *
 * - Policy: \`builders\`, \`auditors\`, \`verifiers\`, \`threshold\`, \`requireAudit\`,
 *   \`requireVerifiable: { publications }\`, \`quorum\` (>= 2),
 *   \`sanctions: { onRefuted, onFalseChallenge }\` (\`'distrust' | 'revoke-role'\`),
 *   \`maxOpenChallenges\` (per challenger). Administrators change it (\`configure\`, the default action, alias \`setPolicy\`; \`addBuilder\` /
 *   \`removeBuilder\` with \`publicKey\`).
 * - Claims (\`chronolog-attestation/v1\`) bind a derivation to its output. A writer who re-derived
 *   a claim and got another output posts \`challenge\`. Eligible verifiers (builders, auditors,
 *   verifiers, administrators; never the claim's signer or the challenger; never a distrusted key)
 *   re-derive outside consensus and their signed claims on the same derivation are relayed with
 *   \`attest\`. The first output \`quorum\` distinct verifiers agree on resolves the challenge: every
 *   party whose output differs is sanctioned (the claim's signer, a false challenger, a dissenting
 *   verifier). No single key, administrators included, can resolve a challenge alone.
 * - \`distrusted\` signers are ignored for every later claim on the log, by this module (builds,
 *   publications, challenges, votes) and by clients (snapshots, checkpoints, claims).
 */





const SIGNING_KEY_HEX = /^[0-9a-f]{3904}$/;
const SIGNATURE_HEX = /^[0-9a-f]{6618}$/;
const CAS_REF = /^cas:sha256-[0-9a-f]{64}$/;
const CLAIM_FORMAT = 'chronolog-attestation/v1';
const DERIVATION_KINDS = ['build', 'publication', 'state', 'control', 'checkpoint', 'verify'];
const CLAIM_KEYS = ['format', 'kind', 'drvRef', 'outputRef', 'runtime', 'verdict', 'notes', 'context', 'steps'];
const SANCTIONS = ['distrust', 'revoke-role'];
const MAX_RESOLVED = 256;
const MAX_VOTES = 64;
const MAX_DISTRUSTED = 4096;
const MAX_ROUNDS = 8;
const MAX_FAULTS = 256;
const MAX_SANCTION_LOG = 512;

function isAdmin(ctx, actor) {
  return ctx.can('administrator', actor);
}

function uniqueSortedHex(list) {
  return Array.from(new Set((Array.isArray(list) ? list : []).filter(k => typeof k === 'string' && SIGNING_KEY_HEX.test(k)))).sort();
}

function claimMessage(p) {
  if (!p || typeof p !== 'object' || Array.isArray(p) || p.format !== CLAIM_FORMAT) return null;
  if (Object.keys(p).some(k => !CLAIM_KEYS.includes(k))) return null;
  if (typeof p.outputRef !== 'string' || !CAS_REF.test(p.outputRef)) return null;
  if (p.drvRef !== undefined && (typeof p.drvRef !== 'string' || !CAS_REF.test(p.drvRef))) return null;
  if (p.steps !== undefined && (typeof p.steps !== 'string' || !CAS_REF.test(p.steps) || p.kind === 'audit')) return null;
  if (p.kind === 'audit') {
    if (p.verdict !== 'approved' && p.verdict !== 'revoked') return null;
  } else if (!DERIVATION_KINDS.includes(p.kind) || typeof p.drvRef !== 'string' || typeof p.runtime !== 'string' || p.verdict !== undefined) {
    return null;
  }
  return 'chronolog/attestation/v1:' + canonicalJson(p);
}

/** The claim's message when its signature verifies, else null. */
function verifiedClaim(att) {
  if (!att || typeof att !== 'object') return null;
  if (typeof att.signer !== 'string' || !SIGNING_KEY_HEX.test(att.signer)) return null;
  if (typeof att.signature !== 'string' || !SIGNATURE_HEX.test(att.signature)) return null;
  const msg = claimMessage(att.payload);
  if (msg === null || !verifyMLDSA65(att.signer, msg, att.signature)) return null;
  return msg;
}

function claimIdOf(att, msg) {
  return sha256('chronolog/claim-id/v1:' + att.signer + ':' + msg);
}

function normalize(state) {
  const s = state && typeof state === 'object' && !Array.isArray(state) ? state : {};
  const rv = s.requireVerifiable && typeof s.requireVerifiable === 'object' ? s.requireVerifiable : {};
  const sanctions = s.sanctions && typeof s.sanctions === 'object' ? s.sanctions : {};
  return {
    builders: uniqueSortedHex(s.builders),
    auditors: uniqueSortedHex(s.auditors),
    verifiers: uniqueSortedHex(s.verifiers),
    threshold: typeof s.threshold === 'number' && s.threshold >= 1 ? Math.floor(s.threshold) : 1,
    requireAudit: Boolean(s.requireAudit),
    requireVerifiable: { publications: rv.publications === true },
    quorum: Number.isSafeInteger(s.quorum) && s.quorum >= 2 ? s.quorum : 2,
    sanctions: {
      onRefuted: SANCTIONS.includes(sanctions.onRefuted) ? sanctions.onRefuted : 'distrust',
      onFalseChallenge: SANCTIONS.includes(sanctions.onFalseChallenge) ? sanctions.onFalseChallenge : 'distrust',
    },
    maxOpenChallenges: Number.isSafeInteger(s.maxOpenChallenges) && s.maxOpenChallenges >= 1 ? s.maxOpenChallenges : 8,
    challenges: s.challenges && typeof s.challenges === 'object' && !Array.isArray(s.challenges) ? s.challenges : {},
    distrusted: s.distrusted && typeof s.distrusted === 'object' && !Array.isArray(s.distrusted) ? s.distrusted : {},
    faults: s.faults && typeof s.faults === 'object' && !Array.isArray(s.faults) ? s.faults : {},
    sanctionLog: Array.isArray(s.sanctionLog) ? s.sanctionLog : [],
  };
}

function isDistrusted(cfg, pk) {
  return Object.prototype.hasOwnProperty.call(cfg.distrusted, pk);
}

function eligibleVerifier(cfg, ctx, pk) {
  if (isDistrusted(cfg, pk)) return false;
  return cfg.builders.includes(pk) || cfg.auditors.includes(pk) || cfg.verifiers.includes(pk) || isAdmin(ctx, pk);
}

function configure(cur, input) {
  const next = { ...cur };
  if (Array.isArray(input.builders)) next.builders = uniqueSortedHex(input.builders);
  if (Array.isArray(input.auditors)) next.auditors = uniqueSortedHex(input.auditors);
  if (Array.isArray(input.verifiers)) next.verifiers = uniqueSortedHex(input.verifiers);
  if (typeof input.threshold === 'number' && Number.isInteger(input.threshold) && input.threshold >= 1) next.threshold = input.threshold;
  if (typeof input.requireAudit === 'boolean') next.requireAudit = input.requireAudit;
  if (input.requireVerifiable !== undefined) {
    const rv = input.requireVerifiable;
    if (!rv || typeof rv !== 'object' || Array.isArray(rv)) return null;
    next.requireVerifiable = { publications: typeof rv.publications === 'boolean' ? rv.publications : cur.requireVerifiable.publications };
  }
  if (input.quorum !== undefined) {
    // Never fewer than two independent verifiers: no single key resolves a challenge.
    if (!Number.isSafeInteger(input.quorum) || input.quorum < 2 || input.quorum > MAX_VOTES) return null;
    next.quorum = input.quorum;
  }
  if (input.sanctions !== undefined) {
    const s = input.sanctions;
    if (!s || typeof s !== 'object' || Array.isArray(s)) return null;
    if (s.onRefuted !== undefined && !SANCTIONS.includes(s.onRefuted)) return null;
    if (s.onFalseChallenge !== undefined && !SANCTIONS.includes(s.onFalseChallenge)) return null;
    next.sanctions = { onRefuted: s.onRefuted || cur.sanctions.onRefuted, onFalseChallenge: s.onFalseChallenge || cur.sanctions.onFalseChallenge };
  }
  if (input.maxOpenChallenges !== undefined) {
    if (!Number.isSafeInteger(input.maxOpenChallenges) || input.maxOpenChallenges < 1 || input.maxOpenChallenges > 256) return null;
    next.maxOpenChallenges = input.maxOpenChallenges;
  }
  return next;
}

function logSanction(next, entry) {
  next.sanctionLog = next.sanctionLog.concat([entry]).slice(-MAX_SANCTION_LOG);
}

/**
 * Sanction pk for challenge (reversible: the entry records every challenge that sanctions pk and
 * the roles it lost, so lifting the last one restores them).
 */
function sanction(next, events, pk, reason, challenge, tx) {
  const prev = isDistrusted(next, pk) ? next.distrusted[pk] : null;
  if (prev !== null && prev.by.includes(challenge.id)) return;
  if (prev === null && Object.keys(next.distrusted).length >= MAX_DISTRUSTED) return;
  const mode = reason === 'false-challenge' ? next.sanctions.onFalseChallenge : next.sanctions.onRefuted;
  const revokedRoles = prev !== null ? prev.revokedRoles.slice() : [];
  if (mode === 'revoke-role') {
    for (const role of ['builders', 'auditors', 'verifiers']) {
      if (next[role].includes(pk)) { next[role] = next[role].filter(k => k !== pk); if (!revokedRoles.includes(role)) revokedRoles.push(role); }
    }
  }
  next.distrusted = { ...next.distrusted, [pk]: {
    reason, challenge: challenge.id, kind: challenge.kind, atMs: tx.authorTimestampMs, opId: tx.opId,
    by: (prev !== null ? prev.by : []).concat([challenge.id]).sort(), revokedRoles: revokedRoles.sort(),
  } };
  logSanction(next, { action: 'sanction', signer: pk, reason, challenge: challenge.id, atMs: tx.authorTimestampMs, opId: tx.opId });
  events.push({ topic: '$builders.sanctioned', payload: { signer: pk, reason, challenge: challenge.id, kind: challenge.kind, revokedRole: revokedRoles.length > 0 } });
}

/** Lift the sanction challenge id placed on pk; the last lifted one restores pk and its roles. */
function lift(next, events, pk, id, why, tx) {
  if (!isDistrusted(next, pk)) return;
  const prev = next.distrusted[pk];
  if (!prev.by.includes(id)) return;
  const by = prev.by.filter(k => k !== id);
  const distrusted = { ...next.distrusted };
  if (by.length > 0) distrusted[pk] = { ...prev, by };
  else {
    delete distrusted[pk];
    for (const role of prev.revokedRoles) next[role] = uniqueSortedHex(next[role].concat([pk]));
  }
  next.distrusted = distrusted;
  logSanction(next, { action: 'lift', signer: pk, why, challenge: id, atMs: tx.authorTimestampMs, opId: tx.opId });
  events.push({ topic: '$builders.lifted', payload: { signer: pk, challenge: id, why, cleared: by.length === 0 } });
}

/** Lift every sanction the settled verdict of challenge c applied. */
function liftVerdict(next, events, c, why, tx) {
  for (const s of (Array.isArray(c.sanctioned) ? c.sanctioned : [])) lift(next, events, s.signer, c.id, why, tx);
}

/** Resolve a challenge once one output reaches the quorum; sanction every party that disagrees. */
function tryResolve(next, events, id, tx) {
  const c = next.challenges[id];
  const tally = {};
  for (const out of Object.values(c.votes)) tally[out] = (tally[out] || 0) + 1;
  const resolved = Object.keys(tally).sort().find(out => tally[out] >= next.quorum);
  if (resolved === undefined) return;
  // A reopened verdict: lift what the previous round sanctioned before applying this round's.
  const previous = Array.isArray(c.rounds) && c.rounds.length > 0 ? c.rounds[c.rounds.length - 1] : null;
  if (previous !== null) liftVerdict(next, events, { id, sanctioned: previous.sanctioned }, 'reopened', tx);
  const sanctioned = [];
  if (c.claimedOutput !== resolved) sanctioned.push({ signer: c.signer, reason: 'refuted-claim' });
  if (c.recomputedOutput !== resolved) sanctioned.push({ signer: c.challenger, reason: 'false-challenge' });
  // Every voter of every round whose output differs from the settled one (a voter's latest vote counts).
  const ballots = {};
  for (const r of (Array.isArray(c.rounds) ? c.rounds : [])) Object.assign(ballots, r.votes);
  Object.assign(ballots, c.votes);
  for (const [voter, out] of Object.entries(ballots).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)) {
    if (out !== resolved && voter !== c.signer && voter !== c.challenger) sanctioned.push({ signer: voter, reason: 'refuted-claim' });
  }
  const done = {
    ...c, status: resolved === c.claimedOutput ? 'claim-upheld' : resolved === c.recomputedOutput ? 'claim-refuted' : 'both-refuted',
    resolvedOutput: resolved, resolvedAtMs: tx.authorTimestampMs, sanctioned,
  };
  next.challenges = { ...next.challenges, [id]: done };
  for (const s of sanctioned) sanction(next, events, s.signer, s.reason, done, tx);
  events.push({ topic: '$builders.resolved', payload: { challenge: id, status: done.status, output: resolved } });
  // Bound retained history: drop the oldest resolved challenges.
  const evictableIds = Object.keys(next.challenges).filter(k => next.challenges[k].status !== 'open').sort((a, b) => next.challenges[a].resolvedAtMs - next.challenges[b].resolvedAtMs || (a < b ? -1 : 1));
  if (evictableIds.length > MAX_RESOLVED) {
    const keep = { ...next.challenges };
    for (const k of evictableIds.slice(0, evictableIds.length - MAX_RESOLVED)) delete keep[k];
    next.challenges = keep;
  }
}

function challenge(cur, input, tx, ctx) {
  if (!ctx.can('writer', tx.author)) return { ok: false, code: 'writer_required' };
  if (isDistrusted(cur, tx.author)) return { ok: false, code: 'challenger_distrusted' };
  if (input.challenger !== undefined && input.challenger !== tx.author) return { ok: false, code: 'challenger_mismatch' };
  const claim = input.claim;
  const msg = verifiedClaim(claim);
  if (msg === null || claim.payload.kind === 'audit') return { ok: false, code: 'invalid_claim' };
  if (input.drvRef !== claim.payload.drvRef || input.claimedOutput !== claim.payload.outputRef) return { ok: false, code: 'challenge_claim_mismatch' };
  if (typeof input.recomputedOutput !== 'string' || !CAS_REF.test(input.recomputedOutput) || input.recomputedOutput === claim.payload.outputRef) {
    return { ok: false, code: 'invalid_recomputed_output' };
  }
  if (claim.signer === tx.author) return { ok: false, code: 'self_challenge' };
  const id = claimIdOf(claim, msg);
  if (Object.prototype.hasOwnProperty.call(cur.challenges, id)) return { ok: false, code: 'challenge_exists' };
  const open = Object.values(cur.challenges).filter(c => c.status === 'open' && c.challenger === tx.author).length;
  if (open >= cur.maxOpenChallenges) return { ok: false, code: 'challenge_limit' };
  const entry = {
    id, kind: claim.payload.kind, drvRef: claim.payload.drvRef, signer: claim.signer, challenger: tx.author,
    claimedOutput: claim.payload.outputRef, recomputedOutput: input.recomputedOutput,
    status: 'open', openedAtMs: tx.authorTimestampMs, opId: tx.opId, votes: {}, runtimes: [], evidence: [], rounds: [],
  };
  const next = { ...cur, challenges: { ...cur.challenges, [id]: entry } };
  return {
    ok: true, state: next,
    events: [{ topic: '$builders.challenged', payload: { challenge: id, kind: entry.kind, signer: entry.signer, challenger: tx.author, drvRef: entry.drvRef } }],
  };
}

function attest(cur, input, tx, ctx) {
  if (!ctx.can('writer', tx.author)) return { ok: false, code: 'writer_required' };
  const id = input.challenge;
  if (typeof id !== 'string' || !Object.prototype.hasOwnProperty.call(cur.challenges, id)) return { ok: false, code: 'challenge_not_found' };
  const c = cur.challenges[id];
  if (c.status !== 'open') return { ok: false, code: 'challenge_resolved' };
  const claims = Array.isArray(input.claims) ? input.claims : [];
  if (claims.length === 0 || claims.length > MAX_VOTES) return { ok: false, code: 'invalid_claims' };
  const votes = { ...c.votes };
  const runtimes = Array.isArray(c.runtimes) ? c.runtimes.slice() : [];
  let added = 0;
  for (const claim of claims) {
    if (verifiedClaim(claim) === null || claim.payload.kind === 'audit' || claim.payload.drvRef !== c.drvRef) return { ok: false, code: 'invalid_claim' };
    const pk = claim.signer;
    if (pk === c.signer || pk === c.challenger) return { ok: false, code: 'party_cannot_verify' };
    if (!eligibleVerifier(cur, ctx, pk)) return { ok: false, code: 'verifier_not_eligible' };
    if (Object.prototype.hasOwnProperty.call(votes, pk)) continue;
    if (Object.keys(votes).length >= MAX_VOTES) return { ok: false, code: 'vote_limit' };
    votes[pk] = claim.payload.outputRef;
    if (!runtimes.includes(claim.payload.runtime)) runtimes.push(claim.payload.runtime);
    added++;
  }
  if (added === 0) return { ok: false, code: 'no_new_votes' };
  const next = { ...cur, challenges: { ...cur.challenges, [id]: { ...c, votes, runtimes: runtimes.sort() } } };
  const events = [{ topic: '$builders.attested', payload: { challenge: id, votes: Object.keys(votes).length } }];
  tryResolve(next, events, id, tx);
  return { ok: true, state: next, events };
}

/**
 * Reopen a settled (or faulted) verdict with something new: verifier claims from signers who have
 * not voted on it before, a verifier runtime or version not used before, or evidence not cited
 * before. An identical re-challenge is rejected. The new round needs its own quorum; when it
 * settles, the previous round's sanctions are lifted and the new ones applied.
 */
function reopen(cur, input, tx, ctx) {
  if (!ctx.can('writer', tx.author)) return { ok: false, code: 'writer_required' };
  const id = input.challenge;
  if (typeof id !== 'string' || !Object.prototype.hasOwnProperty.call(cur.challenges, id)) return { ok: false, code: 'challenge_not_found' };
  const c = cur.challenges[id];
  if (c.status === 'open') return { ok: false, code: 'challenge_open' };
  const rounds = Array.isArray(c.rounds) ? c.rounds : [];
  if (rounds.length >= MAX_ROUNDS) return { ok: false, code: 'reopen_limit' };
  if (input.evidence !== undefined && (typeof input.evidence !== 'string' || !CAS_REF.test(input.evidence))) return { ok: false, code: 'invalid_evidence' };
  const claims = Array.isArray(input.claims) ? input.claims : [];
  if (claims.length > MAX_VOTES) return { ok: false, code: 'invalid_claims' };
  const seenSigners = new Set(Object.keys(c.votes));
  const seenRuntimes = new Set(Array.isArray(c.runtimes) ? c.runtimes : []);
  for (const r of rounds) { for (const k of Object.keys(r.votes)) seenSigners.add(k); for (const rt of r.runtimes) seenRuntimes.add(rt); }
  const seenEvidence = new Set(Array.isArray(c.evidence) ? c.evidence : []);
  const votes = {};
  const runtimes = [];
  let fresh = input.evidence !== undefined && !seenEvidence.has(input.evidence);
  for (const claim of claims) {
    if (verifiedClaim(claim) === null || claim.payload.kind === 'audit' || claim.payload.drvRef !== c.drvRef) return { ok: false, code: 'invalid_claim' };
    const pk = claim.signer;
    if (pk === c.signer || pk === c.challenger) return { ok: false, code: 'party_cannot_verify' };
    if (!eligibleVerifier(cur, ctx, pk)) return { ok: false, code: 'verifier_not_eligible' };
    if (Object.prototype.hasOwnProperty.call(votes, pk)) continue;
    votes[pk] = claim.payload.outputRef;
    if (!runtimes.includes(claim.payload.runtime)) runtimes.push(claim.payload.runtime);
    if (!seenSigners.has(pk) || !seenRuntimes.has(claim.payload.runtime)) fresh = true;
  }
  if (!fresh) return { ok: false, code: 'reopen_not_new' };
  const round = { votes: c.votes, runtimes: Array.isArray(c.runtimes) ? c.runtimes : [], status: c.status, resolvedOutput: c.resolvedOutput === undefined ? null : c.resolvedOutput, sanctioned: Array.isArray(c.sanctioned) ? c.sanctioned : [], closedAtMs: tx.authorTimestampMs };
  const reopened = {
    ...c, status: 'open', votes, runtimes: runtimes.sort(), rounds: rounds.concat([round]),
    evidence: input.evidence === undefined ? (Array.isArray(c.evidence) ? c.evidence : []) : (Array.isArray(c.evidence) ? c.evidence : []).concat([input.evidence]),
    sanctioned: [], reopenedAtMs: tx.authorTimestampMs,
  };
  delete reopened.resolvedOutput;
  delete reopened.fault;
  const next = { ...cur, challenges: { ...cur.challenges, [id]: reopened } };
  const events = [{ topic: '$builders.reopened', payload: { challenge: id, round: rounds.length + 1, by: tx.author } }];
  tryResolve(next, events, id, tx);
  return { ok: true, state: next, events };
}

/**
 * Fault, not fraud: an administrator declares that settled verdicts were caused by a known bug in
 * \`fn\` (a reducer, replay function, bundler or verifier, by hash). Everyone those verdicts
 * sanctioned is pardoned, no one is sanctioned instead, and \`faults[fn]\` flags every derivation
 * using it for re-verification under the fixed version.
 */
function fault(cur, input, tx) {
  if (typeof input.fn !== 'string' || !CAS_REF.test(input.fn)) return { ok: false, code: 'invalid_fault_fn' };
  const ids = Array.isArray(input.challenges) ? input.challenges : [];
  if (ids.length > 256) return { ok: false, code: 'invalid_fault_challenges' };
  if (input.notes !== undefined && (typeof input.notes !== 'string' || input.notes.length > 1024)) return { ok: false, code: 'invalid_fault_notes' };
  if (Object.keys(cur.faults).length >= MAX_FAULTS && !Object.prototype.hasOwnProperty.call(cur.faults, input.fn)) return { ok: false, code: 'fault_limit' };
  const next = { ...cur, challenges: { ...cur.challenges } };
  const events = [];
  for (const id of ids) {
    if (typeof id !== 'string' || !Object.prototype.hasOwnProperty.call(next.challenges, id)) return { ok: false, code: 'challenge_not_found' };
    const c = next.challenges[id];
    if (c.status === 'open') return { ok: false, code: 'challenge_open' };
    if (c.status === 'faulted') continue;
    liftVerdict(next, events, c, 'fault', tx);
    const prevRounds = Array.isArray(c.rounds) ? c.rounds : [];
    const archivedRound = {
      votes: c.votes, runtimes: Array.isArray(c.runtimes) ? c.runtimes : [], status: c.status,
      resolvedOutput: c.resolvedOutput === undefined ? null : c.resolvedOutput,
      sanctioned: Array.isArray(c.sanctioned) ? c.sanctioned : [], closedAtMs: tx.authorTimestampMs,
    };
    next.challenges[id] = {
      ...c, status: 'faulted', fault: input.fn, faultedAtMs: tx.authorTimestampMs,
      sanctioned: [], rounds: prevRounds.concat([archivedRound]),
    };
  }
  const prior = Object.prototype.hasOwnProperty.call(cur.faults, input.fn) ? cur.faults[input.fn].challenges : [];
  next.faults = { ...cur.faults, [input.fn]: {
    atMs: tx.authorTimestampMs, opId: tx.opId, by: tx.author,
    challenges: Array.from(new Set(prior.concat(ids))).sort(), ...(input.notes === undefined ? {} : { notes: input.notes }),
  } };
  events.push({ topic: '$builders.faulted', payload: { fn: input.fn, challenges: ids.length } });
  return { ok: true, state: next, events };
}

export const attestedBuilders = {
  reduce(state, tx, ctx) {
    const cur = normalize(state);
    const input = tx.payload;
    if (!input || typeof input !== 'object' || Array.isArray(input)) return { ok: false, code: 'invalid_builders_input' };
    const action = input.action === undefined ? 'configure' : input.action;
    if (action === 'challenge') return challenge(cur, input, tx, ctx);
    if (action === 'attest') return attest(cur, input, tx, ctx);
    if (action === 'reopen') return reopen(cur, input, tx, ctx);
    if (!isAdmin(ctx, tx.author)) return { ok: false, code: 'admin_required' };
    if (action === 'fault') return fault(cur, input, tx);
    if (action === 'pardon') {
      if (typeof input.signer !== 'string' || !isDistrusted(cur, input.signer)) return { ok: false, code: 'not_distrusted' };
      const next = { ...cur };
      const entry = cur.distrusted[input.signer];
      const distrusted = { ...cur.distrusted };
      delete distrusted[input.signer];
      next.distrusted = distrusted;
      for (const role of Array.isArray(entry.revokedRoles) ? entry.revokedRoles : []) next[role] = uniqueSortedHex(next[role].concat([input.signer]));
      logSanction(next, { action: 'pardon', signer: input.signer, by: tx.author, atMs: tx.authorTimestampMs, opId: tx.opId });
      return { ok: true, state: next, events: [{ topic: '$builders.pardoned', payload: { signer: input.signer } }] };
    }
    if (action === 'addBuilder' || action === 'removeBuilder') {
      if (typeof input.publicKey !== 'string' || !SIGNING_KEY_HEX.test(input.publicKey)) return { ok: false, code: 'invalid_builder_key' };
      const builders = action === 'addBuilder'
        ? uniqueSortedHex(cur.builders.concat([input.publicKey]))
        : cur.builders.filter(k => k !== input.publicKey);
      return { ok: true, state: { ...cur, builders }, events: [{ topic: '$builders.updated', payload: { threshold: cur.threshold, quorum: cur.quorum } }] };
    }
    if (action !== 'configure' && action !== 'setPolicy') return { ok: false, code: 'unknown_builders_action' };
    const next = configure(cur, input);
    if (next === null) return { ok: false, code: 'invalid_builders_input' };
    return { ok: true, state: next, events: [{ topic: '$builders.updated', payload: { threshold: next.threshold, quorum: next.quorum } }] };
  },
  query(state, input) {
    const cur = normalize(state);
    if (input && typeof input === 'object') {
      if (input.kind === 'distrusted') {
        if (typeof input.signer === 'string') return isDistrusted(cur, input.signer);
        return Object.keys(cur.distrusted).sort();
      }
      if (input.kind === 'challenge' && typeof input.id === 'string') {
        return Object.prototype.hasOwnProperty.call(cur.challenges, input.id) ? cur.challenges[input.id] : null;
      }
      if (input.kind === 'faults') return cur.faults;
      if (input.kind === 'openChallenges') {
        return Object.keys(cur.challenges).filter(k => cur.challenges[k].status === 'open').sort();
      }
    }
    return cur;
  },
};
`,"chronolog/registry":`// packages/materializer/src/std/programs/registry.mjs
import { componentProgram } from "chronolog/reducer";

// packages/materializer/src/std/programs/shared/sqlite-db.mjs
import { openDb } from "chronolog:sqlite";
function withDb(dbRoot, fn, options) {
  const db = openDb(dbRoot || null);
  try {
    const value = fn(db);
    if (options && options.commit === true) return { value, dbRoot: db.commit() };
    return value;
  } finally {
    db.close();
  }
}

// packages/materializer/src/std/programs/registry.mjs
import { verifyMLDSA65, canonicalJson, sha256 } from "chronolog:crypto";
var CAS_REF = /^cas:sha256-[0-9a-f]{64}$/;
var SIGNING_KEY_HEX = /^[0-9a-f]{3904}$/;
var SIGNATURE_HEX = /^[0-9a-f]{6618}$/;
function isWriter(ctx, actor) {
  return ctx.can("writer", actor);
}
function isAdmin(ctx, actor) {
  return ctx.can("administrator", actor);
}
function ensureSchema(db) {
  db.exec(\`
    CREATE TABLE IF NOT EXISTS packages (
      name TEXT PRIMARY KEY,
      description TEXT NOT NULL DEFAULT '',
      latest_version TEXT NOT NULL,
      publisher TEXT NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS versions (
      name TEXT NOT NULL,
      version TEXT NOT NULL,
      pkg_ref TEXT NOT NULL,
      drv_ref TEXT,
      runtime TEXT NOT NULL,
      builtins_json TEXT NOT NULL DEFAULT '[]',
      describe_json TEXT,
      publisher TEXT NOT NULL,
      published_at INTEGER NOT NULL,
      revoked INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (name, version)
    );
    CREATE INDEX IF NOT EXISTS idx_versions_pkg_ref ON versions(pkg_ref);
    CREATE TABLE IF NOT EXISTS attestations (
      id TEXT PRIMARY KEY,
      kind TEXT NOT NULL,
      target_ref TEXT NOT NULL,
      drv_ref TEXT,
      verdict TEXT,
      runtime TEXT,
      signer TEXT NOT NULL,
      signature TEXT NOT NULL,
      notes TEXT,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_attestations_target ON attestations(target_ref);
    CREATE VIRTUAL TABLE IF NOT EXISTS packages_fts USING fts5(name, description);
  \`, [], { mode: "admin" });
}
var packageRegistryComponent = {
  reduce(state, tx, ctx) {
    if (tx.guest === void 0 && !isWriter(ctx, tx.author)) return { ok: false, code: "writer_required" };
    const input = tx.payload;
    if (!input || typeof input !== "object") return { ok: false, code: "invalid_registry_input" };
    if (input.action === "publish" && ctx.config?.releaseTopic) {
      const staged = ctx.topic(ctx.config.releaseTopic)?.staged;
      if (staged?.opId !== tx.opId || !staged?.topics?.packages?.some((item) => item.name === input.name && item.version === input.version && item.pkgRef === input.pkgRef && item.drvRef === input.drvRef)) {
        return { ok: false, code: "registry:promotion_required" };
      }
    }
    if (input.action === "applyFrom" && input.topic === "releases") {
      const staged = ctx.topic("releases")?.staged;
      if (!staged || staged.opId !== tx.opId || !Array.isArray(staged.topics?.packages)) return { ok: false, code: "registry:nothing_to_apply" };
      let next = state;
      for (const item of staged.topics.packages) {
        const result = packageRegistryComponent.reduce(next, { ...tx, payload: { ...item, action: "publish" } }, ctx);
        if (!result.ok) return result;
        next = result.state;
      }
      return { ok: true, state: next };
    }
    const curRoot = state && typeof state === "object" && typeof state.dbRoot === "string" ? state.dbRoot : null;
    return withDb(curRoot, (db) => {
      ensureSchema(db);
      const action = input.action;
      if (action === "publish") {
        const name = typeof input.name === "string" ? input.name.trim() : "";
        const version = typeof input.version === "string" ? input.version.trim() : "";
        const pkgRef = typeof input.pkgRef === "string" ? input.pkgRef : "";
        const drvRef = typeof input.drvRef === "string" && CAS_REF.test(input.drvRef) ? input.drvRef : null;
        const runtime = typeof input.runtime === "string" ? input.runtime : "esm-quickjs";
        const description = typeof input.description === "string" ? input.description : "";
        const builtins = Array.isArray(input.builtins) ? input.builtins.filter((b) => typeof b === "string").sort() : [];
        const describeJson = input.describeSchema !== void 0 ? JSON.stringify(input.describeSchema) : null;
        if (!name || name.length > 256 || !version || version.length > 128 || !CAS_REF.test(pkgRef)) {
          return { ok: false, code: "invalid_package_release" };
        }
        const existingPkg = db.query("SELECT publisher FROM packages WHERE name = ?", [name]);
        if (existingPkg.rows.length > 0 && existingPkg.rows[0][0] !== tx.author && !isAdmin(ctx, tx.author)) {
          return { ok: false, code: "package_owner_mismatch" };
        }
        const existingVer = db.query("SELECT pkg_ref FROM versions WHERE name = ? AND version = ?", [name, version]);
        if (existingVer.rows.length > 0) {
          return { ok: false, code: "version_already_exists" };
        }
        db.exec(
          "INSERT INTO versions(name, version, pkg_ref, drv_ref, runtime, builtins_json, describe_json, publisher, published_at, revoked) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 0)",
          [name, version, pkgRef, drvRef, runtime, JSON.stringify(builtins), describeJson, tx.author, tx.authorTimestampMs],
          { mode: "admin" }
        );
        db.exec(
          "INSERT INTO packages(name, description, latest_version, publisher, updated_at) VALUES(?, ?, ?, ?, ?) ON CONFLICT(name) DO UPDATE SET description = excluded.description, latest_version = excluded.latest_version, updated_at = excluded.updated_at",
          [name, description, version, tx.author, tx.authorTimestampMs],
          { mode: "admin" }
        );
        db.exec("DELETE FROM packages_fts WHERE name = ?", [name], { mode: "admin" });
        db.exec("INSERT INTO packages_fts(name, description) VALUES(?, ?)", [name, description], { mode: "admin" });
        const dbRoot = db.commit();
        return {
          ok: true,
          state: { dbRoot },
          events: [{ topic: "registry.published", payload: { name, version, pkgRef, drvRef } }]
        };
      }
      if (action === "attest") {
        const att = input.attestation;
        if (!att || typeof att !== "object" || !att.payload || typeof att.payload !== "object") {
          return { ok: false, code: "invalid_attestation" };
        }
        if (att.payload.format !== "chronolog-attestation/v1") return { ok: false, code: "invalid_attestation_format" };
        if (typeof att.signer !== "string" || !SIGNING_KEY_HEX.test(att.signer) || typeof att.signature !== "string" || !SIGNATURE_HEX.test(att.signature)) {
          return { ok: false, code: "invalid_attestation_signature" };
        }
        const msg = "chronolog/attestation/v1:" + canonicalJson(att.payload);
        if (!verifyMLDSA65(att.signer, msg, att.signature)) {
          return { ok: false, code: "attestation_signature_failed" };
        }
        const kind = att.payload.kind;
        let targetRef;
        let drvRef;
        let verdict = null;
        let runtime = null;
        let notes = null;
        if (kind === "build") {
          targetRef = typeof att.payload.outputRef === "string" ? att.payload.outputRef : "";
          drvRef = typeof att.payload.drvRef === "string" ? att.payload.drvRef : null;
          runtime = typeof att.payload.runtime === "string" ? att.payload.runtime : null;
        } else if (kind === "audit") {
          targetRef = typeof att.payload.outputRef === "string" ? att.payload.outputRef : "";
          drvRef = typeof att.payload.drvRef === "string" ? att.payload.drvRef : null;
          verdict = typeof att.payload.verdict === "string" ? att.payload.verdict : null;
          notes = typeof att.payload.notes === "string" ? att.payload.notes : null;
        } else {
          return { ok: false, code: "unknown_attestation_kind" };
        }
        if (!CAS_REF.test(targetRef)) return { ok: false, code: "invalid_attestation_target" };
        const id = sha256(att.signer + ":" + msg);
        db.exec(
          "INSERT OR IGNORE INTO attestations(id, kind, target_ref, drv_ref, verdict, runtime, signer, signature, notes, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
          [id, kind, targetRef, drvRef, verdict, runtime, att.signer, att.signature, notes, tx.authorTimestampMs],
          { mode: "admin" }
        );
        const dbRoot = db.commit();
        return {
          ok: true,
          state: { dbRoot },
          events: [{ topic: "registry.attested", payload: { kind, targetRef, signer: att.signer } }]
        };
      }
      if (action === "revoke") {
        const name = typeof input.name === "string" ? input.name.trim() : "";
        const version = typeof input.version === "string" ? input.version.trim() : "";
        const existing = db.query("SELECT publisher FROM versions WHERE name = ? AND version = ?", [name, version]);
        if (existing.rows.length === 0) return { ok: false, code: "version_not_found" };
        if (existing.rows[0][0] !== tx.author && !isAdmin(ctx, tx.author)) return { ok: false, code: "admin_or_owner_required" };
        db.exec("UPDATE versions SET revoked = 1 WHERE name = ? AND version = ?", [name, version], { mode: "admin" });
        const dbRoot = db.commit();
        return { ok: true, state: { dbRoot }, events: [{ topic: "registry.revoked", payload: { name, version } }] };
      }
      return { ok: false, code: "unknown_registry_action" };
    });
  },
  query(state, input) {
    const curRoot = state && typeof state === "object" && typeof state.dbRoot === "string" ? state.dbRoot : null;
    if (!curRoot) return input && input.query === "resolve" ? null : [];
    const req = input && typeof input === "object" ? input : { query: "list" };
    return withDb(curRoot, (db) => {
      const q = req.query || "list";
      if (q === "search") {
        const term = typeof req.q === "string" ? req.q.trim() : "";
        const limit2 = typeof req.limit === "number" && req.limit > 0 ? Math.min(100, Math.floor(req.limit)) : 25;
        if (!term) {
          const all2 = db.query("SELECT name, description, latest_version, publisher, updated_at FROM packages ORDER BY name LIMIT ?", [limit2]);
          return all2.rows.map((r) => ({ name: r[0], description: r[1], latestVersion: r[2], publisher: r[3], updatedAt: r[4] }));
        }
        let rows;
        try {
          const fts = db.query(
            "SELECT p.name, p.description, p.latest_version, p.publisher, p.updated_at FROM packages_fts f JOIN packages p ON p.name = f.name WHERE packages_fts MATCH ? LIMIT ?",
            [term, limit2]
          );
          rows = fts.rows;
        } catch {
          const like = "%" + term + "%";
          rows = db.query(
            "SELECT name, description, latest_version, publisher, updated_at FROM packages WHERE name LIKE ? OR description LIKE ? ORDER BY name LIMIT ?",
            [like, like, limit2]
          ).rows;
        }
        return rows.map((r) => ({ name: r[0], description: r[1], latestVersion: r[2], publisher: r[3], updatedAt: r[4] }));
      }
      if (q === "versions") {
        const name = typeof req.name === "string" ? req.name : "";
        const after = typeof req.after === "string" ? req.after : "";
        const limit2 = Number.isInteger(req.limit) && req.limit > 0 ? Math.min(100, req.limit) : 100;
        const result = db.query(
          \`SELECT v.name, v.version, v.pkg_ref, v.drv_ref, v.runtime,
                  v.revoked OR EXISTS (
                    SELECT 1 FROM attestations a WHERE a.target_ref = v.pkg_ref
                      AND a.kind = 'audit' AND a.verdict = 'revoked'
                  )
           FROM versions v WHERE v.name = ? AND v.version > ? ORDER BY v.version LIMIT ?\`,
          [name, after, limit2]
        );
        return result.rows.map((r) => ({
          name: r[0],
          version: r[1],
          pkgRef: r[2],
          drvRef: r[3],
          runtime: r[4],
          revoked: Boolean(r[5])
        }));
      }
      if (q === "resolve") {
        const name = typeof req.name === "string" ? req.name : "";
        const version = typeof req.version === "string" && req.version.length > 0 ? req.version : null;
        const sql = version ? "SELECT name, version, pkg_ref, drv_ref, runtime, builtins_json, describe_json, publisher, published_at, revoked FROM versions WHERE name = ? AND version = ? LIMIT 1" : "SELECT v.name, v.version, v.pkg_ref, v.drv_ref, v.runtime, v.builtins_json, v.describe_json, v.publisher, v.published_at, v.revoked FROM packages p JOIN versions v ON v.name = p.name AND v.version = p.latest_version WHERE p.name = ? LIMIT 1";
        const res = db.query(sql, version ? [name, version] : [name]);
        if (res.rows.length === 0) return null;
        const r = res.rows[0];
        const att = db.query("SELECT kind, verdict, signer, signature, drv_ref, runtime, notes FROM attestations WHERE target_ref = ? ORDER BY created_at ASC", [r[2]]);
        return {
          name: r[0],
          version: r[1],
          pkgRef: r[2],
          drvRef: r[3],
          runtime: r[4],
          builtins: JSON.parse(r[5]),
          describeSchema: r[6] ? JSON.parse(r[6]) : null,
          publisher: r[7],
          publishedAt: r[8],
          revoked: Boolean(r[9]),
          attestations: att.rows.map((a) => ({ kind: a[0], verdict: a[1], signer: a[2], signature: a[3], drvRef: a[4], runtime: a[5], notes: a[6] }))
        };
      }
      if (q === "resolveByHash") {
        const pkgRef = typeof req.pkgRef === "string" ? req.pkgRef : "";
        const res = db.query(
          "SELECT name, version, pkg_ref, drv_ref, runtime, builtins_json, publisher, published_at, revoked FROM versions WHERE pkg_ref = ? ORDER BY revoked DESC, published_at ASC, name ASC LIMIT 1",
          [pkgRef]
        );
        if (res.rows.length === 0) return null;
        const r = res.rows[0];
        const att = db.query("SELECT kind, verdict, signer FROM attestations WHERE target_ref = ?", [pkgRef]);
        const revokedByAudit = att.rows.some((a) => a[0] === "audit" && a[1] === "revoked");
        return {
          name: r[0],
          version: r[1],
          pkgRef: r[2],
          drvRef: r[3],
          runtime: r[4],
          builtins: JSON.parse(r[5]),
          publisher: r[6],
          publishedAt: r[7],
          revoked: Boolean(r[8]) || revokedByAudit,
          buildAttestations: att.rows.filter((a) => a[0] === "build").length,
          approvedAudits: att.rows.filter((a) => a[0] === "audit" && a[1] === "approved").length
        };
      }
      if (q === "attestations") {
        const targetRef = typeof req.targetRef === "string" ? req.targetRef : "";
        const res = db.query("SELECT id, kind, target_ref, drv_ref, verdict, runtime, signer, signature, notes, created_at FROM attestations WHERE target_ref = ? ORDER BY created_at ASC", [targetRef]);
        return res.rows.map((a) => ({ id: a[0], kind: a[1], targetRef: a[2], drvRef: a[3], verdict: a[4], runtime: a[5], signer: a[6], signature: a[7], notes: a[8], createdAt: a[9] }));
      }
      const limit = typeof req.limit === "number" && req.limit > 0 ? Math.min(200, Math.floor(req.limit)) : 50;
      const all = db.query("SELECT name, description, latest_version, publisher, updated_at FROM packages ORDER BY name LIMIT ?", [limit]);
      return all.rows.map((r) => ({ name: r[0], description: r[1], latestVersion: r[2], publisher: r[3], updatedAt: r[4] }));
    });
  },
  describe() {
    const text = { type: "string" };
    const ref = { type: "string", pattern: "^cas:sha256-[0-9a-f]{64}$" };
    const object = (properties, required = []) => ({ type: "object", properties, required });
    const attestation = object({ payload: { ...object({}), additionalProperties: true }, signer: text, signature: text }, ["payload", "signer", "signature"]);
    return {
      commands: [
        {
          name: "publish",
          description: "Publish a content-addressed package release and its provenance.",
          input: object({ name: text, version: text, pkgRef: ref, drvRef: ref, runtime: text, description: text, builtins: { type: "array", items: text }, describeSchema: true }, ["name", "version", "pkgRef"])
        },
        { name: "attest", description: "Record a signed ML-DSA-65 build or audit attestation.", input: object({ attestation }, ["attestation"]) },
        { name: "revoke", description: "Revoke a published package version.", input: object({ name: text, version: text }, ["name", "version"]) }
      ],
      queries: [
        { name: "search", description: "Full-text search packages.", input: object({ q: text, limit: { type: "integer", minimum: 1, maximum: 100 } }) },
        {
          name: "versions",
          description: "List package releases in binary version order after an exclusive cursor.",
          input: object({ name: text, after: text, limit: { type: "integer", minimum: 1, maximum: 100 } }, ["name"])
        },
        { name: "resolve", description: "Resolve a package name/version to its CAS root and attestations.", input: object({ name: text, version: text }, ["name"]) },
        { name: "resolveByHash", description: "Look up package provenance by its CAS root.", input: object({ pkgRef: ref }, ["pkgRef"]) },
        { name: "attestations", description: "List verified attestations for a CAS root.", input: object({ targetRef: ref }, ["targetRef"]) },
        { name: "list", description: "List published packages.", input: object({ limit: { type: "integer", minimum: 1, maximum: 200 } }) }
      ]
    };
  }
};
var packageRegistry = componentProgram(packageRegistryComponent);
export {
  packageRegistry,
  packageRegistryComponent
};
`,"chronolog/release-channel":`/**
 * \`chronolog/release-channel\`: pure deterministic release-channel promotion ledger and view
 * generator (docs/SOVEREIGN_UPDATES.md \xA73\u2013\xA74).
 *
 * Uses ZERO \`chronolog:derive\` or foreign imports so \`chronolog-release-observation/v1\` replay and
 * RISC Zero \`page-proof/v1\` certificates verify it directly from settled facts in \`domain: 'release'\`.
 *
 * Streams: \`channel/dev\`, \`channel/staging\`, \`channel/production\` (plus custom org streams).
 * Production promotion enforces:
 *   1. >= \`config.quorumThreshold\` distinct maintainer approvals;
 *   2. >= \`config.minBuilders\` independent reproducible build claims agreeing on artifact hash;
 *   3. Every \`config.requiredStagingVerifiers\` has posted a \`pass\` audit verdict and zero
 *      un-pardoned \`fail\` verdicts exist for the candidate commit.
 */

import { canonicalJson, sha256, verifyMLDSA65 } from 'chronolog:crypto';

const STREAM_RE = /^channel\\/[a-z0-9][a-z0-9._-]{0,63}$/;
const KEY_RE = /^(?:std|pkg|template|verifier|shell|advisory)\\/[A-Za-z0-9._:/-]{1,127}$/;
const SHA1_OR_HEX64 = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;

function emptyState() {
  return {
    config: {
      maintainers: [],
      quorumThreshold: 1,
      minBuilders: 2,
      requiredStagingVerifiers: [],
      streams: ['channel/dev', 'channel/staging', 'channel/production'],
    },
    streams: {
      'channel/dev': {},
      'channel/staging': {},
      'channel/production': {},
    },
    history: {},
    builds: {},
    audits: {},
    approvals: {},
    seqCounters: {},
  };
}

function isAdmin(ctx, author) {
  return ctx.can('administrator', author);
}

function canPublish(ctx, author) {
  return isAdmin(ctx, author) || ctx.can('publisher', author);
}

function nextSeqFor(seqCounters, stream, key) {
  const k = stream + '|' + key;
  const cur = typeof seqCounters[k] === 'number' ? seqCounters[k] : 0;
  return cur + 1;
}

function stagedEntries(state, commitSha) {
  const stream = state.streams['channel/staging'] || {};
  return Object.keys(stream).sort().filter(k => stream[k].commitSha === commitSha && !stream[k].revoked)
    .map(k => [k, stream[k]]);
}

function artifactHash(key, value) {
  const id = key.startsWith('shell/') ? value.sha256 : key.startsWith('template/') ? value.treeRoot :
    key.startsWith('verifier/') ? value.ref : value.pkgRef;
  return typeof id === 'string' ? id.replace(/^cas:sha256-/, '') : '';
}

function evaluateCandidate(state, commitSha, targetStream) {
  const cfg = state.config;
  const entries = stagedEntries(state, commitSha);
  const candidateId = sha256(canonicalJson({ commitSha, targetStream, entries, config: cfg }));
  const maintainers = new Set(cfg.maintainers || []);
  const approvalsMap = state.approvals[candidateId] || {};
  const validApprovers = Object.keys(approvalsMap).filter(k => maintainers.has(k));
  const buildBucket = state.builds[candidateId] || {};
  const builderParityByKey = {};
  for (const [key, value] of entries) {
    const agreedHash = artifactHash(key, value);
    const claims = buildBucket[key] || {};
    const matchingBuilders = Object.keys(claims).filter(b => claims[b].artifactHash === agreedHash).length;
    builderParityByKey[key] = { matchingBuilders, agreedHash };
  }

  const auditBucket = (state.audits && state.audits[candidateId]) || {};
  const failedAuditors = [];
  const passedAuditors = new Set();
  for (const auditor of Object.keys(auditBucket)) {
    const v = auditBucket[auditor];
    if (v && v.verdict === 'fail' && !v.pardoned) failedAuditors.push(auditor);
    if (v && v.verdict === 'pass') passedAuditors.add(auditor);
  }
  const missingVerifiers = (cfg.requiredStagingVerifiers || []).filter(v => !passedAuditors.has(v));

  const quorumMet = validApprovers.length >= (cfg.quorumThreshold || 1);
  const auditsMet = failedAuditors.length === 0 && missingVerifiers.length === 0;
  const buildKeys = Object.keys(builderParityByKey);
  const minBuilders = Math.max(2, cfg.minBuilders || 2);
  const buildersMet = buildKeys.length > 0 && buildKeys.every(k =>
    /^[0-9a-f]{64}$/.test(builderParityByKey[k].agreedHash) && builderParityByKey[k].matchingBuilders >= minBuilders);

  return {
    commitSha,
    candidateId,
    targetStream,
    approvals: validApprovers.sort(),
    quorumThreshold: cfg.quorumThreshold || 1,
    quorumMet,
    builderParityByKey,
    minBuilders,
    buildersMet,
    passedAuditors: [...passedAuditors].sort(),
    failedAuditors: failedAuditors.sort(),
    missingVerifiers: missingVerifiers.sort(),
    auditsMet,
    promotionEligible: quorumMet && buildersMet && auditsMet,
  };
}

function maybeAutoPromote(state, commitSha, fromStream, toStream, atMs) {
  const status = evaluateCandidate(state, commitSha, toStream);
  if (!status.promotionEligible) return state;
  const srcMap = (state.streams && state.streams[fromStream]) || {};
  const dstExisting = (state.streams && state.streams[toStream]) || {};
  const yanked = state.yankedSourceSeqs || {};
  const matchingKeys = Object.keys(srcMap).filter(k => {
    const src = srcMap[k];
    if (!src || src.commitSha !== commitSha || src.revoked) return false;
    const dst = dstExisting[k];
    const alreadyPromotedSeq = dst && typeof dst.sourceSeq === 'number' ? dst.sourceSeq : 0;
    const yankedSeq = typeof yanked[toStream + '|' + k] === 'number' ? yanked[toStream + '|' + k] : 0;
    return src.seq > alreadyPromotedSeq && src.seq > yankedSeq;
  });
  if (matchingKeys.length === 0) return state;
  const dstMap = { ...dstExisting };
  const nextCounters = { ...state.seqCounters };
  const nextHistory = { ...state.history };
  for (const key of matchingKeys.sort()) {
    const seq = nextSeqFor(nextCounters, toStream, key);
    nextCounters[toStream + '|' + key] = seq;
    const promoted = {
      ...srcMap[key],
      seq,
      sourceSeq: srcMap[key].seq,
      promotedFrom: fromStream,
      publishedAtMs: atMs,
    };
    dstMap[key] = promoted;
    const hk = toStream + '|' + key;
    const prevHist = Array.isArray(nextHistory[hk]) ? nextHistory[hk] : [];
    nextHistory[hk] = [...prevHist.slice(-15), promoted];
  }
  return {
    ...state,
    streams: { ...state.streams, [toStream]: dstMap },
    seqCounters: nextCounters,
    history: nextHistory,
  };
}

// The next two writes consume this exact operation's commands or reject the entire fact.
function stageWrites(state, tx, commitSha, branch, entries) {
  const updates = tx.updates;
  if (tx.updateIndex !== 0 || updates.length !== 3 ||
      !['source', 'packages'].every((name, i) => updates[i + 1].topic === name &&
        updates[i + 1].input.action === 'applyFrom' && updates[i + 1].input.topic === 'releases')) {
    return { ok: false, code: 'release:atomic_writes_required' };
  }
  const refs = branch ? ['refs/heads/' + branch, 'refs/releases/' + branch] : [];
  if (branch === 'production') {
    for (const version of new Set(entries.map(([, v]) => v.version))) refs.push('refs/tags/v' + version);
  }
  const source = refs.map(ref => ({ command: 'push', arguments: { ref, newSha: commitSha, commits: [] } }));
  const packages = entries.filter(([, v]) => v.pkgRef).map(([name, v]) => ({ name, version: v.version, pkgRef: v.pkgRef, drvRef: v.drvRef || null }));
  return { ok: true, state: { ...state, staged: { opId: tx.opId, topics: { source, packages } } } };
}

// Canonical CBOR for the five-field QuorumRotationCert signed by the SDK.
// Only unsigned safe integers, arrays and validated ASCII hex strings occur.
function rotationBytes(log, seq, keys, threshold, at) {
  const bytes = [];
  function header(tag, n) {
    if (n < 24) { bytes.push(tag + n); return; }
    const width = n <= 255 ? 1 : n <= 65535 ? 2 : n <= 4294967295 ? 4 : 8;
    bytes.push(tag + ({ 1: 24, 2: 25, 4: 26, 8: 27 })[width]);
    for (let i = width - 1; i >= 0; i--) bytes.push(Math.floor(n / 256 ** i) % 256);
  }
  function ascii(text) {
    for (let i = 0; i < text.length; i++) bytes.push(text.charCodeAt(i));
  }
  ascii('chronolog/quorum-rotation/v1');
  header(128, 5);
  header(96, log.length); ascii(log);
  header(0, seq);
  header(128, keys.length);
  for (const key of keys) { header(96, key.length); ascii(key); }
  header(0, threshold);
  header(0, at);
  return new Uint8Array(bytes);
}

function rotate(s, p, tx, ctx) {
  const { logId, authoritySeq, nextSigners, nextThreshold, effectiveAtMs, signatures } = p;
  const cfg = s.config;
  const invalid = { ok: false, code: 'release:invalid_rotation' };
  const chain = s.rotationChain || [];
  if (!isAdmin(ctx, tx.author) || !cfg.maintainers.includes(tx.author) || !ctx.logId || logId !== ctx.logId ||
      authoritySeq !== chain.length + 1 || !Number.isSafeInteger(effectiveAtMs) || effectiveAtMs <= (chain.at(-1)?.effectiveAtMs || 0) ||
      effectiveAtMs > tx.authorTimestampMs || !Array.isArray(nextSigners) || nextSigners.length !== cfg.maintainers.length ||
      nextThreshold !== cfg.quorumThreshold || !Array.isArray(signatures) || signatures.length < cfg.quorumThreshold ||
      signatures.length > cfg.maintainers.length) return invalid;
  for (let i = 0; i < nextSigners.length; i++) {
    const key = nextSigners[i];
    if (typeof key !== 'string' || !/^[0-9a-f]{3904}$/.test(key) || (i > 0 && key <= nextSigners[i - 1]) ||
        !ctx.can('administrator', key) || cfg.builders?.includes(key) || cfg.requiredStagingVerifiers.includes(key)) return invalid;
  }
  if (nextSigners.every(k => cfg.maintainers.includes(k))) return invalid;
  const bytes = rotationBytes(logId, authoritySeq, nextSigners, nextThreshold, effectiveAtMs);
  const seen = new Set();
  const votes = [];
  for (const vote of signatures) {
    if (!vote || !cfg.maintainers.includes(vote.key) || seen.has(vote.key) || !ctx.can('administrator', vote.key) ||
        typeof vote.signature !== 'string' || !/^[0-9a-f]{6618}$/.test(vote.signature) ||
        !verifyMLDSA65(vote.key, bytes, vote.signature)) return invalid;
    seen.add(vote.key);
    votes.push({ key: vote.key, signature: vote.signature });
  }
  const cert = { logId, authoritySeq, nextSigners, nextThreshold, effectiveAtMs, signatures: votes };
  return { ok: true, state: { ...s, config: { ...cfg, authoritySeq, maintainers: nextSigners }, rotationChain: [...chain, cert] } };
}

const KNOWN_ACTIONS = new Set(['rotate', 'configure', 'recordBuild', 'recordAudit', 'stage', 'approve', 'publishAdvisory', 'yank']);

export const releaseChannel = {
  reduce(prevState, tx, ctx) {
    const s = prevState && typeof prevState === 'object' ? prevState : emptyState();
    const p = tx.payload && typeof tx.payload === 'object' ? tx.payload : null;
    if (!p) return { ok: false, code: 'release:invalid_payload' };
    const action = KNOWN_ACTIONS.has(tx.intent) ? tx.intent : (typeof p.action === 'string' ? p.action : tx.intent);

    if (action === 'rotate') return rotate(s, p, tx, ctx);
    if (action === 'configure') {
      if (s.config.maintainers.length) return { ok: false, code: 'release:rotation_required' };
      if (!isAdmin(ctx, tx.author)) return { ok: false, code: 'release:admin_required' };
      const cfg = {
        ...s.config,
        ...(Array.isArray(p.maintainers) ? { maintainers: [...new Set(p.maintainers.filter(x => typeof x === 'string'))].sort() } : {}),
        ...(typeof p.quorumThreshold === 'number' && Number.isSafeInteger(p.quorumThreshold) && p.quorumThreshold >= 1 ? { quorumThreshold: p.quorumThreshold } : {}),
        ...(typeof p.minBuilders === 'number' && Number.isSafeInteger(p.minBuilders) && p.minBuilders >= 1 ? { minBuilders: p.minBuilders } : {}),
        ...(Array.isArray(p.builders) ? { builders: [...new Set(p.builders.filter(x => typeof x === 'string'))].sort() } : {}),
        ...(Array.isArray(p.requiredStagingVerifiers) ? { requiredStagingVerifiers: [...new Set(p.requiredStagingVerifiers.filter(x => typeof x === 'string'))].sort() } : {}),
        ...(Array.isArray(p.streams) ? { streams: [...new Set(p.streams.filter(x => typeof x === 'string' && STREAM_RE.test(x)))].sort() } : {}),
      };
      const streams = { ...s.streams };
      for (const st of cfg.streams) if (!streams[st]) streams[st] = {};
      return { ok: true, state: { ...s, config: cfg, streams } };
    }

    if (action === 'recordBuild' || action === 'recordAudit' || action === 'approve') {
      const current = evaluateCandidate(s, p.commitSha, 'channel/production');
      if (current.candidateId !== p.candidateId || !Object.keys(current.builderParityByKey).length) {
        return { ok: false, code: 'release:stale_candidate' };
      }
      if (action === 'recordBuild' && current.builderParityByKey[p.key]?.agreedHash !== p.artifactHash) {
        return { ok: false, code: 'release:artifact_mismatch' };
      }
      if (action === 'recordAudit' && p.stream !== undefined && p.stream !== 'channel/staging') {
        return { ok: false, code: 'release:invalid_stream' };
      }
    }

    if (action === 'recordBuild') {
      if (s.config.builders && !s.config.builders.includes(tx.author)) return { ok: false, code: 'release:not_a_builder' };
      const artifact = s.streams['channel/staging'][p.key];
      if (['pkgRef', 'treeRoot', 'drvRef'].some(k => p[k] !== undefined && p[k] !== artifact[k])) {
        return { ok: false, code: 'release:artifact_mismatch' };
      }
      if (!canPublish(ctx, tx.author) && !ctx.can('writer', tx.author)) return { ok: false, code: 'release:writer_required' };
      if (typeof p.commitSha !== 'string' || !SHA1_OR_HEX64.test(p.commitSha)) return { ok: false, code: 'release:invalid_commit' };
      if (typeof p.key !== 'string' || !KEY_RE.test(p.key)) return { ok: false, code: 'release:invalid_key' };
      if (typeof p.artifactHash !== 'string' || p.artifactHash.length < 16) return { ok: false, code: 'release:invalid_artifact_hash' };
      const commitBuilds = { ...(s.builds[p.candidateId] || {}) };
      const keyBuilds = { ...(commitBuilds[p.key] || {}) };
      keyBuilds[tx.author] = {
        artifactHash: p.artifactHash,
        ...(typeof p.drvRef === 'string' ? { drvRef: p.drvRef } : {}),
        ...(typeof p.treeRoot === 'string' ? { treeRoot: p.treeRoot } : {}),
        ...(typeof p.pkgRef === 'string' ? { pkgRef: p.pkgRef } : {}),
        at: tx.authorTimestampMs,
      };
      commitBuilds[p.key] = keyBuilds;
      let nextState = { ...s, builds: { ...s.builds, [p.candidateId]: commitBuilds } };
      return { ok: true, state: nextState };
    }

    if (action === 'recordAudit') {
      if (!canPublish(ctx, tx.author) && !ctx.can('writer', tx.author)) return { ok: false, code: 'release:writer_required' };
      if (typeof p.commitSha !== 'string' || !SHA1_OR_HEX64.test(p.commitSha)) return { ok: false, code: 'release:invalid_commit' };
      if (p.verdict !== 'pass' && p.verdict !== 'fail') return { ok: false, code: 'release:invalid_verdict' };
      const commitAudits = { ...(s.audits[p.candidateId] || {}) };
      commitAudits[tx.author] = {
        verdict: p.verdict,
        stream: typeof p.stream === 'string' ? p.stream : 'channel/staging',
        ...(typeof p.notes === 'string' ? { notes: p.notes.slice(0, 512) } : {}),
        ...(typeof p.traceRef === 'string' ? { traceRef: p.traceRef } : {}),
        pardoned: false,
        at: tx.authorTimestampMs,
      };
      let nextState = { ...s, audits: { ...s.audits, [p.candidateId]: commitAudits } };
      return { ok: true, state: nextState };
    }

    if (action === 'stage') {
      if (!canPublish(ctx, tx.author)) return { ok: false, code: 'release:publisher_required' };
      const stream = typeof p.stream === 'string' ? p.stream : 'channel/staging';
      if (!STREAM_RE.test(stream)) return { ok: false, code: 'release:invalid_stream' };
      if (stream === 'channel/production') {
        return { ok: false, code: 'release:production_requires_quorum_promote' };
      }
      if (!Array.isArray(p.entries) || p.entries.length === 0 || p.entries.length > 128) {
        return { ok: false, code: 'release:invalid_entries' };
      }
      const nextStreams = { ...s.streams };
      const streamMap = { ...(nextStreams[stream] || {}) };
      const nextCounters = { ...s.seqCounters };
      const nextHistory = { ...s.history };
      for (const item of p.entries) {
        if (!item || typeof item !== 'object' || typeof item.key !== 'string' || !KEY_RE.test(item.key)) {
          return { ok: false, code: 'release:invalid_key' };
        }
        if (typeof item.version !== 'string' || item.version.length === 0) {
          return { ok: false, code: 'release:invalid_version' };
        }
        const seq = nextSeqFor(nextCounters, stream, item.key);
        nextCounters[stream + '|' + item.key] = seq;
        const record = {
          ...item,
          seq,
          security: item.security === 'critical' ? 'critical' : 'normal',
          publishedAtMs: tx.authorTimestampMs,
          revoked: false,
        };
        delete record.key;
        streamMap[item.key] = record;
        const hk = stream + '|' + item.key;
        const prevHist = Array.isArray(nextHistory[hk]) ? nextHistory[hk] : [];
        nextHistory[hk] = [...prevHist.slice(-15), record];
      }
      nextStreams[stream] = streamMap;
      let nextState = { ...s, streams: nextStreams, seqCounters: nextCounters, history: nextHistory };
      if (stream === 'channel/staging') {
        const sha = p.entries[0].commitSha;
        if (!/^[0-9a-f]{40}$/.test(sha) || p.entries.some(e => e.commitSha !== sha)) return { ok: false, code: 'release:invalid_commit' };
        return stageWrites(nextState, tx, sha, 'staging', []);
      }
      return { ok: true, state: nextState };
    }

    if (action === 'approve') {
      if (!canPublish(ctx, tx.author)) return { ok: false, code: 'release:publisher_required' };
      const commitSha = p.commitSha;
      const fromStream = typeof p.fromStream === 'string' ? p.fromStream : 'channel/staging';
      const toStream = typeof p.toStream === 'string' ? p.toStream : 'channel/production';
      if (typeof commitSha !== 'string' || !SHA1_OR_HEX64.test(commitSha)) return { ok: false, code: 'release:invalid_commit' };
      if (fromStream !== 'channel/staging' || toStream !== 'channel/production') return { ok: false, code: 'release:invalid_stream' };
      const maintainers = s.config.maintainers || [];
      if (maintainers.length > 0 && !maintainers.includes(tx.author)) {
        return { ok: false, code: 'release:not_a_maintainer' };
      }
      const approvalKey = p.candidateId;
      const nextApprovals = {
        ...s.approvals,
        [approvalKey]: { ...(s.approvals[approvalKey] || {}), [tx.author]: tx.authorTimestampMs },
      };
      let nextState = { ...s, approvals: nextApprovals };
      const promoted = maybeAutoPromote(nextState, commitSha, fromStream, toStream, tx.authorTimestampMs);
      const changed = stagedEntries(promoted, commitSha).filter(([k]) => promoted.streams[toStream][k] !== s.streams[toStream][k]);
      return stageWrites(promoted, tx, commitSha, changed.length ? 'production' : null, changed);
    }

    if (action === 'publishAdvisory') {
      if (!canPublish(ctx, tx.author)) return { ok: false, code: 'release:publisher_required' };
      const stream = typeof p.stream === 'string' ? p.stream : 'channel/production';
      if (!STREAM_RE.test(stream)) return { ok: false, code: 'release:invalid_stream' };
      if (typeof p.id !== 'string' || !/^[A-Za-z0-9._-]{1,64}$/.test(p.id)) return { ok: false, code: 'release:invalid_advisory_id' };
      const key = 'advisory/' + p.id;
      const nextCounters = { ...s.seqCounters };
      const seq = nextSeqFor(nextCounters, stream, key);
      nextCounters[stream + '|' + key] = seq;
      const record = {
        id: p.id,
        version: typeof p.version === 'string' ? p.version : String(seq),
        seq,
        kind: typeof p.kind === 'string' ? p.kind : 'upgrade',
        severity: typeof p.severity === 'string' ? p.severity : 'info',
        audiences: Array.isArray(p.audiences) ? p.audiences : ['agents', 'mcp'],
        title: String(p.title || p.id),
        summary: String(p.summary || ''),
        body: String(p.body || ''),
        docsPath: typeof p.docsPath === 'string' ? p.docsPath : null,
        match: p.match || null,
        action: p.action || null,
        sunsetAtMs: typeof p.sunsetAtMs === 'number' ? p.sunsetAtMs : null,
        supersedes: typeof p.supersedes === 'string' ? p.supersedes : null,
        expiresAtMs: typeof p.expiresAtMs === 'number' ? p.expiresAtMs : null,
        security: p.severity === 'critical' || p.kind === 'security' ? 'critical' : 'normal',
        publishedAtMs: tx.authorTimestampMs,
        revoked: p.revoked === true,
      };
      const streamMap = { ...(s.streams[stream] || {}), [key]: record };
      return { ok: true, state: { ...s, streams: { ...s.streams, [stream]: streamMap }, seqCounters: nextCounters } };
    }

    if (action === 'yank') {
      if (!isAdmin(ctx, tx.author)) return { ok: false, code: 'release:admin_required' };
      const stream = typeof p.stream === 'string' ? p.stream : 'channel/production';
      const key = p.key;
      if (!STREAM_RE.test(stream) || typeof key !== 'string' || !KEY_RE.test(key)) return { ok: false, code: 'release:invalid_yank' };
      const hk = stream + '|' + key;
      const hist = Array.isArray(s.history[hk]) ? s.history[hk] : [];
      const cur = s.streams[stream] && s.streams[stream][key];
      if (!cur) return { ok: false, code: 'release:unknown_key' };
      const nextCounters = { ...s.seqCounters };
      const seq = nextSeqFor(nextCounters, stream, key);
      nextCounters[hk] = seq;

      // Monotonic roll-forward rollback: find known-good target version or revoke in place
      const targetVersion = typeof p.rollbackToVersion === 'string' ? p.rollbackToVersion : null;
      const targetEntry = targetVersion !== null ? hist.slice().reverse().find(h => h.version === targetVersion && !h.revoked) : null;
      const rolledForward = targetEntry
        ? {
            ...targetEntry,
            seq,
            security: 'critical',
            publishedAtMs: tx.authorTimestampMs,
            revoked: false,
            yankedVersion: cur.version,
            ...(p.reverseMigrationProgram ? { migration: 'auto-drv', migrationProgram: p.reverseMigrationProgram } : {}),
          }
        : {
            ...cur,
            seq,
            security: 'critical',
            publishedAtMs: tx.authorTimestampMs,
            revoked: true,
          };
      const updatedHist = hist.map(h => (h.seq === cur.seq ? { ...h, revoked: true } : h));
      updatedHist.push(rolledForward);
      const streamMap = { ...(s.streams[stream] || {}), [key]: rolledForward };
      const nextYanked = {
        ...(s.yankedSourceSeqs || {}),
        ...(typeof cur.sourceSeq === 'number' ? { [hk]: Math.max(cur.sourceSeq, (s.yankedSourceSeqs && s.yankedSourceSeqs[hk]) || 0) } : {}),
      };
      return {
        ok: true,
        state: {
          ...s,
          streams: { ...s.streams, [stream]: streamMap },
          seqCounters: nextCounters,
          history: { ...s.history, [hk]: updatedHist.slice(-16) },
          yankedSourceSeqs: nextYanked,
        },
      };
    }

    return { ok: false, code: 'release:unknown_action' };
  },

  query(state, input) {
    const s = state && typeof state === 'object' ? state : emptyState();
    const q = input && typeof input === 'object' ? input : {};
    if (q.kind === 'stream') {
      const stream = typeof q.stream === 'string' ? q.stream : 'channel/production';
      const map = (s.streams && s.streams[stream]) || {};
      const entries = Object.keys(map).sort().map(k => [k, map[k]]);
      return { viewName: stream, entries };
    }
    if (q.kind === 'candidate' && typeof q.commitSha === 'string') {
      const targetStream = typeof q.targetStream === 'string' ? q.targetStream : 'channel/production';
      return evaluateCandidate(s, q.commitSha, targetStream);
    }
    if (q.kind === 'advisories') {
      const stream = typeof q.stream === 'string' ? q.stream : 'channel/production';
      const map = (s.streams && s.streams[stream]) || {};
      return Object.keys(map).sort().filter(k => k.startsWith('advisory/') && map[k] && !map[k].revoked).map(k => map[k]);
    }
    return { config: s.config, rotationChain: s.rotationChain || [], streams: Object.keys(s.streams || {}).sort() };
  },
};

export default releaseChannel;
`,"chronolog/private-track":`// A mailbox only. Consumers authenticate the enclosed proofs against their local authority cut.
export default {
  reduce(state, tx) {
    const { id, sealed } = tx.payload || {}
    if (typeof id !== 'string' || typeof sealed !== 'string') return { ok: false, code: 'track:invalid' }
    return { ok: true, state: { ...state, ['track/' + id]: sealed } }
  },
  query(state, input) {
    return state?.['track/' + input.id] ?? null
  },
}
`,"chronolog/upgrade-planner":`/**
 * \`chronolog/upgrade-planner\`: pure deterministic upgrade-advisory evaluator
 * (docs/SOVEREIGN_UPDATES.md \xA77.1).
 *
 * Computes one canonical \`UpgradePlan\` across CLI, MCP, \`SessionStart\` hooks, and browser UI
 * from the log's own authority/track state + verified imported \`chronolog-release-view/v1\` entries.
 */

function parseSemver(v) {
  const m = /^v?(\\d+)\\.(\\d+)\\.(\\d+)/.exec(String(v || '').trim());
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

function cmpSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return null;
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] - pb[i];
  }
  return 0;
}

export function planUpgrade(input) {
  const q = input && typeof input === 'object' ? input : {};
  const channel = typeof q.channel === 'string' ? q.channel : 'channel/production';
  const imported = q.importedEntries && typeof q.importedEntries === 'object' ? q.importedEntries : {};
  const activeSeqs = q.activeSeqs && typeof q.activeSeqs === 'object' ? q.activeSeqs : {};
  const seals = new Set(Array.isArray(q.seals) ? q.seals : []);
  const detached = new Set(Array.isArray(q.detachedTargets) ? q.detachedTargets : []);
  const schemas = q.schemaVersions && typeof q.schemaVersions === 'object' ? q.schemaVersions : {};
  const interpreterRef = typeof q.interpreterRef === 'string' ? q.interpreterRef : null;
  const shellProduct = typeof q.shellProduct === 'string' ? q.shellProduct : 'tendril-cli';
  const shellPlatform = typeof q.shellPlatform === 'string' ? q.shellPlatform : null;
  const installedShellVersion = typeof q.installedShellVersion === 'string' ? q.installedShellVersion : null;
  const delayMs = typeof q.delayMs === 'number' && q.delayMs > 0 ? q.delayMs : 0;
  const expediteCritical = q.expediteCritical !== false;
  const authorityFinalThroughMs = typeof q.authorityFinalThroughMs === 'number' ? q.authorityFinalThroughMs : 0;
  const nowMs = typeof q.nowMs === 'number' ? q.nowMs : authorityFinalThroughMs;
  const currentCutTimeMs = typeof q.currentCutTimeMs === 'number' ? q.currentCutTimeMs : 0;
  const expectedCadenceMs = typeof q.expectedCadenceMs === 'number' ? q.expectedCadenceMs : null;

  const staleChannel = expectedCadenceMs !== null && currentCutTimeMs > 0 && (nowMs - currentCutTimeMs > expectedCadenceMs);

  const autoApply = [];
  const soaking = [];
  const previewMerge = [];
  const held = [];
  const advisories = [];
  let shellUpdate = null;

  for (const key of Object.keys(imported).sort()) {
    const entry = imported[key];
    if (!entry || typeof entry !== 'object') continue;

    if (key.startsWith('advisory/')) {
      if (entry.revoked) continue;
      if (typeof entry.expiresAtMs === 'number' && nowMs > entry.expiresAtMs) continue;
      advisories.push({
        id: entry.id || key.slice('advisory/'.length),
        seq: entry.seq,
        kind: entry.kind || 'notice',
        severity: entry.severity || 'info',
        title: entry.title || key,
        summary: entry.summary || '',
        action: entry.action || null,
        sunsetAtMs: entry.sunsetAtMs ?? null,
      });
      continue;
    }

    if (key.startsWith('shell/')) {
      const targetKey = shellPlatform ? 'shell/' + shellProduct + '/' + shellPlatform : null;
      if (targetKey && key === targetKey && !entry.revoked) {
        const newer = !installedShellVersion || (cmpSemver(entry.version, installedShellVersion) ?? 1) > 0;
        if (newer) {
          shellUpdate = {
            key,
            from: installedShellVersion,
            to: entry.version,
            seq: entry.seq,
            sha256: entry.sha256 || null,
            urls: Array.isArray(entry.urls) ? entry.urls : [],
            security: entry.security || 'normal',
          };
        }
      }
      continue;
    }

    if (entry.revoked) continue;
    const curSeq = typeof activeSeqs[key] === 'number' ? activeSeqs[key] : 0;
    if (typeof entry.seq === 'number' && entry.seq <= curSeq) continue;

    const target = key.startsWith('std/') ? 'topic:' + key.slice(4) : key.startsWith('template/') ? 'branch:' + key.slice(9) : key;
    if (seals.has('bind:' + key.slice(4)) && key.startsWith('std/') || seals.has('track:page') || seals.has('bind:' + key) || seals.has(key)) {
      held.push({ key, version: entry.version, seq: entry.seq, reason: 'TRACK_BLOCKED_BY_SEAL' });
      continue;
    }
    if (detached.has(key) || detached.has(target)) {
      previewMerge.push({ key, version: entry.version, seq: entry.seq, reason: 'TRACK_DETACHED_LOCAL_OVERRIDE', treeRoot: entry.treeRoot || null });
      continue;
    }
    if (entry.requiredInterpreter && entry.requiredInterpreter !== interpreterRef) {
      held.push({ key, version: entry.version, seq: entry.seq, reason: 'TRACK_INTERPRETER_MISMATCH' });
      continue;
    }
    if (entry.migration === 'manual') {
      held.push({ key, version: entry.version, seq: entry.seq, reason: 'TRACK_MIGRATION_REQUIRED' });
      continue;
    }
    const curSchema = schemas[key];
    if ((curSchema === undefined && (entry.compatibleSchemaVersions || entry.stateSchemaVersion)) ||
        (entry.migration === 'auto-drv' && (!entry.migrationProgram?.fromSchemaVersions?.includes(curSchema) ||
          entry.migrationProgram.toSchemaVersion !== entry.stateSchemaVersion))) {
      held.push({ key, version: entry.version, seq: entry.seq, reason: 'TRACK_MIGRATION_REQUIRED' });
      continue;
    }
    if (curSchema !== undefined) {
      const compat = Array.isArray(entry.compatibleSchemaVersions)
        ? entry.compatibleSchemaVersions.includes(curSchema)
        : !entry.stateSchemaVersion || entry.stateSchemaVersion === curSchema;
      if (!compat) {
        const mp = entry.migrationProgram;
        if (!(entry.migration === 'auto-drv' && mp && Array.isArray(mp.fromSchemaVersions) && mp.fromSchemaVersions.includes(curSchema))) {
          held.push({
            key,
            version: entry.version,
            seq: entry.seq,
            reason: entry.security === 'critical' ? 'TRACK_ROLLBACK_MIGRATION_REQUIRED' : 'TRACK_MIGRATION_REQUIRED',
          });
          continue;
        }
      }
    }
    if (!(entry.security === 'critical' && expediteCritical) && delayMs > 0) {
      const readyAtMs = (entry.publishedAtMs || 0) + delayMs;
      if (authorityFinalThroughMs < readyAtMs) {
        soaking.push({ key, version: entry.version, seq: entry.seq, readyAtMs });
        continue;
      }
    }
    autoApply.push({
      key,
      version: entry.version,
      seq: entry.seq,
      mode: entry.migration === 'auto-drv' ? 'auto-drv' : 'direct',
      security: entry.security || 'normal',
    });
  }

  const nextActions = [];
  if (shellUpdate) nextActions.push('tendril upgrade --channel ' + channel.replace(/^channel\\//, ''));
  for (const pm of previewMerge) nextActions.push('Preview in-VM 3-way merge for ' + pm.key + '@' + pm.version);
  for (const h of held) nextActions.push('Review held update ' + h.key + '@' + h.version + ' (' + h.reason + ')');
  for (const a of advisories) if (typeof a.action === 'string' && a.action) nextActions.push(a.action);

  return {
    channel,
    currentCutTimeMs,
    staleChannel,
    autoApply,
    soaking,
    previewMerge,
    held,
    advisories,
    shellUpdate,
    nextActions,
    hasUpdates: Boolean(shellUpdate || autoApply.length || previewMerge.length || held.length || advisories.length),
  };
}

export const upgradePlanner = {
  reduce(state) {
    return { ok: true, state: state ?? null };
  },
  query(_state, input) {
    return planUpgrade(input);
  },
};

export default upgradePlanner;
`,"chronolog/quotas":`/**
 * Deterministic per-author token-bucket rate limiter, payload-size quota & moderation helpers
 * driven purely by tx.authorTimestampMs (with bounded bucket retention so public logs stay small).
 * Usable both as a standalone topic reducer AND as helpers inside custom public reducers.
 */

export function consumeTokenBucket(buckets, actor, nowMs, { capacity = 60, refillPerSec = 1, cost = 1, maxBuckets = 2048 } = {}) {
  const cur = (buckets && buckets[actor]) || { tokens: capacity, lastMs: nowMs };
  const elapsedSec = Math.max(0, (nowMs - cur.lastMs) / 1000);
  const replenished = Math.min(capacity, cur.tokens + elapsedSec * refillPerSec);
  if (replenished < cost) {
    return {
      ok: false,
      code: 'quota:rate_limited',
      retryAfterMs: Math.ceil(((cost - replenished) / Math.max(refillPerSec, 0.0001)) * 1000),
      remaining: replenished,
    };
  }
  const nextTokens = replenished - cost;
  const next = { ...(buckets || {}), [actor]: { tokens: nextTokens, lastMs: nowMs } };
  const keys = Object.keys(next);
  if (keys.length > maxBuckets) {
    // Deterministically prune already-full/oldest idle buckets so public state stays bounded.
    keys.sort((a, b) => (next[a].lastMs - next[b].lastMs) || (a < b ? -1 : a > b ? 1 : 0));
    const drop = keys.length - maxBuckets;
    for (let i = 0; i < drop; i++) {
      if (keys[i] !== actor) delete next[keys[i]];
    }
  }
  return {
    ok: true,
    remaining: nextTokens,
    buckets: next,
  };
}

/**
 * One-line guard for open/public collaborative reducers: enforces payload size cap and
 * per-author cooldown/token bucket. Administrators are exempt; so are holders of \`moderator\`, a
 * capability the application names (\`ctx.can(moderator, author)\`), when it names one.
 */
export function enforcePublicQuota(buckets, tx, ctx, { maxPayloadBytes = 16384, minIntervalMs = 0, capacity = 0, refillPerSec = 1, maxBuckets = 2048, moderator = null } = {}) {
  if (ctx.can('administrator', tx.author)) return { ok: true, buckets: buckets || {} };
  if (maxPayloadBytes > 0 && JSON.stringify(tx.payload ?? null).length > maxPayloadBytes) {
    return { ok: false, code: 'quota:payload_too_large' };
  }
  const isMod = typeof moderator === 'string' && ctx.can(moderator, tx.author);
  const nowMs = Number(tx.authorTimestampMs || 0);
  if (!isMod && minIntervalMs > 0 && typeof ctx.authorLastOpTime === 'function') {
    const prev = ctx.authorLastOpTime(tx.author);
    if (prev !== null && nowMs - prev < minIntervalMs) {
      return { ok: false, code: 'quota:rate_limited', retryAfterMs: minIntervalMs - (nowMs - prev) };
    }
  }
  if (!isMod && capacity > 0) {
    return consumeTokenBucket(buckets, tx.author, nowMs, { capacity, refillPerSec, cost: 1, maxBuckets });
  }
  return { ok: true, buckets: buckets || {} };
}

/** Hide or tombstone helper for public collaborative feeds: administrators, and holders of \`moderator\` (see \`enforcePublicQuota\`). */
export function moderateItem(hidden, itemId, hide, tx, ctx, reason = '', { moderator = null } = {}) {
  if (!ctx.can('administrator', tx.author) && !(typeof moderator === 'string' && ctx.can(moderator, tx.author))) {
    return { ok: false, code: 'moderator_required' };
  }
  if (typeof itemId !== 'string' || itemId.length === 0) return { ok: false, code: 'invalid_item_id' };
  const next = { ...(hidden || {}) };
  if (hide === false) delete next[itemId];
  else next[itemId] = { by: tx.author, atMs: Number(tx.authorTimestampMs || 0), ...(typeof reason === 'string' && reason ? { reason: reason.slice(0, 160) } : {}) };
  return { ok: true, hidden: next };
}

export const tokenBucketQuotas = {
  reduce(state, tx, ctx) {
    const cfg = ctx.config && typeof ctx.config === 'object' ? ctx.config : {};
    const cur = state && typeof state === 'object' ? state : { buckets: {}, usage: {} };
    const input = tx.payload || {};
    const action = input.action || 'consume';
    const nowMs = Number(tx.authorTimestampMs || 0);
    if (action === 'consume') {
      const cost = Number(input.cost === undefined ? 1 : input.cost);
      if (!Number.isFinite(cost) || cost <= 0) return { ok: false, code: 'quota:invalid_cost' };
      const res = consumeTokenBucket(cur.buckets, tx.author, nowMs, {
        capacity: Number(cfg.capacity || 60),
        refillPerSec: Number(cfg.refillPerSec || 1),
        cost,
        maxBuckets: Number(cfg.maxBuckets || 2048),
      });
      if (!res.ok) return { ok: false, code: res.code, detail: 'Retry after ' + res.retryAfterMs + 'ms' };
      const prevUsage = Number((cur.usage && cur.usage[tx.author]) || 0);
      return {
        ok: true,
        state: { buckets: res.buckets, usage: { ...(cur.usage || {}), [tx.author]: prevUsage + cost } },
        events: [{ topic: 'quota.consumed', payload: { actor: tx.author, cost, remaining: res.remaining } }],
      };
    }
    return { ok: false, code: 'quota:unknown_action' };
  },
  query(state, input) {
    const cur = state && typeof state === 'object' ? state : { buckets: {}, usage: {} };
    if (input && typeof input.actor === 'string') {
      return {
        bucket: (cur.buckets && cur.buckets[input.actor]) || null,
        usage: Number((cur.usage && cur.usage[input.actor]) || 0),
      };
    }
    return cur;
  },
};

export default tokenBucketQuotas;
`}),ys=Object.freeze({"chronolog/reducer":[],"chronolog/schema":[],"chronolog/groups":["chronolog:cas","chronolog:crypto"],"chronolog/keybox":[],"chronolog/publications":["chronolog:crypto","chronolog:cas"],"chronolog/retention":["chronolog:crypto"],"chronolog/rls":[],"chronolog/sql":["chronolog:sqlite"],"chronolog/sqlite-helpers":["chronolog:sqlite"],"chronolog/crdt":[],"chronolog/text":[],"chronolog/ledger":[],"chronolog/workflow":[],"chronolog/vfs":["chronolog:pages","chronolog:prolly","chronolog:crypto","chronolog:blob"],"chronolog/proc":["chronolog:crypto"],"chronolog/proc-tree":["chronolog:crypto","chronolog:derive"],"chronolog/source":["chronolog:sqlite","chronolog:crypto"],"chronolog/observations":[],"chronolog/exports":[],"chronolog/builders":["chronolog:crypto","chronolog:cas"],"chronolog/registry":["chronolog:sqlite","chronolog:crypto"],"chronolog/release-channel":["chronolog:crypto"],"chronolog/private-track":[],"chronolog/upgrade-planner":[],"chronolog/quotas":[],"chronolog/effects":["chronolog:sqlite","chronolog:crypto"]}),Ao=Object.freeze({"chronolog/reducer":Object.freeze([]),"chronolog/schema":Object.freeze([]),"chronolog/groups":Object.freeze(["cas:sha256-5339a2744d4a61c5098e14d37be386eaf511e8aefb817dbe33e49ad0ea14aeee","cas:sha256-5807d46eafd792cf76aa68f6af9887c549764ab67e215f563c7d5328f4a08a4d","cas:sha256-70290d2112945733bebce5040f6c91dd84162de85773220a23091f156a37971f","cas:sha256-017f5477747444e8fdd243c27c19406a08901c4b4c2f54f425e304628e094da2","cas:sha256-90b4a030717edfa4ca7600230475f2b121f65159451e7c9a21142a002e10001d","cas:sha256-703d86012e43a506343609dc657066d16570fc99c6789946ba4c82e8ea6741aa"]),"chronolog/keybox":Object.freeze(["cas:sha256-915e62ab70ddb19e578fedd5667c598e344b550cff6652642d77ccd0ee482cea"]),"chronolog/publications":Object.freeze(["cas:sha256-9eebed60885b3311952a3b4c8a16502f33e34370e7a05f8cdf4673538106204f","cas:sha256-08b0006e9e4139afca814496b4ef6019c1985dc675f17b2af484e09b58a5b43d","cas:sha256-3c19ba5b1b6c7352fd0a42d421b1ff0880ca0909a066c6c9faed222abd0326e2","cas:sha256-716417f5633eb83758f108881a50eaa5d3477d034d1a1199c2c95ac15edecda3","cas:sha256-3d669a9576b02fee994c1adcbc06df25b065e897a3d6b550c59f5d59d82e712f","cas:sha256-c1eb1144ef7ba485f2670856d8fe0c42556e8232195adff86f44d9bf0135f3cc","cas:sha256-ab3fe195c8831133d3fcca43f866654131bd4c6a86763176ad09f12c78ea2148","cas:sha256-bea8e721ae0ca3073df3393aa9d224a976d0fe68a8526395a44ac871dc653757","cas:sha256-f2a4d505f6193efeb49beaf0d29a406a5c593961341161cb5e058e3a7694a15d","cas:sha256-2a6edec6bc738028a9931cb60cff68d12a384dea8258314053547c2450fbc378","cas:sha256-73d6323debc04901cdb7a4e9c7a3d0084d9ee187d266ce412849630722f343b3","cas:sha256-a7740cdf6149755deffd93f5c7b8d9eafd1d6e0a8add70e658277d0c40d1f1c1","cas:sha256-a755e0f4502413831ee6326939cff869ad9802c51fe724a095ef5fb41322ef7f"]),"chronolog/retention":Object.freeze(["cas:sha256-79a26ecb4321831c8a0518570249526622787e4fabab9b25762c2c0b4c634ab9"]),"chronolog/rls":Object.freeze([]),"chronolog/sql":Object.freeze(["cas:sha256-25573486d3e8f8348c7eb73ce7607e2d99b4ab55cdf0c31287485bc33dc1b7be","cas:sha256-c38f88a0bfcec3effa69d6c1deacae596a04d6ec8f77e13490882977460c9c31","cas:sha256-06d3c71ea6d1e2976546da6fcfecaad895cc52263369b9a34b3f795d4a5833a3"]),"chronolog/sqlite-helpers":Object.freeze(["cas:sha256-1af99d686598f4e013475bb297cca6d8df8e3bea1808f2485635c4e4b2d237db","cas:sha256-350dcc649c3f97de3d64aa4c400bfbff2bbd85605a145c1a37bce000d9e59907"]),"chronolog/crdt":Object.freeze(["cas:sha256-079f28bc7a0aa9bbf29fcc531e7a3f0bc6c4f048d2e2a5d01ae981b3ecd00a24"]),"chronolog/text":Object.freeze(["cas:sha256-0154569b6ddb449ca55e15031eb99c2236af7c253e20dd7475b7ded140443e75"]),"chronolog/ledger":Object.freeze(["cas:sha256-d6c6b6162a8bb5c69816f0c4bc7cb677aa1da1900ba8879819cc1b250b81c737"]),"chronolog/workflow":Object.freeze(["cas:sha256-8fbced0044eebb59778fbea446eb91733d85e7f398b5a1d242bea517f3e7d63e","cas:sha256-3f05888e0408c50fe51783a9209883a8b1d84e931d8c7da1a6156b2b24b27061"]),"chronolog/vfs":Object.freeze(["cas:sha256-fda6b53a35cb2b4a25240592c616d5f78269b586615de9bbc135c3d2fb22c082","cas:sha256-098aa57fe51ada8c1b5598a04fcab64affa03fea40f59c47bcd69fa322534f66","cas:sha256-7570273e142cd7e240c785beb5c0cd0709ce8c0af9a6e291774d68efb6024108","cas:sha256-0379360eb4fa19c60c3e11c5867be93f14c0cf98706065fe22f9b35754b63015","cas:sha256-02b24327bd6526b4a4bce595e2a57b77311ba86248ce5de40800c5bcf8f85aeb","cas:sha256-c2e6b6392a67ef6d63fb034a6cc7cbf77e0ce27f2ad00f0db434a72ddaf4a9eb","cas:sha256-3b1c7479284c08684f0b6b7dc34f9e072da28f1876a5c3fb115914415ec39ab6","cas:sha256-32d3418d8a8a67cf38d6fed869abb8acf97897010ba09df9cbe2ebffe137ddac","cas:sha256-fad5386324455cf7966e60dbbbbefba9051178e0788e9b88bd923c0139ffa667","cas:sha256-bde6cfa976106205229a301b6064991e99423144d4e612438a470a96673f9bc3","cas:sha256-66e94e6199d09ec18bf1b2548227b249912addadd7facb8c307c2549e9aa95d0","cas:sha256-790e2cdbca9274b1c24a119f739dea22711fd4a1ef7304ac11d485d25d4303d3","cas:sha256-3a103a9f3c0677f92687210ee72b6d3c754db1d8fe6a36e4ad6b19b086442e63"]),"chronolog/proc":Object.freeze(["cas:sha256-cc49e5ef94b07592735da3776c51b523f62901a7418276e87d89deb93fceab4d","cas:sha256-c2fa5cff8c28c1289d524cbe5ab25618731c9aae08e953ae8d2db8e6680dca59","cas:sha256-850fd7b83767eaa7124a6bb7fcd595ce9ff1f7731063941c9933bc27754d49bf","cas:sha256-85c252cfbf421797651e24f18bdf4b0d93a2088226ee282277b53e172bdf9933","cas:sha256-fc8c7f930afd5718502ed4cc0b41b557518c1b61fc209a6b81e775ced72ded00","cas:sha256-08709d1a7bc99349d28004913a125de0ef8fba9b15acf8c2fd6cf05a98d3d8ac","cas:sha256-3160da02ab9469e4725c542f5e67034d66aa41282d74d1ee02899851ddd75cd9"]),"chronolog/proc-tree":Object.freeze(["cas:sha256-887bd9a2b1d4c4cbe1acac3e7e474018dfed45be4e9a4f171b99ed8c5637fffd","cas:sha256-a3ad57f04eb2f41a7c46029ee1353df2771ea7498f9d7df3e90485dd81970bd4","cas:sha256-cb52c52574f66bfc9c2ccf68498efbddfdc36ec3d3f5407fbab00a67b5c89099","cas:sha256-92ad1d5a4741a0019875bd1dd15bab5abc5d6a7b00951a54bcc7c03839163fb4","cas:sha256-05d5d789ebf6a6c8295d949048cd60bc6c572b528f92486c3b812526bde6e6e5","cas:sha256-75a07ba2d5f5d2baab573f3b2a28dc8c0646841b3a86cdc6b47615f581cd06b3","cas:sha256-e2f07b68e6353653836056e17b5829debf0ca81492815e240550ad264a83381f","cas:sha256-f8f4e8b75f177a5f0d7fe133d2c735806fc01b5a4305d3f8648b59de7de05f7e","cas:sha256-c3d18817fce6cd652751363fcdbe531dd5b1239deb734100fb33cc35f96b6057","cas:sha256-bdc7bec9f873b550c98596bf8dae51bb645ca5c8070b7ef7c4901c52011c3b20","cas:sha256-e9210f74b0727ada592174863af15d10374e9cd839d40e8cb4ac9f8126b6b044","cas:sha256-5bef4179a1af587473904c23372f0eb73e956f1c40230eff127b15f77596f075","cas:sha256-e744e5e819e7cc832e3be6bf2a534355443a3681bcced78d9e78910726eda00e","cas:sha256-fbe85c93565e9b15ab1a2392603c5d1eb22795a3f07274bd35fa2256f109cd74","cas:sha256-0b915f690ea01845e2d69b5849b00892d77056aae4211a5831ce854ba69e603f","cas:sha256-b8de495a904a6648e2db96fba672e2b21799498939a6ca90d33b9826333e9865","cas:sha256-a403d1b7898405f140bebfbaddad2b2c8d78713f41e37aca394896419b64e7d2","cas:sha256-b0a15c03a8d121d860e5a7baff6cc7b560ae2e8e2e398a85f847dd9ce0fd7154","cas:sha256-c9d5de9f25017722522cd6830a4d1240f0fec0634f8a6467ba3cb17ec265ff87","cas:sha256-3b5d3fbfcabec0a8a48ec9de87e731badafe9af19dadfa6dbfebe4569412334e","cas:sha256-bd0dd150903be27a30fe543b996ae66f28bf1496a5c0f6f33992a01e9df2b7c0","cas:sha256-5b8aa63d7c3f1b478b512590b270ee2d1cce100adeac3537dd76d53aae509cac","cas:sha256-52179106bc16990689d0fdebf515db4d66e79dd4438a080debf1de301e32b4ea","cas:sha256-2094909bb51d74c5ab18d395a040785857d987b7ea1a83f58308836542fe06c8","cas:sha256-4c65c07284854a2d7c47e73594a08c23edef160c38055d0f0fb984dc009213af","cas:sha256-afbd1bb55e518bc3375bfa6a7e748bf36cb968dd6a25bf9d1c7ea575683072bd","cas:sha256-d8283c4b8abea698f7626835ff2c3d5e6304733e6cbea9b165c7bcbbbc099fb8","cas:sha256-929f94bb44dbaf1aa3641899859c42bdb02bfcf456a32311eeeb6f7c6c70901d"]),"chronolog/source":Object.freeze(["cas:sha256-cd03f7e19207f9118641b4db4939c8dd8800a7900c496493048e8b208db2e02d","cas:sha256-46d89df7253077e9a1e24b39286544e8140c13673f31a1c9f8955ca4124398e0","cas:sha256-e50b3d1583c88b7d2248bfeb76efe77002ced24ec72b7f190787ba453534cd09","cas:sha256-bab52af292956eb4b8470d1b5e09ebacd6d238254a5332feffa7b7ea668428fa","cas:sha256-edb541ccf3381842cb849e02b673ad112e283255bc7a50892006a3e855a125bd","cas:sha256-2fbd0572d7469752d7631b648622f3d0f7ca9424ea9df7428b9a1505711e5c9a","cas:sha256-d8eee7a309d8ed86929ceff9b5d9051dd08681fc1424df8a816f950ee056bb29","cas:sha256-da9e2faae5a592cefe0efb9a5775bc78c4c3af0236f4d8410a55270911df5173","cas:sha256-84c9f4e4829f2e279fe636c49580958bbc66d3a18f3dcfe7f5c30e198b3d39c8","cas:sha256-5b234a63dd03a6229f71c00ef829457fc54a744d21e7ef0ac0c01aea248c66a2","cas:sha256-0b227751b62c3d9db58b4cdb0ccd6749350035e1f05a8c9582cea0e66b653641","cas:sha256-cb128734c237267e13bdf97a1ffea2a477eb461413a8da6ae4780a759c3f3cbf","cas:sha256-82dd27a2b34127111797be6545c3c568aa4707f33be3613914b57666eee06288","cas:sha256-f88580354e73eed264c2c41a54a43ff6501e3dbd871db284bbc212d2c7901473","cas:sha256-fc39d951167f7313dc82a4e4e326cecc9a3747861c2be2078b8de8a5153d3a70","cas:sha256-1454c03de14f05bb2805dfe371805bd8e2d89fc797abd5494eb6b7dfdb683373","cas:sha256-dc9a1798d93b5272fbcf731551c9e3b963ab18c1e573ae4bb323a433954253fc","cas:sha256-62c69b7132bc5595373507aa9e97906da46f3bbe1d9565e54af78dee7c3596b8","cas:sha256-de8e267b8eb0a5ed05dcebec6822a2a5f8ef78c126c887b909b30fa915add834","cas:sha256-1e86740ba3682a5bc650ff6ba3a679f515e90c3b41b12799a967b42d63e3dc8d","cas:sha256-3228606ba8659396953c4acc22af76ff5a6fd31483ae0a6869ea70be2277dba8"]),"chronolog/observations":Object.freeze([]),"chronolog/exports":Object.freeze([]),"chronolog/builders":Object.freeze(["cas:sha256-167bfa8aaf2ba130c89aabe151054ef20a5533939738390fccf4266a6c0b0563","cas:sha256-8a2961d8cef419f85d063c4824cf25701bdcc70de20ffa45a67e523948a6c95d","cas:sha256-ebf83eef3a23af4aac9e62f3490fd39ef3bb94164bfca5d836b6f45e572c660a","cas:sha256-e856be004196f2a24f95aade528d1e620bd9ac8aa44b512e1416c0f253d4ebf7","cas:sha256-da380fd21b4d149699f060806fe1846a7f901614e2831de90d4781f330d2ff28","cas:sha256-1b2e85c02654fb8b5888e1c01793cf1873f434a965be59eda4d80f85c0f8a21f","cas:sha256-e21e0ab579839135ea7f005310e00f4928335829991dd6b863d017b3ac6f27cd","cas:sha256-91a8ab222849ead64320b6df21e72d796dbe0143f679dc320afa9abab989011d","cas:sha256-c924e44741ed2f741ecf72e2c46d328879f58e641e100acbdd8ee8cc80fad01b","cas:sha256-14a38b819188c97b601143227353b50dcf373a3cd247b1f27837c9bbcefeed19"]),"chronolog/registry":Object.freeze(["cas:sha256-062258c73260334b5f085f81f108157ef1645464801128ed38ed0d2fa2058369","cas:sha256-2a7b1f8a66f2ca6d77adf0331388fe52d07c8029d42ebd9d2596bf3f9b31b853","cas:sha256-ac6265922b416f63fdcfd19168ee38030ef94c52631e21bcf4ce351f201b27e0","cas:sha256-5efc27371e9edf9c57e2d5fda864368a64b1e1c04fea6c2b740594a5e45e051a","cas:sha256-b45da3595d0a866c0ec9b292629d45e9f3a9ffcc4b38f633488b86921b222772"]),"chronolog/release-channel":Object.freeze(["cas:sha256-31fd867e1730d0d210c116ba8971a2d4c0a6a213bf277c6505e16a66e6b89f6c","cas:sha256-7ba256d5f43bd9a9d15defa226e3af67dcfc0f4b094adc7494bd3002d7375c1b","cas:sha256-e52c003798f7bb58dcbc6119ca09c71bc71f40ac66634f5747c05e9e53d76aeb","cas:sha256-a18aa1ba622e9d57566a9e95cea4dd5b63c589fe02ae366ceaf79e90df0eea78","cas:sha256-2b1daa9f2b6508b980c7cd80ccd8760fd3a288c928c1a3e80525615f5ac57058","cas:sha256-c0fdf2853797064c30e3c0bccfda542fee634aee306afd4b2f8e12f983597968","cas:sha256-cf24750d456d7103e858034c0a3621240c144f7d28bd0e2f8f9e7588c6f8a764","cas:sha256-44e10509440ce7d8b10850c9518a44643c0de2a42f979ab577fc2f8db57f7032","cas:sha256-2b4fc0c23323312f0b04167c2f94f7dc913762938134e67ca94c9a4419e54cad","cas:sha256-00bd4b6a3cb12fe818151f430eb08c7c8074ed296d89df78101d8f204e7f814c"]),"chronolog/private-track":Object.freeze([]),"chronolog/upgrade-planner":Object.freeze(["cas:sha256-f38e5cf77efdc184e43b7710718add570e98739a71899d8a8bf18e74cc78293a"]),"chronolog/quotas":Object.freeze(["cas:sha256-5d2748a9705157e8eaf60a384d2156e4e8854f4b023d952a95ced6370eb19399","cas:sha256-f94ad8a4ce96efcb0c6bb289113fcb5903ab22f58b33d274e4e440b63cffba30","cas:sha256-ef260bec7712b3e054fcc96bf447cde48691d8c81d72424d7910fbf5551c2892"])}),Bu=`// packages/materializer/src/std/programs/shared/sqlite-db.mjs
import { openDb } from "chronolog:sqlite";
function withDb(dbRoot, fn, options) {
  const db = openDb(dbRoot || null);
  try {
    const value = fn(db);
    if (options && options.commit === true) return { value, dbRoot: db.commit() };
    return value;
  } finally {
    db.close();
  }
}

// pinned:chronolog/schema
var JSON_VALUE_LIMITS = Object.freeze({ maxBytes: 16 * 1024 * 1024, maxNodes: 1e6, maxDepth: 32 });
var JSON_MAX_VALUES = JSON_VALUE_LIMITS.maxNodes;
var own = (value, key) => Object.hasOwn(value, key);
var fail = (code = "APPLICATION_SCHEMA_INVALID") => {
  throw new Error(code);
};
var record = (value) => value !== null && typeof value === "object" && !Array.isArray(value) && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
var SCHEMA_LIMITS = Object.freeze({ maxBytes: 65536, maxNodes: 4096, maxDepth: 32 });
function isJson(value, limits = JSON_VALUE_LIMITS) {
  let nodes = 0, bytes = 0;
  const text = (value2) => {
    if (bytes + value2.length + 2 > limits.maxBytes) return false;
    bytes += 2;
    for (let index = 0; index < value2.length; index++) {
      const code = value2.charCodeAt(index);
      if (code === 34 || code === 92) bytes += 2;
      else if (code < 32) bytes += code === 8 || code === 9 || code === 10 || code === 12 || code === 13 ? 2 : 6;
      else if (code < 128) bytes++;
      else if (code < 2048) bytes += 2;
      else if (code >= 55296 && code <= 56319 && value2.charCodeAt(index + 1) >= 56320 && value2.charCodeAt(index + 1) <= 57343) {
        bytes += 4;
        index++;
      } else bytes += code >= 55296 && code <= 57343 ? 6 : 3;
      if (bytes > limits.maxBytes) return false;
    }
    return bytes <= limits.maxBytes;
  };
  const visit = (item, depth) => {
    if (++nodes > limits.maxNodes || depth > limits.maxDepth || bytes > limits.maxBytes) return false;
    if (item === null || typeof item === "boolean") {
      bytes += item === false ? 5 : 4;
      return bytes <= limits.maxBytes;
    }
    if (typeof item === "string") return text(item);
    if (typeof item === "number") {
      bytes += String(item).length;
      return Number.isFinite(item) && bytes <= limits.maxBytes;
    }
    if (Array.isArray(item)) {
      if (item.length >= limits.maxNodes || Reflect.ownKeys(item).length !== item.length + 1) return false;
      bytes += 2 + Math.max(0, item.length - 1);
      for (let index = 0; index < item.length; index++) {
        const descriptor = Object.getOwnPropertyDescriptor(item, index);
        if (descriptor === void 0 || !own(descriptor, "value") || descriptor.enumerable !== true || !visit(descriptor.value, depth + 1)) return false;
      }
      return bytes <= limits.maxBytes;
    }
    if (!record(item)) return false;
    const keys = Object.keys(item);
    if (Reflect.ownKeys(item).length !== keys.length) return false;
    bytes += 2 + Math.max(0, keys.length - 1) + keys.length;
    for (const key of keys) {
      const descriptor = Object.getOwnPropertyDescriptor(item, key);
      if (!own(descriptor, "value") || !text(key) || !visit(descriptor.value, depth + 1)) return false;
    }
    return bytes <= limits.maxBytes;
  };
  return visit(value, 0);
}
function checkedPattern(value) {
  if (typeof value !== "string" || value.length < 2 || value.length > 512 || value[0] !== "^" || value.at(-1) !== "$") return fail();
  let variable = 0;
  for (let index = 1; index < value.length - 1; index++) {
    const character = value[index];
    if ("()|^$*+?{}".includes(character)) return fail();
    if (character === "\\\\") {
      if (++index >= value.length - 1 || /[1-9k]/u.test(value[index])) return fail();
    } else if (character === "[") {
      let closed = false;
      for (++index; index < value.length - 1; index++) {
        if (value[index] === "\\\\") {
          index++;
          continue;
        }
        if (value[index] === "]") {
          closed = true;
          break;
        }
      }
      if (!closed) return fail();
    }
    const next = value[index + 1];
    if (next === "*" || next === "+" || next === "?") {
      variable++;
      index++;
    } else if (next === "{") {
      const match = /^\\{(\\d+)(?:,(\\d*))?\\}/u.exec(value.slice(index + 1));
      if (match === null) return fail();
      const minimum = Number(match[1]), maximum = match[2] === void 0 ? minimum : match[2] === "" ? 65536 : Number(match[2]);
      if (!Number.isSafeInteger(minimum) || !Number.isSafeInteger(maximum) || minimum > maximum || maximum > 65536) return fail();
      if (minimum !== maximum) variable++;
      index += match[0].length;
    }
    if (variable > 1) return fail();
  }
  try {
    new RegExp(value, "u");
  } catch {
    return fail();
  }
  return value;
}
function checkedInputSchema(value) {
  if (!isJson(value, SCHEMA_LIMITS)) return fail();
  let nodes = 0;
  const visit = (schema, depth) => {
    if (++nodes > 256 || depth > 16) return fail();
    if (schema === true) return true;
    if (!record(schema)) return fail();
    const keys = /* @__PURE__ */ new Set(["description"]), normalized = { ...schema };
    const allow = (...names) => {
      for (const name of names) keys.add(name);
    };
    const bound = (value2, max) => {
      if (value2 !== void 0 && (typeof value2 !== "number" || !Number.isSafeInteger(value2) || value2 < 0 || value2 > max)) fail();
    };
    if (schema.description !== void 0 && (typeof schema.description !== "string" || schema.description.length > 4096)) return fail();
    if (own(schema, "anyOf")) {
      allow("anyOf");
      if (!Array.isArray(schema.anyOf) || schema.anyOf.length < 1 || schema.anyOf.length > 16) return fail();
      normalized.anyOf = schema.anyOf.map((option) => visit(option, depth + 1));
    } else {
      allow("type");
      switch (schema.type) {
        case "string":
          allow("minLength", "maxLength", "enum", "pattern");
          bound(schema.minLength, JSON_VALUE_LIMITS.maxBytes);
          bound(schema.maxLength, JSON_VALUE_LIMITS.maxBytes);
          if (Number(schema.minLength ?? 0) > Number(schema.maxLength ?? JSON_VALUE_LIMITS.maxBytes)) return fail();
          if (schema.enum !== void 0 && (!Array.isArray(schema.enum) || schema.enum.length === 0 || schema.enum.length > 256 || schema.enum.some((item) => typeof item !== "string"))) return fail();
          if (Array.isArray(schema.enum)) normalized.enum = [...schema.enum];
          if (schema.pattern !== void 0) normalized.pattern = checkedPattern(schema.pattern);
          break;
        case "number":
        case "integer":
          allow("minimum", "maximum");
          if ([schema.minimum, schema.maximum].some((value2) => value2 !== void 0 && (typeof value2 !== "number" || !Number.isFinite(value2))) || Number(schema.minimum ?? -Infinity) > Number(schema.maximum ?? Infinity)) return fail();
          break;
        case "boolean":
        case "null":
          break;
        case "array":
          allow("items", "minItems", "maxItems");
          bound(schema.minItems, JSON_VALUE_LIMITS.maxNodes);
          bound(schema.maxItems, JSON_VALUE_LIMITS.maxNodes);
          if (Number(schema.minItems ?? 0) > Number(schema.maxItems ?? JSON_VALUE_LIMITS.maxNodes)) return fail();
          normalized.items = visit(schema.items, depth + 1);
          break;
        case "object":
          allow("properties", "required", "additionalProperties");
          if (!record(schema.properties)) return fail();
          normalized.properties = Object.fromEntries(Object.entries(schema.properties).map(([name, child]) => [name, visit(child, depth + 1)]));
          if (schema.required !== void 0 && (!Array.isArray(schema.required) || schema.required.some((name) => typeof name !== "string" || !own(schema.properties, name)) || new Set(schema.required).size !== schema.required.length)) return fail();
          if (Array.isArray(schema.required)) normalized.required = [...schema.required];
          normalized.additionalProperties = schema.additionalProperties === void 0 || schema.additionalProperties === false ? false : visit(schema.additionalProperties, depth + 1);
          break;
        default:
          return fail("APPLICATION_SCHEMA_UNSUPPORTED");
      }
    }
    if (Object.keys(schema).some((key) => !keys.has(key))) return fail("APPLICATION_SCHEMA_UNSUPPORTED");
    return normalized;
  };
  return visit(value, 0);
}
function validateInput(schema, value, path = "$") {
  let checked;
  try {
    checked = checkedInputSchema(schema);
  } catch {
    return { ok: false, code: "schema:invalid", detail: "Invalid application input schema" };
  }
  if (!isJson(value)) return { ok: false, code: "schema:json", detail: path + " must be bounded canonical JSON" };
  let visits = 0;
  const visit = (spec, item, path2) => {
    const invalid = (code, message) => ({ ok: false, code: "schema:" + code, detail: path2 + " " + message });
    if (++visits > JSON_VALUE_LIMITS.maxNodes * 16) return invalid("complexity", "exceeds the validation work limit");
    if (spec === true) return { ok: true };
    if ("anyOf" in spec) {
      for (const alternative of spec.anyOf) if (visit(alternative, item, path2).ok) return { ok: true };
      return invalid("any_of", "does not match a declared alternative");
    }
    const actual = item === null ? "null" : Array.isArray(item) ? "array" : typeof item;
    if (spec.type !== actual && !(spec.type === "integer" && typeof item === "number" && Number.isSafeInteger(item))) return invalid("type", "expected " + spec.type + ", got " + actual);
    if (spec.type === "string") {
      const text = item;
      let length = 0;
      for (let index = 0; index < text.length; index++, length++) if (text.codePointAt(index) > 65535) index++;
      if (length < (spec.minLength ?? 0)) return invalid("min_length", "is too short");
      if (length > (spec.maxLength ?? JSON_VALUE_LIMITS.maxBytes)) return invalid("max_length", "is too long");
      if (spec.enum !== void 0 && !spec.enum.includes(text)) return invalid("enum", "must be one of enum values");
      if (spec.pattern !== void 0 && !new RegExp(spec.pattern, "u").test(text)) return invalid("pattern", "does not match pattern");
    } else if (spec.type === "number" || spec.type === "integer") {
      if (item < (spec.minimum ?? -Infinity)) return invalid("minimum", "is below minimum");
      if (item > (spec.maximum ?? Infinity)) return invalid("maximum", "is above maximum");
    } else if (spec.type === "array") {
      const items = item;
      if (items.length < (spec.minItems ?? 0)) return invalid("min_items", "has too few items");
      if (items.length > (spec.maxItems ?? JSON_VALUE_LIMITS.maxNodes)) return invalid("max_items", "has too many items");
      for (let index = 0; index < items.length; index++) {
        const result = visit(spec.items, items[index], \`\${path2}[\${index}]\`);
        if (!result.ok) return result;
      }
    } else if (spec.type === "object") {
      const object3 = item;
      for (const required of spec.required ?? []) if (!own(object3, required)) return invalid("required", required + " is required");
      for (const [name, child] of Object.entries(object3)) {
        const rule = own(spec.properties, name) ? spec.properties[name] : spec.additionalProperties ?? false;
        if (rule === false) return invalid("additional_property", name + " is not allowed");
        const result = visit(rule, child, \`\${path2}.\${name}\`);
        if (!result.ok) return result;
      }
    }
    return { ok: true };
  };
  return visit(checked, value, path);
}
var validate = validateInput;

// pinned:chronolog/reducer
var own2 = (value, key) => Object.prototype.hasOwnProperty.call(value, key);
var object = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
var list = (value) => Array.isArray(value) ? value : value ? [value] : [];
function invocation(envelope, field, entries, ctx) {
  if (!object(envelope) || Object.keys(envelope).length !== 2 || !own2(envelope, field) || !own2(envelope, "arguments"))
    ctx.reject("invalid_invocation");
  const name = envelope[field];
  if (typeof name !== "string" || !own2(entries, name)) ctx.reject("unknown_" + field, String(name));
  const entry = entries[name];
  const run = typeof entry === "function" ? entry : entry && entry.run;
  if (typeof run !== "function") ctx.reject("invalid_" + field);
  const result = validate(entry.input === void 0 ? { type: "object", properties: {} } : entry.input, envelope.arguments);
  if (!result.ok) ctx.reject(result.code, result.detail);
  if (typeof entry.requiredCapability === "string" && !ctx.can(entry.requiredCapability)) ctx.reject(entry.requiredCapability + "_required");
  if (typeof entry.requiredScope === "string" && !ctx.can("scope:" + entry.requiredScope)) ctx.reject("scope_required", entry.requiredScope);
  return { entry, run, args: envelope.arguments };
}
function defineReducer(spec) {
  if (!object(spec) || Object.keys(spec).some((key) => !["initialState", "commands", "queries", "pre", "post"].includes(key))) throw new Error("REDUCER_SPEC_INVALID");
  const initialState = spec.initialState === void 0 ? {} : spec.initialState;
  const commands = object(spec.commands) ? spec.commands : {};
  const queries = object(spec.queries) ? spec.queries : {};
  return {
    reduce(state, tx, ctx) {
      const current = state === null || state === void 0 ? initialState : state;
      const { entry, run, args } = invocation(tx.payload, "command", commands, ctx);
      for (const check of list(spec.pre).concat(list(entry.pre))) {
        const result2 = check(current, args, tx, ctx);
        if (result2 === false) ctx.reject("precondition_failed");
        if (result2 && result2.ok === false) return result2;
      }
      const result = run(current, args, tx, ctx);
      if (result && result.ok === false) return result;
      const nextState = object(result) && own2(result, "state") ? result.state : result;
      const events = object(result) && Array.isArray(result.events) ? result.events : [];
      for (const check of list(spec.post).concat(list(entry.post))) {
        const checked = check(nextState, args, tx, ctx, current);
        if (checked === false) ctx.reject("postcondition_failed");
        if (checked && checked.ok === false) return checked;
      }
      return { ok: true, state: nextState, ...events.length ? { events } : {} };
    },
    query(state, envelope, ctx) {
      const current = state === null || state === void 0 ? initialState : state;
      if (envelope === null || envelope === void 0) {
        if (!own2(queries, "default")) return current;
        envelope = { query: "default", arguments: {} };
      }
      const { run, args } = invocation(envelope, "query", queries, ctx);
      return run(current, args, ctx);
    },
    describe() {
      const describe = (entries) => Object.entries(entries).map(([name, entry]) => ({
        name,
        description: entry.description || "",
        input: entry.input || { type: "object", properties: {} }
      }));
      return { commands: describe(commands), queries: describe(queries) };
    }
  };
}

// packages/protocol/src/effect-primitives.ts
import { canonicalJson, sha256 } from "chronolog:crypto";
function effectCanonical(value) {
  return canonicalJson(value, { "maxBytes": 65536, "maxNodes": 65536, "maxDepth": 32 });
}
function effectHash(domain, value) {
  return sha256("chronolog/effects/v1/" + domain + ":" + effectCanonical(value));
}

// packages/protocol/src/effect-errors.ts
var EffectReleaseError = class extends Error {
  constructor(code, detail) {
    super(detail === void 0 ? code : code + ":" + detail);
    this.code = code;
    this.detail = detail;
    this.name = "EffectReleaseError";
  }
  code;
  detail;
};

// packages/protocol/src/effect-values.ts
var hash = /^[0-9a-f]{64}$/u;
var list2 = (value) => Array.isArray(value);
function object2(value, fields) {
  if (value === null || typeof value !== "object" || list2(value) || Object.keys(value).length !== fields.length || fields.some((field) => !Object.hasOwn(value, field))) throw new EffectReleaseError("EFFECT_VALUE_INVALID", "fields");
  return value;
}
function label(value) {
  if (typeof value !== "string" || value.length < 1 || value.length > 256 || [...value].some((char) => char.charCodeAt(0) < 33 || char.charCodeAt(0) === 127))
    throw new EffectReleaseError("EFFECT_VALUE_INVALID", "label");
  return value;
}
function reference(value) {
  if (typeof value !== "string" || !hash.test(value)) throw new EffectReleaseError("EFFECT_VALUE_INVALID", "reference");
  return value;
}
function normalizeEffectIntention(value) {
  const entry = object2(value, ["id", "topic", "payload"]);
  const payload = JSON.parse(effectCanonical(entry.payload));
  return { id: reference(entry.id), topic: label(entry.topic), payload };
}
function normalizeEffectProgram(value) {
  const entry = object2(value, ["format", "source", "capability", "destinations"]);
  if (entry.format !== "chronolog-effect-program/v1") throw new EffectReleaseError("EFFECT_VALUE_INVALID", "program");
  const source = object2(entry.source, ["topic", "query"]);
  if (!list2(entry.destinations) || entry.destinations.length < 1 || entry.destinations.length > 256)
    throw new EffectReleaseError("EFFECT_VALUE_INVALID", "destinations");
  const destinations = entry.destinations.map(label);
  if (destinations.some((value2, index) => index > 0 && destinations[index - 1] >= value2))
    throw new EffectReleaseError("EFFECT_VALUE_INVALID", "destinations-order");
  return {
    format: entry.format,
    source: { topic: label(source.topic), query: label(source.query) },
    capability: label(entry.capability),
    destinations
  };
}
function effectPayloadDigest(payload) {
  return effectHash("payload", payload);
}

// packages/materializer/src/std/programs/effects.mjs
var withDb2 = (state, run) => withDb(state?.dbRoot, run);
var hash2 = { type: "string", pattern: "^[0-9a-f]{64}$" };
var effectInput = { type: "object", additionalProperties: false, properties: { effectId: hash2 }, required: ["effectId"] };
function readRelease(db, effectId) {
  if (!db.query("SELECT name FROM sqlite_master WHERE name='effect_releases'").rows.length) return null;
  const row = db.query("SELECT record FROM effect_releases WHERE effect_id = ?", [effectId]).rows[0];
  return row ? JSON.parse(row[0]) : null;
}
var effects = defineReducer({
  initialState: {},
  commands: {
    release: {
      description: "Record one reviewed effect intention for release after common source settlement.",
      input: { type: "object", additionalProperties: false, properties: {
        effectId: hash2,
        payloadDigest: hash2,
        destination: { type: "string", minLength: 1, maxLength: 256 }
      }, required: ["effectId", "payloadDigest", "destination"] },
      run(state, input, tx, ctx) {
        const config = normalizeEffectProgram(ctx.config);
        if (!ctx.can(config.capability)) ctx.reject("effect_capability_required", config.capability);
        if (tx.logId !== ctx.logId || tx.importedFrom || tx.historyInclusion) ctx.reject("effect_original_required");
        if (!config.destinations.includes(input.destination)) ctx.reject("effect_destination_denied");
        return withDb2(state, (db) => {
          const previous = readRelease(db, input.effectId);
          if (previous) {
            if (previous.destination !== input.destination || previous.payloadDigest !== input.payloadDigest)
              ctx.reject("effect_release_conflict");
            return { state };
          }
          const raw = ctx.query(config.source.topic, { query: config.source.query, arguments: { effectId: input.effectId } });
          if (raw === null) ctx.reject("effect_intention_missing");
          const intention = normalizeEffectIntention(raw);
          if (intention.id !== input.effectId || effectPayloadDigest(intention.payload) !== input.payloadDigest)
            ctx.reject("effect_payload_mismatch");
          const record2 = {
            format: "chronolog-effect-release/v1",
            owner: { logId: ctx.logId, owner: "application" },
            effectId: intention.id,
            topic: intention.topic,
            destination: input.destination,
            payload: intention.payload,
            payloadDigest: input.payloadDigest,
            releaseOpId: tx.opId
          };
          db.exec("CREATE TABLE IF NOT EXISTS effect_releases (effect_id TEXT PRIMARY KEY, record TEXT NOT NULL)");
          db.exec("INSERT INTO effect_releases VALUES (?, ?)", [input.effectId, JSON.stringify(record2)]);
          return { state: { dbRoot: db.commit() } };
        });
      }
    }
  },
  queries: {
    release: {
      description: "Read an immutable effect decision; irreversible delivery additionally requires source settlement.",
      input: effectInput,
      run(state, input) {
        return withDb2(state, (db) => readRelease(db, input.effectId));
      }
    },
    releases: {
      description: "Effect decisions in the order they were recorded, after sequence number \`after\`: a delivery cursor that needs no history.",
      input: { type: "object", additionalProperties: false, properties: {
        after: { type: "integer", minimum: 0 },
        limit: { type: "integer", minimum: 1, maximum: 256 }
      }, required: ["after", "limit"] },
      run(state, input) {
        return withDb2(state, (db) => {
          if (!db.query("SELECT name FROM sqlite_master WHERE name='effect_releases'").rows.length) return { records: [], next: input.after };
          const rows = db.query("SELECT rowid, record FROM effect_releases WHERE rowid > ? ORDER BY rowid LIMIT ?", [input.after, input.limit]).rows;
          return { records: rows.map((row) => JSON.parse(row[1])), next: rows.length ? rows[rows.length - 1][0] : input.after };
        });
      }
    }
  }
});
var effects_default = effects;
export {
  effects_default as default,
  effects
};
`;var Er=Ro,uc=ys,Vu=Ao;function Wu(t,e){return Ao[t]?.includes(e)===!0&&vt[t]!==e}function Gu(t){let e=Ro[t];if(e===void 0)throw new Error(`STANDARD_PROGRAM_UNKNOWN:${t}`);return e}var vt=Object.freeze(Object.fromEntries(Object.entries(Er).map(([t,e])=>[t,`cas:sha256-${Xi(ue(e))}`]))),lc=new Set(Object.entries(Er).filter(([,t])=>[...t.matchAll(/\bfrom\s+['"]([^'"]+)['"]|\bimport\s+['"]([^'"]+)['"]/gu)].every(e=>(e[1]??e[2]).startsWith("chronolog:"))).map(([t])=>vt[t]));function Ku(t){return lc.has(t)}async function Ju(t){return await t.putManyVerified(Object.entries(Er).map(([e,n])=>({hash:vt[e].slice(11),bytes:ue(n),partition:"public"}))),{...vt}}async function zu(t){let e={};for(let[n,r]of Object.entries(Er)){let o=await es(t,{name:n,version:"1.0.0",runtime:"esm-quickjs",files:{"index.js":r},exports:{".":"index.js"},builtins:uc[n]??[]},"public");e[n]=o.ref}return e}async function wt(t){let e=Ir(await t),[n,r,{QuickJSWASMModule:o}]=await Promise.all([e.importModuleLoader().then(Ir),e.importFFI(),import("./module-ES6BEMUI-TYIRT47J.mjs").then(Ir)]),i=await n();i.type="sync";let s=new r(i);return new o(i,s)}function Ir(t){return t&&"default"in t&&t.default?t.default&&"default"in t.default&&t.default.default?t.default.default:t.default:t}function Rr(t,e){return{...t,async importModuleLoader(){let n=Ir(await t.importModuleLoader());return async function(){let r=e.emscriptenModule?{...e.emscriptenModule}:{},o=e.log??((...b)=>us("newVariant moduleLoader:",...b)),i=(b,S)=>(o(...b,S),S),s=b=>typeof b=="function"?b():b;(e.wasmLocation||e.wasmSourceMapLocation||e.locateFile)&&(r.locateFile=(b,S)=>{let k={fileName:b,relativeTo:S};if(b.endsWith(".wasm")&&e.wasmLocation!==void 0)return i(["locateFile .wasm: provide wasmLocation",k],e.wasmLocation);if(b.endsWith(".map")){if(e.wasmSourceMapLocation!==void 0)return i(["locateFile .map: provide wasmSourceMapLocation",k],e.wasmSourceMapLocation);if(e.wasmLocation&&!e.locateFile)return i(["locateFile .map: infer from wasmLocation",k],e.wasmLocation+".map")}return e.locateFile?i(["locateFile: use provided fn",k],e.locateFile(b,S)):i(["locateFile: unhandled, passthrough",k],b)}),e.wasmBinary&&(r.wasmBinary=await s(e.wasmBinary)),e.wasmMemory&&(r.wasmMemory=await s(e.wasmMemory));let d=e.wasmModule,c;d&&(r.instantiateWasm=async(b,S)=>{c??(c=Promise.resolve(s(d)));let k=await c;if(!k)throw new So(`options.wasmModule returned ${String(k)}`);let M=await WebAssembly.instantiate(k,b);return S(M),M.exports}),r.monitorRunDependencies=b=>{o("monitorRunDependencies:",b)},r.quickjsEmscriptenInit=()=>dc(o);let u=n(r),f=r.quickjsEmscriptenInit?.(o);if(d&&f?.receiveWasmOffsetConverter&&!f.existingWasmOffsetConverter){let b=await s(e.wasmBinary)??new ArrayBuffer(0);c??(c=Promise.resolve(s(d)));let S=await c;if(!S)throw new So(`options.wasmModule returned ${String(S)}`);f.receiveWasmOffsetConverter(b,S)}if(f?.receiveSourceMapJSON){let b=await s(e.wasmSourceMapData);typeof b=="string"?f.receiveSourceMapJSON(JSON.parse(b)):b?f.receiveSourceMapJSON(b):f.receiveSourceMapJSON({version:3,names:[],sources:[],mappings:""})}return u}}}}function dc(t){let e="mock called, emscripten module may not be initialized yet";return{mock:!0,removeRunDependency(n){t(`${e}: removeRunDependency called:`,n)},receiveSourceMapJSON(n){t(`${e}: receiveSourceMapJSON called:`,n)},WasmOffsetConverter:void 0,receiveWasmOffsetConverter(n,r){t(`${e}: receiveWasmOffsetConverter called:`,n,r)}}}var pc={type:"sync",importFFI:()=>import("./ffi-UMBR6LBI.mjs").then(t=>t.QuickJSFFI),importModuleLoader:()=>import("./emscripten-module.browser-3772JJ62.mjs").then(t=>t.default)},Ar=pc;var tn=65536,No=5,gs=new WeakMap;function ks(t){let e=gs.get(t.buffer);return e===void 0&&(e=new Int32Array(t.buffer),gs.set(t.buffer,e)),e}var fc=4*tn,bs=4*tn;function Or(t){return t.module.HEAPU8}function mc(t){let e=t.module,n=()=>new Int32Array(e.HEAPU8.buffer,0,fc>>>2).slice(),r=n(),o=e._malloc(16),i=e._malloc(bs),s=n();e._free(i);let d=n();if(e._free(o),o===0||i===0)return null;let c=[];for(let M=0;M<s.length;M++)s[M]>r[M]&&s[M]>=i+bs&&s[M]<=e.HEAPU8.byteLength&&d[M]===s[M]&&c.push(M);if(c.length!==1)return null;let u=c[0]*4,f=Math.floor(o/tn),b=e.HEAPU8,S=0;for(let M=0;M<f;M++)Co(b,M)||(S=M);let k=Math.max(S,Math.floor(u/tn))+2;return k>=f-1?null:{staticPages:k,heapBasePage:f,sbrkAddr:u}}var xs=tn>>>2;function Co(t,e){let n=ks(t),r=e*xs,o=r+xs;for(let i=r;i<o;i++)if(n[i]!==0)return!1;return!0}function hc(t,e){let n=ks(t)[e.sbrkAddr>>>2];return Math.min(Math.ceil(n/tn),t.byteLength/tn)}function _s(t,e){let n=e===null?t.byteLength/tn:hc(t,e),r=new Array(n),o=0;for(let i=0;i<n;i++)e!==null&&i>=e.staticPages&&i<e.heapBasePage||Co(t,i)||(r[i]=t.slice(i*tn,(i+1)*tn),o++);return{pages:r,endPage:n,bytes:o*tn}}function Oo(t,e,n,r){let o=e.pages;for(let i=n;i<r;i++){let s=o[i];s!==void 0?t.set(s,i*tn):t.fill(0,i*tn,(i+1)*tn)}}function vs(t,e,n){if(n===null){Oo(t,e,0,e.endPage),e.endPage*tn<t.byteLength&&t.fill(0,e.endPage*tn);return}Oo(t,e,0,n.staticPages);let r=n.heapBasePage;for(;r>n.staticPages&&!Co(t,r-1);)r--;r<n.heapBasePage&&t.fill(0,r*tn,n.heapBasePage*tn),Oo(t,e,n.heapBasePage,e.endPage)}var To=["_global","_BigInt","_Symbol","_SymbolIterator","_SymbolAsyncIterator"];function Ss(t){let e=new Map;for(let[n,r]of t)e.set(n,new Map(r));return e}function yc(t){return{nextId:t.nextId,freelist:t.freelist.slice(),groups:Ss(t.groups)}}var Mo=class{qjs;#e;#n;images=new Map;busy=!1;retired=!1;constructor(e){this.qjs=e,this.#e=mc(e),this.#n=_s(Or(e),this.#e)}resetToPristine(){vs(Or(this.qjs),this.#n,this.#e)}capture(e,n,r,o){let i=r,s={key:e,slot:this,shell:n,memory:_s(Or(this.qjs),this.#e),runtime:r,context:o,hostRefs:yc(i.hostRefs),contextFields:To.map(d=>o[d])};return un("vm.image.capture"),s}restore(e){vs(Or(this.qjs),e.memory,this.#e);let n=e.runtime,r=e.context;n.hostRefs.nextId=e.hostRefs.nextId,n.hostRefs.freelist=e.hostRefs.freelist.slice(),n.hostRefs.groups=Ss(e.hostRefs.groups);let o=e.context;for(let s=0;s<To.length;s++)o[To[s]]=e.contextFields[s];let i=this.qjs.callbacks;i.setRuntimeCallbacks(n.rt.value,n.cToHostCallbacks),i.setContextCallbacks(r.ctx.value,r.cToHostCallbacks)}},gc=48*1024*1024,pt=gc,Po=0,Vt=new Map;function _l(t){if(!Number.isSafeInteger(t)||t<0)throw new Error("VM_IMAGE_BUDGET_INVALID");pt=t,Es()}function vl(){return pt}function Es(){for(let t of Vt.keys()){if(Po<=pt)break;Lo(t)}}function Lo(t){Vt.delete(t)&&(Po-=t.memory.bytes,t.slot.images.get(t.key)===t&&t.slot.images.delete(t.key))}function Is(t,e){let n=t.images.get(e);if(n!==void 0)return Vt.delete(n),Vt.set(n,!0),n}function Rs(t){if(t.memory.bytes>pt)return;let e=t.slot.images.get(t.key);e!==void 0&&Lo(e),t.slot.images.set(t.key,t),Vt.set(t,!0),Po+=t.memory.bytes,Es()}function As(t){t.retired=!0;for(let e of[...t.images.values()])Lo(e)}var bc={slots:[],pending:[]},ws=new WeakMap;function jo(t){if(t===void 0)return bc;let e=ws.get(t);return e===void 0&&(e={slots:[],pending:[]},ws.set(t,e)),e}function Os(t,e){if(pt===0||e>=No)return;let r=jo(t).slots[e];if(r!==void 0&&!r.retired)return r.busy?void 0:r;Tr(t,e)}function qo(t,e){if(pt===0||e>=No)return!0;let n=jo(t).slots[e];return n!==void 0&&!n.retired}function Tr(t,e){if(pt===0||e>=No)return Promise.resolve();let n=jo(t),r=n.slots[e];if(r!==void 0&&!r.retired)return Promise.resolve();let o=n.pending[e];if(o!==void 0)return o;let i=Ar,s=(t===void 0?wt(i):wt(Rr(i,{wasmModule:t}))).then(d=>{n.slots[e]=new Mo(d)}).catch(()=>{}).finally(()=>{n.pending[e]=void 0});return n.pending[e]=s,s}function Ts(t,e,n=0){if(typeof e!="string"||e.length===0||e.length>128||typeof n!="number"||!Number.isSafeInteger(n)||n<0)throw new Error("effect:identity_invalid");return cr(t.request,t.prefix+e,n)}var Ms=`
const __reject = (code, detail) => {
  const err = new Error(detail !== undefined ? String(detail) : String(code || 'rejected'));
  err.__chronologReject = true;
  err.code = typeof code === 'string' && code.length > 0 ? code : 'rejected';
  if (detail !== undefined && detail !== null) err.detail = String(detail);
  throw err;
};
`.trim();function Ns(t,e,n){return t&e^~t&n}function Cs(t,e,n){return t&e^t&n^e&n}var Mr=class{blockLen;outputLen;canXOF=!1;padOffset;isLE;buffer;view;finished=!1;length=0;pos=0;destroyed=!1;constructor(e,n,r,o){this.blockLen=e,this.outputLen=n,this.padOffset=r,this.isLE=o,this.buffer=new Uint8Array(e),this.view=pr(this.buffer)}update(e){bt(this),ur(e);let{view:n,buffer:r,blockLen:o}=this,i=e.length,s=!1;for(let d=0;d<i;){let c=Math.min(o-this.pos,i-d);if(c===o){let u=pr(e);for(;o<=i-d;d+=o)this.process(u,d);s=!0;continue}r.set(d===0&&c===i?e:e.subarray(d,d+c),this.pos),this.pos+=c,d+=c,this.pos===o&&(this.process(n,0),this.pos=0,s=!0)}return this.length+=e.length,s&&this.roundClean(),this}digestInto(e){bt(this),dr(e,this),this.finished=!0;let{buffer:n,view:r,blockLen:o,isLE:i}=this,{pos:s}=this;n[s++]=128,n.fill(0,s),this.padOffset>o-s&&(this.process(r,0),n.fill(0)),Ti(r,o-8,this.length*8,i),this.process(r,0),this.roundClean();let d=e===n?r:pr(e),c=this.outputLen,u=c/4,f=this.get();if(c%4||u>f.length)throw new Error("invalid outputLen");for(let b=0;b<u;b++)d.setUint32(4*b,f[b],i)}digest(){let{buffer:e,outputLen:n}=this;this.digestInto(e);let r=e.slice(0,n);return this.destroy(),r}_cloneIntoMeta(e){let{buffer:n,length:r,finished:o,destroyed:i,pos:s}=this;return e.destroyed=i,e.finished=o,e.length=r,e.pos=s,s&&e.buffer.set(n),e}clone(){return this._cloneInto()}},Ps=Uint32Array.from([1779033703,3144134277,1013904242,2773480762,1359893119,2600822924,528734635,1541459225]);var xc=Uint32Array.from([1116352408,1899447441,3049323471,3921009573,961987163,1508970993,2453635748,2870763221,3624381080,310598401,607225278,1426881987,1925078388,2162078206,2614888103,3248222580,3835390401,4022224774,264347078,604807628,770255983,1249150122,1555081692,1996064986,2554220882,2821834349,2952996808,3210313671,3336571891,3584528711,113926993,338241895,666307205,773529912,1294757372,1396182291,1695183700,1986661051,2177026350,2456956037,2730485921,2820302411,3259730800,3345764771,3516065817,3600352804,4094571909,275423344,430227734,506948616,659060556,883997877,958139571,1322822218,1537002063,1747873779,1955562222,2024104815,2227730452,2361852424,2428436474,2756734187,3204031479,3329325298]),$n=new Uint32Array(64),Bo=class extends Mr{A=0;B=0;C=0;D=0;E=0;F=0;G=0;H=0;constructor(e,n){super(64,e,8,!1),this.A=n[0]|0,this.B=n[1]|0,this.C=n[2]|0,this.D=n[3]|0,this.E=n[4]|0,this.F=n[5]|0,this.G=n[6]|0,this.H=n[7]|0}get(){let{A:e,B:n,C:r,D:o,E:i,F:s,G:d,H:c}=this;return[e,n,r,o,i,s,d,c]}set(e,n,r,o,i,s,d,c){this.A=e|0,this.B=n|0,this.C=r|0,this.D=o|0,this.E=i|0,this.F=s|0,this.G=d|0,this.H=c|0}_cloneInto(e){return(e||=new this.constructor).set(...this.get()),this._cloneIntoMeta(e)}process(e,n){for(let b=0;b<16;b++,n+=4)$n[b]=e.getUint32(n,!1);for(let b=16;b<64;b++){let S=$n[b-15],k=$n[b-2],M=On(S,7)^On(S,18)^S>>>3,P=On(k,17)^On(k,19)^k>>>10;$n[b]=P+$n[b-7]+M+$n[b-16]|0}let{A:r,B:o,C:i,D:s,E:d,F:c,G:u,H:f}=this;for(let b=0;b<64;b++){let S=On(d,6)^On(d,11)^On(d,25),k=f+S+Ns(d,c,u)+xc[b]+$n[b]|0,P=(On(r,2)^On(r,13)^On(r,22))+Cs(r,o,i)|0;f=u,u=c,c=d,d=s+k|0,s=i,i=o,o=r,r=k+P|0}r=r+this.A|0,o=o+this.B|0,i=i+this.C|0,s=s+this.D|0,d=d+this.E|0,c=c+this.F|0,u=u+this.G|0,f=f+this.H|0,this.set(r,o,i,s,d,c,u,f)}roundClean(){Pt($n)}destroy(){this.destroyed=!0,this.set(0,0,0,0,0,0,0,0),Pt(this.buffer)}},Do=class extends Bo{constructor(){super(32,Ps)}};var Ls=Mi(()=>new Do,Ni(1));var Fo=BigInt(0),Wt=BigInt(1),_c=BigInt(4),Uo=16,js=128,vc=5,qs=2**31;function kt(t){let e=t;if(typeof e!="function")throw new TypeError('"Point" expected constructor, got type='+typeof t);Lt(e.fromAffine,"Point.fromAffine"),Lt(e.fromBytes,"Point.fromBytes"),Lt(e.fromHex,"Point.fromHex"),to(e.BASE,"Point.BASE"),to(e.ZERO,"Point.ZERO"),yr(e.Fp),yr(e.Fn)}function Ds(t,e){kt(t),Us(e,t);let n=Di(t.Fp,e.map(r=>r.Z));return e.map((r,o)=>t.fromAffine(r.toAffine(n[o])))}function wc(t,e,n=1){if(!Number.isSafeInteger(t)||t<n||t>e)throw new Error("invalid window size, expected ["+n+".."+e+"], got W="+t)}function kc(t,e){let n=t*(4*e+128);if(n>qs)throw new Error("invalid window size: table would need ~"+Math.ceil(n/2**20)+" MiB, max "+qs/2**20+" MiB")}function Vo(t,e){if(t!==void 0){Lt(t,"randomBytes");try{let n=t(e);if(!xt(n)||n.length!==e)return}catch{return}return t}}function Us(t,e){Ci(t,"points"),t.forEach((n,r)=>{if(!(n instanceof e))throw new Error("invalid point at index "+r)})}function Sc(t,e,n){if(!Array.isArray(t))throw new Error("array of scalars expected");t.forEach((r,o)=>{if(!(n===void 0?e.isValid(r):hr(r)&&r<n))throw new Error("invalid scalar at index "+o)})}var Hs=new WeakMap;function Ho(t){return Hs.get(t)||1}function Ec(t,e){let n=t.double(),r=[t];for(let o=1;o<e;o++)r.push(r[o-1].add(n));return r}function Ic(t,e){let n=2**e,r=n/2,o=BigInt(n-1),i=[];for(;t>Fo;){let s=0;t&Wt&&(s=Number(t&o),s>=r&&(s-=n),t-=BigInt(s)),i.push(s),t>>=Wt}return i}function Rc(t,e,n){let r=2**e,o=r/2,i=BigInt(r-1),s=BigInt(e),d=[];for(let c=0;c<n;c++){let u=Number(t&i);t>>=s,u>o&&(u-=r,t+=Wt),d.push(u)}if(t!==Fo)throw new Error("invalid wnaf");return d}function Ac(t,e,n){let r=0;for(let i of n)r=Math.max(r,i.length);let o=t;for(let i=r-1;i>=0;i--){i!==r-1&&(o=o.double());for(let s=0;s<n.length;s++){let d=n[s][i];if(d){let c=e[s][Math.abs(d)-1>>1];o=o.add(d<0?c.negate():c)}}}return o}var Nr=class{Point;BASE;ZERO;randomBytes;wnafPrecomputes=new WeakMap;baseCanBeBlinded;bits;constructor(e,n){kt(e),this.randomBytes=Vo(n,Uo),this.Point=e,this.BASE=e.BASE,this.ZERO=e.ZERO,this.bits=e.Fn.BITS}buildWnafTable(e,n,r){let o=Math.ceil(r/n)+1,i=2**(n-1),s=[],d=e;for(let c=0;c<o;c++){let u=d;for(let f=0;f<i;f++)s.push(u),u=u.add(d);d=s[s.length-1].double()}return{W:n,bits:r,windows:o,comp:s}}wnafCachedCT(e,n){let{W:r,windows:o,comp:i}=e,s=2**(r-1),d=Rc(n,r,o),c=this.ZERO,u=this.BASE;for(let f=0;f<o;f++){let b=d[f],S=f*s,k=Math.abs(b)-1,M=i[S];for(let D=1;D<s;D++)M=D===k?i[S+D]:M;let P=M.negate();b===0?u=u.add(i[S]):c=c.add(b<0?P:M)}return{p:c,f:u}}getWnafPrecomputes(e,n,r,o){let i=this.wnafPrecomputes.get(n),s=i?.find(d=>d.W===e&&d.bits===r);return s||(s=this.buildWnafTable(n,e,r),typeof o=="function"&&(s={...s,comp:o(s.comp)}),i||(i=[],this.wnafPrecomputes.set(n,i)),i.push(s)),s}assertPoint(e){if(!(e instanceof this.Point))throw new TypeError('"point" expected Point instance, got type='+typeof e)}validateMulInput(e,n){if(this.assertPoint(e),!ji(n,Wt,this.Point.Fn.ORDER))throw new Error("invalid scalar")}runCT(e,n,r,o){let i=Ho(e);return i===1?this.fixedWindowCT(e,n,r):this.wnafCachedCT(this.getWnafPrecomputes(i,e,r,o),n)}mulCT(e,n,r){return this.validateMulInput(e,n),this.runCT(e,n,this.bits,r)}mulCTBlinded(e,n,r){if(this.validateMulInput(e,n),this.randomBytes===void 0)throw new Error("randomBytes is required for scalar blinding");let o=this.Point.Fn.BITS+js,i=this.randomBytes(Uo);if(!xt(i)||i.length!==Uo)throw new Error("randomBytes returned invalid byte array");i[0]=i[0]&63|128;let s=n+it(i)*this.Point.Fn.ORDER;return this.runCT(e,s,o,r)}fixedWindowCT(e,n,r){let o=vc,i=1<<o,s=qt(o),d=new Array(i);d[0]=this.ZERO;for(let f=1;f<i;f++)d[f]=d[f-1].add(e);let c=Math.ceil(r/o),u=this.ZERO;for(let f=c-1;f>=0;f--){if(f!==c-1)for(let k=0;k<o;k++)u=u.double();let b=Number(n>>BigInt(f*o)&s),S=d[0];for(let k=1;k<i;k++)S=k===b?d[k]:S;u=u.add(S)}return{p:u,f:u}}shouldBlind(e,n){return this.randomBytes===void 0?!1:n===Wt?!0:e!==this.BASE?!1:(this.baseCanBeBlinded===void 0&&(this.baseCanBeBlinded=this.mulUnsafe(this.BASE,this.Point.Fn.ORDER).is0()),this.baseCanBeBlinded)}mulSecret(e,n,r,o){return this.shouldBlind(e,r)?this.mulCTBlinded(e,n,o):this.mulCT(e,n,o)}mulUnsafe(e,n,r){if(this.assertPoint(e),!hr(n))throw new Error("invalid scalar");let o=Ho(e);if(o===1||n>=this.Point.Fn.ORDER)return Cr(this.Point,[e],[n],!0);let i=this.getWnafPrecomputes(o,e,this.bits,r);return this.wnafCachedCT(i,n).p}setWindowSize(e,n){this.assertPoint(e),wc(n,this.bits);let r=Math.ceil((this.bits+js)/n)+1;kc(r*2**(n-1),this.Point.Fp.BYTES),Hs.set(e,n),this.wnafPrecomputes.delete(e)}hasWindowSize(e){return Ho(e)!==1}};function Cr(t,e,n,r=!1){if(kt(t),Us(e,t),ot(r,"allowOversized"),Sc(n,t.Fn,r?t.Fn.ORDER**_c:void 0),e.length!==n.length)throw new Error("arrays of points and scalars must have equal length");let o=e.map(s=>Ec(s,4)),i=n.map(s=>Ic(s,4));return Ac(t.ZERO,o,i)}function Bs(t,e,n){if(e){if(e.ORDER!==t)throw new Error("Field.ORDER must match order: Fp == p, Fn == n");return yr(e),e}else return Ui(t,{isLE:n})}function Fs(t,e,n={},r){if(t!=="weierstrass"&&t!=="edwards")throw new Error('expected curve type "weierstrass" or "edwards"');if(r===void 0&&(r=t==="edwards"),!e||typeof e!="object")throw new Error(`expected valid ${t} CURVE object`);Jn(n);for(let c of["p","n","h"]){let u=e[c];if(!(hr(u)&&u!==Fo))throw new Error(`CURVE.${c} must be positive bigint`)}let o=Bs(e.p,n.Fp,r),i=Bs(e.n,n.Fn,r),d=["Gx","Gy","a",t==="weierstrass"?"b":"d"];for(let c of d)if(!o.isValid(e[c]))throw new Error(`CURVE.${c} must be valid field element of CURVE.Fp`);return e=Object.freeze(Object.assign({},e)),{CURVE:e,Fp:o,Fn:i}}function Vs(t,e){return function(r){let o=t(r);return{secretKey:o,publicKey:e(o)}}}var Pr=class{oHash;iHash;blockLen;outputLen;canXOF=!1;finished=!1;destroyed=!1;constructor(e,n){if(lr(e),ur(n,void 0,"key"),this.iHash=e.create(),typeof this.iHash.update!="function")throw new Error("expected Hash instance");this.blockLen=this.iHash.blockLen,this.outputLen=this.iHash.outputLen;let r=this.blockLen,o=new Uint8Array(r);o.set(n.length>r?e.create().update(n).digest():n);for(let i=0;i<o.length;i++)o[i]^=54;this.iHash.update(o),this.oHash=e.create();for(let i=0;i<o.length;i++)o[i]^=106;this.oHash.update(o),Pt(o)}update(e){return bt(this),this.iHash.update(e),this}digestInto(e){bt(this),dr(e,this),this.finished=!0;let n=e.subarray(0,this.outputLen);this.iHash.digestInto(n),this.oHash.update(n),this.oHash.digestInto(n),this.destroy()}digest(){let e=new Uint8Array(this.oHash.outputLen);return this.digestInto(e),e}_cloneInto(e){e||=Object.create(Object.getPrototypeOf(this),{});let{oHash:n,iHash:r,finished:o,destroyed:i,blockLen:s,outputLen:d,canXOF:c}=this;return e=e,e.finished=o,e.destroyed=i,e.blockLen=s,e.outputLen=d,e.canXOF=c,e.oHash=n._cloneInto(e.oHash),e.iHash=r._cloneInto(e.iHash),e}clone(){return this._cloneInto()}destroy(){this.destroyed=!0,this.oHash.destroy(),this.iHash.destroy()}},Ws=(()=>{let t=((e,n,r)=>new Pr(e,n).update(r).digest());return t.create=(e,n)=>new Pr(e,n),t})();var Oc=BigInt(0),Wo=class extends Error{constructor(e=""){super(e)}},Dn={Err:Wo,_tlv:{encode:(t,e)=>{let{Err:n}=Dn;if(oo(t,"tag"),t<0||t>255)throw new n("tlv.encode: wrong tag");if(Pi(e,"data"),e.length&1)throw new n("tlv.encode: unpadded data");let r=e.length/2,o=jt(r);if(o.length/2&128)throw new n("tlv.encode: long form length too big");let i=r>127?jt(o.length/2|128):"";return jt(t)+i+o+e},decode(t,e){let{Err:n}=Dn;e=dn(e,void 0,"DER data");let r=0;if(t<0||t>255)throw new n("tlv.decode: wrong tag");if(e.length<2||e[r++]!==t)throw new n("tlv.decode: wrong tlv");let o=e[r++],i=!!(o&128),s=0;if(!i)s=o;else{let c=o&127;if(!c)throw new n("tlv.decode(long): indefinite length not supported");if(c>4)throw new n("tlv.decode(long): byte length is too big");let u=e.subarray(r,r+c);if(u.length!==c)throw new n("tlv.decode: length bytes not complete");if(u[0]===0)throw new n("tlv.decode(long): zero leftmost byte");for(let f of u)s=s<<8|f;if(r+=c,s<128)throw new n("tlv.decode(long): not minimal encoding")}let d=e.subarray(r,r+s);if(d.length!==s)throw new n("tlv.decode: wrong value length");return{v:d,l:e.subarray(r+s)}}},_int:{encode(t){let{Err:e}=Dn;if(Li(t),t<Oc)throw new e("integer: negative integers are not allowed");let n=jt(t);if(Number.parseInt(n[0],16)&8&&(n="00"+n),n.length&1)throw new e("unexpected DER parsing assertion: unpadded hex");return n},decode(t){let{Err:e}=Dn;if(t.length<1)throw new e("invalid signature integer: empty");if(t[0]&128)throw new e("invalid signature integer: negative");if(t.length>1&&t[0]===0&&!(t[1]&128))throw new e("invalid signature integer: unnecessary leading zero");return it(t)}},toSig(t,e){let{Err:n,_int:r,_tlv:o}=Dn;if(e!==void 0&&(oo(e,"maxScalarBytes"),e<1))throw new n("invalid signature: maxScalarBytes must be positive");let i=dn(t,void 0,"signature"),{v:s,l:d}=o.decode(48,i);if(d.length)throw new n("invalid signature: left bytes after parsing");let{v:c,l:u}=o.decode(2,s),{v:f,l:b}=o.decode(2,u);if(b.length)throw new n("invalid signature: left bytes after parsing");if(e!==void 0&&(c.length>e||f.length>e))throw new n("invalid signature: integer too large");return{r:r.decode(c),s:r.decode(f)}},hexFromSig(t){let{_tlv:e,_int:n}=Dn;Jn(t,{r:"bigint",s:"bigint"},{},"sig");let r=e.encode(2,n.encode(t.r)),o=e.encode(2,n.encode(t.s)),i=r+o;return e.encode(48,i)}},Lr=(Object.freeze(Dn._tlv),Object.freeze(Dn._int),Object.freeze(Dn));var Gs=(t,e)=>(t+(t>=0?e:-e)/Ks)/e;function Tc(t,e,n){io("scalar",t,Un,n);let[[r,o],[i,s]]=e,d=Gs(s*t,n),c=Gs(-o*t,n),u=t-d*r-c*i,f=-d*o-c*s,b=u<Un,S=f<Un;b&&(u=-u),S&&(f=-f);let k=qt(Math.ceil(so(n)/2))+ft;if(u<Un||u>=k||f<Un||f>=k)throw new Error("splitScalar (endomorphism): failed for k");return{k1neg:b,k1:u,k2neg:S,k2:f}}function Jo(t){if(!["compact","recovered","der"].includes(t))throw new Error('Signature format must be "compact", "recovered", or "der"');return t}function Go(t,e){Jn(t);let n={};for(let r of Object.keys(e))n[r]=t[r]===void 0?e[r]:t[r];return ot(n.lowS,"lowS"),ot(n.prehash,"prehash"),n.format!==void 0&&Jo(n.format),n}var Un=BigInt(0),ft=BigInt(1),Ks=BigInt(2),Ko=BigInt(3),Mc=BigInt(4);function Js(t,e={}){let n=Fs("weierstrass",t,e),r=n.Fp,o=n.Fn,i=n.CURVE,{h:s,n:d}=i;Jn(e,{},{allowInfinityPoint:"boolean",clearCofactor:"function",isTorsionFree:"function",fromBytes:"function",toBytes:"function",endo:"object",randomBytes:"function"});let{endo:c,allowInfinityPoint:u,clearCofactor:f,isTorsionFree:b,fromBytes:S,toBytes:k}=e,M=e.randomBytes===void 0?mr:e.randomBytes;if(c&&(!r.is0(i.a)||typeof c.beta!="bigint"||!Array.isArray(c.basises)))throw new Error('invalid endo: expected "beta": bigint and "basises": array');let P=c?{beta:c.beta,basises:c.basises.map(v=>[...v])}:void 0,D=Xs(r,o);function V(){if(!r.isOdd)throw new Error("compression is not supported: Field does not have .isOdd()")}function W(v,l,g){if(l.is0()){if(!u)throw new Error("bad point: ZERO");return Uint8Array.of(0)}let{x:R,y:j}=l.toAffine(),z=r.toBytes(R);if(ot(g,"isCompressed"),g){V();let K=!r.isOdd(j);return rt(zs(K),z)}else return rt(Uint8Array.of(4),z,r.toBytes(j))}function de(v){dn(v,void 0,"Point");let{publicKey:l,publicKeyUncompressed:g}=D,R=v.length,j=v[0],z=v.subarray(1);if(u&&R===1&&j===0)return{x:r.ZERO,y:r.ZERO};if(R===l&&(j===2||j===3)){let K=r.fromBytes(z);if(!r.isValid(K))throw new Error("bad point: is not on curve, wrong x");let X=Ue(K),te;try{te=r.sqrt(X)}catch(G){let ce=G instanceof Error?": "+G.message:"";throw new Error("bad point: is not on curve, sqrt error"+ce)}V();let re=r.isOdd(te);return(j&1)===1!==re&&(te=r.neg(te)),{x:K,y:te}}else if(R===g&&j===4){let K=r.BYTES,X=r.fromBytes(z.subarray(0,K)),te=r.fromBytes(z.subarray(K,K*2));if(!F(X,te))throw new Error("bad point: is not on curve");return{x:X,y:te}}else throw new Error(`bad point: got length ${R}, expected compressed=${l} or uncompressed=${g}`)}let Te=k===void 0?W:k,Ye=S===void 0?de:S,Z=r.mul(i.b,Ko),Ee=r.is0(i.a)?v=>r.ZERO:v=>r.mul(i.a,v);function Ue(v){let l=r.sqr(v),g=r.mul(l,v);return r.add(r.add(g,r.mul(v,i.a)),i.b)}function F(v,l){let g=r.sqr(l),R=Ue(v);return r.eql(g,R)}if(!F(i.Gx,i.Gy))throw new Error("bad curve params: generator point");let he=r.mul(r.pow(i.a,Ko),Mc),J=r.mul(r.sqr(i.b),BigInt(27));if(r.is0(r.add(he,J)))throw new Error("bad curve params: a or b");function se(v,l,g=!1){if(!r.isValid(l)||g&&r.is0(l))throw new Error(`bad point coordinate ${v}`);return typeof l=="object"&&l!==null?r.create(l):l}function je(v){if(!(v instanceof w))throw new Error("Weierstrass Point expected")}function He(v){if(!P||!P.basises)throw new Error("no endo");return Tc(v,P.basises,o.ORDER)}function Ge(v,l,g,R){if(!o.isValid(R))throw new RangeError("invalid scalar: out of range");if(P){let{k1neg:j,k1:z,k2neg:K,k2:X}=He(R),te=new w(r.mul(g.X,P.beta),g.Y,g.Z);v.push(j?g.negate():g,K?te.negate():te),l.push(z,X)}else v.push(g),l.push(R)}let U=new WeakSet;class w{static BASE=new w(i.Gx,i.Gy,r.ONE);static ZERO=new w(r.ZERO,r.ONE,r.ZERO);static Fp=r;static Fn=o;X;Y;Z;constructor(l,g,R){this.X=se("x",l),this.Y=se("y",g,!0),this.Z=se("z",R),Object.freeze(this)}static CURVE(){return i}static fromAffine(l){let{x:g,y:R}=l||{};if(!l||!r.isValid(g)||!r.isValid(R))throw new Error("invalid affine point");if(l instanceof w)throw new Error("projective point not allowed");return r.is0(g)&&r.is0(R)?w.ZERO:new w(g,R,r.ONE)}static fromBytes(l){let g=w.fromAffine(Ye(dn(l,void 0,"point")));return g.assertValidity(),g}static fromHex(l){return w.fromBytes(fr(l))}get x(){return this.toAffine().x}get y(){return this.toAffine().y}precompute(l=6,g=!0){return Q.setWindowSize(this,l),g||this.multiply(Ko),this}assertValidity(){let l=this;if(l.is0()){if(u&&r.is0(l.X)&&r.eql(l.Y,r.ONE)&&r.is0(l.Z))return;throw new Error("bad point: ZERO")}if(U.has(l))return;let{x:g,y:R}=l.toAffine();if(!r.isValid(g)||!r.isValid(R))throw new Error("bad point: x or y not field elements");if(!F(g,R))throw new Error("bad point: equation left != right");if(!l.isTorsionFree())throw new Error("bad point: not in prime-order subgroup");U.add(l)}hasEvenY(){let{y:l}=this.toAffine();if(!r.isOdd)throw new Error("Field doesn't support isOdd");return!r.isOdd(l)}equals(l){je(l);let{X:g,Y:R,Z:j}=this,{X:z,Y:K,Z:X}=l,te=r.eql(r.mul(g,X),r.mul(z,j)),re=r.eql(r.mul(R,X),r.mul(K,j));return te&&re}negate(){return new w(this.X,r.neg(this.Y),this.Z)}double(){let{X:l,Y:g,Z:R}=this,j=r.ZERO,z=r.ZERO,K=r.ZERO,X=r.mul(l,l),te=r.mul(g,g),re=r.mul(R,R),pe=r.mul(l,g);return pe=r.add(pe,pe),K=r.mul(l,R),K=r.add(K,K),j=Ee(K),z=r.mul(Z,re),z=r.add(j,z),j=r.sub(te,z),z=r.add(te,z),z=r.mul(j,z),j=r.mul(pe,j),K=r.mul(Z,K),re=Ee(re),pe=r.sub(X,re),pe=Ee(pe),pe=r.add(pe,K),K=r.add(X,X),X=r.add(K,X),X=r.add(X,re),X=r.mul(X,pe),z=r.add(z,X),re=r.mul(g,R),re=r.add(re,re),X=r.mul(re,pe),j=r.sub(j,X),K=r.mul(re,te),K=r.add(K,K),K=r.add(K,K),new w(j,z,K)}add(l){je(l);let{X:g,Y:R,Z:j}=this,{X:z,Y:K,Z:X}=l,te=r.ZERO,re=r.ZERO,pe=r.ZERO,G=r.mul(g,z),ce=r.mul(R,K),fe=r.mul(j,X),Fe=r.add(g,R),qe=r.add(z,K);Fe=r.mul(Fe,qe),qe=r.add(G,ce),Fe=r.sub(Fe,qe),qe=r.add(g,j);let Be=r.add(z,X);return qe=r.mul(qe,Be),Be=r.add(G,fe),qe=r.sub(qe,Be),Be=r.add(R,j),te=r.add(K,X),Be=r.mul(Be,te),te=r.add(ce,fe),Be=r.sub(Be,te),pe=Ee(qe),te=r.mul(Z,fe),pe=r.add(te,pe),te=r.sub(ce,pe),pe=r.add(ce,pe),re=r.mul(te,pe),ce=r.add(G,G),ce=r.add(ce,G),fe=Ee(fe),qe=r.mul(Z,qe),ce=r.add(ce,fe),fe=r.sub(G,fe),fe=Ee(fe),qe=r.add(qe,fe),G=r.mul(ce,qe),re=r.add(re,G),G=r.mul(Be,qe),te=r.mul(Fe,te),te=r.sub(te,G),G=r.mul(Fe,ce),pe=r.mul(Be,pe),pe=r.add(pe,G),new w(te,re,pe)}subtract(l){return je(l),this.add(l.negate())}is0(){return this.equals(w.ZERO)}multiply(l){if(!o.isValidNot0(l))throw new RangeError("invalid scalar: out of range");let{p:g,f:R}=Q.mulSecret(this,l,s,H);return H([g,R])[0]}multiplyUnsafe(l){let g=this,R=l;if(!o.isValid(R))throw new RangeError("invalid scalar: out of range");if(R===Un||g.is0())return w.ZERO;if(R===ft)return g;if(Q.hasWindowSize(this))return Q.mulUnsafe(g,R,H);let j=[],z=[];return Ge(j,z,g,R),Cr(w,j,z)}mulAddUnsafe(l,g,R){je(g);let j=[],z=[];return Ge(j,z,this,l),Ge(j,z,g,R),Cr(w,j,z)}toAffine(l){let g=this,R=l;if(R!=null&&!r.isValid(R))throw new RangeError('"invertedZ" expected valid field element');let{X:j,Y:z,Z:K}=g;if(r.eql(K,r.ONE))return{x:j,y:z};let X=g.is0();R==null&&(R=X?r.ONE:r.inv(K));let te=r.mul(j,R),re=r.mul(z,R),pe=r.mul(K,R);if(X)return{x:r.ZERO,y:r.ZERO};if(!r.eql(pe,r.ONE))throw new Error("invZ was invalid");return{x:te,y:re}}isTorsionFree(){return s===ft?!0:b?b(w,this):Q.mulUnsafe(this,d).is0()}clearCofactor(){return s===ft?this:f?f(w,this):this.multiplyUnsafe(s)}isSmallOrder(){return s===ft?this.is0():this.clearCofactor().is0()}toBytes(l=!0){return ot(l,"isCompressed"),this.assertValidity(),Te(w,this,l)}toHex(l=!0){return ro(this.toBytes(l))}toString(){return`<Point ${this.is0()?"ZERO":this.toHex()}>`}}let H=v=>Ds(w,v),Q=new Nr(w,M);return Q.bits>=6&&w.BASE.precompute(6),Object.freeze(w.prototype),Object.freeze(w),w}function zs(t){return Uint8Array.of(t?2:3)}function Xs(t,e){return{secretKey:e.BYTES,publicKey:1+t.BYTES,publicKeyUncompressed:1+2*t.BYTES,publicKeyHasPrefix:!0,signature:2*e.BYTES}}function Nc(t,e={}){kt(t);let{Fn:n}=t,r=e.randomBytes===void 0?mr:e.randomBytes,o=Object.assign(Xs(t.Fp,n),{seed:Math.max(ao(n.ORDER),16)});function i(k){try{let M=n.fromBytes(k);return n.isValidNot0(M)}catch{return!1}}function s(k,M){let{publicKey:P,publicKeyUncompressed:D}=o;try{let V=k.length;return M===!0&&V!==P||M===!1&&V!==D?!1:!t.fromBytes(k).is0()}catch{return!1}}function d(k){return k=k===void 0?r(o.seed):k,co(dn(k,o.seed,"seed"),n.ORDER)}function c(k,M=!0){return t.BASE.multiply(n.fromBytes(k)).toBytes(M)}function u(k){let{secretKey:M,publicKey:P,publicKeyUncompressed:D}=o,V=n._lengths;if(!xt(k))return;let W=dn(k,void 0,"key").length,de=W===P||W===D,Te=W===M||!!V?.includes(W);if(!(de&&Te))return de}function f(k,M,P=!0){if(u(k)===!0)throw new Error("first arg must be private key");if(u(M)===!1)throw new Error("second arg must be public key");let D=n.fromBytes(k),V=t.fromBytes(M);if(V.is0())throw new Error("invalid public key: point at infinity");return V.multiply(D).toBytes(P)}let b={isValidSecretKey:i,isValidPublicKey:s,randomSecretKey:d},S=Vs(d,c);return Object.freeze(b),Object.freeze(o),Object.freeze({getPublicKey:c,getSharedSecret:f,keygen:S,Point:t,utils:b,lengths:o})}function $s(t,e,n={}){kt(t);let r=e;lr(r),Jn(n,{},{hmac:"function",lowS:"boolean",randomBytes:"function",bits2int:"function",bits2int_modN:"function"});let o=Object.assign({},n),i=o.randomBytes===void 0?mr:o.randomBytes,s=o.hmac===void 0?(v,l)=>Ws(r,v,l):o.hmac,{Fp:d,Fn:c}=t,{ORDER:u,BITS:f}=c,b=ao(u),S=Vo(i,b),{keygen:k,getPublicKey:M,getSharedSecret:P,utils:D,lengths:V}=Nc(t,o),W={prehash:!0,lowS:typeof o.lowS=="boolean"?o.lowS:!0,format:"compact",extraEntropy:!1},de=u*Ks+ft<d.ORDER;function Te(v){let l=u>>ft;return v>l}function Ye(v,l){if(!c.isValidNot0(l))throw new Error(`invalid signature ${v}: out of range 1..Point.Fn.ORDER`);return l}function Z(){if(!d.isOdd)throw new Error("Field doesn't support isOdd")}function Ee(v,l,g){return Z(),(v===g?0:2)|Number(d.isOdd(l))}function Ue(){if(de)throw new Error('"recovered" sig type is not supported for cofactor >2 curves')}function F(v,l){Jo(l);let g=V.signature,R=l==="compact"?g:l==="recovered"?g+1:void 0;return dn(v,R)}class he{r;s;recovery;constructor(l,g,R){if(this.r=Ye("r",l),this.s=Ye("s",g),R!=null){if(Ue(),![0,1,2,3].includes(R))throw new Error("invalid recovery id");this.recovery=R}Object.freeze(this)}static fromBytes(l,g=W.format){F(l,g);let R;if(g==="der"){if(l.length>2*c.BYTES+16)throw new Lr.Err("invalid signature: DER signature too long");let{r:X,s:te}=Lr.toSig(dn(l),c.BYTES+1);return new he(X,te)}g==="recovered"&&(R=l[0],g="compact",l=l.subarray(1));let j=V.signature/2,z=l.subarray(0,j),K=l.subarray(j,j*2);return new he(c.fromBytes(z),c.fromBytes(K),R)}static fromHex(l,g){return this.fromBytes(fr(l),g)}assertRecovery(){let{recovery:l}=this;if(l==null)throw new Error("invalid recovery id: must be present");return l}addRecoveryBit(l){return new he(this.r,this.s,l)}recoverPublicKey(l){let{r:g,s:R}=this,j=this.assertRecovery(),z=j===2||j===3?g+u:g;if(!d.isValid(z))throw new Error("invalid recovery id: sig.r+curve.n != R.x");let K=d.toBytes(z),X=t.fromBytes(rt(zs((j&1)===0),K)),te=c.inv(z),re=se(dn(l,void 0,"msgHash")),pe=c.create(-re*te),G=c.create(R*te),ce=t.BASE.mulAddUnsafe(pe,X,G);if(ce.is0())throw new Error("invalid recovery: point at infinify");return ce.assertValidity(),ce}hasHighS(){return Te(this.s)}toBytes(l=W.format){if(Jo(l),l==="der")return fr(Lr.hexFromSig(this));let{r:g,s:R}=this,j=c.toBytes(g),z=c.toBytes(R);return l==="recovered"?(Ue(),rt(Uint8Array.of(this.assertRecovery()),j,z)):rt(j,z)}toHex(l){return ro(this.toBytes(l))}}Object.freeze(he.prototype),Object.freeze(he);let J=o.bits2int===void 0?function(l){if(l.length>8192)throw new Error("input is too large");let g=it(l),R=l.length*8-f;return R>0?g>>BigInt(R):g}:o.bits2int,se=o.bits2int_modN===void 0?function(l){return c.create(J(l))}:o.bits2int_modN,je=qt(f);function He(v){return io("num < 2^"+f,v,Un,je),c.toBytes(v)}function Ge(v,l){return dn(v,void 0,"message"),l?dn(r(v),void 0,"prehashed message"):v}function U(v,l,g){let{lowS:R,prehash:j,extraEntropy:z}=Go(g,W);v=Ge(v,j);let K=se(v),X=c.fromBytes(l);if(!c.isValidNot0(X))throw new Error("invalid private key");let te=[He(X),He(K)];if(z!=null&&z!==!1){let ce=z===!0?i(V.secretKey):z;te.push(dn(ce,void 0,"extraEntropy"))}let re=rt(...te),pe=K;function G(ce){let fe=J(ce);if(!c.isValidNot0(fe))return;let Fe=t.BASE.multiply(fe).toAffine(),qe=c.create(Fe.x);if(qe===Un)return;let Be;if(S!==void 0){let y=it(co(S(b),u)),I=c.inv(c.mul(y,fe)),C=c.mul(y,pe),N=c.mul(y,X);Be=c.create(I*c.create(C+N*qe))}else{let y=Bi(fe,u);Be=c.create(y*c.create(pe+qe*X))}if(Be===Un)return;let Fn=Ee(Fe.x,Fe.y,qe),h=Be;return R&&Te(Be)&&(h=c.neg(Be),Fn^=1),new he(qe,h,de?void 0:Fn)}return{seed:re,k2sig:G}}function w(v,l,g={}){let{seed:R,k2sig:j}=U(v,l,g);return qi(r.outputLen,c.BYTES,s)(R,j).toBytes(g.format)}function H(v,l,g,R={}){let{lowS:j,prehash:z,format:K}=Go(R,W);if(g=dn(g,void 0,"publicKey"),l=Ge(l,z),!xt(v)){let X=v instanceof he?", use sig.toBytes()":"";throw new Error("verify expects Uint8Array signature"+X)}F(v,K);try{let X=he.fromBytes(v,K),te=t.fromBytes(g);if(te.is0()||j&&X.hasHighS())return!1;let{r:re,s:pe}=X,G=se(l),ce=c.inv(pe),fe=c.create(G*ce),Fe=c.create(re*ce),qe=t.BASE.mulAddUnsafe(fe,te,Fe);if(qe.is0())return!1;let Be=qe.toAffine();return!(c.create(Be.x)!==re||K==="recovered"&&X.recovery!==Ee(Be.x,Be.y,re))}catch{return!1}}function Q(v,l,g={}){let{prehash:R}=Go(g,W);return l=Ge(l,R),he.fromBytes(v,"recovered").recoverPublicKey(l).toBytes()}return Object.freeze({keygen:k,getPublicKey:M,getSharedSecret:P,utils:D,lengths:V,Point:t,sign:w,verify:H,recoverPublicKey:Q,Signature:he,hash:r})}var Cc={p:BigInt("0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),n:BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),h:BigInt(1),a:BigInt("0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc"),b:BigInt("0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),Gx:BigInt("0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),Gy:BigInt("0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")};var Pc=Js(Cc),Ys=$s(Pc,Ls);function Qs(t,e,n,r){if(t.length!==33&&t.length!==65)return!1;if(r==="compact"){if(n.length!==64)return!1}else if(r==="der"){if(n.length<8||n.length>72||n[0]!==48)return!1}else return!1;try{return Ys.verify(n,e,t,{format:r,lowS:!1})}catch{return!1}}var Lc=32,Xo=xi,na="Value exceeds depth/node limits",zo=new WeakMap,Zs=new WeakMap,jc=Object.freeze({nodes:1,height:0,normalized:!0,size:4}),ea=Object.freeze({nodes:1,height:0,normalized:!1,size:4}),qc=34;function Bc(t){return typeof t=="string"?t.length+2:8}function Dc(t){return t===null?jc:typeof t=="boolean"||typeof t=="string"?{nodes:1,height:0,normalized:!0,size:Bc(t)}:typeof t=="number"&&Number.isFinite(t)&&!Object.is(t,-0)?{nodes:1,height:0,normalized:!0,size:8}:ea}function jr(t,e){return e+(t===null?1:t.length+4)}function Hn(t){if(t===null||typeof t!="object")return Dc(t);let e=zo.get(t);if(e!==void 0)return e;let n=1,r=0,o=!0,i=2;if(Array.isArray(t)){Reflect.ownKeys(t).length!==t.length+1&&(o=!1);for(let d=0;d<t.length;d++){let c=Object.getOwnPropertyDescriptor(t,d);if(c===void 0||!("value"in c)||c.enumerable!==!0){o=!1;continue}let u=Hn(c.value);n+=u.nodes,i+=jr(null,u.size),u.height+1>r&&(r=u.height+1),u.normalized||(o=!1)}}else{let d=Object.getPrototypeOf(t);d!==Object.prototype&&d!==null&&(o=!1);let c=Object.keys(t);Reflect.ownKeys(t).length!==c.length&&(o=!1);let u;for(let f of c){u!==void 0&&!(u<f)&&(o=!1),u=f;let b=Object.getOwnPropertyDescriptor(t,f);if(!("value"in b)){o=!1;continue}let S=Hn(b.value);n+=S.nodes,i+=jr(f,S.size),S.height+1>r&&(r=S.height+1),S.normalized||(o=!1)}}let s={nodes:n,height:r,normalized:o,size:i};return zo.set(t,s),s}function ta(t,e,n,r){zo.set(t,{nodes:e,height:n,normalized:!0,size:r})}function $o(t){return t.nodes<=Xo&&t.height<=Lc}function ra(t){let e=Hn(t);return e.normalized&&$o(e)?t:Gn(t)}function oa(t){if(t===null||typeof t=="boolean"||typeof t=="string")return t;if(typeof t=="number")return Number.isSafeInteger(t)?BigInt(t):new Map([["$f",JSON.stringify(t)]]);throw new TypeError("JSON_DIGEST_NOT_PRIMITIVE")}function ia(t){if(t===null||typeof t!="object"){let e=tt(oa(t));return{hash:nn(Zr("topic",e)),bytes:e.length}}return sa(t)}function sa(t){let e=Zs.get(t);if(e!==void 0)return e;let n=0,r=0,o=u=>{if(u===null||typeof u!="object")return oa(Object.is(u,-0)?0:u);let f=sa(u);return n+=f.bytes,r++,f.raw},i;if(Array.isArray(t))i=t.map(o);else{let u=t,f=Object.keys(u);i=f.length===1&&f[0]==="$f"?new Map([["$f",[o(u.$f)]]]):new Map(f.map(b=>[b,o(u[b])]))}let s=tt(i),d=Zr("topic",s),c={hash:nn(d),raw:d,bytes:s.length-qc*r+n};return Zs.set(t,c),c}var aa=64,ca=4096,ua=256,la=8192,Uc=4,Hc=64,pa=0,Fc=1,fa=2,ma=`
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
    const v = mode === ${pa} ? __viewFreeze(vals[i])
      : mode === ${fa} ? new _Proxy([], _setProto({ id }, __viewTraps))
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
    if (++count > ${Xo}) throw new TypeError('INVALID_STATE: Value exceeds depth/node limits at ' + path);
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
    if (depth > 32) throw new TypeError('INVALID_STATE: Value exceeds depth/node limits at ' + path);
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
`,xn=class extends Error{};function da(t,e,n){Object.defineProperty(t,e,{value:n,enumerable:!0,writable:!0,configurable:!0})}var qr=class{constructor(e){this.charge=e}charge;#e=[];#n=new Map;#t=0;#s=0;#o(e,n){this.#t+=e+Hc*n;let r=Math.floor(this.#t/zi);if(r>this.#s){let o=r-this.#s;this.#s=r,this.charge(o)}}#r(e,n,r,o,i=!0){if(e===null||typeof e!="object"){r.push(e);return}let s=this.#e.length;this.#e.push(e);let d=i?Hn(e):void 0;d!==void 0&&d.nodes<=aa&&d.size<=ca?(r.push(e),o.push(n,s,pa)):(r.push(null),o.push(n,s,Array.isArray(e)?fa:Fc))}root(e){let n=[],r=[];this.#r(e,0,n,r);let o=JSON.stringify([n,r]);return this.#o(o.length,r.length/3),o}key(e,n){let r=this.#e[e];if(r===void 0||Array.isArray(r))throw new Error("VIEW_ID_INVALID");let o=(this.#n.get(e)??0)+1;this.#n.set(e,o);let i=Hn(r);if(i.nodes<=aa&&i.size<=ca)return this.node(e);if(o>=Uc&&i.nodes<=ua&&i.size<=la)return this.node(e);let s=r;if(!Object.hasOwn(s,n)||s[n]===void 0)return this.#o(2,0),"[]";let d=[],c=[];this.#r(s[n],0,d,c);let u=JSON.stringify([d,c]);return this.#o(u.length+n.length,c.length/3),u}node(e){let n=this.#e[e];if(n===void 0)throw new Error("VIEW_ID_INVALID");let r=[],o=[],i,s=Hn(n),d=s.nodes<=ua&&s.size<=la;if(Array.isArray(n)){let c=n;for(let u=0;u<c.length;u++)this.#r(c[u],u,r,o,d);i=JSON.stringify([1,r,o])}else{let c=n,u=Object.keys(c).filter(f=>c[f]!==void 0);for(let f=0;f<u.length;f++)this.#r(c[u[f]],f,r,o,d);i=JSON.stringify([0,r,o,u])}return this.#o(i.length,1+o.length/3),i}import(e){let n=JSON.parse(e);if(!Array.isArray(n)||n.length!==3||!Array.isArray(n[0])||!Array.isArray(n[2]))throw new xn("VIEW_EXPORT_INVALID");if(this.#o(e.length,n[2].length),n[0].length===0)return Gn(void 0);try{return this.#i(n)}catch(r){throw r instanceof xn?r:new xn("VIEW_EXPORT_INVALID")}}#i([e,n,r]){let o=[],i=(d,c,u)=>{for(let k=0;k<c.length;k+=2){let M=c[k+1];if(M>=0){if(M>=o.length)throw new xn("VIEW_EXPORT_INVALID");d[c[k]]=o[M]}else{let P=this.#e[-1-M];if(P===void 0)throw new xn("VIEW_EXPORT_INVALID");d[c[k]]=ra(P)}}let f=1,b=0,S=2;for(let k=0;k<d.length;k++){let M=d[k];if(M===void 0)throw new xn("VIEW_EXPORT_INVALID");let P=Hn(M);f+=P.nodes,S+=jr(u===void 0?null:u[k],P.size),P.height+1>b&&(b=P.height+1)}return{nodes:f,height:b,size:S}};for(let d=0;d<r.length;d++){let[c,u,f,b]=r[d],S=!0;if(c!==1){if(!Array.isArray(b)||b.length!==u.length)throw new xn("VIEW_EXPORT_INVALID");for(let P=0;P<b.length;P++){let D=b[P];if(typeof D!="string")throw new xn("VIEW_EXPORT_INVALID");if(P>0){let V=b[P-1];if(D<=V){if(D===V)throw new xn("VIEW_EXPORT_INVALID");S=!1}}}}let k=i(u,f,c===1?void 0:b),M;if(c===1)M=u;else{let P=b,D={};if(S)for(let V=0;V<P.length;V++){let W=P[V];W==="__proto__"?da(D,W,u[V]):D[W]=u[V]}else{let V=new Array(P.length);for(let W=0;W<P.length;W++)V[W]=W;V.sort((W,de)=>P[W]<P[de]?-1:P[W]>P[de]?1:0);for(let W=0;W<V.length;W++){let de=V[W],Te=P[de];if(W>0&&Te===P[V[W-1]])throw new xn("VIEW_EXPORT_INVALID");Te==="__proto__"?da(D,Te,u[de]):D[Te]=u[de]}}M=D}ta(M,k.nodes,k.height,k.size),o.push(M)}i(e,n);let s=e[0];if(!$o(Hn(s)))throw new xn(na);return s}};var Yo=class{#e;#n=null;constructor(e){this.#e=e}run(e,n){let r=this.#n;this.#n=e;try{return n()}finally{this.#n=r}}getSyncView(e,n="any"){let r=this.#e.getSyncView!==void 0?this.#e.getSyncView(e,n):this.#e.getSync(e,n);return r!==null&&this.#n?.("read",r.bytes.byteLength),r}getSync(e,n="any"){let r=this.#e.getSync(e,n);return r!==null&&this.#n?.("read",r.bytes.byteLength),r}hasSync(e,n="any"){return this.#e.hasSync(e,n)}putSync(e,n=[],r="private"){return this.#n?.("write",e.byteLength),this.#e.putSync(e,n,r)}get(e,n="any"){return this.#e.get(e,n)}put(e,n=[],r="private"){return this.#e.put(e,n,r)}},ha=new WeakMap;function ya(t){let e=ha.get(t);if(e===void 0){let n=new Yo(t);e={cas:n,run:(r,o)=>n.run(r,o)},ha.set(t,e)}return e}var Qo=`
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
`,Zo=`
const _h = globalThis.__chronologHost;
const _prollyEmpty = _h.prollyEmpty, _prollyGet = _h.prollyGet, _prollyMutate = _h.prollyMutate, _prollyRange = _h.prollyRange, _prollyCount = _h.prollyCount, _prollySpliceTree = _h.prollySpliceTree;
const _parse = JSON.parse, _stringify = JSON.stringify, _Str = String;
delete _h.prollyEmpty; delete _h.prollyGet; delete _h.prollyMutate; delete _h.prollyRange; delete _h.prollyCount; delete _h.prollySpliceTree;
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
export function spliceTree(root, spec = {}) {
  return _parse(_prollySpliceTree(_Str(root), _stringify(spec ?? {})));
}
`,Vc=JSON.stringify({builtin:"chronolog:pages",version:1,shim:Qo,format:"manifest {v:1,pageSize,byteLength,depth,treeRoot} (JSON, links [treeRoot]); pageSize 4096|16384|65536; 64-way interior nodes of 32-byte child hashes, zero = hole; depth = least d with 64^d >= pages (0 for <= 1 page), max 6; empty file treeRoot null; an all-zero page commits as a hole; a reopened root keeps its manifest pageSize",transport:"write: ArrayBuffer | UTF-8 text | base64 (RFC 4648, base64url accepted); read: ArrayBuffer | UTF-8 text (replacement on invalid) | padded base64; roots are cas:sha256- references",fuel:"every CAS node read or written: 1 pageReads/pageWrites + hostBytesFuel(node bytes); every transfer: casBytes hostBytesFuel(bytes)",reads:"roots opened or diffed that are neither in the invocation state nor produced/linked during it are reported to onCasRead"}),Wc=JSON.stringify({builtin:"chronolog:prolly",version:1,shim:Zo,format:'@chronolog/prolly root header / branch / leaf nodes; value blob links = prollyValueLinks(value): every ASCII cas:sha256-<64 hex> and every canonical CBOR ["cas", bstr(32)] reference it names, sorted and unique',transport:"roots returned as cas:sha256- references, accepted as references or bare hashes; keys and values UTF-8 strings",fuel:"every CAS node read or written: 1 pageReads/pageWrites + hostBytesFuel(node bytes), charged as the walk proceeds; transfer: casBytes hostBytesFuel(bytes); range scans stop at limit or fuel",reads:"roots read that are neither in the invocation state nor produced/linked during it are reported to onCasRead"});function ga(t,e){return`${t}@1#sha256-${nn(bn(ue(e)))}`}var dd=ga("pages",Vc),pd=ga("prolly",Wc);function ba(t){return t?.public===void 0?null:{public:t.public}}function xa(t,e){return t?.private?.topics?.get(e)??t?.public?.topics?.get(e)??null}function _a(t,e){return t?.private?.outcomes?.get(e)??t?.public?.outcomes?.get(e)??null}function va(t,e){let n=t?.public?.authors?.get(e),r=t?.private?.authors?.get(e);return n===void 0?r??null:r===void 0?n:n.authorTimestampMs!==r.authorTimestampMs?n.authorTimestampMs>r.authorTimestampMs?n:r:n.opId>r.opId?n:r}var Gc=/^CAS_(?:HASH_INVALID|CHUNK_TOO_LARGE)\b/u;function ei(t){return t instanceof kn?t:os(t)?new kn(t.message,{cause:t}):null}function wa(t,e){if(t instanceof $e||t instanceof $i||Xn(t)||t instanceof Error&&!(t instanceof kn)&&Gc.test(t.message))return t;let n=t instanceof kn?t:new kn(`storage: ${t instanceof Error?t.message:String(t)}`,{cause:t});return e?.fault(n),n}var Sa=Symbol("chronolog.guardedCasBase");function Kc(t,e){let n=new WeakMap;return new Proxy(t,{get(r,o){if(o===Sa)return r;let i=Reflect.get(r,o,r);if(typeof i!="function")return i;let s=n.get(i);if(s===void 0){let d=i;s=(...c)=>{let u;try{u=d.apply(r,c)}catch(f){throw wa(f,e())}return u instanceof Promise?u.catch(f=>{throw wa(f,null)}):u},n.set(i,s)}return s}})}var ka=new WeakMap;function Gt(t,e,n){let r=e[Sa]??e,o=ka.get(t);o===void 0&&ka.set(t,o=new WeakMap);let i=o.get(r);return i===void 0&&o.set(r,i=Kc(r,n)),i}var Kt=Ct.js,Kd="crypto@5",Jc=8192,Yn=new Map;function Jd(){Yn.clear(),Ei()}function zc(t,e,n){let r=`${t}:${nn(bn(e))}`,o=Yn.get(r);if(o!==void 0)return Yn.delete(r),Yn.set(r,o),un("vm.verify.memo"),o;let i=n();return un("vm.verify.run"),Yn.set(r,i),Yn.size>Jc&&Yn.delete(Yn.keys().next().value),i}var zd="cas@1",Br=64;function Jt(t){let e=/^memory used\s+\d+\s+(\d+)/mu.exec(t.dumpMemoryUsage());return e===null?0:Number(e[1])}var Xc=2**31,Ea=new WeakMap;function $c(t){let e=t.getWasmMemory(),n=Ea.get(e);if(n===void 0){let r={refused:0};Object.defineProperty(e,"grow",{configurable:!0,value:o=>{try{return WebAssembly.Memory.prototype.grow.call(e,o)}catch(i){throw e.buffer.byteLength+o*65536<=Xc&&r.refused++,i}}}),Ea.set(e,n=r)}return n}var Yc=5,Qc=6,Zc=7,Ia=29;function Ra(t,e,n){let r=t,o=new Uint32Array(r.module.HEAPU8.buffer),i=r.rt.value>>>2;return o[i+Zc]!==n||o[i+Qc]!==8*o[i+Yc]?!1:(o[i+Ia]=0,e.newObject().dispose(),o[i+Ia]!==0)}var Aa=20;var eu=256,nu=64,tu=16,ru=1024,ti=48*1024,ri=8*1024,Va=ti+4*ri,ou=Va-ti,iu=8;function su(t,e){let n=Math.min(ou,Math.max(ri,Math.floor(t/iu)));return Math.max(0,Math.min(n,Va-e))}var au=/^(?:Maximum call stack size exceeded|stack overflow)$/u,cu="op_outcome:unavailable: a page-log program cannot read a fact's outcome (a checkpoint carries none); read topic or author last writes",Et=class extends Error{},Oa=Symbol.for("chronolog.host-read-pending"),$t=class t extends Error{constructor(n,r){super(`HOST_READ_PENDING:${n}`);this.what=n;this.load=r;this.name="HostReadPendingError"}what;load;code="HOST_READ_PENDING";[Oa]=!0;static[Symbol.hasInstance](n){return typeof n=="object"&&n!==null&&(Oa in n||Object.prototype.isPrototypeOf.call(t.prototype,n))}};function Ta(t,e){return`fold_heads:unknown: this fold keeps no history, so it does not know the last write of ${t} ${e.slice(0,16)}`}var uu=`
const _h = globalThis.__chronologHost;
const _sha256 = _h.sha256, _hmacSha256 = _h.hmacSha256, _verifyMLDSA65 = _h.verifyMLDSA65, _verifyP256 = _h.verifyP256, _canonicalJson = _h.canonicalJson, _applicationEffectId = _h.applicationEffectId, _commandRequestKey = _h.commandRequestKey, _Str = String;
delete _h.sha256; delete _h.hmacSha256; delete _h.verifyMLDSA65; delete _h.verifyP256; delete _h.canonicalJson; delete _h.applicationEffectId; delete _h.commandRequestKey;
export function sha256(input) { return input instanceof Uint8Array ? _sha256(Array.from(input), true) : _sha256(input); }
export function hmacSha256(keyHex, message) { return message instanceof Uint8Array ? _hmacSha256(keyHex, Array.from(message), true) : _hmacSha256(keyHex, message); }
export function verifyMLDSA65(pubKeyHex, message, sigHex) { return message instanceof Uint8Array ? _verifyMLDSA65(pubKeyHex, Array.from(message), sigHex, true) : _verifyMLDSA65(pubKeyHex, message, sigHex); }
export function verifyP256(pubKeyHex, message, sigHex, format) { return message instanceof Uint8Array ? _verifyP256(pubKeyHex, Array.from(message), sigHex, _Str(format), true) : _verifyP256(pubKeyHex, message, sigHex, _Str(format)); }
export function canonicalJson(value, limits) { return limits === undefined ? _canonicalJson(value) : _canonicalJson(value, limits); }
export function applicationEffectId(request, slot, generation = 0) { return _applicationEffectId(request, slot, generation); }
export function commandRequestKey(request) { return _commandRequestKey(request); }
`,lu=`
const _h = globalThis.__chronologHost;
const _casPut = _h.casPut, _casGet = _h.casGet;
delete _h.casPut; delete _h.casGet;
export function put(bytes, links = []) { return _casPut(bytes instanceof Uint8Array ? Array.from(bytes) : bytes, links); }
export function get(hash) { return _casGet(hash); }
`,Ma="blob-stat@1",du=`
const _h = globalThis.__chronologHost;
const _size = _h.blobSize;
delete _h.blobSize; delete _h.blobRead;
export function size(ref) { return _size(ref); }
`,pu=`
const _h = globalThis.__chronologHost;
const _size = _h.blobSize, _read = _h.blobRead, _U8 = Uint8Array, _Num = Number;
delete _h.blobSize; delete _h.blobRead;
export function size(ref) { return _size(ref); }
export function read(ref, offset, length) { return new _U8(_read(ref, _Num(offset), _Num(length))); }
`,fu=`
const _h = globalThis.__chronologHost;
const _wasmInvoke = _h.wasmInvoke, _wasmInvokeJson = _h.wasmInvokeJson, _parse = JSON.parse, _stringify = JSON.stringify, _Str = String;
delete _h.wasmInvoke; delete _h.wasmInvokeJson;
export function invoke(wasmHashOrRef, exportName, args = []) {
  return _parse(_wasmInvoke(_Str(wasmHashOrRef), _Str(exportName), _stringify(args ?? [])));
}
export function invokeJson(wasmHashOrRef, exportName, input = null) {
  return _parse(_wasmInvokeJson(_Str(wasmHashOrRef), _Str(exportName), _stringify(input === undefined ? null : input)));
}
`,mu=`
const _h = globalThis.__chronologHost;
const _sqlOpen = _h.sqlOpen, _sqlExec = _h.sqlExec, _sqlQuery = _h.sqlQuery, _sqlValidateExpr = _h.sqlValidateExpr, _sqlCommit = _h.sqlCommit, _sqlClose = _h.sqlClose;
const _parse = JSON.parse, _stringify = JSON.stringify, _Str = String;
delete _h.sqlOpen; delete _h.sqlExec; delete _h.sqlQuery; delete _h.sqlValidateExpr; delete _h.sqlCommit; delete _h.sqlClose;
export function openDb(dbRoot = null) {
  const handleId = _sqlOpen(dbRoot);
  return {
    exec(sql, params = [], options = {}) {
      return _parse(_sqlExec(handleId, _Str(sql), _stringify(params ?? []), _stringify(options ?? {})));
    },
    query(sql, params = []) {
      return _parse(_sqlQuery(handleId, _Str(sql), _stringify(params ?? [])));
    },
    validateExpr(table, sqlOp, expr) {
      _sqlValidateExpr(handleId, _Str(table), _Str(sqlOp), _Str(expr));
    },
    commit() {
      return _sqlCommit(handleId);
    },
    close() {
      _sqlClose(handleId);
    },
  };
}
`,hu=`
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
${Ms}
const _stringify = JSON.stringify;
${ma}
[JSON, JSON.parse, _stringify, String, Object.is,
  (topic, query, can, opOutcome, topicLastOpId, authorLastOpId, authorLastOpTime, effectId, importLocalView, config, logId, views) => _freeze({ views, logId, topic, query, can, reject: __reject, opOutcome, topicLastOpId, authorLastOpId, authorLastOpTime, importLocalView, config,
    effectId(slot, generation = 0) {
      const result = effectId(slot, generation);
      if (result.code) __reject(result.code);
      return result.id;
    }
  }),
  __viewExport, __viewRoot, __viewBind];
`;function Na(t){return`capability:unknown: ${JSON.stringify(t)} is not a program capability on this log (one of ${[...ar].join(", ")})`}var Qn=class extends Error{constructor(n){super("VM_EXCEPTION");this.error=n}error},yu=512,Ca=new WeakMap;function mt(t){if(t===null||typeof t!="object")return JSON.stringify(t??null);let e=Ca.get(t);return e===void 0&&(e=JSON.stringify(t),Ca.set(t,e)),e}var Pa=new WeakMap;function ni(t){let e=Pa.get(t);return e===void 0&&(e={topics:t.topics,topicBindings:t.topicBindings,imports:t.imports},Pa.set(t,e)),e}function gu(t,e,n,r){return JSON.stringify([e,r,t.local===!0,t.closedImports===!0,t.executionEnvironment,t.moduleSpecifier,t.exportName,t.logId,t.casPartition,t.maxMemoryBytes,ia(t.state).hash,mt(t.publicInterpretationContext===void 0?t.interpretationContext:[t.interpretationContext??null,t.publicInterpretationContext])])+"\0"+mt(t.imports)+"\0"+mt(t.builtins)+"\0"+mt(t.config)+"\0"+mt(t.authorityGrants)+"\0"+n}var zt="__chronolog_entry__",bu=/^[A-Za-z_$][A-Za-z0-9_$]*$/u;function La(t,e){if(!bu.test(e))throw new Error(`INVALID_EXPORT_NAME:${e}`);return e==="default"?`import __target from ${JSON.stringify(t)};
export default __target;`:`import { ${e} as __target } from ${JSON.stringify(t)};
export default __target;`}var xu=["topic","query","can","opOutcome","topicLastOpId","authorLastOpId","authorLastOpTime","effectId","importLocalView"],ja={interrupt:()=>!0,load:()=>({error:new Error("VM_CALL_UNBOUND")}),normalize:()=>({error:new Error("VM_CALL_UNBOUND")}),host:()=>{throw new Error("VM_CALL_UNBOUND")},member:()=>{throw new Error("VM_CALL_UNBOUND")},view:()=>{throw new Error("VM_CALL_UNBOUND")}};function qa(t,e,n){return e.usage!==void 0||t.costSchedule===void 0&&t.reportUsage!==!0?e:{...e,usage:n.usage()}}function _u(t,e,n,r){return JSON.stringify([e,r,t.maxMemoryBytes,t.casPartition==="public"?"public":"any",n,t.closedImports===!0,t.moduleSpecifier,t.exportName,t.machine??null,t.derive!==void 0])+"\0"+mt(t.builtins)+"\0"+mt(t.imports)}var vu={"chronolog:crypto":["sha256","hmacSha256","verifyMLDSA65","verifyP256","canonicalJson","applicationEffectId","commandRequestKey"],"chronolog:cas":["casPut","casGet"],"chronolog:blob":["blobSize","blobRead"],"chronolog:wasm":["wasmInvoke","wasmInvokeJson"],"chronolog:sqlite":["sqlOpen","sqlExec","sqlQuery","sqlValidateExpr","sqlCommit","sqlClose"],"chronolog:pages":["pagesOpen","pagesSize","pagesPageSize","pagesRead","pagesWrite","pagesTruncate","pagesCommit","pagesClose","pagesDiff"],"chronolog:prolly":["prollyEmpty","prollyGet","prollyMutate","prollyRange","prollyCount","prollySpliceTree"],"chronolog:machine":["machineOpen","machineStep","machineRead9p","machineComplete9p","machineVsockPush","machineVsockDrain","machineUart","machineCheckpoint","machineClose"],"chronolog:derive":["deriveRun"]};function Ba(t){if(t.tx===void 0)return null;let{request:e,...n}=t.tx;return{...n,payload:t.payload,...e===void 0?{}:{request:{...e}}}}var wu=Object.freeze({}),St=null,Dr=null,Xt=new WeakMap,Ur=new WeakMap,Hr=new WeakSet;function ku(t){let e=t!==void 0?Ur.get(t)??null:Dr;return e!==null&&!Hr.has(e)?e:null}async function Yt(t){let e=Ar;if(t!==void 0){let o=Xt.get(t);o===void 0&&(o=wt(Rr(e,{wasmModule:t})),Xt.set(t,o),o.catch(()=>Xt.delete(t)));let i=await o;return Hr.has(i)?(Ur.get(t)===i&&Ur.delete(t),Xt.get(t)===o&&Xt.delete(t),Yt(t)):(Ur.set(t,i),i)}St===null&&(St=wt(e).catch(o=>{throw St=null,o}));let n=St,r=await n;return Hr.has(r)?(Dr===r&&(Dr=null),St===n&&(St=null),Yt()):(Dr=r,r)}function Da(){return{exhausted:!1,corrupted:!1,hostFault:null,undeclaredContent:void 0,stackBytes:0}}var Nn=class extends Error{constructor(){super("STACK_EXHAUSTED"),this.name="StackExhaustedSignal"}};function Ua(t){if(t.startsWith("@")){let n=t.split("/");if(n.length>=2){let r=`${n[0]}/${n[1]}`,o=n.slice(2).join("/");return{pkgName:r,subpath:o.length===0?".":`./${o}`}}}let e=t.indexOf("/");return e<0?{pkgName:t,subpath:"."}:{pkgName:t.slice(0,e),subpath:`./${t.slice(e+1)}`}}var Ha=class{#e;#n;#t;#s;#o;#r=[];#i=new Map;#a=new Map;#c;#u;#p;#l=new WeakMap;#d=null;#v={fault:e=>{this.#d!==null&&(this.#d.hostFault??=e)}};#b(e){return Gt(this,e,()=>this.#v)}constructor(e={}){this.#e=e.wasmModule,Yt(e.wasmModule).catch(()=>{}),this.#n=e.sqliteDriver,this.#t=e.builtins,this.#s=e.watchdogMs??2e3,this.#o=e.unmeteredWatchdogMs??3e4,this.#f=e.vmImages!==!1,this.#m=e.nestedQueryMemo!==!1,this.#u=e.jetRegistry,this.#p=e.auditMode===!0,this.#c=new cs({...e.jetRegistry!==void 0?{jetRegistry:e.jetRegistry}:{},...e.auditMode!==void 0?{auditMode:e.auditMode}:{}})}#f;#m;#w(e,n,r){try{for(let o of e)this.#y(o,n,r,i=>{throw new $e(i,"module")});return!0}catch(o){if(o instanceof $e)return!1;throw o}}#k(e,n){let r=this.#t;if(r===void 0)return!0;for(let o of e)if(o==="chronolog:machine"&&r.provider("chronolog:machine")!==void 0&&r.ready("chronolog:machine")===void 0)return!1;for(let o of e)(o==="chronolog:machine"||o==="chronolog:sqlite")&&r.noteUse(o,n);return!0}get sqliteBuiltinId(){return this.#n?.builtinId??null}get builtins(){return this.#t}get jetRegistry(){return this.#u}get auditMode(){return this.#p}#S(){this.#n===void 0&&(this.#n=this.#t?.ready("chronolog:sqlite"))}async#E(e,n){let r=this.#t;if(r===void 0)return!1;let o=Object.entries(e.required.builtins??{});if(o.length===0||e.required.js!==Kt)return!1;for(let[i,s]of o)if(!r.provides(i,s))return!1;for(let[i]of o)if(i==="chronolog:sqlite"){if(this.#n!==void 0&&this.#n.builtinId!==e.required.builtins?.[i])return!1;this.#n=await r.load("chronolog:sqlite",{logId:n})}else i==="chronolog:machine"&&await r.load("chronolog:machine",{logId:n});return!0}get wasmSandbox(){return this.#c}#h=!1;get disposed(){return this.#h}dispose(){this.#h=!0;for(let e=0;e<this.#r.length;e++){try{this.#r[e]?.runtime.dispose()}catch{}this.#r[e]=void 0}this.#a.clear(),this.#i.clear(),this.#c.clearCache()}#I(e,n,r){this.#i.size>=yu&&this.#i.delete(this.#i.keys().next().value),this.#i.set(e,{value:n,charges:r})}#y(e,n,r,o){let i=this.#a.get(e);if(i!==void 0)return r==="public"&&!n.hasSync(e,"public")&&o(e),i;let s=n.getSync(e,r);s===null&&o(e);let d=Zi(s.bytes),c;if(d!==null)c={kind:"package",pkg:d};else{let u=s.links.length===0?s.bytes:fo(n,e,r,o);c={kind:"source",text:qn(u)}}if(this.#a.set(e,c),this.#a.size>1024){let u=this.#a.keys().next().value;u!==void 0&&this.#a.delete(u)}return c}async invoke(e){if(e.unmetered!==!0&&e.perfLabel===void 0)return this.#_(e);let r=`reducer.${e.unmetered===!0?"unmetered":"metered"}.${e.perfLabel??e.moduleSpecifier}`,o=performance.now(),i=[];try{return await this.#_(e,i)}finally{un(`${r}.ms`,performance.now()-o),un(`${r}.calls`);let s=i.at(-1)?.used??0;s>0&&un(`${r}.fuel`,s)}}#x(e){return e.unmetered!==!0?new Bt(e.maxFuel,e.costSchedule?{costSchedule:e.costSchedule}:{}):new Bt(as,e.local===!0?e.costSchedule?{costSchedule:e.costSchedule}:{}:{deadlineMs:Date.now()+this.#o,...e.costSchedule?{costSchedule:e.costSchedule}:{}})}async#_(e,n=[]){if(this.#h)throw new Error("SANDBOX_DISPOSED");let r=e.casPartition==="public"?"public":"any",o=new Set,i=0,s=0,d=0;un(`vm.${e.method}`),this.#S();let c=e.cas.retainReads();this.#l.set(e,new Io);let u=0,f=0;try{for(let M=0;M<eu;){let P=this.#x(e);n.push(P);try{let D=en(e.moduleSpecifier)!==null?e.moduleSpecifier:e.imports[e.moduleSpecifier],V=D!==void 0?en(D):null;if(V!==null&&e.method!=="derive"){let Te=Z=>{throw new $e(Z,"module")},Ye=this.#y(V,e.cas,r,Te);if(Ye.kind==="package"&&Ye.pkg.runtime==="wasm-pure"&&Ye.pkg.wasm!==void 0){let Z=Ye.pkg.files[Ye.pkg.wasm.entry];if(Z===void 0)return{ok:!1,code:"vm:module_load_error",detail:"WASM_ENTRY_MISSING"};let Ee=We(Z),Ue=this.#c.invokeReducer({wasmHash:Ee,method:e.method,logId:e.logId??"",state:e.state,payload:e.payload,...e.tx===void 0?{}:{tx:e.tx},...e.conflict===void 0?{}:{conflict:e.conflict},topics:e.topics,...e.config===void 0?{}:{config:e.config},host:{cas:this.#b(e.cas),readPartition:r,writePartition:e.casPartition,readOnly:e.readOnly,maxMemoryBytes:e.maxMemoryBytes,fuel:P,onMissingCas:F=>{throw new $e(F,"cas")}}});if(P.stuck)throw new kr;return Ue}}let W=ku(this.#e)??await Yt(this.#e);this.#f&&(!qo(this.#e,0)||!qo(this.#e,1))&&await Promise.all([Tr(this.#e,0),Tr(this.#e,1)]);let de=this.#g(W,e,0,P,Da());if(P.stuck)throw new kr;return qa(e,de,P)}catch(D){if(D instanceof go){let V=r==="public"?["public"]:[e.casPartition,"public"],W=await ts(e.cas,D.pageFileRoot,V,D.pageSize);if(W!==null){this.#l.get(e)?.preloadedFiles.set(D.pageFileRoot,W);continue}throw new $e(D.pageFileRoot,"cas")}if(D instanceof $e&&await e.cas.ensureLoaded(D.hash,r,D.parent===void 0?{}:{siblingsOf:D.parent})){o.has(D.hash)&&M++,o.add(D.hash);continue}if(D instanceof ut&&d<wi.length){if(d++,await this.#E(D,e.logId??null).catch(()=>!1))continue;throw D}if(D instanceof Ft&&++u<=1)continue;if(D instanceof yo){un("vm.compile-restart"),++f<=tu?await D.compile():D.compileSync();continue}if(D instanceof Sr&&e.derive!==void 0){if(++i>nu)throw new Error("DERIVATION_LIMIT",{cause:D});if(await e.derive.resolve(D.request,ni(e),e.tx?.factId,{priority:e.priority??(e.local===!0?"own":"ingest"),nested:!0}),e.derive.answer(D.request,ni(e))===void 0)throw new Error(`DERIVATION_UNRESOLVED:${D.request.fn}`,{cause:D});continue}if(D instanceof $t){if(++s>ru)throw new Error("HOST_READ_LIMIT",{cause:D});await D.load();continue}throw D}}let b=await Yt(this.#e),S=this.#x(e);n.push(S);let k=this.#g(b,e,0,S);if(S.stuck)throw new kr;return qa(e,k,S)}finally{let b=this.#l.get(e);b!==void 0&&b.workingSets.size>0&&e.onMachineWorkingSets?.([...b.workingSets.values()]),b?.reset(),this.#l.delete(e),c()}}#R(e,n,r,o,i,s,d){let c=JSON.parse(d),u=n.local===!0,f=n.casPartition==="public"?"public":"any";if(r>=4)throw new Error("TOPIC_QUERY_DEPTH_EXCEEDED");if(n.publicOnly&&!Kn(s))return null;let b=Object.hasOwn(n.topics,s)?n.topics[s]:null,S=n.topicBindings?.[s];if(S===void 0)return b;let k=f==="public"||Kn(s)?"public":n.casPartition,M=n.publicOnly||n.casPartition!=="public"&&k==="public",P={executionEnvironment:n.executionEnvironment,imports:S.imports??n.imports,builtins:n.builtins,...n.topicBindings===void 0?{}:{topicBindings:n.topicBindings},moduleSpecifier:S.module,...S.closedImports===!0?{closedImports:!0}:{},exportName:S.export??"default",method:"query",logId:n.logId,interpretationContext:M?n.publicInterpretationContext??n.interpretationContext:n.interpretationContext,publicInterpretationContext:n.publicInterpretationContext,effectIdentity:n.effectIdentity,...n.authorityGrants===void 0?{}:{authorityGrants:n.authorityGrants},...n.localViewReader===void 0?{}:{localViewReader:n.localViewReader},...n.foldHeads===void 0?{}:{foldHeads:n.foldHeads},...n.contentReads===void 0?{}:{contentReads:n.contentReads},state:b,payload:Gn(c),topics:n.topics,publicOnly:M,executionState:n.executionState,...S.config===void 0?{}:{config:S.config},cas:n.cas,casPartition:k,readOnly:!0,maxMemoryBytes:n.maxMemoryBytes,maxFuel:n.maxFuel,...u?{local:u}:{}},D=gu(P,r+1,d,i.stackBytes),V=this.#m?this.#i.get(D):void 0;if(V!==void 0)return un("vm.query.memo"),o.replay(V.charges),V.value;let W={touched:!1},de=this.#m?o.record():null,Te;try{Te=this.#g(e,P,r+1,o,i,W)}finally{de!==null&&o.stopRecording(de)}if(o.exhausted)throw new st;if(!Te.ok){if(Te.code==="vm:missing_method:query")return b;throw new Error(`TOPIC_QUERY_FAILED:${Te.code}:${Te.detail??""}`)}return de!==null&&!W.touched&&!i.exhausted&&this.#I(D,Te.value,de),Te.value}#A(e,n,r){let o=r?this.#r[n]:void 0;return o!==void 0&&(this.#r[n]=void 0,o.qjs===e)?o.runtime:e.newRuntime()}#O(e,n,r,o,i){if(i&&o&&this.#r[r]===void 0){this.#r[r]={qjs:e,runtime:n};return}try{n.dispose()}catch{}}#g(e,n,r,o,i=Da(),s){let d=this.#d,c=i.stackBytes;this.#d=i;try{let u=this.#T(e,n,r,o,i,s);if(i.hostFault!==null)throw i.hostFault;if(!i.exhausted)return u;if(r>0)throw new Nn;return{ok:!1,code:"vm:stack_exhausted"}}catch(u){if(i.hostFault!==null)throw i.hostFault;let f=ei(u);if(f!==null)throw i.hostFault=f;if(!(u instanceof Nn)&&!Xn(u))throw u;if(i.exhausted=!0,r>0)throw u instanceof Nn?u:new Nn;return{ok:!1,code:"vm:stack_exhausted"}}finally{this.#d=d,i.stackBytes=c,r===0&&i.corrupted&&Hr.add(e)}}#T(e,n,r,o,i,s){let d=n.local===!0,c=this.#f?_u(n,r,this.#n?.builtinId??null,i.stackBytes):null,u=c===null?void 0:Os(this.#e,r),f=u===void 0?void 0:Is(u,c);f!==void 0&&!this.#w(f.shell.modules,n.cas,n.casPartition==="public"?"public":"any")&&(f=void 0),f!==void 0&&!this.#k(f.shell.installed,n.logId??null)&&(f=void 0),u!==void 0&&(u.busy=!0,f!==void 0?(un("vm.image.restore"),u.restore(f)):u.resetToPristine());let b=f!==void 0?f.runtime:u!==void 0?u.qjs.newRuntime():this.#A(e,r,d),S=f!==void 0?f.shell.cell:{call:ja},k=f===void 0?new Set:null,M=f===void 0,P=f!==void 0?f.shell.ticks:0,D=!1,V=null,W=1,de=null,Te=1,Ye=null,Z=null,Ee=q=>{if(q instanceof Ki)Z??=new $t("topicState",()=>q.page.hydrate());else if(q instanceof $e||q instanceof ut||q instanceof Sr||q instanceof $t||q instanceof Ft||q instanceof yo)Z??=q;else{let le=ei(q);le!==null&&(i.hostFault??=le)}},Ue=this.#b(n.cas),F={error:null},he=!1,J=!1,se=$c(u!==void 0?u.qjs:e),je=se.refused,He=()=>{if(se.refused===je||J||i.hostFault!==null)return;let q=-1;try{q=Jt(b)}catch{}q>=n.maxMemoryBytes?J=!0:i.hostFault=new kn(`memory: the host refused to grow the heap at ${q<0?"unmeasured":q} of ${n.maxMemoryBytes} bytes`)},Ge=!0,U=d?Date.now()+this.#s:1/0,w=q=>{o.chargeResource("casBytes",q,zn(q))},H=n.casPartition==="public"?"public":"any",Q=n.casPartition,v=(q,le,_e)=>{let ve=new $e(q,le,_e);throw Z??=ve,ve},l=(q,le,_e,ve)=>{let Ce=new go(le,q,_e,ve);throw Z??=Ce,Ce},g=ya(Ue),R=(q,le)=>{o.chargeResource(q==="read"?"pageReads":"pageWrites",1,zn(le))},j=new Set,z=null,K=n.contentReads,X=null,te=null,re=null,pe=null,G=new Set,ce=q=>K===void 0||j.has(q)||G.has(q)||(X??=new Set(K.declared)).has(q)||(te??=new Set(Tn([n.state]))).has(q)||(pe??=new Set(Tn([n.config??null]))).has(q)?!0:(re??=new Set(Tn([n.topics]))).has(q),fe=q=>{if(!ce(q))throw i.undeclaredContent??=q,new Error(`CONTENT_UNDECLARED:${q}`)},Fe=q=>{fe(q),!(n.onCasRead===void 0||j.has(q))&&(z??=new Set(Tn([n.state])),z.has(q)||n.onCasRead(q))},qe=H==="public"||n.publicOnly?ba(n.executionState):n.executionState,Be=n.foldHeads,Fn=q=>{if(Be===void 0)return va(qe,q);let le=Ji(q);if(le===null)return null;let _e=Be.authors.get(le);if(_e!==void 0)return _e;if(!Be.known)throw new Et(Ta("author",q));return null},h=q=>{if(Be!==void 0)throw new Et(cu);return _a(qe,q)},y=q=>{if(Be!==void 0){let le=Be.topics.get(q);if(le!==void 0)return le;if(!Be.known)throw new Et(Ta("topic",q));return null}return n.publicOnly&&!Kn(q)?null:xa(qe,q)},I=q=>Fn(q)?.opId??null,C=q=>Fn(q)?.authorTimestampMs??null,N=q=>(k?.add(q),this.#y(q,Ue,H,le=>v(le,"module"))),ee=(q,le)=>{let _e=en(q);if(_e===null)return{error:new Error(`MODULE_REF_INVALID:${q}`)};try{let ve=N(_e);if(ve.kind==="package"){let Ce=ve.pkg.exports[le];if(Ce!==void 0)return`pkg:${_e}/${Ce}`;let a=le.startsWith("./")?le.slice(2):le;return Object.hasOwn(ve.pkg.files,a)?`pkg:${_e}/${a}`:{error:new Error(`PACKAGE_EXPORT_NOT_FOUND:${Ke(_e)}:${le}`)}}return le!=="."?{error:new Error(`LEAF_MODULE_NO_SUBPATH:${q}:${le}`)}:`cas:${_e}`}catch(ve){return Ee(ve),ve instanceof $e?{error:ve}:{error:ve instanceof Error?ve:new Error(String(ve))}}},ye=()=>{throw new Error("HOST_NOT_READY")};try{let le=n.executionEnvironment==="on-log"?()=>{if(He(),Z!==null||i.hostFault!==null||o.exhausted||i.exhausted||J||i.undeclaredContent!==void 0)return!0;try{o.chargeResource("jsTicks",1,1)}catch{return!0}let Y=++P;return(Y<=Br?(Y&Y-1)===0:Y%Br===0)&&Jt(b)>n.maxMemoryBytes&&!(Ra(b,a,n.maxMemoryBytes)&&Jt(b)<=n.maxMemoryBytes)?(J=!0,!0):d&&Date.now()>U?(he=!0,!0):!1}:()=>{if(He(),Z!==null||i.hostFault!==null||o.exhausted||i.exhausted||J||i.undeclaredContent!==void 0)return!0;try{o.chargeResource("jsTicks",1,1)}catch{return!0}let Y=++P;return(Y<=Br?(Y&Y-1)===0:Y%Br===0)&&Jt(b)>n.maxMemoryBytes&&!(Ra(b,a,n.maxMemoryBytes)&&Jt(b)<=n.maxMemoryBytes)?(J=!0,!0):d&&Date.now()>U?(he=!0,!0):!1},[_e,ve]=[Y=>{if(Y==="chronolog:crypto")return Object.hasOwn(n.builtins,"chronolog:crypto")?(ye("chronolog:crypto"),uu):{error:new Error("BUILTIN_NOT_ENABLED:chronolog:crypto")};if(Y==="chronolog:cas")return Object.hasOwn(n.builtins,"chronolog:cas")?(ye("chronolog:cas"),lu):{error:new Error("BUILTIN_NOT_ENABLED:chronolog:cas")};if(Y==="chronolog:blob"){let ie=n.builtins["chronolog:blob"];return ie!==Ct.builtins["chronolog:blob"]&&ie!==Ma?{error:new Error("BUILTIN_NOT_ENABLED:chronolog:blob")}:(ye("chronolog:blob"),ie===Ma?du:pu)}if(Y==="chronolog:wasm")return Object.hasOwn(n.builtins,"chronolog:wasm")?(ye("chronolog:wasm"),fu):{error:new Error("BUILTIN_NOT_ENABLED:chronolog:wasm")};if(Y==="chronolog:sqlite"){if(!Object.hasOwn(n.builtins,"chronolog:sqlite"))return{error:new Error("BUILTIN_NOT_ENABLED:chronolog:sqlite")};let ie=Ai({js:Kt,builtins:{"chronolog:sqlite":n.builtins["chronolog:sqlite"]}},{js:Kt,builtins:this.#n===void 0?{}:{"chronolog:sqlite":this.#n.builtinId}});if(!ie.ok){let $=new ut(ie.reason,ie.required,ie.supported);return Ee($),{error:$}}return this.#t?.noteUse("chronolog:sqlite",n.logId??null),ye("chronolog:sqlite"),mu}if(Y==="chronolog:pages")return Object.hasOwn(n.builtins,"chronolog:pages")?(ye("chronolog:pages"),Qo):{error:new Error("BUILTIN_NOT_ENABLED:chronolog:pages")};if(Y==="chronolog:machine"){if(n.machine===void 0)return{error:new Error("BUILTIN_NOT_ENABLED:chronolog:machine")};if(this.#t?.provider("chronolog:machine")!==void 0&&this.#t.ready("chronolog:machine")===void 0){let ie=new ut("chronolog:machine not loaded yet",{js:Kt,builtins:{"chronolog:machine":ps}},{js:Kt,builtins:{}});return Ee(ie),{error:ie}}return this.#t?.noteUse("chronolog:machine",n.logId??null),ye("chronolog:machine"),ds}if(Y==="chronolog:derive")return n.derive===void 0?{error:new Error("BUILTIN_NOT_ENABLED:chronolog:derive")}:(ye("chronolog:derive"),hs);if(Y==="chronolog:prolly")return Object.hasOwn(n.builtins,"chronolog:prolly")?(ye("chronolog:prolly"),Zo):{error:new Error("BUILTIN_NOT_ENABLED:chronolog:prolly")};if(Y===zt)return La(n.moduleSpecifier,n.exportName);if(Y.startsWith("pkg:")){let ie=Y.slice(4);if(ie.indexOf("/")!==64)return{error:new Error(`PACKAGE_MODULE_ID_INVALID:${Y}`)};let pn=ie.slice(0,64),Sn=ie.slice(65);try{let De=N(pn);if(De.kind!=="package")return{error:new Error(`PACKAGE_EXPECTED:${pn}`)};let Mn=De.pkg.files[Sn];if(Mn===void 0)return{error:new Error(`PACKAGE_FILE_NOT_FOUND:${pn}/${Sn}`)};let Je=We(Mn),Ze=N(Je);return Ze.kind!=="source"?{error:new Error(`PACKAGE_FILE_NOT_SOURCE:${Sn}`)}:Ze.text}catch(De){return Ee(De),De instanceof $e?{error:De}:{error:De instanceof Error?De:new Error(String(De))}}}if(Y.startsWith("cas:")){let ie=Y.slice(4);try{let $=N(ie);return $.kind!=="source"?{error:new Error(`MODULE_NOT_SOURCE:${Y}`)}:$.text}catch($){return Ee($),$ instanceof $e?{error:$}:{error:$ instanceof Error?$:new Error(String($))}}}return{error:new Error(`MODULE_NOT_FOUND:${Y}`)}},(Y,ie)=>{if(ie===zt)return zt;if(ie.startsWith("chronolog:")){if(!(ie==="chronolog:machine"?n.machine!==void 0:ie==="chronolog:derive"?n.derive!==void 0:Object.hasOwn(n.builtins,ie))){let Je=new Error(`BUILTIN_NOT_ENABLED:${ie}`);return F.error??=Je,{error:Je}}if(Y.startsWith("pkg:")){let Je=Y.slice(4,68);try{let Ze=N(Je);if(Ze.kind==="package"&&!Ze.pkg.builtins.includes(ie)){let Xe=new Error(`BUILTIN_CAPABILITY_DENIED:${ie}`);return F.error??=Xe,{error:Xe}}}catch(Ze){if(Ee(Ze),Ze instanceof $e)return{error:Ze};let Xe=Ze instanceof Error?Ze:new Error(String(Ze));return F.error??=Xe,{error:Xe}}}return ie}if(ie.startsWith("cas:sha256-"))return ee(ie,".");if(ie.startsWith("./")||ie.startsWith("../")){if(!Y.startsWith("pkg:"))return{error:new Error(`RELATIVE_IMPORT_OUTSIDE_PACKAGE:${ie}`)};let Mn=Y.slice(4),Je=Mn.slice(0,64),Ze=Mn.slice(65);try{let Xe=N(Je);if(Xe.kind!=="package")return{error:new Error(`PACKAGE_EXPECTED:${Je}`)};let hn=Qi(Ze,ie);for(let Pn of[hn,`${hn}.js`,`${hn}.mjs`,`${hn}/index.js`])if(Object.hasOwn(Xe.pkg.files,Pn))return`pkg:${Je}/${Pn}`;return{error:new Error(`PACKAGE_FILE_NOT_FOUND:${Je}/${hn}`)}}catch(Xe){return Ee(Xe),Xe instanceof $e?{error:Xe}:{error:Xe instanceof Error?Xe:new Error(String(Xe))}}}if(Y.startsWith("pkg:")){let Mn=Y.slice(4,68);try{let Je=N(Mn);if(Je.kind==="package"){let Ze=Je.pkg.dependencies[ie];if(Ze!==void 0)return ee(Ze,".");let{pkgName:Xe,subpath:hn}=Ua(ie),Pn=Je.pkg.dependencies[Xe];if(Pn!==void 0)return ee(Pn,hn)}}catch(Je){return Ee(Je),Je instanceof $e?{error:Je}:{error:Je instanceof Error?Je:new Error(String(Je))}}}if(n.closedImports===!0)return{error:new Error(`MODULE_CLOSED_IMPORTS:${ie}`)};let $=n.imports[ie];if($!==void 0)return ee($,".");let{pkgName:pn,subpath:Sn}=Ua(ie),De=n.imports[pn];return De!==void 0?ee(De,Sn):{error:new Error(`MODULE_NOT_FOUND:${ie}`)}}],Ce=ti;if(r>0){let Y=0;if(!n.moduleSpecifier.startsWith("chronolog:")){let ie=ve(zt,n.moduleSpecifier),$=typeof ie=="string"?_e(ie):null;typeof $=="string"&&(Y=$.length)}if(Ce=su(Y,i.stackBytes),Ce<ri)throw new Error("TOPIC_QUERY_STACK_EXCEEDED")}i.stackBytes+=Ce;let a;f===void 0?(b.setMemoryLimit(n.maxMemoryBytes),b.setMaxStackSize(Ce),b.setInterruptHandler(()=>S.call.interrupt()),b.setModuleLoader(Y=>S.call.load(Y),(Y,ie)=>S.call.normalize(Y,ie)),un("vm.newContext"),a=b.newContext()):a=f.context;let Qe=[],Pe=Y=>(Qe.push(Y),Y);try{let Y=()=>{if(Z!==null)throw Z;if(he)throw new ct;return J?{ok:!1,code:"vm:limit",detail:"out of memory"}:o.exhausted?{ok:!1,code:"vm:fuel_exhausted"}:{ok:!1,code:"vm:prelude_failed"}},ie=null,$=(B,A)=>{ie??=new Map,ie.set(B,A)},pn,Sn=f!==void 0&&f.shell.installed.length===0?null:new Set(f?.shell.installed),De=0,Mn=(B,A)=>{if(Z!==null)throw Z;if(i.exhausted)throw new Nn;M&&(D=!0),o.charge(Dt);try{return ie.get(B)(...A)}catch(_){throw Ee(_),Xn(_)&&(i.exhausted=!0),_}},Je=(B,A)=>{try{let _=this.#R(e,n,r,o,i,B,A);if(K!==void 0)for(let L of Tn([_]))G.add(L);return _}catch(_){throw Ee(_),_}},Ze=B=>{if(B==="chronolog:crypto"){if((De&1)!==0)return;De|=1,$("sha256",(L,p)=>{let m=an(L),x=p!==void 0&&an(p)===!0;if(x&&(!Array.isArray(m)||m.some(O=>!Number.isInteger(O)||O<0||O>255)))throw new Error("CRYPTO_BYTES_INVALID");let E=x?Uint8Array.from(m):typeof m=="string"?ue(m):ue(JSON.stringify(m));return w(E.byteLength),a.newString(nn(bn(E)))});let A=L=>{let p=an(L);if(p===null||typeof p!="object"||Array.isArray(p)||Object.keys(p).length!==5||["logId","topic","partition","author","commandId"].some(m=>typeof p[m]!="string"))throw new Error("EFFECT_REQUEST_INVALID");return p};$("commandRequestKey",L=>{let p=A(L);return w(ue(JSON.stringify(p)).length),a.newString(Oi(p))}),$("applicationEffectId",(L,p,m)=>{let x=A(L),E=a.typeof(p)==="string"?Ie(p):"",O=m!==void 0&&a.typeof(m)==="number"?a.getNumber(m):NaN;return w(ue(JSON.stringify(x)).length+ue(E).length),a.newString(cr(x,E,O))});let _=(L,p)=>{let m;if(p&&Array.isArray(L)&&L.every(x=>Number.isInteger(x)&&x>=0&&x<=255))m=Uint8Array.from(L);else if(!p&&typeof L=="string")m=ue(L);else throw new Error("crypto:message_invalid");return m};$("hmacSha256",(L,p,m)=>{let x=Ie(L);if(!/^(?:[0-9a-f]{2})+$/u.test(x)||x.length>2048)throw new Error("HMAC_KEY_INVALID");let E=m!==void 0&&an(m)===!0,O=_(an(p),E);return w(O.byteLength),a.newString(nn(Hi(mn(x),O)))}),$("verifyMLDSA65",(L,p,m,x)=>{let E=Ie(L),O=Ie(m),ae=_(an(p),x!==void 0&&an(x)===!0);return!ki(E)||!Si(O)?a.false:(o.chargeResource("sigVerifies",1,Aa),w(ae.byteLength),Ii(mn(E),ae,mn(O))?a.true:a.false)}),$("verifyP256",(L,p,m,x,E)=>{let O=Ie(L),ae=Ie(m),xe=E!==void 0&&an(E)===!0,ge=_(an(p),xe),Re=x===void 0?"":Ie(x);return Re!=="der"&&Re!=="compact"||!/^(?:[0-9a-f]{66}|[0-9a-f]{130})$/u.test(O)||!/^(?:[0-9a-f]{2}){8,72}$/u.test(ae)?a.false:(o.chargeResource("sigVerifies",2,2*Aa),w(ge.byteLength),zc(`p256-${Re}:${O}:${ae}`,ge,()=>Qs(mn(O),ge,mn(ae),Re))?a.true:a.false)}),$("canonicalJson",(L,p)=>{let m;if(p===void 0||a.typeof(p)==="undefined")m=Ri(Gn(an(L)));else{let x=an(p);if(x===null||typeof x!="object"||Array.isArray(x))throw new Error("CANONICAL_JSON_LIMITS_INVALID");let E=x,O={maxBytes:2*1024*1024,maxNodes:65536,maxDepth:32};if(Object.keys(E).length!==3||Object.entries(O).some(([ae,xe])=>!Number.isSafeInteger(E[ae])||E[ae]<1||E[ae]>xe))throw new Error("CANONICAL_JSON_LIMITS_INVALID");m=Nt(an(L),E)}return w(m.length),a.newString(m)});return}if(B==="chronolog:cas"){if((De&2)!==0)return;De|=2,$("casPut",(A,_)=>{if(n.readOnly)throw new Error("CAS_READ_ONLY");let L=an(A),p=typeof L=="string"?ue(L):L instanceof Uint8Array?L:Array.isArray(L)?Uint8Array.from(L):(()=>{throw new Error("CAS_PUT_BYTES_INVALID")})(),m=_===void 0?[]:an(_);if(!Array.isArray(m)||!m.every(E=>typeof E=="string"))throw new Error("CAS_PUT_LINKS_INVALID");if(w(p.byteLength),!m.every(E=>/^[0-9a-f]{64}$/u.test(E)))throw new Error("CAS_PUT_LINKS_INVALID");for(let E of m)fe(E);let x=Ue.putSync(p,m,Q);return j.add(x),a.newString(x)}),$("casGet",A=>{let _=Ie(A),L=en(_)??_;if(!/^[0-9a-f]{64}$/u.test(L))throw new Error("CAS_HASH_INVALID");fe(L);let p=Ue.getSync(L,H);if(p===null)return v(L,"cas"),a.undefined;if(K!==void 0)for(let m of p.links)G.add(m);return n.onCasRead?.(L),w(p.bytes.byteLength),a.newString(JSON.stringify({bytesHex:nn(p.bytes),links:p.links}))});return}if(B==="chronolog:blob"){if((De&256)!==0)return;De|=256,$("blobSize",A=>{let _=We(Ie(A));fe(_);let L=Ue.getSyncView(_,H);if(L===null)return v(_,"cas"),a.undefined;if(n.onCasRead?.(_),L.links.length===0)return a.newNumber(L.bytes.byteLength);w(Math.min(L.bytes.byteLength,8192));try{return a.newNumber(gr(Ue,_,H,()=>{throw new Error("CAS_BLOB_ROOT_UNAVAILABLE")}).byteLength)}catch(p){if(p instanceof Error&&p.message==="CAS_BLOB_CANONICAL_INVALID")return a.null;throw p}}),$("blobRead",(A,_,L)=>{let p=We(Ie(A)),m=a.getNumber(_),x=a.getNumber(L);if(!Number.isSafeInteger(m)||m<0||!Number.isSafeInteger(x)||x<0||x>16*1024*1024)throw new Error("BLOB_READ_RANGE_INVALID");fe(p);let E=gr(Ue,p,H,xe=>v(xe,"cas",p));n.onCasRead?.(p);let O=Math.min(m,E.byteLength),ae=new Uint8Array(Math.min(x,E.byteLength-O));return w(ae.byteLength),E.readInto(O,ae),a.newArrayBuffer(ae.buffer)});return}if(B==="chronolog:wasm"){if((De&4)!==0)return;De|=4,$("wasmInvoke",(A,_,L)=>{let p=Ie(A),m=en(p)??p;if(!/^[0-9a-f]{64}$/u.test(m))throw new Error("WASM_HASH_INVALID");fe(m);let x=Ie(_),E=JSON.parse(Ie(L));if(!Array.isArray(E)||!E.every(ae=>typeof ae=="number"&&Number.isFinite(ae)))throw new Error("WASM_ARGS_INVALID");let O=this.#c.invokeNumeric(m,x,E,{cas:Ue,readPartition:H,writePartition:Q,readOnly:n.readOnly,maxMemoryBytes:n.maxMemoryBytes,fuel:o,onMissingCas:ae=>v(ae,"cas")});return a.newString(JSON.stringify(O))}),$("wasmInvokeJson",(A,_,L)=>{let p=Ie(A),m=en(p)??p;if(!/^[0-9a-f]{64}$/u.test(m))throw new Error("WASM_HASH_INVALID");fe(m);let x=Ie(_),E=Gn(JSON.parse(Ie(L))),O=this.#c.invokeJson(m,x,E,{cas:Ue,readPartition:H,writePartition:Q,readOnly:n.readOnly,maxMemoryBytes:n.maxMemoryBytes,fuel:o,onMissingCas:ae=>v(ae,"cas")});return a.newString(JSON.stringify(O))});return}if(B==="chronolog:sqlite"){if((De&8)!==0||this.#n===void 0)return;De|=8;let A=this.#n,_,L={...n.tx?.operationId===void 0?{}:{operationId:n.tx.operationId},...n.txVisibility===void 0?{}:{visibility:n.txVisibility},topicJson:p=>n.publicOnly&&!Kn(p)||!Object.hasOwn(n.topics,p)?null:JSON.stringify(n.topics[p]??null),topicLastOpId:p=>n.publicOnly&&!Kn(p)?null:y(p),opOutcome:h,authorLastOpId:I,topicQueryJson:(p,m)=>{try{return JSON.stringify(Je(p,m))}catch(x){if(Ee(x),x instanceof $e||x instanceof ut||x instanceof kn)throw x;return null}},can:(p,m)=>{if(!ar.has(p))throw new Error(Na(p));let x=n.authorityGrants;return x!==void 0&&Object.hasOwn(x,m)&&x[m].includes(p)},get topics(){return _===void 0&&(_=Object.keys(n.topics).filter(m=>!n.publicOnly||Kn(m)).sort().map(m=>({topic:m,get lastOpId(){return y(m)},stateJson:JSON.stringify(n.topics[m]??null)}))),_},...r===0&&n.local===!0&&n.method==="query"&&n.readOnly&&n.historyRows!==void 0?{get history(){return typeof n.historyRows=="function"?n.historyRows():n.historyRows}}:{}};$("sqlOpen",p=>{let m=an(p);if(m!=null&&typeof m!="string")throw new Error("SQLITE_ROOT_INVALID");let x=typeof m=="string"?We(m):null;x!==null&&fe(x);let E=A.openDb({dbRoot:x,cas:Ue,partition:n.casPartition,actor:n.tx?.author??"0".repeat(3904),opId:n.tx?.opId??"0".repeat(64),...n.tx?.factId===void 0?{}:{factId:n.tx.factId},opTimeMs:BigInt(n.tx?.authorTimestampMs??0),readOnly:n.readOnly,onMissingCas:(ae,xe)=>v(ae,"sqlite",xe),introspection:L,fuel:o}),O=W++;return V??=new Map,V.set(O,E),a.newNumber(O)}),$("sqlExec",(p,m,x,E)=>{let O=V?.get(a.getNumber(p));if(O===void 0)throw new Error("SQLITE_HANDLE_CLOSED");let ae=Ie(m),xe=JSON.parse(Ie(x)),ge=JSON.parse(Ie(E)),Re=O.exec(ae,xe,ge);return a.newString(JSON.stringify(Re))}),$("sqlQuery",(p,m,x)=>{let E=V?.get(a.getNumber(p));if(E===void 0)throw new Error("SQLITE_HANDLE_CLOSED");let O=Ie(m),ae=JSON.parse(Ie(x)),xe=E.query(O,ae);if(K!==void 0){for(let ge of xe.rows)for(let Re of ge)if(typeof Re=="string"){for(let on of Tn([Re]))G.add(on);if(Re.startsWith("{")||Re.startsWith("["))try{for(let on of Tn([JSON.parse(Re)]))G.add(on)}catch{}}}return a.newString(JSON.stringify(xe))}),$("sqlValidateExpr",(p,m,x,E)=>{let O=V?.get(a.getNumber(p));if(O===void 0)throw new Error("SQLITE_HANDLE_CLOSED");O.validateExpr(Ie(m),Ie(x),Ie(E))}),$("sqlCommit",p=>{let m=V?.get(a.getNumber(p));if(m===void 0)throw new Error("SQLITE_HANDLE_CLOSED");let x=m.commit();return j.add(x),a.newString(Ke(x))}),$("sqlClose",p=>{let m=a.getNumber(p),x=V?.get(m);x!==void 0&&(x.close(),V.delete(m))})}if(B==="chronolog:pages"){if((De&16)!==0)return;De|=16;let A=new TextDecoder,_=p=>{let m=de?.get(a.getNumber(p));if(m===void 0)throw new Error("PAGES_HANDLE_CLOSED");return m},L=p=>{let m=an(p);if(m==null)return null;if(typeof m!="string")throw new Error("PAGES_ROOT_INVALID");let x=en(m)??m;if(!/^[0-9a-f]{64}$/u.test(x))throw new Error("PAGES_ROOT_INVALID");return x};$("pagesOpen",(p,m)=>{let x=L(p),E=JSON.parse(Ie(m)),O=n.readOnly||E.readOnly===!0;x!==null&&Fe(x);let ae=g.run(R,()=>new vr({dbRoot:x,cas:g.cas,partition:Q,allowedReadPartitions:H==="public"?["public"]:[Q,"public"],...E.pageSize===void 0||E.pageSize===null?{}:{pageSize:E.pageSize},onMissingCas:(ge,Re)=>v(ge,"cas",Re)})),xe=Te++;return de??=new Map,de.set(xe,{file:ae,readOnly:O}),a.newNumber(xe)}),$("pagesSize",p=>a.newNumber(_(p).file.byteLength)),$("pagesPageSize",p=>a.newNumber(_(p).file.pageSize)),$("pagesRead",(p,m,x,E)=>{let O=_(p),ae=a.getNumber(m),xe=a.getNumber(x);if(!Number.isSafeInteger(ae)||ae<0||!Number.isSafeInteger(xe)||xe<0)throw new Error("PAGES_READ_RANGE_INVALID");let ge=Ie(E);w(xe);let Re=g.run(R,()=>O.file.readRange(ae,xe));if(ge==="text")return a.newString(A.decode(Re));if(ge==="base64")return w(Math.ceil(xe/3)*4),a.newString(gi(Re));if(ge!=="bytes")throw new Error("PAGES_READ_ENCODING_INVALID");return a.newArrayBuffer(Re.byteOffset===0&&Re.byteLength===Re.buffer.byteLength?Re.buffer:Re.slice().buffer)}),$("pagesWrite",(p,m,x,E)=>{let O=_(p);if(O.readOnly)throw new Error("PAGES_READ_ONLY");let ae=a.getNumber(m),xe=Ie(E),ge;if(xe==="bytes"){let Re=a.getArrayBuffer(x);try{ge=Re.value.slice()}finally{Re.dispose()}}else if(xe==="text")ge=ue(Ie(x));else if(xe==="base64"){let Re=Ie(x);w(Re.length);try{ge=bi(Re)}catch{throw new Error("PAGES_WRITE_BASE64_INVALID")}}else throw new Error("PAGES_WRITE_BYTES_INVALID");w(ge.byteLength),g.run(R,()=>O.file.writeRange(ae,ge))}),$("pagesTruncate",(p,m)=>{let x=_(p);if(x.readOnly)throw new Error("PAGES_READ_ONLY");g.run(R,()=>x.file.truncate(a.getNumber(m)))}),$("pagesCommit",p=>{let m=_(p);if(m.readOnly)throw new Error("PAGES_READ_ONLY");let x=g.run(R,()=>m.file.commit());return j.add(x),a.newString(Ke(x))}),$("pagesClose",p=>{de?.delete(a.getNumber(p))}),$("pagesDiff",(p,m)=>{let x=L(p),E=L(m);x!==null&&Fe(x),E!==null&&Fe(E);try{let O=g.run(R,()=>rs(g.cas,x,E,H)),ae=JSON.stringify(O);return w(ae.length),a.newString(ae)}catch(O){if(O instanceof Error&&(O.message.startsWith("MERKLE_PAGE_MISSING_ROOT:")||O.message.startsWith("MERKLE_PAGE_MISSING_NODE:"))){let ae=O.message.split(":")[1];return v(ae,"cas"),a.undefined}throw O}})}if(B==="chronolog:prolly"){if((De&32)!==0)return;De|=32;let A=p=>{let m=Ie(p),x=en(m)??m;if(!/^[0-9a-f]{64}$/u.test(x))throw new Error("PROLLY_ROOT_INVALID");return Fe(x),x},_=p=>{for(let m of Vi(p))j.add(m)},L=p=>{let m=p.slice();for(let x=m.length-1;x>=0;x--)if(m[x]<255)return m[x]=m[x]+1,m.subarray(0,x+1)};$("prollyEmpty",p=>{if(n.readOnly)throw new Error("PROLLY_READ_ONLY");let m=JSON.parse(Ie(p)),x=m.keyMode==="hash-keyed"?"hash-keyed":"order-keyed",E=g.run(R,()=>Gi(g.cas,{keyMode:x,...typeof m.domain=="string"?{domain:m.domain}:{},partition:Q}));return j.add(E),a.newString(Ke(E))}),$("prollyGet",(p,m)=>{let x=A(p),E=ue(Ie(m));w(E.byteLength);let O=g.run(R,()=>uo(g.cas,x,E,{partition:H,onMissingCas:ae=>v(ae,"cas")}));return O===null?a.newString(""):(w(O.byteLength),_(O),a.newString(JSON.stringify(qn(O))))}),$("prollyMutate",(p,m)=>{if(n.readOnly)throw new Error("PROLLY_READ_ONLY");let x=A(p),E=Ie(m);w(E.length);let O=JSON.parse(E);if(!Array.isArray(O))throw new Error("PROLLY_OPS_INVALID");let ae=[];for(let ge of O){if(ge===null||typeof ge!="object"||typeof ge.key!="string")throw new Error("PROLLY_OP_INVALID");let Re=ue(ge.key);if(ge.type==="delete")ae.push({type:"delete",key:Re});else if(ge.type==="set"&&typeof ge.value=="string")ae.push({type:"set",key:Re,value:ue(ge.value)});else throw new Error("PROLLY_OP_INVALID")}let xe=g.run(R,()=>lo(g.cas,x,ae,{partition:Q,readPartition:H,onMissingCas:ge=>v(ge,"cas")}));return j.add(xe),a.newString(Ke(xe))}),$("prollyRange",(p,m)=>{let x=A(p),E=JSON.parse(Ie(m)),O=typeof E.prefix=="string"?ue(E.prefix):void 0,ae=typeof E.start=="string"?ue(E.start):O,xe=typeof E.end=="string"?ue(E.end):O!==void 0?L(O):void 0;if(E.limit!==void 0&&E.limit!==null&&(!Number.isSafeInteger(E.limit)||E.limit<0))throw new Error("PROLLY_RANGE_LIMIT_INVALID");let ge=typeof E.limit=="number"?E.limit:void 0,on=g.run(R,()=>po(g.cas,x,{partition:H,...ae!==void 0?{start:ae}:{},...xe!==void 0?{end:xe}:{},...ge!==void 0?{limit:ge}:{},onMissingCas:ne=>v(ne,"cas")})).map(ne=>(_(ne.value),{key:qn(ne.key),value:qn(ne.value),valueHash:ne.valueHash})),ln=JSON.stringify(on);return w(ln.length),a.newString(ln)}),$("prollyCount",p=>{let m=A(p),x=g.run(R,()=>Wi(g.cas,m,{partition:H,onMissingCas:E=>v(E,"cas")}));return a.newNumber(x.count)}),$("prollySpliceTree",(p,m)=>{if(n.readOnly)throw new Error("PROLLY_READ_ONLY");let x=A(p),E=Ie(m);w(E.length);let O=JSON.parse(E),ae=/^cas:sha256-[0-9a-f]{64}$/u,xe=new Set(["conflict-fork","strict-cas","append-only","lww"]),ge=typeof O.path=="string"?O.path:"";if(!ge.startsWith("/")||ge==="/"||ge.endsWith("/")||ge.includes("\0")||ge.includes("\\"))return a.newString(JSON.stringify({ok:!1,code:"vfs:invalid_path"}));if(typeof O.tree!="string"||!ae.test(O.tree))return a.newString(JSON.stringify({ok:!1,code:"vfs:invalid_ref"}));let Re=We(O.tree);fe(Re),Fe(Re);let on;try{on=g.run(R,()=>fo(g.cas,Re,H,(me,be)=>v(me,"cas",be)))}catch(me){if(me instanceof $e)throw me;return a.newString(JSON.stringify({ok:!1,code:"vfs:invalid_tree"}))}if(on.byteLength>8*1024*1024)return a.newString(JSON.stringify({ok:!1,code:"vfs:invalid_tree"}));w(on.byteLength);for(let me=0;me<on.byteLength;me++)if(on[me]>=128)return a.newString(JSON.stringify({ok:!1,code:"vfs:invalid_tree"}));let ln;try{ln=JSON.parse(qn(on))}catch{return a.newString(JSON.stringify({ok:!1,code:"vfs:invalid_tree"}))}if(!ln||typeof ln!="object"||Array.isArray(ln)||Object.keys(ln).length!==2||ln.format!=="chronolog-file-list/v1"||!Array.isArray(ln.files)||ln.files.length>65536)return a.newString(JSON.stringify({ok:!1,code:"vfs:invalid_tree"}));let ne=me=>{if(me.length===0||me.charCodeAt(0)===47||me.charCodeAt(me.length-1)===47||me.includes("\0")||me.includes("\\"))return!1;let be=0;for(let Me=0;Me<=me.length;Me++)if(Me===me.length||me.charCodeAt(Me)===47){let Ae=Me-be;if(Ae===0||Ae>255||Ae===1&&me.charCodeAt(be)===46||Ae===2&&me.charCodeAt(be)===46&&me.charCodeAt(be+1)===46)return!1;be=Me+1}return!0},oe=[],Se=null,ke=new Set;for(let me of ln.files){if(!Array.isArray(me)||me.length!==3)return a.newString(JSON.stringify({ok:!1,code:"vfs:invalid_tree"}));let[be,Me,Ae]=me;if(typeof be!="string"||!ne(be))return a.newString(JSON.stringify({ok:!1,code:"vfs:invalid_tree"}));if(Se!==null&&!(Se<be))return a.newString(JSON.stringify({ok:!1,code:"vfs:invalid_tree"}));if(typeof Me!="string"||!ae.test(Me)||typeof Ae!="number"||!Number.isSafeInteger(Ae)||Ae<0)return a.newString(JSON.stringify({ok:!1,code:"vfs:invalid_tree"}));for(let Oe=be.indexOf("/");Oe>0;Oe=be.indexOf("/",Oe+1))if(ke.has(be.slice(0,Oe)))return a.newString(JSON.stringify({ok:!1,code:"vfs:invalid_tree"}));ke.add(be),Se=be,oe.push([be,Me,Ae])}let Le=(me,be)=>be==="/"||me===be||me.startsWith(be+"/"),Ve=Array.isArray(O.adminPrefixes)?O.adminPrefixes:[],sn=Array.isArray(O.lockedPrefixes)?O.lockedPrefixes:[],cn=typeof O.homePrefix=="string"?O.homePrefix:null,In=typeof O.homeUserPrefix=="string"?O.homeUserPrefix:null,fn=Ve.length>0||sn.length>0||cn!==null,_n=(me,be)=>{let Me=Ae=>Le(me,Ae)||be&&Le(Ae,me);return Ve.some(Me)?"vfs:admin_only":sn.some(Me)?"vfs:path_locked":cn!==null&&Me(cn)&&(In===null||!Le(me,In))?"vfs:home_denied":null},yn=typeof O.maxFileBytes=="number"&&Number.isSafeInteger(O.maxFileBytes)&&O.maxFileBytes>=0?O.maxFileBytes:void 0,Vn=me=>{let be=We(me);fe(be);let Me=Ue.getSyncView(be,H);if(Me===null)return v(be,"cas"),null;if(n.onCasRead?.(be),Me.links.length===0)return Me.bytes.byteLength;w(Math.min(Me.bytes.byteLength,8192));try{return gr(Ue,be,H,()=>{throw new Error("CAS_BLOB_ROOT_UNAVAILABLE")}).byteLength}catch(Ae){if(Ae instanceof Error&&Ae.message==="CAS_BLOB_CANONICAL_INVALID")return null;throw Ae}},vn=me=>{let be=g.run(R,()=>uo(g.cas,x,ue(me),{partition:H,onMissingCas:Me=>v(Me,"cas")}));return be===null?null:(_(be),JSON.parse(qn(be)))},wn=ge+"/",Rn=vn(ge),An=new Map;if(Rn!==null&&Rn.kind==="dir"){let me=ue(wn),be=L(me),Me=g.run(R,()=>po(g.cas,x,{partition:H,start:me,...be!==void 0?{end:be}:{},onMissingCas:Ae=>v(Ae,"cas")}));for(let Ae of Me)_(Ae.value),An.set(qn(Ae.key),qn(Ae.value))}let gn=me=>{if(me===ge)return Rn;if(me.startsWith(wn)){let be=An.get(me);return be===void 0?null:JSON.parse(be)}return vn(me)},jn=typeof O.nextIno=="number"&&Number.isSafeInteger(O.nextIno)?O.nextIno:1,ht=typeof O.author=="string"?O.author:"",sc=typeof O.opId=="string"?O.opId:"",ir=typeof O.nowMs=="number"?O.nowMs:0,Ot=[],sr=new Set,ac=me=>{if(me==="/")return null;let be=me.lastIndexOf("/");return be<=0?"/":me.slice(0,be)},di=me=>{let be=[];for(let Me=me;Me!==null&&!sr.has(Me);Me=ac(Me)){let Ae=gn(Me);if(Ae!==null&&Ae.kind==="dir")break;be.push(Me)}for(let Me=be.length-1;Me>=0;Me--){let Ae=be[Me];sr.add(Ae),Ot.push({type:"set",key:ue(Ae),value:ue(JSON.stringify({kind:"dir",ino:jn++,path:Ae,mode:493,version:1,createdBy:ht,createdAtMs:ir,updatedBy:ht,updatedAtMs:ir}))})}sr.add(me)};di(ge);let cc=An.size>0;for(let[me,be,Me]of oe){let Ae=wn+me,Oe=null;if(cc){let nt=An.get(Ae);nt!==void 0&&(Oe=JSON.parse(nt))}if(Oe!==null&&Oe.kind==="dir"){if(fn){let Tt=_n(Ae,!0);if(Tt!==null)return a.newString(JSON.stringify({ok:!1,code:Tt}))}let nt=Ae+"/";for(let Tt of An.keys())Tt.startsWith(nt)&&Ot.push({type:"delete",key:ue(Tt)});Oe=null}else if(fn){let nt=_n(Ae,!1);if(nt!==null)return a.newString(JSON.stringify({ok:!1,code:nt}))}if(Oe!==null&&Oe.kind!=="file"&&(Oe=null),yn!==void 0&&(Vn(be)!==Me||Me>yn))return a.newString(JSON.stringify({ok:!1,code:"vfs:file_too_large",detail:Ae}));let fi=Ae.lastIndexOf("/"),mi=fi<=0?"/":Ae.slice(0,fi);sr.has(mi)||di(mi),Ot.push({type:"set",key:ue(Ae),value:ue(JSON.stringify({kind:"file",ino:Oe!==null&&typeof Oe.ino=="number"?Oe.ino:jn++,path:Ae,ref:be,pageRoot:null,pageSize:Oe!==null&&typeof Oe.pageSize=="number"?Oe.pageSize:4096,size:Me,mode:Oe!==null&&typeof Oe.mode=="number"?Oe.mode:420,concurrency:Oe!==null&&typeof Oe.concurrency=="string"&&xe.has(Oe.concurrency)?Oe.concurrency:"conflict-fork",label:Oe!==null&&Oe.label!==void 0?Oe.label:null,mediaType:Oe!==null&&typeof Oe.mediaType=="string"?Oe.mediaType:"application/octet-stream",version:(Oe!==null&&Number(Oe.version)||0)+1,opId:sc,createdBy:Oe!==null&&typeof Oe.createdBy=="string"?Oe.createdBy:ht,createdAtMs:Oe!==null&&typeof Oe.createdAtMs=="number"?Oe.createdAtMs:ir,updatedBy:ht,updatedAtMs:ir}))})}let pi=Ot.length>0?g.run(R,()=>lo(g.cas,x,Ot,{partition:Q,readPartition:H,onMissingCas:me=>v(me,"cas")})):x;return j.add(pi),a.newString(JSON.stringify({ok:!0,treeRoot:Ke(pi),nextIno:jn,files:oe.length}))})}if(B==="chronolog:derive"){if((De&128)!==0)return;De|=128;let A=n.derive;if(A===void 0)throw new Error("BUILTIN_NOT_ENABLED:chronolog:derive");$("deriveRun",_=>{let L=Ie(_);o.charge(Dt),w(ue(L).length);let p=JSON.parse(L);for(let E of Tn([p]))fe(E);let m=A.answer(p,ni(n),n.tx?.factId);if(m===void 0){let E=new Sr(p);throw Z??=E,E}if("error"in m)throw new Error(m.error);if(K!==void 0)for(let E of Tn([m.output,p.reads===!0?m.reads??null:null]))G.add(E);let x=Nt(p.reads===!0?{output:m.output,reads:m.reads??null}:m.output);return w(ue(x).length),a.newString(x)})}if(B==="chronolog:machine"){if((De&64)!==0)return;De|=64;let A=n.machine;if(A===void 0)throw new Error("BUILTIN_NOT_ENABLED:chronolog:machine");let _=this.#l.get(n)??new Io,L=0,p=ne=>({resource:(oe,Se,ke)=>{ne.push([oe,Se,ke??null]),ke===void 0?o.chargeResource(oe,Se):o.chargeResource(oe,Se,ke)},latch:()=>{ne.push(["$latch",0,null]),o.charge(o.remaining+1)}}),m=ne=>{for(let[oe,Se,ke]of ne)oe==="$latch"?o.charge(o.remaining+1):ke===null?o.chargeResource(oe,Se):o.chargeResource(oe,Se,ke)},x=ne=>(oe,Se)=>{ne.resource(oe==="read"?"pageReads":"pageWrites",1,zn(Se))},E=(ne,oe)=>{ne.resource("casBytes",oe,zn(oe))},O=(ne,oe,Se)=>{let ke=L++,Le=_.calls[ke];if(Le!==void 0){if(Le.name!==ne||Le.key!==oe)throw _.reset(),new Ft(`${ke}:${ne}`);return m(Le.charges),Le.result}let Ve=_.pending;if(Ve!==null&&Ve.index===ke){if(Ve.name!==ne||Ve.key!==oe)throw _.reset(),new Ft(`${ke}:${ne}`);m(Ve.charges)}else Ve=null;let sn=Ve?.charges??[];_.pending=null;try{let cn=Se(sn,Ve,ke);return _.calls.push({name:ne,key:oe,result:cn,charges:sn}),cn}catch(cn){throw cn instanceof $e&&_.pending===null&&_.reset(),cn}},ae=(ne,oe,Se)=>{if(oe==="missing")throw _.pending=Se,ne.takeMiss();if(oe==="lost")throw _.reset(),ne.takeMiss()},xe=ne=>{let oe=Ye?.get(ne);if(oe===void 0)throw new Error("MACHINE_HANDLE_CLOSED");return oe},ge=ne=>{let oe=a.getArrayBuffer(ne);try{return oe.value.slice()}finally{oe.dispose()}},Re=ne=>a.newArrayBuffer(ne.byteOffset===0&&ne.byteLength===ne.buffer.byteLength?ne.buffer:ne.slice().buffer),on=(ne,oe)=>{if(ne==null)return null;let Se=typeof ne=="string"?en(ne)??ne:"";if(!/^[0-9a-f]{64}$/u.test(Se))throw new Error(`MACHINE_${oe}_INVALID`);return Fe(Se),Se};$("machineOpen",ne=>{let oe=Ie(ne),Se=JSON.parse(oe),ke=on(Se.emulator,"EMULATOR");if(ke===null||!A.emulators.includes(ke))throw new Error("MACHINE_EMULATOR_NOT_GRANTED");let Le=Se.ramSize??256*1024*1024;if(typeof Le!="number"||!Number.isSafeInteger(Le)||Le<=0||Le>A.maxRamBytes||Le%65536!==0)throw new Error("MACHINE_RAM_SIZE_INVALID");let Ve=Se.profile??1;if(Ve!==1&&Ve!==2&&Ve!==3)throw new Error("MACHINE_PROFILE_INVALID");let sn=on(Se.snapshot,"SNAPSHOT"),cn=on(Se.ramRoot,"RAM_ROOT"),In=on(Se.boot,"BOOT");if(In!==null&&(sn!==null||cn!==null))throw new Error("MACHINE_BOOT_WITH_STATE");let fn=O("open",oe,yn=>{let Vn=this.#u!==void 0&&!this.#p&&this.#u.resolve(ke,{profileId:"riscv-linux-v1"})!==null;g.cas.hasSync(ke,"any")||v(ke,"cas");let vn=Vn?void 0:fs(g.cas,ke,gn=>v(gn,"cas")),wn=x(p(yn)),Rn=g.run(wn,()=>new ms({cas:g.cas,partition:Q,readPartitions:H==="public"?["public"]:[Q,"public"],...vn!==void 0?{module:vn}:{},emulatorHash:ke,...this.#u!==void 0?{jetRegistry:this.#u}:{},auditMode:this.#p,snapshotRoot:sn,ramRoot:cn,bootRoot:In,profile:Ve,ramSize:Le,preloadedFiles:_.preloadedFiles,onPreloadedRead:gn=>wn("read",gn),onMissingPageFile:(gn,jn,ht)=>l(gn,jn,ls,ht),onMissingCas:(gn,jn)=>v(gn,"cas",jn)})),An=_.nextId++;return _.live.set(An,Rn),An}),_n=_.live.get(fn);if(_n===void 0)throw new Error("MACHINE_HANDLE_CLOSED");return Ye??=new Map,Ye.set(fn,_n),a.newNumber(fn)}),$("machineStep",(ne,oe,Se)=>{let ke=a.getNumber(ne),Le=a.getNumber(oe),Ve=a.getNumber(Se);if(!Number.isSafeInteger(Le)||Le<0||!Number.isSafeInteger(Ve)||Ve<0)throw new Error("MACHINE_STEP_INVALID");let sn=`${ke}:${Le}:${Ve}`,cn=O("step",sn,(In,fn,_n)=>{let yn=xe(ke),Vn=p(In),vn,wn;if(fn===null){Vn.resource("wasmOps",0,Dt);let gn=o.costSchedule?.weights.wasmOps,jn=gn!==void 0&&gn>0?Math.floor(o.remaining/gn):o.remaining*Eo;vn=Math.min(Le,jn),wn=yn.cycles}else vn=fn.budget??0,wn=fn.before??0;let Rn=g.run(x(Vn),()=>fn===null?yn.step(vn,Ve):yn.resume(vn-(yn.cycles-wn)));Rn.kind==="pageMissing"&&ae(yn,"missing",{index:_n,name:"step",key:sn,id:ke,charges:In,budget:vn,before:wn}),Rn.kind==="pageLost"&&ae(yn,"lost",{index:_n,name:"step",key:sn,id:ke,charges:In});let An=Rn.cycles-wn;return Vn.resource("wasmOps",An,Math.ceil(An/Eo)),vn<Le&&Rn.kind==="cycles"&&Vn.latch(),JSON.stringify(Rn)});return a.newString(cn)}),$("machineRead9p",ne=>{let oe=a.getNumber(ne);return Re(O("read9p",`${oe}`,Se=>{let ke=xe(oe).read9p();return E(p(Se),ke.byteLength),ke}))});let ln=(ne,oe,Se)=>{let ke=a.getNumber(oe),Le=ge(Se),Ve=`${ke}:${Le.byteLength}`;O(ne,Ve,(sn,cn,In)=>{let fn=p(sn);cn===null&&E(fn,Le.byteLength);let _n=xe(ke),yn=g.run(x(fn),()=>ne==="complete9p"?_n.complete9p(Le):_n.vsockPush(Le));return ae(_n,yn,{index:In,name:ne,key:Ve,id:ke,charges:sn}),null})};$("machineComplete9p",(ne,oe)=>{ln("complete9p",ne,oe)}),$("machineVsockPush",(ne,oe)=>{ln("vsockPush",ne,oe)}),$("machineVsockDrain",ne=>{let oe=a.getNumber(ne);return Re(O("vsockDrain",`${oe}`,Se=>{let ke=p(Se),Le=g.run(x(ke),()=>xe(oe).vsockDrain());return E(ke,Le.byteLength),Le}))}),$("machineUart",ne=>{let oe=a.getNumber(ne);return Re(O("uart",`${oe}`,Se=>{let ke=xe(oe).uart();return E(p(Se),ke.byteLength),ke}))}),$("machineCheckpoint",ne=>{if(n.readOnly)throw new Error("MACHINE_READ_ONLY");let oe=a.getNumber(ne),Se=O("checkpoint",`${oe}`,ke=>{try{let Le=xe(oe),Ve=g.run(x(p(ke)),()=>Le.checkpoint()),sn=_.workingSets.get(oe);return _.workingSets.set(oe,{from:Le.ramRoot,to:[...sn?.to??[],Ve.ramRoot],pages:Le.hotPages()}),Ve}catch(Le){throw _.reset(),Le}});return j.add(Se.snapshot),j.add(Se.ramRoot),a.newString(JSON.stringify({snapshot:Ke(Se.snapshot),ramRoot:Ke(Se.ramRoot)}))}),$("machineClose",ne=>{let oe=a.getNumber(ne);O("close",`${oe}`,()=>(_.live.get(oe)?.close(),_.live.delete(oe),null)),Ye?.delete(oe)})}};if(ye=B=>{if(!(Sn!==null&&Sn.has(B))){Sn?.add(B),Ze(B),s!==void 0&&B!=="chronolog:crypto"&&(s.touched=!0);for(let A of vu[B]){if(ie===null||!ie.has(A))continue;let _=a.newFunction(A,(...L)=>(un("vm.bridge.host"),S.call.host(A,L)));a.setProp(pn,A,_),_.dispose()}}},f!==void 0)for(let B=0;B<f.shell.installed.length;B++)Ze(f.shell.installed[B]);let Xe,hn,Pn,Wr,Gr,Kr,Jr,Ie=B=>{let A=a.getString(B);if(!A.includes("\uFFFD")){let L=a.getProp(B,"length"),p=a.getNumber(L);if(L.dispose(),p===A.length)return A}let _=a.callFunction(hn,Xe,B);if(_.error)throw new Qn(_.error);try{return JSON.parse(a.getString(_.value))}finally{_.value.dispose()}},an=B=>a.typeof(B)==="string"?Ie(B):a.dump(B),nr=new qr(B=>o.charge(B)),Ln=B=>{let A=a.newString(nr.root(B));try{return a.callFunction(Jr,a.undefined,A)}finally{A.dispose()}},En=B=>{let A=a.callFunction(Pn,a.undefined,B??a.undefined);if(A.error)throw new Qn(A.error);try{return Ie(A.value)}finally{A.value.dispose()}},Za=B=>{let A=B===void 0||a.typeof(B)==="undefined"?a.callFunction(hn,Xe,a.null):a.callFunction(hn,Xe,B);if(A.error)throw new Qn(A.error);try{return a.getString(A.value)}finally{A.value.dispose()}},zr=null,ec=B=>{if(n.publicOnly&&!Kn(B))return a.null;let A=zr?.get(B);if(A===void 0){let _=Ln(Object.hasOwn(n.topics,B)?n.topics[B]:null);if(_.error)throw new Qn(_.error);A=Pe(_.value),zr??=new Map,zr.set(B,A)}return A},nc=(B,A)=>{switch(B){case"effectId":{if(n.effectIdentity===void 0)return Ln({code:"effect:command_required"});let _=A[0],L=A[1],p=_!==void 0&&a.typeof(_)==="string"?Ie(_):null,m=L!==void 0&&a.typeof(L)==="number"?a.getNumber(L):NaN;o.charge(zn(ue(p??"").length));try{return Ln({id:Ts(n.effectIdentity,p,m)})}catch{return Ln({code:"effect:identity_invalid"})}}case"importLocalView":{let _=En(A[0]),L=En(A[1]),p=En(A[2]);o.charge(zn(ue(_).length+ue(L).length+ue(p).length));let m=n.localViewReader?.(_,L,p);return m===void 0?a.undefined:Ln(m)}case"topic":return ec(En(A[0])).dup();case"query":{let _=En(A[0]);return Ln(Je(_,Za(A[1])))}case"can":{let _=En(A[0]),L=A[1],p=L===void 0||a.typeof(L)==="undefined"?n.tx?.author??"":En(L);if(!ar.has(_))throw new Qn(a.newError(Na(_)));o.charge(zn(ue(_).length+ue(p).length));let m=n.authorityGrants;return m!==void 0&&Object.hasOwn(m,p)&&m[p].includes(_)?a.true:a.false}case"opOutcome":{let _=h(En(A[0]));return _===null?a.null:a.newString(_)}case"topicLastOpId":{let _=y(En(A[0]));return _===null?a.null:a.newString(_)}case"authorLastOpId":{let _=A[0],L=_===void 0||a.typeof(_)==="undefined"?n.tx?.author??"":En(_),p=L.length>0?I(L):null;return p===null?a.null:a.newString(p)}case"authorLastOpTime":{let _=A[0],L=_===void 0||a.typeof(_)==="undefined"?n.tx?.author??"":En(_),p=L.length>0?C(L):null;return p===null?a.null:a.newNumber(p)}}},tc=(B,A)=>{if(Z!==null)throw Z;if(i.exhausted)throw new Nn;M&&(D=!0),s!==void 0&&(s.touched=!0),o.charge(Dt);try{return nc(B,A)}catch(_){if(Ee(_),_ instanceof Qn)return{error:_.error};if(_ instanceof Et)return{error:a.newError(_.message)};throw(_ instanceof Nn||Xn(_))&&(i.exhausted=!0),_}},rc=(B,A)=>{if(Z!==null)throw Z;if(i.exhausted)throw new Nn;try{let _=a.getNumber(B);return a.newString(A===void 0?nr.node(_):nr.key(_,Ie(A)))}catch(_){throw Ee(_),Xn(_)&&(i.exhausted=!0),_}};S.call={interrupt:le,load:_e,normalize:ve,host:Mn,member:tc,view:rc};let tr,rr,or;if(f===void 0){let B=u!==void 0?o.record():null;try{let A=a.evalCode(hu,"__prelude__.js");if(A.error)return A.error.dispose(),Y();let _=Pe(A.value);pn=Pe(a.newObject()),a.setProp(a.global,"__chronologHost",pn);let L=Array.from({length:9},(x,E)=>Pe(a.getProp(_,E)));[Xe,,hn,Pn,Wr,Gr,Kr,Jr]=L,tr=xu.map(x=>Pe(a.newFunction(x,(...E)=>(un("vm.bridge.member"),S.call.member(x,E))))),rr=Pe(a.newFunction("node",(x,E)=>(un("vm.bridge.view"),S.call.view(x,E))));let p=a.callFunction(L[8],a.undefined,rr);if(p.error)return p.error.dispose(),Y();p.value.dispose();let m=a.evalCode(La(n.moduleSpecifier,n.exportName),zt,{type:"module"});if(m.error){let x=a.dump(m.error);if(m.error.dispose(),He(),i.hostFault!==null)throw i.hostFault;if(Z!==null)throw Z;if(J)return{ok:!1,code:"vm:limit",detail:"out of memory"};if(o.exhausted)return{ok:!1,code:"vm:fuel_exhausted"};if(he)throw new ct;return{ok:!1,code:"vm:module_load_error",detail:F.error!==null?F.error.message:Fa(x)}}if(or=Pe(m.value),Z!==null)throw Z;if(J)return{ok:!1,code:"vm:limit",detail:"out of memory"};if(o.exhausted)return{ok:!1,code:"vm:fuel_exhausted"};if(he)throw new ct;if(M=!1,u!==void 0&&!D&&!i.exhausted&&F.error===null){let x={cell:S,hostObj:pn,intrinsics:L,members:tr,viewNode:rr,entry:or,installed:Object.freeze(Sn===null?[]:[...Sn]),modules:Object.freeze(k===null?[]:[...k]),charges:B,ticks:P};Rs(u.capture(c,x,b,a))}}finally{B!==null&&o.stopRecording(B)}}else{let B=f.shell;try{o.replay(B.charges)}catch(A){if(A instanceof st)return{ok:!1,code:"vm:fuel_exhausted"};throw A}s!==void 0&&B.installed.some(A=>A!=="chronolog:crypto")&&(s.touched=!0),pn=B.hostObj,[Xe,,hn,Pn,Wr,Gr,Kr,Jr]=B.intrinsics,tr=B.members,rr=B.viewNode,or=B.entry}let Xr=Ln(n.config??null);if(Xr.error)return Xr.error.dispose(),Y();let $r=Ln(n.interpretationContext??wu);if($r.error)return $r.error.dispose(),Y();let oc=[...tr,Pe(Xr.value),n.logId===null?a.null:Pe(a.newString(n.logId)),Pe($r.value)],Yr=a.callFunction(Gr,a.undefined,...oc);if(Yr.error)return Yr.error.dispose(),Y();let ic=Pe(Yr.value),Zn=(()=>{let B=Pe(a.getProp(or,"default")),A=a.typeof(B);if(A!=="object"&&A!=="function"&&!a.dump(B))return{kind:"missing"};if(A==="object"){let xe=a.callFunction(Wr,a.undefined,B,a.null);if(xe.error)return{kind:"error",error:xe.error};let ge=a.dump(xe.value)===!0;if(xe.value.dispose(),ge)return{kind:"missing"}}let _=a.getProp(B,n.method);if(Pe(_),a.typeof(_)!=="function")return{kind:"missing"};let L=n.method==="reduce"?[n.state,Ba(n)]:n.method==="onConflict"?[n.state,Ba(n),n.conflict??null]:n.method==="query"?[n.state,n.payload]:n.method==="derive"?[n.payload]:[n.state],p=[];for(let xe of L){let ge=Ln(xe);if(ge.error)return{kind:"error",error:ge.error};p.push(Pe(ge.value))}let m=n.method==="derive"||n.method==="describe"?1:2;p.splice(m,0,ic);let x=a.callFunction(_,a.undefined,...p);if(x.error)return{kind:"error",error:x.error};let E=Pe(x.value),O=a.callFunction(Kr,a.undefined,E);if(O.error)return{kind:"error",error:O.error};let ae=a.getString(O.value);return O.value.dispose(),{kind:"ok",json:ae}})();if(i.undeclaredContent!==void 0){if(Zn.kind==="error"&&Zn.error.dispose(),He(),i.hostFault!==null)throw i.hostFault;if(Z!==null)throw Z;return{ok:!1,code:"content:undeclared",detail:i.undeclaredContent}}if(Zn.kind==="error"){let B=a.dump(Zn.error);if(Zn.error.dispose(),He(),i.hostFault!==null)throw i.hostFault;if(Z!==null)throw Z;if(J)return{ok:!1,code:"vm:limit",detail:"out of memory"};if(o.exhausted)return{ok:!1,code:"vm:fuel_exhausted"};if(he)throw new ct;if(B!==null&&typeof B=="object"&&B.__chronologReject===!0){let m=B,x=typeof m.code=="string"&&m.code.length>0?m.code:"rejected",E=typeof m.detail=="string"&&m.detail.length>0?m.detail:void 0;return n.method==="query"||n.method==="describe"||n.method==="derive"?{ok:!1,code:x,...E===void 0?{}:{detail:E}}:{ok:!0,value:{ok:!1,code:x,...E===void 0?{}:{detail:E}}}}let A=Fa(B),_=Su(B),L=_==="out-of-memory"?"vm:limit":_==="stack-overflow"||A==="WASM_STACK_EXHAUSTED"?"vm:stack_exhausted":A.startsWith("INVALID_STATE:")?"vm:invalid_output":"reducer:crash",p=n.costSchedule!==void 0||n.reportUsage===!0?{usage:o.usage()}:{};return{ok:!1,code:L,detail:A,...p}}let et=n.costSchedule!==void 0||n.reportUsage===!0?{usage:o.usage()}:{};if(He(),i.hostFault!==null)throw i.hostFault;if(Z!==null)throw Z;if(J)return{ok:!1,code:"vm:limit",detail:"out of memory",...et};if(o.exhausted)return{ok:!1,code:"vm:fuel_exhausted",...et};if(he)throw new ct;if(Zn.kind==="missing")return{ok:!1,code:`vm:missing_method:${n.method}`,...et};let Qr;try{Qr=nr.import(Zn.json)}catch(B){return B instanceof st?{ok:!1,code:"vm:fuel_exhausted",...et}:{ok:!1,code:"vm:invalid_output",detail:B instanceof Error?B.message:String(B),...et}}if(K!==void 0){let B=Tn([Qr]).find(A=>!ce(A));if(B!==void 0)return{ok:!1,code:"content:undeclared",detail:B,...et}}return{ok:!0,value:Qr,...et}}catch(Y){if(Xn(Y)&&(i.corrupted=!0),Y instanceof st&&o.exhausted)return{ok:!1,code:"vm:fuel_exhausted",...n.costSchedule!==void 0||n.reportUsage===!0?{usage:o.usage()}:{}};throw Y}finally{let Y=V;if(Y!==null){for(let $ of Y.values())try{$.close()}catch{}Y.clear()}let ie=de;if(ie!==null&&ie.clear(),!i.corrupted&&u===void 0){for(let $=Qe.length-1;$>=0;$--){let pn=Qe[$];pn.alive&&pn.dispose()}try{a.dispose()}catch{Ge=!1}}}}catch(q){throw Ge=!1,q}finally{S.call=ja,(he||o.exhausted||Z!==null||i.hostFault!==null||i.exhausted||i.undeclaredContent!==void 0||J)&&(Ge=!1),u!==void 0?(u.busy=!1,i.corrupted&&As(u)):i.corrupted||this.#O(e,b,r,Ge,d)}}};function Su(t){if(t===null||typeof t!="object")return null;let{name:e,message:n}=t;return e==="InternalError"&&n==="out of memory"?"out-of-memory":(e==="RangeError"||e==="InternalError")&&au.test(String(n))?"stack-overflow":null}function Fa(t){if(typeof t=="string")return t;if(t!==null&&typeof t=="object"&&"message"in t)return String(t.message);try{return JSON.stringify(t)}catch{return String(t)}}var Ne=class extends Error{constructor(n,r,o){super(r,o);this.rejection=n;this.name="WasiProcessRejectedError"}rejection},Qt=class extends Error{constructor(n,r){super(`WASI_PROCESS_INPUT_MISSING:${r}`);this.hash=n;this.name="WasiProcessInputMissingError"}hash};async function Fr(t,e,n,r){if(t.byteLength!==32)throw new Error("DRV_SALT_KEY_INVALID");let o=await crypto.subtle.importKey("raw",new Uint8Array(t),"HKDF",!1,["deriveBits"]),i=await crypto.subtle.deriveBits({name:"HKDF",hash:"SHA-256",salt:new Uint8Array(0),info:new Uint8Array(ue(`${e}:${n}:${r}`))},o,256);return new Uint8Array(i)}function oi(t,e){let n=mn(e),r=new Uint8Array(t.byteLength+n.byteLength);return r.set(t,0),r.set(n,t.byteLength),nn(bn(r))}async function Wa(t,e,n){return crypto.subtle.importKey("raw",new Uint8Array(await Fr(t,"chronolog/drv-seal/v1",e,n)),"AES-GCM",!1,["encrypt","decrypt"])}async function Eu(t,e,n){let r=We(e),o=await Fr(n.epochKey,"chronolog/drv-salt/v1",n.group,n.epoch),i=oi(o,r),s=mn(i).slice(0,12),d=new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv:s},await Wa(n.epochKey,n.group,n.epoch),new Uint8Array(mn(r))));return{name:t,salted:i,sealed:nn(d),group:n.group,epoch:n.epoch}}async function Iu(t,e){let n=e?.(t.group,t.epoch);if(n==null)throw new Error(`DRV_SALT_KEY_MISSING:${t.group}:${t.epoch}`);let r;try{let s=mn(t.salted).slice(0,12);r=new Uint8Array(await crypto.subtle.decrypt({name:"AES-GCM",iv:s},await Wa(n,t.group,t.epoch),new Uint8Array(mn(t.sealed))))}catch{throw new Error(`DRV_SALT_OPEN_FAILED:${t.name}`)}if(r.byteLength!==32)throw new Error(`DRV_SALT_OPEN_FAILED:${t.name}`);let o=nn(r),i=await Fr(n,"chronolog/drv-salt/v1",t.group,t.epoch);if(!Mt(mn(oi(i,o)),mn(t.salted)))throw new Error(`DRV_SALT_MISMATCH:${t.name}`);return Ke(o)}async function ep(t,e,n){let r=await Fr(n,"chronolog/drv-salt/v1",t.group,t.epoch);return oi(r,We(e))===t.salted}async function Ga(t,e){let n=[];for(let r of t.inputs)n.push([r.name,Yi(r)?await Iu(r,e):r.ref]);return Object.fromEntries(n)}async function np(t){let e=[];for(let n of t)e.push(n.private===void 0?{name:n.name,ref:Ke(We(n.ref))}:await Eu(n.name,n.ref,n.private));return e}var si=class extends Error{constructor(n){super(`DRV_NOT_VERIFIABLE:${n}`);this.drvHash=n}drvHash};function up(t,e="drv-memo/"){let n=new Map;return{async get(r){let o=n.get(r);if(o!==void 0)return o;let i=await t.get(`${e}${r}`);if(i===null)return null;let s=new TextDecoder().decode(i);return/^[0-9a-f]{64}$/u.test(s)?(n.set(r,s),s):null},async set(r,o){n.set(r,o),await t.put(`${e}${r}`,ue(o),{durability:"relaxed"})}}}var ii=new WeakMap,Ru=yt()(["drvRefOrHash","cas","sandbox","partition","memo","skipMemo","runners","imports","saltKeys"]);async function Au(t){gt(t,Ru,"evaluateDerivation");let e=en(t.drvRefOrHash)??t.drvRefOrHash;if(!/^[0-9a-f]{64}$/u.test(e))throw new Error(`DRV_HASH_INVALID:${t.drvRefOrHash}`);let n=t.partition??"public",r=n==="public"?"public":"any",o=await t.cas.get(e,r);if(o===null)throw new $e(e,"cas");let i=ns(o.bytes,o.links);if(!i.verifiable)throw new si(e);let s=i.profile==="wasi-cas-v1"||i.profile==="wasi-proc-v2"?t.runners?.[i.profile]:void 0,d=s?.[i.fn]??s?.["*"],u=!(t.imports!==void 0&&Object.keys(t.imports).length>0),f=t.memo===void 0?void 0:ii.get(t.memo)?.get(e);if(u&&!t.skipMemo&&f!==void 0&&f.sandbox===t.sandbox&&f.runner===d&&await t.cas.ensureLoaded(f.output,n))return{drvHash:e,drvRef:Ke(e),outputHash:f.output,outputRef:Ke(f.output),fromCache:!0};let b=await Ga(i,t.saltKeys),S;if(i.profile==="quickjs-inline"){if(t.sandbox===void 0)throw new Error("DERIVATION_SANDBOX_MISSING:quickjs-inline");let k={},M=en(i.fn);if(M!==null){let D=await t.cas.get(M,r);if(D!==null)try{let V=br(D.bytes);for(let[W,de]of Object.entries(V.dependencies))W.startsWith("chronolog/")&&(k[W]=de)}catch{}}let P=t.cas.beginBatch();try{let D=await t.sandbox.invoke({imports:{...vt,...t.imports??{},...k,__builder__:i.fn},builtins:Ct.builtins,moduleSpecifier:"__builder__",exportName:"default",method:"derive",executionState:null,publicOnly:!1,logId:null,state:null,payload:{inputs:b,params:i.params},topics:{},cas:t.cas,casPartition:n,readOnly:!1,maxMemoryBytes:i.limits.maxMemoryBytes,maxFuel:i.limits.maxFuel});if(!D.ok)throw new Error(`DERIVATION_EXEC_FAILED:${D.code}:${D.detail??""}`);let V=D.value,W=typeof V=="string"?V:V!==null&&typeof V=="object"&&!Array.isArray(V)&&typeof V.output=="string"?String(V.output):null;if(W===null)throw new Error("DERIVATION_OUTPUT_INVALID");let de=en(W)??W;if(!/^[0-9a-f]{64}$/u.test(de))throw new Error(`DERIVATION_OUTPUT_HASH_INVALID:${W}`);if(!t.cas.hasSync(de,n))throw new Error(`DERIVATION_OUTPUT_MISSING_IN_CAS:${de}`);await t.cas.flushBatch(P),S=de}catch(D){throw t.cas.rollbackBatch(P),D}}else{if(d===void 0)throw new Error(`DERIVATION_RUNNER_MISSING:${i.profile}:${i.fn}`);let k=await d(i,b,t.cas,n),M=en(k)??k;if(!/^[0-9a-f]{64}$/u.test(M))throw new Error(`DERIVATION_OUTPUT_HASH_INVALID:${k}`);S=M}if(!await t.cas.ensureLoaded(S,n))throw new Error(`DERIVATION_OUTPUT_MISSING_IN_CAS:${S}`);if(u&&t.memo!==void 0){await t.memo.set(e,S);let k=ii.get(t.memo);k===void 0&&(k=new Map,ii.set(t.memo,k)),k.set(e,{output:S,sandbox:t.sandbox,runner:d})}return{drvHash:e,drvRef:Ke(e),outputHash:S,outputRef:Ke(S),fromCache:!1}}async function lp(t){let{expectedOutputRef:e,...n}=t,r=en(e)??e,o=await Au({...n,skipMemo:!0});return{valid:o.outputHash===r,expectedOutputRef:Ke(r),actualOutputRef:o.outputRef}}var we=0,ze=8,rn=28,It=44,ai=52,Zt=69,Vr=3,Rt=4,At=class extends Error{code;constructor(e){super(`WASI_EXIT:${e}`),this.code=e}},Ou=yt()(["precompiledModules"]);async function Tu(t,e){let n=_o(t,{allowWasiImports:!0,memoryMaxBytes:e.maxMemoryBytes});vo(n.bytes);let r=await eo(n.bytes,"wasi-cas");for(let o of WebAssembly.Module.imports(r))if(o.module!=="wasi_snapshot_preview1")throw new Error(`WASI_DISALLOWED_HOST_IMPORT:${o.module}.${o.name}`);return r}function vp(t={}){gt(t,Ou,"createWasiCasRunner");let e=new Map,n=new Set;if(t.precompiledModules!==void 0)for(let[r,o]of Object.entries(t.precompiledModules)){let i=r.startsWith("cas:sha256-")?r.slice(11):r;e.set(i,o),n.add(i)}return async(r,o,i,s)=>{let d=We(r.fn),c=U=>n.has(U)?U:`${U}:${String(r.limits.maxMemoryBytes)}`,u=d,f=null;if(!e.has(c(d))){let U=await i.get(d,s);if(U===null)throw new Error(`WASI_BUILDER_MISSING:${r.fn}`);try{let w=br(U.bytes),H=w.wasm?.entry??w.exports["."];if(H===void 0||w.files[H]===void 0)throw new Error(`WASI_BUILDER_ENTRY_MISSING:${r.fn}`);u=We(w.files[H]),e.has(c(u))||(f=await at(i,u,s))}catch(w){if(w instanceof Error&&w.message.startsWith("WASI_BUILDER_"))throw w;f=await at(i,d,s)}if(!e.has(c(u))&&f===null)throw new Error(`WASI_BUILDER_BYTES_MISSING:${u}`)}let b=new Map;for(let[U,w]of Object.entries(o).sort(Wn)){let H=We(w),Q=await i.get(H,s);if(Q===null)throw new Error(`WASI_INPUT_MISSING:${U}:${w}`);let v=!1;try{let l=xr(Q.bytes);for(let[g,R]of Object.entries(l.entries)){let j=await at(i,We(R),s);if(j===null)throw new Error(`WASI_INPUT_FILE_MISSING:${g}`);b.set(`inputs/${Bn(U)}/${Bn(g)}`,j)}v=!0}catch(l){if(l instanceof Error&&l.message.startsWith("WASI_INPUT_"))throw l}if(!v){let l=await at(i,H,s);if(l===null)throw new Error(`WASI_INPUT_BYTES_MISSING:${U}`);b.set(`inputs/${Bn(U)}`,l)}}let S=new Map,k=U=>U.kind==="file"&&U.writable?S.get(U.path.slice(4)):U.data,M=new Map([[0,{kind:"stdio",path:"/dev/stdin",writable:!1,offset:0,data:new Uint8Array(0)}],[1,{kind:"stdio",path:"/dev/stdout",writable:!0,offset:0,data:new Uint8Array(0)}],[2,{kind:"stdio",path:"/dev/stderr",writable:!0,offset:0,data:new Uint8Array(0)}],[3,{kind:"preopen",path:"/",writable:!0,offset:0,data:new Uint8Array(0)}]]),P=4,D={current:null},V=[ue("chronolog-wasi-builder\0")],W=[ue(`CHRONOLOG_ARGS=${Nt(r.params)}\0`)],de=()=>new DataView(D.current.buffer),Te=()=>new Uint8Array(D.current.buffer),Ye=(U,w)=>{let H=w.replace(/^\/+/u,""),Q=U==="/"?"":U.replace(/^\/+|\/+$/gu,""),v=Q.length>0?`${Q}/${H}`:H;try{return Bn(v)}catch{return null}},Z={args_sizes_get(U,w){let H=de();return H.setUint32(U,V.length,!0),H.setUint32(w,V.reduce((Q,v)=>Q+v.byteLength,0),!0),we},args_get(U,w){let H=de(),Q=Te(),v=w;for(let l=0;l<V.length;l++)H.setUint32(U+l*4,v,!0),Q.set(V[l],v),v+=V[l].byteLength;return we},environ_sizes_get(U,w){let H=de();return H.setUint32(U,W.length,!0),H.setUint32(w,W.reduce((Q,v)=>Q+v.byteLength,0),!0),we},environ_get(U,w){let H=de(),Q=Te(),v=w;for(let l=0;l<W.length;l++)H.setUint32(U+l*4,v,!0),Q.set(W[l],v),v+=W[l].byteLength;return we},clock_time_get(U,w,H){return de().setBigUint64(H,0n,!0),we},clock_res_get(U,w){return de().setBigUint64(w,1000000n,!0),we},random_get(){throw new Error("WASI_NONDETERMINISTIC_RANDOM")},proc_exit(U){throw new At(U)},fd_prestat_get(U,w){let H=M.get(U);if(H===void 0||H.kind!=="preopen")return ze;let Q=de();return Q.setUint8(w,0),Q.setUint32(w+4,ue(H.path).byteLength,!0),we},fd_prestat_dir_name(U,w,H){let Q=M.get(U);if(Q===void 0||Q.kind!=="preopen")return ze;let v=ue(Q.path);return v.byteLength>H?rn:(Te().set(v,w),we)},path_open(U,w,H,Q,v,l,g,R,j){let z=M.get(U);if(z===void 0||z.kind!=="preopen")return ze;let K=new TextDecoder().decode(Te().subarray(H,H+Q)),X=Ye(z.path,K);if(X===null)return rn;let te=(v&1)!==0,re=(v&8)!==0;if(X.startsWith("out/")){let ce=X.slice(4);if(ce.length===0)return rn;let fe=S.get(ce);if(fe===void 0&&!te)return It;let Fe=re||fe===void 0?new Uint8Array(0):fe;S.set(ce,Fe);let qe=P++;return M.set(qe,{kind:"file",path:X,writable:!0,offset:0,append:(R&1)!==0,data:new Uint8Array(0)}),de().setUint32(j,qe,!0),we}if(te||re)return Zt;let pe=b.get(X);if(pe===void 0)return It;let G=P++;return M.set(G,{kind:"file",path:X,writable:!1,offset:0,data:pe}),de().setUint32(j,G,!0),we},fd_read(U,w,H,Q){let v=M.get(U);if(v===void 0||v.kind==="preopen")return ze;let l=de(),g=Te(),R=0;for(let j=0;j<H;j++){let z=l.getUint32(w+j*8,!0),K=l.getUint32(w+j*8+4,!0),X=k(v),te=Math.max(0,X.byteLength-v.offset),re=Math.min(K,te);re>0&&(g.set(X.subarray(v.offset,v.offset+re),z),v.offset+=re,R+=re)}return l.setUint32(Q,R,!0),we},fd_write(U,w,H,Q){let v=M.get(U);if(v===void 0||v.kind==="preopen")return ze;if(!v.writable)return Zt;let l=de(),g=Te(),R=0;for(let j=0;j<H;j++){let z=l.getUint32(w+j*8,!0),K=l.getUint32(w+j*8+4,!0),X=g.slice(z,z+K),te=k(v),re=v.append===!0?te.length:v.offset,pe=re+X.length,G=pe>te.length?new Uint8Array(pe):te;G!==te&&G.set(te),G.set(X,re),v.kind==="file"?S.set(v.path.slice(4),G):v.data=G,v.offset=pe,R+=X.length}return l.setUint32(Q,R,!0),we},fd_fdstat_get(U,w){let H=M.get(U);if(H===void 0)return ze;let Q=de();return Q.setUint8(w,H.kind==="preopen"?Vr:Rt),Q.setUint16(w+2,0,!0),Q.setBigUint64(w+8,0xffffffffffffffffn,!0),Q.setBigUint64(w+16,0xffffffffffffffffn,!0),we},fd_filestat_get(U,w){let H=M.get(U);if(H===void 0)return ze;let Q=de();return Te().fill(0,w,w+64),Q.setBigUint64(w,0n,!0),Q.setBigUint64(w+8,BigInt(U),!0),Q.setUint8(w+16,H.kind==="preopen"?Vr:Rt),Q.setBigUint64(w+24,1n,!0),Q.setBigUint64(w+32,H.kind==="file"?BigInt(k(H).byteLength):0n,!0),we},fd_close(U){return U<=3||!M.has(U)?ze:(M.delete(U),we)},fd_seek(){return ai},path_create_directory(){return we},path_filestat_get(){return ai}},Ee=n.has(u),Ue=c(u),F=e.get(Ue);if(F===void 0){if(f===null)throw new Error(`WASI_BUILDER_BYTES_MISSING:${u}`);F=await Tu(f,{maxMemoryBytes:r.limits.maxMemoryBytes}),e.set(Ue,F)}else if(Ee){let U=new Set(WebAssembly.Module.exports(F).map(w=>w.name));if(!U.has(lt)||!U.has(dt))throw new Error(`WASI_UNINSTRUMENTED_PRECOMPILED_MODULE:${u}`);for(let w of WebAssembly.Module.imports(F))if(w.module!=="wasi_snapshot_preview1")throw new Error(`WASI_DISALLOWED_HOST_IMPORT:${w.module}.${w.name}`)}let J=(await no(F,{wasi_snapshot_preview1:Z})).exports;if(!(J.memory instanceof WebAssembly.Memory))throw new Error("WASI_MEMORY_EXPORT_REQUIRED");if(J.memory.buffer.byteLength>r.limits.maxMemoryBytes)throw new Error(`WASI_MEMORY_LIMIT_EXCEEDED:${String(J.memory.buffer.byteLength)}>${String(r.limits.maxMemoryBytes)}`);if(typeof J._start!="function")throw new Error("WASI_START_EXPORT_REQUIRED");D.current=J.memory;let se=J[lt]instanceof WebAssembly.Global?J[lt]:null,je=J[dt]instanceof WebAssembly.Global?J[dt]:null;se!==null&&(se.value=BigInt(Math.max(1,r.limits.maxFuel))),je!==null&&(je.value=0);try{J._start()}catch(U){if(U instanceof At){if(U.code!==0)throw new Error(`WASI_NONZERO_EXIT:${U.code}`,{cause:U})}else throw se!==null&&typeof se.value=="bigint"&&se.value<0n?new Error(`WASI_FUEL_EXHAUSTED:${String(r.limits.maxFuel)}`,{cause:U}):U}if(J.memory.buffer.byteLength>r.limits.maxMemoryBytes)throw new Error(`WASI_MEMORY_LIMIT_EXCEEDED:${String(J.memory.buffer.byteLength)}>${String(r.limits.maxMemoryBytes)}`);if(S.size===0)throw new Error("WASI_NO_OUTPUT_PRODUCED");if(S.size===1&&S.has("output")){let U=await Ht(i,S.get("output"),s);return Ke(U.hash)}let He={};for(let[U,w]of[...S.entries()].sort(Wn))He[U]=w;return(await _r(i,He,s)).ref}}function Mu(t){let e=bn(ue(`chronolog/wasi-proc-v1/rng:${t}`)),n=0n,r=new Uint8Array(0),o=0;return i=>{let s=0;for(;s<i.length;){if(o>=r.length){let c=new Uint8Array(8);new DataView(c.buffer).setBigUint64(0,n++,!0),r=bn(yi(e,c)),o=0}let d=Math.min(i.length-s,r.length-o);i.set(r.subarray(o,o+d),s),o+=d,s+=d}}}var Ka=Object.freeze({wasmOps:0,jsTicks:0,sqlSteps:0,pageReads:64,pageWrites:512,casBytes:1,bytesHashed:1,sigVerifies:0});function Nu(t){let e=0;for(let n of _t)e+=t[n]*Ka[n];return e}var Ja=128*1024*1024,Cu=1e7,T=127,Cn=126,za={args_sizes_get:[T,T],args_get:[T,T],environ_sizes_get:[T,T],environ_get:[T,T],clock_time_get:[T,Cn,T],clock_res_get:[T,T],random_get:[T,T],proc_exit:[T],fd_prestat_get:[T,T],fd_prestat_dir_name:[T,T,T],path_open:[T,T,T,T,T,Cn,Cn,T,T],fd_read:[T,T,T,T],fd_write:[T,T,T,T],fd_seek:[T,Cn,T,T],fd_tell:[T,T],fd_fdstat_get:[T,T],fd_filestat_get:[T,T],path_filestat_get:[T,T,T,T,T],path_unlink_file:[T,T,T],fd_close:[T],fd_pread:[T,T,T,Cn,T],fd_pwrite:[T,T,T,Cn,T],fd_filestat_set_size:[T,Cn],fd_readdir:[T,T,T,Cn,T],path_rename:[T,T,T,T,T,T],path_remove_directory:[T,T,T],path_create_directory:[T,T,T],fd_advise:[T,Cn,Cn,T],fd_sync:[T],fd_datasync:[T],poll_oneoff:[T,T,T,T]},Pu={open:[T,T],size:[T],read:[T,T,T,T],write:[T,T,T,T],truncate:[T,T],commit:[T,T],close:[T]};function ci(t){ss(t,(e,n,r,o)=>{let i=e==="wasi_snapshot_preview1"?za:e===wr?Pu:null;if(!i||!Object.hasOwn(i,n))throw new Ne("wasi:module_rejected",`WASI_DISALLOWED_HOST_IMPORT:${e}.${n}`);let s=i[n];if(!(n==="proc_exit"?o.length===0:o.length===1&&o[0]===T)||r.length!==s.length||r.some((c,u)=>c!==s[u]))throw new Ne("wasi:module_rejected",`WASI_IMPORT_SIGNATURE:${e}.${n}`)})}function Xa(t,e){for(let n of WebAssembly.Module.imports(t)){let r=n.module==="wasi_snapshot_preview1"&&Object.hasOwn(za,n.name),o=n.module===wr&&is.has(n.name);if(n.kind!=="function"||!r&&!o||e!==void 0&&!Object.hasOwn(e[n.module],n.name))throw new Ne("wasi:module_rejected",`WASI_DISALLOWED_HOST_IMPORT:${n.module}.${n.name}`)}}async function ui(t,e={}){let n=ko(e.metering??"bytecode",e.sovereign??!0),r=n==="bytecode"?_o(t,{allowWasiImports:!0,allowPagesImports:!0,memoryMaxBytes:e.maxMemoryBytes??Ja}).bytes:new Uint8Array(t);if(n!=="bytecode"&&!WebAssembly.validate(r))throw new Ne("wasi:module_rejected","WASI_INVALID_MODULE");ci(r),vo(r);let o=await eo(r,"wasi-process");return Xa(o),o}async function $a(t){let e=t.sovereign??!0,n=ko(t.metering??"bytecode",e);if(e&&t.maxWallMs!==void 0)throw new Error("WASI_WALL_CLOCK_FORBIDDEN_SOVEREIGN");let r=t.maxMemoryBytes??Ja,o=t.maxFuel??Cu,i=t.maxHostBytes;if(i!==void 0&&(!Number.isSafeInteger(i)||i<=0))throw new Error("WASI_HOST_LIMIT_INVALID");let s=t.wasmBytes===void 0?void 0:new Uint8Array(t.wasmBytes),d=s===void 0?void 0:nn(bn(s));if(d!==void 0&&t.programHash!==void 0&&t.programHash!==d)throw new Error("WASI_PROGRAM_HASH_MISMATCH");let c=d??t.programHash??"",u=h=>new Ne("wasi:fuel_exhausted",`WASI_FUEL_EXHAUSTED:${String(o)}`,h===void 0?void 0:{cause:h});if(i===void 0&&t.auditMode!==!0&&t.jetRegistry!==void 0&&c.length>0){let h=t.jetRegistry.resolve(c,{profileId:"wasi-proc-v2"});if(h!==null){s!==void 0&&ci(s);let y=await h.invoke(t,{hostCapabilities:t.hostCapabilities});if(Fi(y)){if(y.usage.wasmOps>o||Nu(y.usage)>o)throw u();if(y.maxCallDepth>bo)throw new wo;return{...y.value,usage:y.usage,viaJet:!0}}t.jetRegistry.quarantine(h.jetId,"JET_OUTCOME_MALFORMED")}}let f=t.precompiledModule;if(f===void 0){if(s===void 0)throw new Error("WASI_PROC_MODULE_MISSING");f=await ui(s,{metering:n,sovereign:e,maxMemoryBytes:r})}else if(s!==void 0&&ci(s),n==="bytecode"){let h=new Set(WebAssembly.Module.exports(f).map(y=>y.name));if(!h.has(lt)||!h.has(dt))throw new Error(`WASI_UNINSTRUMENTED_PRECOMPILED_MODULE:${c}`)}let b=t.maxWallMs!==void 0?Date.now()+t.maxWallMs:1/0,S=new Bt(o,{deadlineMs:b}),k=(h,y)=>{S.chargeResource(h,y,y*Ka[h])},M=0,P=h=>{if(i!==void 0){if(!Number.isSafeInteger(h)||h<0||h>i-M)throw new Ne("wasi:host_limit","WASI_HOST_LIMIT_EXCEEDED");M+=h}},D=(h,y,I)=>{if(I<=y.length)return y;k("casBytes",I-y.length),P(I);let C=new Uint8Array(I);return C.set(y),W.set(h,C),C},V=Mu(t.intentId),W=new Map;for(let[h,y]of Object.entries(t.files??{}))P(y.byteLength+h.length*2+64),W.set(Bn(h.replace(/^\/+/u,"")),new Uint8Array(y));let de=[],Te=[],Ye=t.stdin??new Uint8Array(0);P(Ye.byteLength+256);let Z=new Map([[0,{kind:"stdio",path:"/dev/stdin",writable:!1,offset:0,data:Ye}],[1,{kind:"stdio",path:"/dev/stdout",writable:!0,offset:0,data:new Uint8Array(0)}],[2,{kind:"stdio",path:"/dev/stderr",writable:!0,offset:0,data:new Uint8Array(0)}],[3,{kind:"preopen",path:"/",writable:!0,offset:0,data:new Uint8Array(0)}]]),Ee=4,Ue={current:null},F=()=>new DataView(Ue.current.buffer),he=()=>new Uint8Array(Ue.current.buffer),J=(h,y)=>{let I=Ue.current?.buffer.byteLength??0;if(!Number.isSafeInteger(h)||!Number.isSafeInteger(y)||h<0||y<0||h>I-y)throw new Ne("wasi:trap","WASI_GUEST_MEMORY_RANGE_INVALID")},se=(h,y,I=!1)=>{k("casBytes",0);let C=y*8;if(h<0||y<0||h>he().byteLength-C)return null;P(C);let N=I?new DataView(he().slice(h,h+C).buffer):new DataView(he().buffer,h,C);for(let ee=0;ee<y;ee++)J(N.getUint32(ee*8,!0),N.getUint32(ee*8+4,!0));return N},je=(h,y)=>{J(h,y);let I=he().subarray(h,h+y);return P(I.byteLength*2+64),I},He=(t.args??["chronolog-proc"]).map(h=>ue(`${h}\0`)),Ge=Object.entries(t.env??{}).sort(Wn).map(([h,y])=>ue(`${h}=${y}\0`));for(let h of[...He,...Ge])P(h.byteLength+4);let U=He.reduce((h,y)=>h+y.byteLength,0),w=Ge.reduce((h,y)=>h+y.byteLength,0),H=(h,y)=>{let I=y.replace(/^\/+/u,""),C=h==="/"?"":h.replace(/^\/+|\/+$/gu,""),N=C.length>0?`${C}/${I}`:I;try{return Bn(N)}catch{return null}},Q=h=>h.kind==="file"?W.get(h.path)??new Uint8Array(0):h.data,v=BigInt(Math.trunc(t.authorTimestampMs))*1000000n,l={args_sizes_get(h,y){J(h,4),J(y,4);let I=F();return I.setUint32(h,He.length,!0),I.setUint32(y,U,!0),we},args_get(h,y){J(h,He.length*4),J(y,U),P(U+He.length*4);let I=F(),C=he(),N=y;for(let ee=0;ee<He.length;ee++)I.setUint32(h+ee*4,N,!0),C.set(He[ee],N),N+=He[ee].byteLength;return we},environ_sizes_get(h,y){J(h,4),J(y,4);let I=F();return I.setUint32(h,Ge.length,!0),I.setUint32(y,w,!0),we},environ_get(h,y){J(h,Ge.length*4),J(y,w),P(w+Ge.length*4);let I=F(),C=he(),N=y;for(let ee=0;ee<Ge.length;ee++)I.setUint32(h+ee*4,N,!0),C.set(Ge[ee],N),N+=Ge[ee].byteLength;return we},clock_time_get(h,y,I){return J(I,8),F().setBigUint64(I,v,!0),we},clock_res_get(h,y){return J(y,8),F().setBigUint64(y,1000000n,!0),we},random_get(h,y){return J(h,y),k("bytesHashed",y),V(he().subarray(h,h+y)),we},proc_exit(h){throw new At(h)},fd_prestat_get(h,y){J(y,8);let I=Z.get(h);if(I===void 0||I.kind!=="preopen")return ze;let C=F();return C.setUint8(y,0),C.setUint32(y+4,ue(I.path).byteLength,!0),we},fd_prestat_dir_name(h,y,I){J(y,I);let C=Z.get(h);if(C===void 0||C.kind!=="preopen")return ze;let N=ue(C.path);return N.byteLength>I?rn:(he().set(N,y),we)},path_open(h,y,I,C,N,ee,ye,q,le){J(le,4);let _e=Z.get(h);if(_e===void 0||_e.kind!=="preopen")return ze;let ve=new TextDecoder().decode(je(I,C)),Ce=H(_e.path,ve);if(Ce===null||Ce.length===0)return rn;let a=(N&1)!==0,Qe=(N&8)!==0,Pe=W.get(Ce);if(Pe===void 0&&!a)return It;P(64+(Pe===void 0?Ce.length*2+64:0)),(Qe||Pe===void 0)&&W.set(Ce,new Uint8Array(0));let Y=Ee++;return Z.set(Y,{kind:"file",path:Ce,writable:!0,offset:0,append:(q&1)!==0,data:new Uint8Array(0)}),F().setUint32(le,Y,!0),we},fd_read(h,y,I,C){J(C,4);let N=Z.get(h);if(N===void 0||N.kind==="preopen")return ze;let ee=se(y,I,!0);if(ee===null)return rn;let ye=F(),q=he(),le=0;for(let _e=0;_e<I;_e++){let ve=ee.getUint32(_e*8,!0),Ce=ee.getUint32(_e*8+4,!0),a=Q(N),Qe=Math.max(0,a.byteLength-N.offset),Pe=Math.min(Ce,Qe);Pe>0&&(k("casBytes",Pe),P(Pe),q.set(a.subarray(N.offset,N.offset+Pe),ve),N.offset+=Pe,le+=Pe)}return ye.setUint32(C,le,!0),we},fd_write(h,y,I,C){J(C,4);let N=Z.get(h);if(N===void 0||N.kind==="preopen")return ze;if(!N.writable)return Zt;if(!se(y,I))return rn;let ee=F(),ye=he(),q=0;for(let le=0;le<I;le++){let _e=ee.getUint32(y+le*8,!0),ve=ee.getUint32(y+le*8+4,!0),Ce=ye.subarray(_e,_e+ve);if(k("casBytes",Ce.length),P(Ce.length),h===1)Ce.length>0&&(P(32),de.push(new Uint8Array(Ce)));else if(h===2)Ce.length>0&&(P(32),Te.push(new Uint8Array(Ce)));else{let a=Q(N),Qe=N.append===!0?a.length:N.offset,Pe=Qe+Ce.length,Y=D(N.path,a,Pe);Y.set(Ce,Qe),W.set(N.path,Y),N.offset=Pe}q+=Ce.length}return ee.setUint32(C,q,!0),we},fd_seek(h,y,I,C){J(C,8);let N=Z.get(h);if(N===void 0||N.kind!=="file")return ze;let ee=Q(N).byteLength,ye;if(I===0)ye=Number(y);else if(I===1)ye=N.offset+Number(y);else if(I===2)ye=ee+Number(y);else return rn;return!Number.isSafeInteger(ye)||ye<0?rn:(N.offset=ye,F().setBigUint64(C,BigInt(ye),!0),we)},fd_tell(h,y){J(y,8);let I=Z.get(h);return I===void 0||I.kind!=="file"?ze:(F().setBigUint64(y,BigInt(I.offset),!0),we)},fd_fdstat_get(h,y){J(y,24);let I=Z.get(h);if(I===void 0)return ze;let C=F();return C.setUint8(y,I.kind==="preopen"?Vr:Rt),C.setUint16(y+2,0,!0),C.setBigUint64(y+8,0xffffffffffffffffn,!0),C.setBigUint64(y+16,0xffffffffffffffffn,!0),we},fd_filestat_get(h,y){J(y,64);let I=Z.get(h);if(I===void 0)return ze;let C=F();return he().fill(0,y,y+64),C.setBigUint64(y,0n,!0),C.setBigUint64(y+8,BigInt(h),!0),C.setUint8(y+16,I.kind==="preopen"?Vr:Rt),C.setBigUint64(y+24,1n,!0),C.setBigUint64(y+32,I.kind==="file"?BigInt(Q(I).byteLength):0n,!0),C.setBigUint64(y+40,v,!0),C.setBigUint64(y+48,v,!0),C.setBigUint64(y+56,v,!0),we},path_filestat_get(h,y,I,C,N){J(N,64);let ee=Z.get(h);if(ee===void 0||ee.kind!=="preopen")return ze;let ye=new TextDecoder().decode(je(I,C)),q=H(ee.path,ye);if(q===null)return rn;let le=W.get(q);if(le===void 0)return It;let _e=F();return he().fill(0,N,N+64),_e.setUint8(N+16,Rt),_e.setBigUint64(N+24,1n,!0),_e.setBigUint64(N+32,BigInt(le.byteLength),!0),_e.setBigUint64(N+40,v,!0),_e.setBigUint64(N+48,v,!0),_e.setBigUint64(N+56,v,!0),we},path_unlink_file(h,y,I){let C=Z.get(h);if(C===void 0||C.kind!=="preopen")return ze;let N=new TextDecoder().decode(je(y,I)),ee=H(C.path,N);return ee===null?rn:W.delete(ee)?we:It},fd_close(h){return h<=3||!Z.has(h)?ze:(Z.delete(h),we)},fd_pread(h,y,I,C,N){if(J(N,4),C<0n||C>BigInt(Number.MAX_SAFE_INTEGER))return rn;let ee=Z.get(h);if(ee===void 0||ee.kind==="preopen")return ze;let ye=se(y,I,!0);if(ye===null)return rn;let q=F(),le=he(),_e=Q(ee),ve=Number(C),Ce=0;for(let a=0;a<I;a++){let Qe=ye.getUint32(a*8,!0),Pe=ye.getUint32(a*8+4,!0),Y=Math.max(0,_e.byteLength-ve),ie=Math.min(Pe,Y);ie>0&&(k("casBytes",ie),P(ie),le.set(_e.subarray(ve,ve+ie),Qe),ve+=ie,Ce+=ie)}return q.setUint32(N,Ce,!0),we},fd_pwrite(h,y,I,C,N){if(J(N,4),C<0n||C>BigInt(Number.MAX_SAFE_INTEGER))return rn;let ee=Z.get(h);if(ee===void 0||ee.kind!=="file")return ze;if(!ee.writable)return Zt;if(!se(y,I))return rn;let ye=F(),q=he(),le=Number(C),_e=0;for(let ve=0;ve<I;ve++){let Ce=ye.getUint32(y+ve*8,!0),a=ye.getUint32(y+ve*8+4,!0),Qe=q.subarray(Ce,Ce+a);k("casBytes",Qe.length),P(Qe.length);let Pe=le+Qe.length,Y=D(ee.path,Q(ee),Pe);Y.set(Qe,le),W.set(ee.path,Y),le=Pe,_e+=Qe.length}return ye.setUint32(N,_e,!0),we},fd_filestat_set_size(h,y){let I=Z.get(h);if(I===void 0||I.kind!=="file")return ze;if(!I.writable)return Zt;if(y<0n||y>BigInt(Number.MAX_SAFE_INTEGER))return rn;let C=Number(y),N=Q(I);return C<=N.byteLength?(P(C),W.set(I.path,N.slice(0,C))):D(I.path,N,C),we},fd_readdir(h,y,I,C,N){if(J(y,I),J(N,4),C<0n||C>BigInt(Number.MAX_SAFE_INTEGER))return rn;let ee=Z.get(h);if(ee===void 0||ee.kind!=="preopen")return ze;for(let a of W.keys())P(a.length*2+24);let ye=ee.path==="/"?"":ee.path.replace(/^\/+|\/+$/gu,"")+"/",q=[...W.keys()].filter(a=>a.startsWith(ye)).map(a=>a.slice(ye.length)).filter(a=>a.length>0&&!a.includes("/")).sort(),le=F(),_e=he(),ve=0,Ce=Number(C);for(let a=Ce;a<q.length;a++){let Qe=ue(q[a]),Pe=24+Qe.byteLength;if(ve+Pe>I)break;le.setBigUint64(y+ve,BigInt(a+1),!0),le.setBigUint64(y+ve+8,BigInt(a+1),!0),le.setUint32(y+ve+16,Qe.byteLength,!0),le.setUint8(y+ve+20,Rt),_e.set(Qe,y+ve+24),ve+=Pe}return le.setUint32(N,ve,!0),we},path_rename(h,y,I,C,N,ee){let ye=Z.get(h),q=Z.get(C);if(ye===void 0||ye.kind!=="preopen"||q===void 0||q.kind!=="preopen")return ze;let le=H(ye.path,new TextDecoder().decode(je(y,I))),_e=H(q.path,new TextDecoder().decode(je(N,ee)));if(le===null||_e===null)return rn;let ve=W.get(le);return ve===void 0?It:(W.delete(le),W.set(_e,ve),we)},path_remove_directory(){return we},fd_advise(){return we},fd_sync(){return we},fd_datasync(){return we},path_create_directory(){return we},poll_oneoff(){return ai}},g=new Map,R={},j=1,z=t.casPartition??"public",K={open(h,y){if(t.cas===void 0)throw new Error("WASI_PAGES_CAS_REQUIRED");P(64);let I=h>=0?t.pageRoots?.[h]??null:null,C=I!==null?en(I)??I:null,N=y===16384?16384:y===65536?65536:4096,ee=new vr({dbRoot:C,cas:t.cas,partition:z,pageSize:N,onMissingCas:q=>{throw new Error(`WASI_PAGES_MISSING_CAS:${q}`)}}),ye=j++;return g.set(ye,ee),ye},size(h){let y=g.get(h);return y===void 0?-1:y.byteLength},read(h,y,I,C){if(J(I,C),y<0)return-1;let N=g.get(h);if(N===void 0)return-1;let ee=C<=0?0:Math.ceil(C/N.pageSize);k("pageReads",ee);let ye=he().subarray(I,I+C);return P(ye.byteLength),N.readInto(y,ye)?C:-1},write(h,y,I,C){if(J(I,C),y<0)return-1;let N=g.get(h);if(N===void 0)return-1;let ee=C<=0?0:Math.ceil(C/N.pageSize);k("pageWrites",ee);let ye=he().subarray(I,I+C);return P(ye.byteLength+(ye.byteLength===0?0:Math.ceil((y%N.pageSize+ye.byteLength)/N.pageSize)*(N.pageSize+64))),N.writeFrom(y,ye),C},truncate(h,y){if(y<0)return-1;let I=g.get(h);return I===void 0?-1:(k("pageWrites",1),P(64),I.truncate(y),0)},commit(h,y){y!==0&&J(y,64);let I=g.get(h);if(I===void 0)return-1;k("pageWrites",1),P(I.dirtyPageCount*(I.pageSize+128)+128);let C=I.commit();return R[h]=C,y>0&&he().set(ue(C),y),C.length},close(h){return g.delete(h)?0:-1}},X={wasi_snapshot_preview1:l,[wr]:K};Xa(f,X);let te;try{te=await no(f,X)}catch(h){throw h instanceof WebAssembly.RuntimeError?new Ne("wasi:trap",h.message,{cause:h}):h}let re=te.exports;if(!(re.memory instanceof WebAssembly.Memory))throw new Ne("wasi:module_rejected","WASI_MEMORY_EXPORT_REQUIRED");if(re.memory.buffer.byteLength>r)throw new Ne("wasi:memory_limit",`WASI_MEMORY_LIMIT_EXCEEDED:${String(re.memory.buffer.byteLength)}>${String(r)}`);if(typeof re._start!="function")throw new Ne("wasi:module_rejected","WASI_START_EXPORT_REQUIRED");Ue.current=re.memory;let pe=re[lt]instanceof WebAssembly.Global?re[lt]:null,G=re[dt]instanceof WebAssembly.Global?re[dt]:null,ce=re[xo]instanceof WebAssembly.Global?re[xo]:null,fe=()=>{if(ce!==null&&ce.value!==0)throw new kn("wasi: the host refused to grow memory below the module maximum")},Fe=BigInt(Math.max(1,o));pe!==null&&(pe.value=Fe),G!==null&&(G.value=0);let qe=0;try{re._start()}catch(h){if(fe(),h instanceof At)qe=h.code;else throw S.stuck?new Error(`WASI_WATCHDOG_TIMEOUT:${String(t.maxWallMs)}ms`,{cause:h}):h instanceof st||pe!==null&&typeof pe.value=="bigint"&&pe.value<0n?u(h):G!==null&&typeof G.value=="number"&&G.value>bo?new wo:h instanceof WebAssembly.RuntimeError?new Ne("wasi:trap",h.message,{cause:h}):h}if(fe(),pe!==null&&typeof pe.value=="bigint"){let h=Number(Fe-pe.value);h>0&&S.chargeResource("wasmOps",h,0)}if(re.memory.buffer.byteLength>r)throw new Ne("wasi:memory_limit",`WASI_MEMORY_LIMIT_EXCEEDED:${String(re.memory.buffer.byteLength)}>${String(r)}`);let Be=h=>{let y=0;for(let N of h)y+=N.byteLength;P(y);let I=new Uint8Array(y),C=0;for(let N of h)I.set(N,C),C+=N.byteLength;return I};P(W.size*32);let Fn=Object.fromEntries([...W.entries()].sort(Wn));return{exitCode:qe,stdout:Be(de),stderr:Be(Te),files:Fn,committedPageRoots:R,usage:S.usage(),viaJet:!1}}var Ya=new Set(["args","env","intentId","authorTimestampMs","pageRoots"]),Qa=t=>t!==null&&typeof t=="object"&&!Array.isArray(t),er=t=>typeof t=="string"&&!t.includes("\0");function Lu(t){if(!Qa(t)||Object.keys(t).length!==Ya.size||Object.keys(t).some(r=>!Ya.has(r)))throw new Ne("wasi:invalid_input","WASI_PROCESS_PARAMS_INVALID");if(!Array.isArray(t.args)||!t.args.every(er)||!Qa(t.env)&&!Array.isArray(t.env)||!er(t.intentId)||t.intentId.length===0||!Number.isSafeInteger(t.authorTimestampMs)||t.authorTimestampMs<0||!Array.isArray(t.pageRoots)||t.pageRoots.length>256||!t.pageRoots.every(r=>r===null||typeof r=="string"&&r.length>0&&r!=="files"&&r!=="stdin"))throw new Ne("wasi:invalid_input","WASI_PROCESS_PARAMS_INVALID");let n=(Array.isArray(t.env)?t.env:Object.entries(t.env)).map(r=>{if(!Array.isArray(r)||r.length!==2||!er(r[0])||r[0].length===0||r[0].includes("=")||!er(r[1]))throw new Ne("wasi:invalid_input","WASI_PROCESS_ENV_INVALID");return[r[0],r[1]]});if(new Set(n.map(r=>r[0])).size!==n.length)throw new Ne("wasi:invalid_input","WASI_PROCESS_ENV_INVALID");return{args:[...t.args],env:Object.fromEntries(n),intentId:t.intentId,authorTimestampMs:t.authorTimestampMs,pageRoots:[...t.pageRoots]}}function li(t){let e=Object.entries(t.committedPageRoots).sort(Wn),n=new Map(_t.map(r=>[r,BigInt(t.usage[r])]));return{bytes:tt(new Map([["format",t.format],["exitCode",BigInt(t.exitCode)],["stdoutRef",t.stdoutRef],["stderrRef",t.stderrRef],["filesRef",t.filesRef],["committedPageRoots",new Map(e)],["usage",n]])),links:[...new Set([t.stdoutRef,t.stderrRef,t.filesRef,...e.map(([,r])=>r)].map(We))].sort()}}function ju(t){let e=vi(t,_i);if(!(e instanceof Map)||e.size!==7||e.get("format")!=="chronolog-wasi-process-result/v1")throw new Error("WASI_PROCESS_RESULT_INVALID");let n=e,r=n.get("exitCode"),o=n.get("committedPageRoots"),i=n.get("usage"),s=n.get("stdoutRef"),d=n.get("stderrRef"),c=n.get("filesRef");if(typeof r!="bigint"||r<-2147483648n||r>2147483647n||typeof s!="string"||typeof d!="string"||typeof c!="string"||!(o instanceof Map)||!(i instanceof Map)||i.size!==_t.length)throw new Error("WASI_PROCESS_RESULT_INVALID");for(let S of[s,d,c])We(S);let u=[];for(let[S,k]of o){if(typeof S!="string"||!/^[1-9][0-9]*$/u.test(S)||!Number.isSafeInteger(Number(S))||typeof k!="string")throw new Error("WASI_PROCESS_RESULT_INVALID");We(k),u.push([S,k])}let f=Object.fromEntries(_t.map(S=>{let k=i.get(S);if(typeof k!="bigint"||k<0n||k>BigInt(Number.MAX_SAFE_INTEGER))throw new Error("WASI_PROCESS_RESULT_INVALID");return[S,Number(k)]})),b={format:"chronolog-wasi-process-result/v1",exitCode:Number(r),stdoutRef:s,stderrRef:d,filesRef:c,committedPageRoots:Object.fromEntries(u),usage:f};if(!Mt(t,li(b).bytes))throw new Error("WASI_PROCESS_RESULT_NONCANONICAL");return b}async function Op(t,e,n="public"){let r=en(e)??e,o=await t.get(r,n);if(o===null)throw new Error(`WASI_PROCESS_RESULT_MISSING:${r}`);let i=ju(o.bytes),s=li(i).links;if(o.links.length!==s.length||o.links.some((d,c)=>d!==s[c]))throw new Error("WASI_PROCESS_RESULT_LINKS_INVALID");return i}var qu=yt()(["validateResult"]);function Tp(t={}){gt(t,qu,"createWasiProcessRunner");let{validateResult:e}=t,n=new Map,r=0,o=async(i,s,d)=>{let c=`${s}:${d}`,u=n.get(c);if(u!==void 0)return n.delete(c),n.set(c,u),u.module;let f={module:ui(i,{metering:"bytecode",sovereign:!0,maxMemoryBytes:d}),sourceBytes:i.byteLength};if(f.sourceBytes<=16*1024*1024)for(n.set(c,f),r+=f.sourceBytes;n.size>8||r>16*1024*1024;){let b=n.entries().next().value;n.delete(b[0]),r-=b[1].sourceBytes}try{return await f.module}catch(b){throw n.get(c)===f&&(n.delete(c),r-=f.sourceBytes),b}};return async(i,s,d,c)=>{let u=Gt(n,d,()=>null);if(i.profile!=="wasi-proc-v2"||i.verifiable!==!0)throw new Ne("wasi:invalid_input","WASI_PROCESS_PROFILE_INVALID");let f=Lu(i.params),{maxMemoryBytes:b,maxFuel:S}=i.limits;if(!Number.isSafeInteger(b)||b<65536||!Number.isSafeInteger(S)||S<=0)throw new Ne("wasi:invalid_input","WASI_PROCESS_LIMITS_INVALID");let k=i.fn,M=Object.fromEntries(Object.entries(s));if(Object.keys(M).length!==i.inputs.length||i.inputs.some(F=>!Object.hasOwn(M,F.name)||"ref"in F&&M[F.name]!==F.ref))throw new Ne("wasi:invalid_input","WASI_PROCESS_INPUT_BINDING_INVALID");let P=new Set(f.pageRoots.filter(F=>F!==null));if(Object.keys(M).some(F=>F!=="files"&&F!=="stdin"&&!P.has(F))||[...P].some(F=>!Object.hasOwn(M,F)))throw new Ne("wasi:invalid_input","WASI_PROCESS_INPUTS_INVALID");for(let F of Object.values(M))We(F);let D=b,V=F=>{if(!Number.isSafeInteger(F)||F<0||F>D)throw new Ne("wasi:input_limit","WASI_PROCESS_INPUT_LIMIT");D-=F};V(ue(f.intentId).byteLength);for(let F of f.args)V(ue(F).byteLength+5);for(let[F,he]of Object.entries(f.env))V(ue(`${F}=${he}`).byteLength+5);let W=c==="public"?"public":"any",de=async(F,he)=>{let J=We(F),se;try{se=await at(u,J,W,{canonical:!0,maxBytes:D})}catch(je){throw je instanceof Error&&je.message==="CAS_BLOB_READ_LIMIT_EXCEEDED"?new Ne("wasi:input_limit","WASI_PROCESS_INPUT_LIMIT",{cause:je}):je instanceof Error&&je.message==="CAS_BLOB_CANONICAL_INVALID"?new Ne("wasi:invalid_input",je.message,{cause:je}):je}if(se===null)throw new Qt(J,he);return V(se.byteLength),se},Te=await de(k,"program"),Ye=Object.hasOwn(M,"stdin")?await de(M.stdin,"stdin"):new Uint8Array,Z=[];if(Object.hasOwn(M,"files")){let F=await u.get(We(M.files),W);if(F===null)throw new Qt(We(M.files),"files");V(F.bytes.byteLength);let{tree:he,canonicalTree:J}=(()=>{try{let se=xr(F.bytes);return{tree:se,canonicalTree:mo(se)}}catch(se){throw se instanceof hi||se instanceof Error&&/^(?:TREE_|CAS_PATH_INVALID:|CAS_REF_INVALID:)/u.test(se.message)?new Ne("wasi:invalid_input",se.message,{cause:se}):se}})();if(!Mt(F.bytes,J.bytes)||F.links.length!==J.links.length||F.links.some((se,je)=>se!==J.links[je]))throw new Ne("wasi:invalid_input","WASI_PROCESS_FILES_TREE_INVALID");for(let[se,je]of Object.entries(he.entries).sort(Wn)){if(!er(se)||Bn(se)!==se)throw new Ne("wasi:invalid_input",`WASI_PROCESS_PATH_INVALID:${se}`);V(ue(se).byteLength),Z.push([se,await de(je,se)])}}let Ee=Gt(n,u.createOverlay(),()=>null),Ue=Ee.beginBatch();try{let F=new Set;for(let G of P){let ce=We(M[G]);if(!F.has(ce)){F.add(ce);try{let fe=await ho(u,ce,W,{maxBytes:D});V(fe.bytes);for(let Fe of fe.nodes)Ee.putSync(Fe.bytes,Fe.links,c)}catch(fe){throw fe instanceof Error&&fe.message==="MERKLE_PAGE_GRAPH_LIMIT_EXCEEDED"?new Ne("wasi:input_limit","WASI_PROCESS_INPUT_LIMIT",{cause:fe}):fe instanceof Error&&/^(?:MERKLE_PAGE_GRAPH_INVALID|MERKLE_PAGE_MANIFEST_INVALID)$/u.test(fe.message)?new Ne("wasi:invalid_input",fe.message,{cause:fe}):fe}}}let he=nn(bn(Te)),J=await o(Te,he,b),se=await $a({wasmBytes:Te,programHash:he,precompiledModule:J,args:f.args,env:f.env,stdin:Ye,files:Object.fromEntries(Z),intentId:f.intentId,authorTimestampMs:f.authorTimestampMs,pageRoots:f.pageRoots.map(G=>G===null?null:M[G]),cas:Ee,casPartition:c,maxMemoryBytes:b,maxFuel:S,maxHostBytes:b,sovereign:!0,metering:"bytecode",auditMode:!0}),je=b,He=G=>{if(!Number.isSafeInteger(G)||G<0||G>je)throw new Ne("wasi:output_limit","WASI_PROCESS_OUTPUT_LIMIT");je-=G},Ge=G=>He(G.byteLength+Math.max(1,Math.ceil(G.byteLength/65536))*128);He(512),Ge(se.stdout),Ge(se.stderr);let U=Object.entries(se.files),w=G=>tt(BigInt(G)).byteLength,H=tt(Ke("0".repeat(64))).byteLength,Q=mo({format:"chronolog-tree/v1",entries:{}}).bytes.byteLength-1+w(U.length);for(let[G,ce]of U){let fe=ue(G).byteLength;if(Q+=w(fe)+fe+H,Q>Ut)throw new Ne("wasi:output_limit","WASI_PROCESS_OUTPUT_TREE_LIMIT");He(fe+128),Ge(ce)}He(Object.keys(se.committedPageRoots).length*128);let v=new Set(Object.values(se.committedPageRoots));for(let G of v)try{let ce=await ho(Ee,G,c,{maxBytes:je});He(ce.bytes)}catch(ce){throw ce instanceof Error&&ce.message==="MERKLE_PAGE_GRAPH_LIMIT_EXCEEDED"?new Ne("wasi:output_limit","WASI_PROCESS_OUTPUT_LIMIT",{cause:ce}):ce}let l=await Ht(Ee,se.stdout,c),g=await Ht(Ee,se.stderr,c),R=await _r(Ee,se.files,c),j=await Ee.get(We(R.ref),c);if(j===null)throw new Error("WASI_PROCESS_OUTPUT_FILES_MISSING");let z=(G,ce)=>1+w(G)+G+w(ce)+ce*34;if(z(j.bytes.byteLength,j.links.length)>Ut+65536)throw new Ne("wasi:output_limit","WASI_PROCESS_OUTPUT_TREE_LIMIT");let K={format:"chronolog-wasi-process-result/v1",exitCode:se.exitCode,stdoutRef:Ke(l.hash),stderrRef:Ke(g.hash),filesRef:R.ref,committedPageRoots:Object.fromEntries(Object.entries(se.committedPageRoots).map(([G,ce])=>[G,Ke(ce)])),usage:se.usage},X=li(K);if(X.bytes.byteLength>Ut||z(X.bytes.byteLength,X.links.length)>Ut+65536)throw new Ne("wasi:output_limit","WASI_PROCESS_OUTPUT_RESULT_LIMIT");e?.(K);let te=await Ee.put(X.bytes,X.links,c),re=new Set,pe=async G=>{if(re.has(G))return;re.add(G);let ce=await Ee.get(G,c);if(ce===null)throw new Error(`WASI_PROCESS_OUTPUT_MISSING:${G}`);for(let fe of ce.links)await pe(fe);await u.put(ce.bytes,ce.links,c)};return await pe(te),Ke(te)}finally{Ee.rollbackBatch(Ue)}}}export{Bu as a,Er as b,uc as c,Vu as d,Wu as e,Gu as f,vt as g,Ku as h,Ju as i,zu as j,Ms as k,gc as l,_l as m,vl as n,Kt as o,Kd as p,Jd as q,zd as r,Aa as s,tu as t,ti as u,ri as v,Va as w,ou as x,iu as y,su as z,cu as A,$t as B,Yt as C,Ha as D,Ne as E,Qt as F,Eu as G,Iu as H,ep as I,Ga as J,np as K,si as L,up as M,Au as N,lp as O,Tu as P,vp as Q,Ka as R,Nu as S,ui as T,$a as U,Lu as V,ju as W,Op as X,Tp as Y};
/*! Bundled license information:

@noble/curves/abstract/curve.js:
@noble/curves/abstract/der.js:
@noble/curves/abstract/weierstrass.js:
@noble/curves/nist.js:
  (*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) *)
*/

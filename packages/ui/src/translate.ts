/**
 * From the terms of a Lean export, which a proof checker has read, to a JavaScript module that computes the same (`Lean`). This is trusted, and nothing else between the
 * checked page and the browser is: Lean's compiler is not, and neither is what turned the author's text into terms.
 *
 * Everything is computed when it is needed. So proofs and types never are, and don't have to be told apart from the rest.
 *   a function               a JavaScript function of one argument
 *   a constructor            { c: its number, f: its fields }
 *   Nat, String, ByteArray   a bigint, a string, a Uint8Array
 *   anything put off         a `Later`, which `now` computes once
 */
import { isName, isTerm, learn, rowsOf, type LeanExpr } from './lean-export.js'


/** Something that Lean computes. Only `read` says what is in it. */
export type Value = unknown
/**
 * Plain data: what a value is outside of Lean.
 *   Nat, Int           a number, or its digits as a text where a number isn't exact any more
 *   String, Bool       the same; List: an array; Option: null or what is in it; a pair: an array of two
 *   ByteArray          its hex digits
 *   a structure        an object with its fields
 *   anything else      the name of its constructor, or an array of that and its fields if any of its constructors has fields
 */
export type Data = string | number | boolean | null | readonly Data[] | { readonly [field: string]: Data }
/** The module that `translate` makes. */
export interface Lean {
  /** What was asked for, by its name in Lean. */
  readonly roots: Readonly<Record<string, Value>>
  readonly now: (x: Value) => Value
  readonly call: (f: Value, ...xs: readonly Value[]) => Value
  /** A value of one of the `types`: which constructor it is of, and its fields in their order. An export doesn't keep their names. */
  readonly read: (type: string, x: Value) => [is: string, ...fields: Value[]]
  readonly make: (type: string, is: string, ...fields: readonly Value[]) => Value
  /** A value as plain data (`Data`), by the name of its form. */
  readonly out: (form: string, x: Value) => Data
  /** And back. Throws `NOT_OF_ITS_FORM` for anything that `out` wouldn't have given. */
  readonly into: (form: string, x: unknown) => Value
  readonly list: (xs: readonly Value[]) => Value
  readonly items: (l: Value) => Value[]
  /** What a `ByteArray` holds. */
  readonly bytesOf: (b: Value) => Uint8Array
}

const NATS: Readonly<Record<string, string>> = {
  'Nat.add': 'a+b', 'Nat.sub': 'a<b?0n:a-b', 'Nat.mul': 'a*b', 'Nat.div': 'b===0n?0n:a/b', 'Nat.mod': 'b===0n?a:a%b', 'Nat.pow': 'a**b',
  'Nat.beq': 'bool(a===b)', 'Nat.ble': 'bool(a<=b)', 'Nat.decEq': 'decided(a===b)', 'Nat.decLe': 'decided(a<=b)', 'Nat.decLt': 'decided(a<b)',
  'Nat.land': 'a&b', 'Nat.lor': 'a|b', 'Nat.xor': 'a^b', 'Nat.shiftLeft': 'a<<b', 'Nat.shiftRight': 'a>>b',
}
/** What Lean's own library says of these goes through each byte or element, one by one. The results are the same: a test computes them both ways. */
export const QUICK: Record<string, string> = {
  'String.append': 'a=>b=>now(a)+now(b)', 'String.decEq': 'a=>b=>decided(now(a)===now(b))',
  'String.length': 's=>BigInt([...now(s)].length)',
  'String.startsWith': 's=>p=>bool(now(s).startsWith(now(p)))',
  'String.endsWith': 's=>p=>bool(now(s).endsWith(now(p)))',
  'String.contains': 's=>c=>bool(now(s).includes(String.fromCodePoint(Number(number(field(now(c),0))))))',
  'String.toNat?': 's=>{const t=now(s);return /^[0-9]+$/.test(t)?{c:1,f:[BigInt(t)]}:{c:0,f:[]};}',
  'ByteArray.size': 'a=>BigInt(bytesOf(a).length)', 'ByteArray.append': 'a=>b=>joined(bytesOf(a),bytesOf(b))', 'ByteArray.push': 'a=>x=>joined(bytesOf(a),[Number(number(x))])',
  'ByteArray.toList': 'a=>now(list(Array.from(bytesOf(a),byte)))',
  // Lists: used by the second computation too (`LOOPS`)
  'List.length': '_=>l=>BigInt(items(l).length)', 'List.map': '_=>_=>f=>l=>now(list(items(l).map(x=>later(()=>now(f)(x)))))',
  'List.find?': '_=>p=>l=>{for(l=now(l);l.c===1;l=now(l.f[1]))if(now(now(p)(l.f[0])).c===1)return {c:1,f:[l.f[0]]};return {c:0,f:[]};}',
  'List.all': '_=>l=>p=>{for(l=now(l);l.c===1;l=now(l.f[1]))if(now(now(p)(l.f[0])).c===0)return bool(false);return bool(true);}',
}
/** The same for the libraries of `lean` and more of Lean's lists. */
Object.assign(QUICK, {
  'List.foldr': '_=>_=>f=>z=>l=>{const xs=items(l);let r=z;for(let i=xs.length;i-->0;)r=now(now(f)(xs[i]))(r);return now(r);}',
  'List.foldl': '_=>_=>f=>z=>l=>{let r=z;for(l=now(l);l.c===1;l=now(l.f[1]))r=now(now(f)(r))(l.f[0]);return now(r);}',
  'List.filter': '_=>p=>l=>now(list(items(l).filter(x=>now(now(p)(x)).c===1)))',
  'List.filterMap': '_=>_=>f=>l=>now(list(items(l).map(x=>now(now(f)(x))).filter(x=>x.c===1).map(x=>x.f[0])))',
  'List.append': '_=>a=>b=>now(items(a).reduceRight((r,x)=>({c:1,f:[x,r]}),b))',
  'List.flatten': '_=>l=>now(list(items(l).flatMap(items)))',
  'List.reverse': '_=>l=>now(list(items(l).reverse()))',
  'List.any': '_=>l=>p=>{for(l=now(l);l.c===1;l=now(l.f[1]))if(now(now(p)(l.f[0])).c===1)return bool(true);return bool(false);}',
  'List.elem': '_=>eq=>a=>l=>{const is=now(eq);for(l=now(l);l.c===1;l=now(l.f[1]))if(now(now((is.f?is.f[0]:is))(a)(l.f[0])).c===1)return bool(true);return bool(false);}',
  'Ui.holds': 's=>q=>bool(now(s).includes(now(q)))', 'Ui.upTo': 'a=>b=>bool(compare(now(a),now(b))<=0)',
  'Ui.sorted': '_=>le=>l=>now(list(items(l).sort((a,b)=>now(now(now(le)(a))(b)).c===1?(now(now(now(le)(b))(a)).c===1?0:-1):1)))',
})
const TEXTS: Readonly<Record<string, string>> = { 'String.ofList': 'l=>textOf(l)', 'String.toList': 's=>now(listOf(now(s)))' }
const FORMS: Readonly<Record<string, readonly number[]>> = {
  Bool: [0, 0], List: [0, 2], Option: [0, 1], Decidable: [2], Fin: [2], BitVec: [1], UInt8: [1], UInt32: [1], Char: [2], Array: [1], ByteArray: [1], String: [2], Nat: [0, 1],
}
/** All that is made or read by hand here, by its name. A log has to know that these mean in a release what they mean in Lean's library (`lean-program spec`). */
export const KNOWN: readonly string[] = [...new Set([...Object.keys(NATS), ...Object.keys(QUICK).filter(n => !n.startsWith('Ui.')), ...Object.keys(TEXTS), ...Object.keys(FORMS), 'Nat.zero', 'Nat.succ', 'String.ofByteArray',
  'Bool.true', 'Bool.false', 'Int', 'Prod', 'Except', 'Quot.mk', 'Quot.lift', 'propext', 'Quot.sound', 'Classical.choice'])]
const RUNTIME = `
class Later { constructor(f) { this.f = f; this.v = undefined; } }
export const now = x => {
  if (!(x instanceof Later)) return x;
  if (x.f !== null) { const f = x.f; x.f = again; try { x.v = now(f()); } catch (e) { x.f = f; throw e; } x.f = null; }
  return x.v;
};
const again = () => { throw new Error('This needs itself'); };
const later = f => new Later(f);
const none = () => { throw new Error('There is no such case'); };
const field = (x, i) => now(open(now(x)).f[i]);
export const call = (f, ...xs) => xs.reduce((g, x) => now(now(g)(x)), now(f));
export const list = xs => xs.reduceRight((rest, x) => ({ c: 1, f: [x, rest] }), { c: 0, f: [] });
export const items = l => { const out = []; for (l = now(l); l.c === 1; l = now(l.f[1])) out.push(l.f[0]); return out; };
const formOf = type => { if (!Object.hasOwn(forms, type)) throw new Error(type + " wasn't asked for"); return forms[type]; };
export const read = (type, x) => { const { c, f } = open(now(x)); return [formOf(type)[c][0], ...f]; };
export const make = (type, is, ...f) => {
  const form = formOf(type), c = form.findIndex(([name]) => name === is);
  if (form[c]?.[1] !== f.length) throw new Error('This is no ' + type + ': ' + is);
  return { c, f };
};
// A character and a byte are a number in a few wrappings, with proofs beside it
const number = x => field(field(field(x, 0), 0), 0), wrapped = n => ({ c: 0, f: [{ c: 0, f: [{ c: 0, f: [n, null] }] }] }), byte = x => wrapped(BigInt(x));
const textOf = l => items(l).map(c => String.fromCodePoint(Number(number(field(c, 0))))).join('');
const listOf = s => list([...s].map(c => ({ c: 0, f: [wrapped(BigInt(c.codePointAt(0))), null] })));
export const bytesOf = b => { b = now(b); return b instanceof Uint8Array ? b : Uint8Array.from(items(field(b.f[0], 0)), x => Number(number(x))); };
const joined = (a, b) => { const out = new Uint8Array(a.length + b.length); out.set(a); out.set(b, a.length); return out; };
// By hand, since a reducer has no TextEncoder
const bytesOfText = s => {
  const out = [];
  for (const ch of s) {
    const n = ch.codePointAt(0);
    if (n < 128) out.push(n); else if (n < 2048) out.push(192 | n >> 6, 128 | n & 63);
    else if (n < 65536) out.push(224 | n >> 12, 128 | n >> 6 & 63, 128 | n & 63); else out.push(240 | n >> 18, 128 | n >> 12 & 63, 128 | n >> 6 & 63, 128 | n & 63);
  }
  return Uint8Array.from(out);
};
// Lean has a proof beside them that they are a text
const textOfBytes = b => {
  b = bytesOf(b);
  let s = '';
  for (let i = 0; i < b.length;) {
    const x = b[i++], more = x < 128 ? 0 : x < 224 ? 1 : x < 240 ? 2 : 3;
    let n = more === 0 ? x : x & 63 >> more;
    for (let k = 0; k < more; k++) n = n << 6 | b[i++] & 63;
    s += String.fromCodePoint(n);
  }
  return s;
};
// The order of the bytes of two texts is that of their characters' numbers
const compare = (a, b) => {
  if (a === b) return 0;
  const x = [...a], y = [...b];
  for (let i = 0; i < x.length && i < y.length; i++) if (x[i] !== y[i]) return x[i].codePointAt(0) - y[i].codePointAt(0);
  return x.length - y.length;
};
// A number, a text or bytes, looked at as what Lean says it is
const open = x => typeof x === 'bigint' ? (x === 0n ? { c: 0, f: [] } : { c: 1, f: [x - 1n] })
  : typeof x === 'string' ? { c: 0, f: [bytesOfText(x), null] } : x instanceof Uint8Array ? { c: 0, f: [{ c: 0, f: [list(Array.from(x, byte))] }] } : x;
const wrong = () => { throw Object.assign(new Error('NOT_OF_ITS_FORM'), { code: 'NOT_OF_ITS_FORM' }); };
const digits = n => n <= 9007199254740991n && n >= -9007199254740991n ? Number(n) : String(n);
const number_ = x => {
  if (Number.isSafeInteger(x) && !Object.is(x, -0)) return BigInt(x);
  if (typeof x !== 'string' || x.length > 1000 || !/^-?[1-9][0-9]*$/.test(x)) return wrong();
  const n = BigInt(x);
  return typeof digits(n) === 'string' ? n : wrong();
};
const outOf = (form, x) => {
  if (form === 'nat') return digits(now(x));
  if (form === 'int') { const { c, f } = now(x); return digits(c === 0 ? now(f[0]) : -1n - now(f[0])); }
  if (form === 'text') return now(x);
  if (form === 'bool') return now(x).c === 1;
  if (form === 'bytes') return Array.from(bytesOf(x), b => b.toString(16).padStart(2, '0')).join('');
  if (form.list) return items(x).map(y => outOf(form.list, y));
  if (form.maybe) { const { c, f } = now(x); return c === 0 ? null : outOf(form.maybe, f[0]); }
  if (form.pair) return now(x).f.map((y, i) => outOf(form.pair[i], y));
  const { fields, cases, plain } = kinds[form.kind], { c, f } = now(x);
  if (fields) return Object.fromEntries(fields.map(([name, of], i) => [name, outOf(of, f[i])]));
  return plain ? cases[c][0] : [cases[c][0], ...cases[c][1].map((of, i) => outOf(of, f[i]))];
};
const intoOf = (form, x) => {
  if (form === 'nat') { const n = number_(x); return n < 0n ? wrong() : n; }
  if (form === 'int') { const n = number_(x); return n < 0n ? { c: 1, f: [-1n - n] } : { c: 0, f: [n] }; }
  if (form === 'text') return typeof x === 'string' && !/[\\uD800-\\uDFFF]/u.test(x) ? x : wrong();
  if (form === 'bool') return typeof x === 'boolean' ? { c: x ? 1 : 0, f: [] } : wrong();
  if (form === 'bytes') return typeof x === 'string' && /^([0-9a-f][0-9a-f])*$/.test(x) ? Uint8Array.from(x.match(/../g) ?? [], b => parseInt(b, 16)) : wrong();
  if (form.maybe) return x === null ? { c: 0, f: [] } : { c: 1, f: [intoOf(form.maybe, x)] };
  if (form.list) return Array.isArray(x) ? list(x.map(y => intoOf(form.list, y))) : wrong();
  if (form.pair) return Array.isArray(x) && x.length === 2 ? { c: 0, f: x.map((y, i) => intoOf(form.pair[i], y)) } : wrong();
  const { fields, cases, plain } = kinds[form.kind];
  if (fields) {
    if (typeof x !== 'object' || x === null || Array.isArray(x) || Object.keys(x).length !== fields.length) return wrong();
    return { c: 0, f: fields.map(([name, of]) => (Object.hasOwn(x, name) ? intoOf(of, x[name]) : wrong())) };
  }
  const is = plain ? x : Array.isArray(x) ? x[0] : wrong(), c = cases.findIndex(([name]) => name === is), rest = plain ? [] : x.slice(1);
  return c < 0 || rest.length !== cases[c][1].length ? wrong() : { c, f: rest.map((y, i) => intoOf(cases[c][1][i], y)) };
};
const named = name => (Object.hasOwn(plainForms, name) ? plainForms[name] : wrong());
export const out = (form, x) => outOf(named(form), x);
export const into = (form, x) => intoOf(named(form), x);
`

interface Ctor { readonly name: number; readonly cidx: number; readonly numParams: number; readonly numFields: number; readonly type: number }
interface Rule { readonly ctor: number; readonly nfields: number; readonly rhs: number }
interface Rec { readonly name: number; readonly all: readonly number[]; readonly numParams: number; readonly numMotives: number; readonly numMinors: number; readonly numIndices: number; readonly rules: readonly Rule[] }
interface Type { readonly name: number; readonly ctors: readonly number[]; readonly numParams: number; readonly numIndices: number; readonly type: number }
interface Decl { readonly kind: string; readonly name: number; readonly value: number; readonly type: number }
const DECLARED = ['axiom', 'def', 'thm', 'opaque', 'quot'] as const
/** A row of a checked program that is no name and no term. */
type Program = { readonly [kind in (typeof DECLARED)[number]]?: Omit<Decl, 'kind'> } & { readonly type?: Type; readonly ctor?: Ctor; readonly rec?: Rec; readonly meta?: { readonly format?: unknown } }

/** How values of a type are written as `Data`. `kind`: by its name among `Forms.kinds`, since a type may be in itself. */
export type Form = 'nat' | 'int' | 'text' | 'bool' | 'bytes' | { readonly list: Form } | { readonly maybe: Form } | { readonly pair: readonly [Form, Form] } | { readonly kind: string }
export type Kind = { readonly fields: readonly (readonly [name: string, of: Form])[] } | { readonly cases: readonly (readonly [name: string, of: readonly Form[]])[]; readonly plain: boolean }
export interface Forms { readonly kinds: Readonly<Record<string, Kind>>; readonly named: Readonly<Record<string, Form>> }

/** A type in terms of the export: a constant, or something of it. `['Ui.Rules.State', 'Board.rules']` is the one applied to the other. */
export type Term = string | readonly [string, ...Term[]]
export interface Asked {
  readonly roots: readonly string[]
  /** Whose constructors `read` and `make` know. */
  readonly types: readonly string[]
  /** What `out` and `into` know, by names of one's own. */
  readonly forms?: Readonly<Record<string, Term>>
}

/** The type of a definition, if that is a constant by itself, and null otherwise. */
export function typeOf(text: string, name: string): string | null {
  const names = [''], rows = rowsOf(text)
  for (const r of rows) if (isName(r)) learn(names, r)
  const at = rows.map(r => (r as Program).def).find(d => d && names[d.name] === name)?.type, of = rows.filter(isTerm).find(r => r.ie === at)?.const?.name
  return of === undefined ? null : names[of]!
}
/** The constant that a term comes down to, such as the rules of the topic in an app's `Ui.Together`. */
export function constantOf(text: string, term: Term): string {
  let is = ''
  translate(text, { roots: [], types: [] }, { constant: { term, tell: name => { is = name } } })
  return is
}
/**
 * Lean's functions on lists go into themselves for each element, and a browser's stack ends at some thousands: a loop stands for each. That is no shortcut that a second computation
 * could do without. The command of a payment has about a thousand bytes, and in Chromium the Guard's twin ran out of stack counting them.
 */
const LOOPS = (name: string): boolean => name.startsWith('List.') || name === 'Ui.sorted'

/** `quick`: false computes texts and bytes as Lean's library says, one by one. `loops`: false computes lists so too, for the test that holds each loop against what Lean says. */
export function translate(text: string, asked: Asked, { quick = true, loops = true, constant }: { readonly quick?: boolean; readonly loops?: boolean; readonly constant?: { readonly term: Term; readonly tell: (name: string) => void } } = {}): { readonly code: string; readonly forms: Forms } {
  const { roots, types } = asked
  const names = [''], exprs: LeanExpr[] = [], decls = new Map<number, Decl>(), ctors = new Map<number, Ctor>(), recs = new Map<number, Rec>(), kinds = new Map<number, Type>()
  for (const row of rowsOf(text)) {
    if (isName(row)) { learn(names, row); continue }
    if (isTerm(row)) { exprs[row.ie] = row; continue }
    const it = row as Program
    if (it.type) kinds.set(it.type.name, it.type)
    else if (it.ctor) ctors.set(it.ctor.name, it.ctor)
    else if (it.rec) recs.set(it.rec.name, it.rec)
    else if (it.meta) { if (it.meta.format !== 'chronolog-lean-program/v1') throw new Error('This is no program of `lean-program`') }
    else for (const kind of DECLARED) { const is = it[kind]; if (is) decls.set(is.name, { ...is, kind }) }
  }
  const byName = new Map<string, number>()
  for (const m of [decls, ctors, recs, kinds]) for (const id of m.keys()) byName.set(names[id]!, id)
  const idOf = (name: string): number => {
    const id = byName.get(name)
    if (id === undefined) throw new Error(`${name} isn't in the program`)
    return id
  }
  // What is made or read by hand above has to be what this version of Lean says it is: the fields of each constructor
  for (const [name, fields] of Object.entries(FORMS)) {
    const t = byName.has(name) ? kinds.get(idOf(name)) : undefined
    if (t && JSON.stringify(t.ctors.map(c => ctors.get(c)!.numFields)) !== JSON.stringify(fields)) throw new Error(`${name} has another form in this version of Lean`)
  }
  const forms = Object.fromEntries(types.map(name => {
    const t = kinds.get(idOf(name))
    if (!t) throw new Error(`${name} is no type of its own`)
    return [name, t.ctors.map(id => [names[id]!.slice(name.length + 1), ctors.get(id)!.numFields])]
  }))

  // ---- What types are, without computing anything: only what a form needs
  const add = (it: LeanExpr): number => exprs.push(it) - 1
  /** The term with what the outermost variables stand for in their place. */
  const placed = (e: number, by: readonly number[], depth = 0): number => {
    const it = exprs[e]!
    if (it.bvar !== undefined) return it.bvar < depth ? e : it.bvar - depth < by.length ? by[it.bvar - depth]! : add({ bvar: it.bvar - by.length })
    if (it.app) return add({ app: { fn: placed(it.app.fn, by, depth), arg: placed(it.app.arg, by, depth) } })
    if (it.mdata) return placed(it.mdata.expr, by, depth)
    if (it.proj) return add({ proj: { ...it.proj, struct: placed(it.proj.struct, by, depth) } })
    if (it.letE) return placed(it.letE.body, [placed(it.letE.value, by, depth), ...by], depth)
    for (const kind of ['lam', 'forallE'] as const) if (it[kind]) return add({ [kind]: { ...it[kind], type: placed(it[kind].type, by, depth), body: placed(it[kind].body, by, depth + 1) } })
    return e
  }
  const apart = (e: number): [number, number[]] => {
    const args: number[] = []
    for (let it = exprs[e]!; it.app || it.mdata; it = exprs[e]!) { if (it.app) args.push(it.app.arg); e = it.app ? it.app.fn : it.mdata!.expr }
    return [e, args.reverse()]
  }
  /** Down to its head: a type, a constructor, or a constant if `keep` says so. */
  const head = (e: number, keep: (id: number) => boolean = () => false): [number, number[]] => {
    for (let [f, args] = apart(e); ; [f, args] = apart(e)) {
      const it = exprs[f]!, join = (g: number, xs: readonly number[]) => xs.reduce((h, x) => add({ app: { fn: h, arg: x } }), g)
      if (it.lam && args.length > 0) e = join(placed(it.lam.body, [args[0]!]), args.slice(1))
      else if (it.letE) e = join(placed(it.letE.body, [it.letE.value]), args)
      else if (it.const && decls.get(it.const.name)?.kind === 'def' && !(args.length === 0 && keep(it.const.name))) e = join(decls.get(it.const.name)!.value, args)
      else if (it.proj) {
        const [g, xs] = head(it.proj.struct), c = exprs[g]!.const && ctors.get(exprs[g]!.const.name)
        if (!c) return [f, args]
        e = join(xs[c.numParams + it.proj.idx]!, args)
      } else return [f, args]
    }
  }
  const term = (t: Term): number => (typeof t === 'string' ? add({ const: { name: idOf(t), us: [] } }) : t.slice(1).reduce((f: number, x) => add({ app: { fn: f, arg: term(x) } }), term(t[0])))
  if (constant) {
    const [f, args] = head(term(constant.term), () => true), id = exprs[f]!.const?.name
    if (id === undefined || args.length > 0) throw new Error(`${JSON.stringify(constant.term)} has to be a definition by itself`)
    constant.tell(names[id]!)
    return { code: '', forms: { kinds: {}, named: {} } }
  }
  /** The names of a structure's fields are those of its projections. */
  const projections = new Map<number, string[]>()
  for (const [id, d] of decls) {
    const name = names[id]!, of = byName.get(name.slice(0, name.lastIndexOf('.')))
    if (d.kind !== 'def' || of === undefined || !kinds.has(of)) continue
    let e = d.value
    while (exprs[e]!.lam) e = exprs[e]!.lam!.body
    const p = exprs[e]!.proj
    if (p && p.typeName === of && exprs[p.struct]!.bvar === 0) (projections.get(of) ?? projections.set(of, []).get(of)!)[p.idx] ??= name.slice(name.lastIndexOf('.') + 1)
  }
  const formKinds: Record<string, Kind> = {}, basic: Readonly<Record<string, Form>> = { Nat: 'nat', Int: 'int', String: 'text', Bool: 'bool', ByteArray: 'bytes' }
  const form = (e: number, why: string): Form => {
    const no = (what: string): never => { throw new Error(`${why} ${what}, so it is no plain data`) }
    const [f, args] = head(e), id = exprs[f]!.const?.name, t = id === undefined ? undefined : kinds.get(id)
    if (id === undefined || !t) return no(exprs[f]!.forallE ? 'has a function in it' : 'has something in it that is no type of data')
    const name = names[id]!
    if (Object.hasOwn(basic, name)) return basic[name]!
    if (inProp(t)) return no('has a proof in it')
    if (name === 'List') return { list: form(args[0]!, why) }
    if (name === 'Prod') return { pair: [form(args[0]!, why), form(args[1]!, why)] }
    if (name === 'Option') { const of = form(args[0]!, why); return typeof of === 'object' && 'maybe' in of ? no('has an Option in an Option') : { maybe: of } }
    if (t.numIndices > 0) return no(`has ${name} in it, which is a family`)
    const params = args.slice(0, t.numParams).map(a => form(a, why)), key = name + (params.length > 0 ? JSON.stringify(params) : '')
    if (Object.hasOwn(formKinds, key)) return { kind: key }
    formKinds[key] = { cases: [], plain: false }
    const cases = t.ctors.map(id => {
      const c = ctors.get(id)!, fields: Form[] = []
      let e = c.type
      const put = [...args.slice(0, c.numParams)]
      for (let i = 0; i < c.numParams + c.numFields; i++) {
        const it = exprs[e]!.forallE!
        if (i >= c.numParams) fields.push(form(it.type, `${names[id]}, field ${i - c.numParams + 1},`))
        // A type that depends on an earlier field finds nothing of use there
        e = placed(it.body, [put[i] ?? add({ sort: 0 })])
      }
      return [names[id]!.slice(name.length + 1), fields] as const
    })
    const called = projections.get(id)
    formKinds[key] = called && cases.length === 1 && cases[0]![1].length > 0
      ? { fields: cases[0]![1].map((of, i) => [called[i] ?? no(`has a field ${i + 1} whose name isn't in the export`), of]) }
      : { cases, plain: cases.every(([, fields]) => fields.length === 0) }
    return { kind: key }
  }
  const out: string[] = [], made = new Map<number, string>(), queue: number[] = []
  const global = (id: number): string => {
    let k = made.get(id)
    if (k === undefined) { made.set(id, k = `k${made.size}`); queue.push(id) }
    return k
  }
  let fresh = 0

  /** What a term is once it is computed. */
  const value = (e: number, env: readonly string[]): string => {
    const it = exprs[e]!
    if (it.bvar !== undefined) return `now(${env[env.length - 1 - it.bvar]})`
    if (it.natVal !== undefined) return `${it.natVal}n`
    if (it.strVal !== undefined) return JSON.stringify(it.strVal)
    if (it.sort !== undefined || it.forallE) return 'null'
    if (it.const) return `now(${global(it.const.name)})`
    if (it.mdata) return value(it.mdata.expr, env)
    if (it.lam) { const x = `x${fresh++}`; return `${x}=>${value(it.lam.body, [...env, x])}` }
    if (it.letE) { const x = `x${fresh++}`; return `(${x}=>${value(it.letE.body, [...env, x])})(${put(it.letE.value, env)})` }
    if (it.proj) return `field(${put(it.proj.struct, env)},${it.proj.idx})`
    const [f, args] = apart(e), c = exprs[f]!.const && ctors.get(exprs[f]!.const.name)
    if (c && args.length === c.numParams + c.numFields && !special(c)) return `({c:${c.cidx},f:[${args.slice(c.numParams).map(a => put(a, env)).join()}]})`
    return args.reduce((g, a, i) => (i === args.length - 1 ? `${g}(${put(a, env)})` : `now(${g}(${put(a, env)}))`), exprs[f]!.lam ? `(${value(f, env)})` : value(f, env))
  }
  /** The same where it may not be needed. */
  const put = (e: number, env: readonly string[]): string => {
    const it = exprs[e]!
    if (it.bvar !== undefined) return env[env.length - 1 - it.bvar]!
    if (it.const) return global(it.const.name)
    if (it.mdata) return put(it.mdata.expr, env)
    if (it.lam || it.natVal !== undefined || it.strVal !== undefined || it.sort !== undefined || it.forallE) return value(e, env)
    return `later(()=>${value(e, env)})`
  }
  const special = (c: Ctor) => ['Nat.zero', 'Nat.succ', 'String.ofByteArray'].includes(names[c.name]!)
  const curried = (n: number, body: (xs: string[]) => string): string => { const xs = Array.from({ length: n }, () => `x${fresh++}`); return `${xs.map(x => `${x}=>`).join('')}${body(xs)}` }
  const inProp = (t: Type): boolean => { let e = exprs[t.type]!; while (e.forallE) e = exprs[e.forallE.body]!; return e.sort === 0 }
  /** Of a proof only its kind is known. What of it may be used is also among what its type is about. */
  const fieldsOfProof = (c: Ctor, indices: readonly string[]): string[] => {
    let e = c.type
    for (let i = 0; i < c.numParams + c.numFields; i++) e = exprs[e]!.forallE!.body
    const about = apart(e)[1].slice(c.numParams), fields = Array<string>(c.numFields).fill('null')
    about.forEach((a, i) => { const b = exprs[a]!.bvar; if (b !== undefined && b < c.numFields) fields[c.numFields - 1 - b] = indices[i]! })
    return fields
  }
  const recursor = (r: Rec): string => curried(r.numParams + r.numMotives + r.numMinors + r.numIndices + 1, xs => {
    const given = xs.slice(0, r.numParams + r.numMotives + r.numMinors), indices = xs.slice(given.length, -1), major = xs.at(-1)!
    const rule = (it: Rule, fields: readonly string[]) => { const g = `r${fresh++}`; out.push(`const ${g}=later(()=>${value(it.rhs, [])});`); return `now([${[...given, ...fields].join()}].reduce((f,x)=>now(f)(x),${g}))` }
    if (inProp(kinds.get(r.all[0]!)!)) return r.rules.length === 1 ? rule(r.rules[0]!, fieldsOfProof(ctors.get(r.rules[0]!.ctor)!, indices)) : 'none()'
    const cases = r.rules.map(it => `case ${ctors.get(it.ctor)!.cidx}:return ${rule(it, Array.from({ length: it.nfields }, (_, i) => `m.f[${i}]`))};`)
    return `{const m=open(now(${major}));switch(m.c){${cases.join('')}}return none();}`
  })
  const define = (id: number): string => {
    const name = names[id]!
    if (Object.hasOwn(NATS, name)) return `a=>b=>((a,b)=>${NATS[name]})(now(a),now(b))`
    if (Object.hasOwn(TEXTS, name)) return TEXTS[name]!
    if (Object.hasOwn(QUICK, name) && (LOOPS(name) ? loops : quick)) return QUICK[name]!
    if (name === 'Nat.zero') return '0n'
    if (name === 'Nat.succ') return 'n=>now(n)+1n'
    if (name === 'String.ofByteArray') return 'b=>_=>textOfBytes(b)'
    const c = ctors.get(id), r = recs.get(id), d = decls.get(id)
    if (c) return curried(c.numParams + c.numFields, xs => `({c:${c.cidx},f:[${xs.slice(c.numParams).join()}]})`)
    if (r) return recursor(r)
    if (kinds.has(id)) return 'null'
    if (!d) throw new Error(`${name} isn't in the export`)
    if (d.kind === 'quot') return ({ 'Quot.mk': '_=>_=>a=>now(a)', 'Quot.lift': '_=>_=>_=>f=>_=>q=>now(f)(q)' } as Record<string, string>)[name] ?? 'null'
    if (d.kind === 'def') return value(d.value, [])
    // Proofs and axioms are nothing to compute with. An opaque one has a value, but not one that the checker knows of.
    return d.kind === 'thm' || name === 'propext' || name === 'Quot.sound' ? 'null' : `(()=>{throw new Error(${JSON.stringify(`${name} can't be computed`)})})()`
  }
  const entry = new Map(roots.map(r => [r, global(idOf(r))]))
  const [yes, no] = ['Bool.true', 'Bool.false'].map(n => (byName.has(n) ? global(idOf(n)) : 'null'))
  const defs: string[] = []
  for (let id = queue.shift(); id !== undefined; id = queue.shift()) { const v = define(id); defs.push(`const ${made.get(id)}=later(()=>${v}); // ${names[id]}`) }
  const named: Record<string, Form> = {}
  for (const [name, t] of Object.entries(asked.forms ?? {})) named[name] = form(term(t), name)
  const code = `${RUNTIME}const forms = ${JSON.stringify(forms)}, kinds = ${JSON.stringify(formKinds)}, plainForms = ${JSON.stringify(named)};
const bool = b => now(b ? ${yes} : ${no}), decided = b => ({ c: 0, f: [bool(b), null] });
${out.join('\n')}\n${defs.join('\n')}\nexport const roots = {${[...entry].map(([r, k]) => `${JSON.stringify(r)}:${k}`).join()}};\n`
  return { code, forms: { kinds: formKinds, named } }
}

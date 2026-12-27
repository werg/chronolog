/**
 * An export without what a log asks no proof of any more: of a theorem that every one of its specs has pinned only the statement is left, and what was there for its proof alone is gone. That is most
 * of an app's export. Nobody has to trust this: the two checkers of a release look at what comes of it, and at nothing else.
 */
import { isLevel, isName, isTerm, learn, partsOf, rowsOf, type LevelRow, type NameRow, type TermRow } from './lean-export.js'

/** These con-ron computes by itself, and takes them only with the proofs that they rest on (`lean-second`). So those stay, though they are pinned. */
const COMPUTED = ['Nat.div', 'Nat.mod', 'Nat.gcd', 'Nat.land', 'Nat.lor', 'Nat.xor', 'Nat.log2', 'Nat.shiftLeft', 'Nat.shiftRight', 'String', 'String.ofList', 'Char.ofNat']

interface Decl {
  readonly name: number
  readonly type: number
  value?: number
  readonly levelParams: readonly number[]
  readonly all?: readonly number[]
  readonly ctors?: readonly number[]
  readonly induct?: number
  readonly rules?: readonly { readonly ctor: number; readonly rhs: number }[]
}
interface Inductive { readonly types: readonly Decl[]; readonly ctors: readonly Decl[]; readonly recs: readonly Decl[] }
interface Declared { readonly inductive?: Inductive; readonly def?: Decl; readonly thm?: Decl; readonly opaque?: Decl; readonly axiom?: Decl; readonly quot?: Decl; readonly meta?: unknown }
/** What of a term is a term, and what is a name. */
const TERMS = ['fn', 'arg', 'type', 'value', 'body', 'struct', 'expr'] as const, NAMES = ['name', 'typeName'] as const
type Parts = { readonly [part in (typeof TERMS)[number] | (typeof NAMES)[number]]?: number }

export function pack(exported: string, specs: readonly { readonly pins: Readonly<Record<string, string | null>> }[], roots: readonly string[]): string {
  const rows = rowsOf(exported), names = [''], nameRows: NameRow[] = [], levels: LevelRow[] = [], terms: TermRow[] = [], decl = new Map<number, Declared>(), byName = new Map<string, number>()
  const inside = (r: Declared): Decl[] => (r.inductive ? [...r.inductive.types, ...r.inductive.ctors, ...r.inductive.recs] : [(r.def ?? r.thm ?? r.opaque ?? r.axiom ?? r.quot)!])
  for (const r of rows) {
    if (isName(r)) { nameRows[r.in] = r; learn(names, r) }
    else if (isLevel(r)) levels[r.il] = r
    else if (isTerm(r)) terms[r.ie] = r
    else if (!(r as Declared).meta) for (const d of inside(r)) { decl.set(d.name, r); byName.set(names[d.name]!, d.name) }
  }
  // Fields have their names from the functions that give them, which nothing else may use
  const fields = new Map<number, number[]>()
  for (const [id, { def }] of decl) {
    if (!def) continue
    let e = terms[def.value!]!
    while (e.lam) e = terms[e.lam.body]!
    if (e.proj) (fields.get(e.proj.typeName) ?? fields.set(e.proj.typeName, []).get(e.proj.typeName)!).push(id)
  }
  /** What is reached from these. */
  const reached = (from: readonly number[]) => {
    const keep = { in: new Set<number>(), il: new Set<number>(), ie: new Set<number>(), rows: new Set<object>() }, left: Declared[] = []
    const name = (i: number): void => { for (; i !== 0 && !keep.in.has(i); i = partsOf(nameRows[i]!)[0]) keep.in.add(i) }
    const level = (i: number): void => {
      if (i === 0 || keep.il.has(i)) return
      keep.il.add(i)
      const { param, succ, max, imax } = levels[i]!
      if (param !== undefined) name(param); else (succ !== undefined ? [succ] : (max ?? imax)!).forEach(level)
    }
    const uses = (i: number): void => { name(i); const r = decl.get(i); if (r && !keep.rows.has(r)) { keep.rows.add(r); left.push(r) } }
    const term = (root: number): void => {
      for (const stack = [root]; stack.length > 0;) {
        const i = stack.pop()!
        if (keep.ie.has(i)) continue
        keep.ie.add(i)
        const e = terms[i]!, t: Parts | undefined = e.app ?? e.lam ?? e.forallE ?? e.letE ?? e.proj ?? e.mdata
        if (e.const) { uses(e.const.name); e.const.us.forEach(level) } else if (e.sort !== undefined) level(e.sort)
        if (t) { for (const k of TERMS) if (t[k] !== undefined) stack.push(t[k]); if (t.name !== undefined) name(t.name); if (t.typeName !== undefined) uses(t.typeName) }
      }
    }
    from.forEach(uses)
    while (left.length > 0) for (const d of inside(left.pop()!)) {
      [...d.levelParams, ...(d.all ?? [])].forEach(name); [d.type, d.value].forEach(t => { if (t !== undefined) term(t) })
      for (const c of d.ctors ?? []) uses(c)
      for (const f of fields.get(d.name) ?? []) uses(f)
      if (d.induct !== undefined) uses(d.induct)
      for (const { ctor, rhs } of d.rules ?? []) { uses(ctor); term(rhs) }
      name(d.name)
    }
    return keep
  }
  const whole = reached(COMPUTED.flatMap(n => byName.get(n) ?? [])).rows
  for (const r of rows as Declared[]) if (r.thm && !whole.has(r) && specs.every(({ pins }) => pins[names[r.thm!.name]!])) r.thm.value = r.thm.type
  const keep = reached(roots.map(r => { const i = byName.get(r); if (i === undefined) throw new Error(`${r} isn't in the export`); return i }))
  // The same rows in the same order, counted anew
  const at = { in: new Map([[0, 0]]), il: new Map([[0, 0]]), ie: new Map<number, number>() }, n = (i: number) => at.in.get(i)!, l = (i: number) => at.il.get(i)!, e = (i: number) => at.ie.get(i)!
  const said = (d: Decl): Decl => ({
    ...d, name: n(d.name), type: e(d.type), levelParams: d.levelParams.map(n), ...(d.value === undefined ? {} : { value: e(d.value) }), ...(d.all ? { all: d.all.map(n) } : {}),
    ...(d.ctors ? { ctors: d.ctors.map(n) } : {}), ...(d.induct === undefined ? {} : { induct: n(d.induct) }), ...(d.rules ? { rules: d.rules.map(r => ({ ...r, ctor: n(r.ctor), rhs: e(r.rhs) })) } : {}),
  })
  /** One thing of a row, by its key. */
  const again = (key: string, is: unknown): unknown => {
    switch (key) {
      case 'str': case 'num': { const it = is as { readonly pre: number }; return { ...it, pre: n(it.pre) } }
      case 'param': return n(is as number)
      case 'succ': case 'sort': return l(is as number)
      case 'max': case 'imax': return (is as readonly number[]).map(l)
      case 'const': { const { name, us } = is as NonNullable<TermRow['const']>; return { name: n(name), us: us.map(l) } }
      default: return typeof is === 'object' && is !== null
        ? Object.fromEntries(Object.entries(is).map(([part, x]: [string, unknown]) => [part, (TERMS as readonly string[]).includes(part) ? e(x as number) : (NAMES as readonly string[]).includes(part) ? n(x as number) : x]))
        : is
    }
  }
  const out: string[] = []
  for (const r of rows) {
    const [kind, was, size] = isName(r) ? ['in', r.in, at.in.size] as const : isLevel(r) ? ['il', r.il, at.il.size] as const : isTerm(r) ? ['ie', r.ie, at.ie.size] as const : [null, 0, 0] as const
    if (kind === null) {
      const { inductive, meta } = r as Declared
      if (meta) out.push(JSON.stringify(r))
      else if (!keep.rows.has(r)) continue
      else if (inductive) out.push(JSON.stringify({ inductive: { types: inductive.types.map(said), ctors: inductive.ctors.map(said), recs: inductive.recs.map(said) } }))
      else { const [k, d] = Object.entries(r)[0] as [string, Decl]; out.push(JSON.stringify({ [k]: said(d) })) }
      continue
    }
    if (!keep[kind].has(was)) continue
    const made = JSON.stringify({ [kind]: size, ...Object.fromEntries(Object.entries(r).filter(([k]) => k !== kind).map(([k, v]) => [k, again(k, v)])) })
    at[kind].set(was, size)
    out.push(made)
  }
  return `${out.join('\n')}\n`
}

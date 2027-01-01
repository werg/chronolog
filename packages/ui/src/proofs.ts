/**
 * What is proved of the parts between somebody's hand and the log, and what is left to trust.
 *
 * Each part says what it guarantees and what it relies on. What is relied on and proved by no part is left, and that is worked out here and written down nowhere. **A part is there only
 * if it runs** where this is shown, and it says how it is known: a proof about the bytes, about the source, about a model beside which the code is tested, or none. Nobody takes a part's
 * word for another: an app can add nothing here, only the page's own code can (`World.proofs`).
 */
import { GUARD_WASM_SHA256 } from './guard-wasm.js'

/** What a proof is about. Each leaves something else to trust (`LEAVES`). */
export type Basis =
  /** The module's very bytes. */
  | 'bytes'
  /** The exported terms that run, looked at by two kernels that share no code. */
  | 'terms'
  /** The Rust that a module is built from, as Charon and Aeneas turn it into Lean. */
  | 'rust'
  /** The TypeScript that runs, as LemmaScript turns it into Dafny. */
  | 'typescript'
  /** A model in Lean. The code that runs is compared with it, on shared scenarios and random states. */
  | 'model'
  /** Nothing is proved. It is tested. */
  | 'tests'

export interface Guarantee { readonly id: string; readonly says: string; /** By which theorem, as its file calls it. Null: by tests. */ readonly theorem: string | null }
export interface Relied { readonly id: string; readonly says: string }
export interface Part {
  readonly name: string
  /** What runs, by its hash. Null: it is part of this page's or window's own script. */
  readonly hash: string | null
  readonly basis: Basis
  readonly gives: readonly Guarantee[]
  readonly relies: readonly Relied[]
}
export interface Summary {
  readonly parts: readonly Part[]
  /** What one part relies on and another proves. */
  readonly closed: readonly { readonly relied: Relied; readonly by: Part; readonly theorem: string }[]
  /** What nobody proves: each once, with the parts that rely on it. `tested`: another part is tested to do it. */
  readonly trusted: readonly { readonly relied: Relied; readonly parts: readonly string[]; readonly tested: boolean }[]
}

const LEAN: Relied = { id: 'checker:lean-build', says: 'Lean, and the translation of Rust into it, as they ran when this was built' }
/** What is left to trust with each kind of proof, whoever made it. */
const LEAVES: Readonly<Record<Basis, readonly Relied[]>> = {
  bytes: [{ id: 'checker:antt', says: 'the checker of proofs about modules, and the engine that runs WebAssembly' }],
  terms: [{ id: 'checker:lean', says: 'two checkers of Lean\u2019s proofs, which would both have to be wrong' }, { id: 'translator:lean-js', says: 'what turns the checked terms into JavaScript' }],
  rust: [LEAN, { id: 'compiler:rust', says: 'Rust\u2019s compiler. Builds can be repeated, and give the same bytes' }],
  typescript: [{ id: 'checker:dafny', says: 'Dafny, and the translation of TypeScript into it, as they ran when this was built' }],
  model: [LEAN, { id: 'model:is-the-code', says: 'that the programs do as their model in Lean. They are compared, and nobody proves it' }],
  tests: [],
}

export function summarize(parts: readonly Part[]): Summary {
  const closed: { relied: Relied; by: Part; theorem: string }[] = [], trusted = new Map<string, { relied: Relied; parts: string[]; tested: boolean }>()
  for (const part of parts) {
    for (const relied of [...part.relies, ...LEAVES[part.basis]]) {
      const all = parts.flatMap(by => by === part ? [] : by.gives.filter(g => g.id === relied.id).map(g => ({ by, g }))), proof = all.find(({ by, g }) => by.basis !== 'tests' && g.theorem !== null)
      if (proof) { closed.push({ relied, by: proof.by, theorem: proof.g.theorem! }); continue }
      const it = trusted.get(relied.id) ?? { relied, parts: [], tested: all.length > 0 }
      it.parts.push(part.name)
      trusted.set(relied.id, it)
    }
  }
  return { parts, closed, trusted: [...trusted.values()] }
}

const ON: Readonly<Record<Basis, string>> = {
  bytes: 'proved of the very bytes that run', terms: 'proved of the very terms that run', rust: 'proved of its Rust source', typescript: 'proved of its TypeScript source', model: 'proved of a model that the code is compared with', tests: 'tested',
}
/** As lines to show: first what is proved and of what, then what is left. */
export function proofLines({ parts, trusted }: Summary): { readonly proved: readonly string[]; readonly trusted: readonly string[] } {
  return {
    proved: parts.flatMap(p => p.basis === 'tests' ? [] : p.gives.map(g => `${p.name}: ${g.says} (${ON[p.basis]}, ${g.theorem})`)),
    trusted: trusted.map(t => `${t.relied.says[0]!.toUpperCase()}${t.relied.says.slice(1)}${t.tested ? ' (tested)' : ''}`),
  }
}

// ---- the parts that every page with an app has ----

export const DEVICE: Relied = { id: 'device', says: 'this device, its browser, the passkey, and the mathematics of ML-DSA and SHA-256' }
export const DELIVERY: Relied = { id: 'delivery', says: 'that this host serves the page that it says. Nothing that the host sends can show that: it takes a look from outside' }

/** What a device knows of the app that it loaded. `theorems`: what it was held to. Empty: nobody held it to anything here. `here`: this device looked at the proofs itself. */
export interface Checked { readonly module: string; readonly release: string | null; readonly theorems: readonly string[]; readonly here: boolean }
/** `twice`: each sentence and each signed byte is worked out a second time without the shortcuts of `QUICK`, and nothing goes out where the two differ. */
export function appParts({ module, release, theorems, here }: Checked, twice: boolean): readonly Part[] {
  const held = theorems.length > 0
  return [
    { name: `The app ${module}`, hash: release, basis: held ? 'terms' : 'tests', gives: theorems.map(theorem => ({ id: `app:${theorem}`, says: 'what every version of this app is held to', theorem })), relies: [
      { id: 'guard', says: 'nothing goes out but what was read and pressed, once' },
      ...held ? here ? [] : [{ id: 'app:word', says: 'whoever checked this version for the log, where this device went by their word' }] : [{ id: 'app:unchecked', says: 'the app itself: this device has seen no proof of it' }],
      ...twice ? [] : [{ id: 'translator:shortcuts', says: 'the shortcuts for texts, lists and bytes that stand in for Lean\u2019s own' }],
      DELIVERY, DEVICE,
    ] },
    { name: 'The guard', hash: GUARD_WASM_SHA256, basis: 'bytes', gives: [{ id: 'guard', says: 'a command goes out only for a fresh press, as it was read, with nothing unread', theorem: 'Passes' }],
      relies: [{ id: 'guard:numbers', says: 'the numbers that the guard is given, which are worked out around it' }] },
  ]
}
/** What draws the app in this tab. `plain`: without a library of components. */
export const screenPart = (plain: boolean): Part => ({
  name: 'The screen', hash: null, basis: 'tests', gives: [], relies: [{ id: 'screen', says: 'the page\u2019s own code that draws, and looks at what somebody saw' }, ...plain ? [] : [{ id: 'components', says: 'the library that draws buttons and fields' }]],
})

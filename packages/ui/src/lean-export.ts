/** The rows of what Lean's `leanexport` writes, one JSON object in a line, and those that `lean-program` gives of them. Names, levels and terms go by their numbers. */
export interface NameRow { readonly in: number; readonly str?: { readonly pre: number; readonly str: string }; readonly num?: { readonly pre: number; readonly i: number } }
export interface LevelRow { readonly il: number; readonly param?: number; readonly succ?: number; readonly max?: readonly number[]; readonly imax?: readonly number[] }
interface Binder { readonly type: number; readonly body: number; readonly [key: string]: unknown }
export interface LeanExpr {
  readonly bvar?: number
  readonly sort?: number
  readonly natVal?: string | number
  readonly strVal?: string
  readonly const?: { readonly name: number; readonly us: readonly number[] }
  readonly app?: { readonly fn: number; readonly arg: number }
  readonly mdata?: { readonly expr: number }
  readonly proj?: { readonly typeName: number; readonly idx: number; readonly struct: number }
  readonly letE?: { readonly value: number; readonly body: number; readonly [key: string]: unknown }
  readonly lam?: Binder
  readonly forallE?: Binder
}
export interface TermRow extends LeanExpr { readonly ie: number }

const has = (row: object, key: string): boolean => (row as Readonly<Record<string, unknown>>)[key] !== undefined
export const isName = (row: object): row is NameRow => has(row, 'in')
export const isLevel = (row: object): row is LevelRow => has(row, 'il')
export const isTerm = (row: object): row is TermRow => has(row, 'ie')
export const rowsOf = (text: string): object[] => text.split('\n').filter(Boolean).map(line => JSON.parse(line) as object)

/** The number of what a name stands in, and its last part. */
export const partsOf = ({ str, num }: NameRow): readonly [pre: number, last: string] => (str ? [str.pre, str.str] : [num!.pre, String(num!.i)])
/** Tells `names` the name of the row. Those that it stands in come before it. */
export function learn(names: string[], row: NameRow): void {
  const [pre, last] = partsOf(row)
  names[row.in] = pre === 0 ? last : `${names[pre]}.${last}`
}

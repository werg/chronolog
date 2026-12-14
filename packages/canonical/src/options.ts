/**
 * Option bags of public entry points refuse keys they do not know, at runtime: JavaScript callers
 * and casts bypass the types, and an unknown key silently ignored runs on a default the caller
 * never chose (a misspelt or renamed option).
 */

type Missing<T, K extends readonly PropertyKey[]> = Exclude<keyof T, K[number]>

/**
 * The known keys of option type `T`, listed once: `optionKeys<T>()(['a', 'b'])`. A key that `T`
 * does not have fails to compile, and so does a list that misses one of `T`'s keys (the call then
 * asks for a second argument naming the missing keys), so the list and the type cannot drift.
 */
export function optionKeys<T extends object>() {
  return <const K extends readonly (keyof T & string)[]>(
    keys: K,
    ..._complete: [Missing<T, K>] extends [never] ? [] : [missing: Missing<T, K>]
  ): ReadonlySet<string> => new Set<string>(keys)
}

/**
 * Refuse an option bag with a key outside `known`: `TypeError('OPTION_UNKNOWN:<key> (<where>)')`.
 * A known key holding `undefined` is fine; an unknown key is refused whatever it holds. `null`,
 * `undefined` and non-objects are left to the caller's own checks.
 */
export function assertKnownOptions(options: unknown, known: ReadonlySet<string>, where: string): void {
  if (options === null || typeof options !== 'object') return
  for (const key of Object.keys(options)) {
    if (!known.has(key)) throw new TypeError(`OPTION_UNKNOWN:${key} (${where})`)
  }
}

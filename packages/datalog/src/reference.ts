import { evaluateBody, headRow, programFacts, type RowSource } from './body.js'
import type { AnalyzedProgram } from './stratify.js'
import { tupleKey, valuesEqual, type DatalogTuple } from './values.js'

/**
 * What a program comes to, made in the plainest way: every rule of a layer over all rows, again and again until nothing new comes. No index, no change, no memory
 * of an earlier run. Tests compare the engine with it.
 */
export function evaluateReference({ program, layers }: AnalyzedProgram, facts: Readonly<Record<string, readonly DatalogTuple[]>> = {}): ReadonlyMap<string, ReadonlyMap<string, DatalogTuple>> {
  const relations = new Map<string, Map<string, DatalogTuple>>()
  const add = (relation: string, row: DatalogTuple): boolean => {
    const rows = relations.get(relation) ?? new Map<string, DatalogTuple>(), before = rows.size
    relations.set(relation, rows.set(tupleKey(row), row))
    return rows.size > before
  }
  for (const [relation, row] of programFacts(program)) add(relation, row)
  for (const [relation, rows] of Object.entries(facts)) for (const row of rows) add(relation, row)
  const source: RowSource = {
    find: (relation, columns, values) => [...relations.get(relation)?.values() ?? []].filter(row => columns.every((c, i) => valuesEqual(row[c]!, values[i]!))),
    visited: 0,
  }
  for (const { rules } of layers) {
    for (let grew = true; grew;) {
      grew = false
      for (const rule of rules) for (const binding of evaluateBody(rule.body, source)) {
        const row = headRow(rule, binding)
        if (row !== null && add(rule.head.predicate, row)) grew = true
      }
    }
  }
  return relations
}

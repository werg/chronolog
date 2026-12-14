/**
 * Which authentication batches a page proof reuses and which it proves (tools/prove-page-observation.mjs).
 * `facts` are `{ id }` in witness order; `cached` are proved batches `{ ids }` (sorted). Full cached
 * batches whose facts are all still covered are reused, and a short one only when it is exactly the
 * rest; the remaining facts are cut into new batches of `size`, in order. A new fact so re-proves at
 * most one batch.
 */
export function planAuthenticationBatches(facts, cached, { size = 16, maxBatches = 16 } = {}) {
  const covered = new Set(facts.map(f => f.id))
  if (covered.size !== facts.length) throw new Error('The witnesses repeat a fact')
  const reuse = [], used = new Set()
  const fits = entry => entry.ids.every(id => covered.has(id) && !used.has(id))
  for (const entry of cached.filter(e => e.ids.length === size)) {
    if (fits(entry)) { reuse.push(entry); entry.ids.forEach(id => used.add(id)) }
  }
  let rest = facts.filter(f => !used.has(f.id))
  const exact = rest.length > 0 ? cached.find(e => e.ids.length === rest.length && e.ids.length < size && fits(e)) : undefined
  if (exact) { reuse.push(exact); rest = [] }
  const fresh = []
  for (let i = 0; i < rest.length; i += size) fresh.push(rest.slice(i, i + size))
  if (reuse.length + fresh.length > maxBatches) throw new Error(`More than ${maxBatches * size} facts`)
  return { reuse, fresh }
}

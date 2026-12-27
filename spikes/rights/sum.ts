import { readdirSync, readFileSync } from 'node:fs'
import type { Line } from './compare.ts'
import { why } from './known.ts'

const dir = process.argv[2]!, counts: Record<string, number> = {}, refused: Record<string, number> = {}, groups = new Map<string, { n: number; first: Line }>()
for (const f of readdirSync(dir)) for (const l of readFileSync(`${dir}/${f}`, 'utf8').split('\n')) {
  if (l === '') continue
  const r = JSON.parse(l) as Line & { readonly counts?: Record<string, number> }
  if (r.counts) { for (const [k, n] of Object.entries(r.counts)) counts[k] = (counts[k] ?? 0) + n; continue }
  // Nothing to look into: both refuse, and the change would have given or taken
  if (r.today !== 'ok' && !['ok', '-', '?', ''].includes(r.now) && r.says !== 'state' && r.says !== 'holders') { refused[`${r.today.replace('AUTHORITY_', '')}, new ${r.now}`] = (refused[`${r.today.replace('AUTHORITY_', '')}, new ${r.now}`] ?? 0) + 1; continue }
  const k = r.says === 'state' ? `${why(r) === undefined ? 'state' : `state (${why(r)!.slice(0, 40)})`} ${(r.what ?? '').replace(/^(\w+):\S* (\S+) on .*/, '$1 $2')} ${r.today}/${r.now}` : [r.says.replace(/(\b[a-z_]+)(\+\1)+/g, '$1+'), r.today.replace('AUTHORITY_', ''), r.now, (r.what ?? '').replace(/(person|key) [0-9a-f]+/g, '$1').replace(/invite [0-9a-f]+/g, 'invite'), r.gain ? 'GAIN' : '', r.loss ? 'LOSS' : '', (r.note ?? '').split(':')[0]!.slice(0, 160)].join(' | ')
  const g = groups.get(k) ?? { n: 0, first: r }; g.n++; groups.set(k, g)
}
console.log(counts, refused)
// What today refuses or allows alone, what the rows say otherwise, and what the comparison could not look at
const differs = (l: Line): boolean => ['state', 'holders', 'made'].includes(l.says) || (l.note ?? '').includes('FAILED') || (l.now !== '-' && (l.today === 'ok') !== (l.now === 'ok')) || (l.now === 'ok' && (l.gain !== undefined || l.loss !== undefined))
const known = new Map<string, number>()
let open = 0
for (const [, { n, first }] of groups) if (differs(first)) { const w = why(first); if (w === undefined) open += n; else known.set(w, (known.get(w) ?? 0) + n) }
for (const [w, n] of known) console.log(`KNOWN ${n}: ${w}`)
console.log(`UNEXPLAINED ${open}`)
const unexplained = (l: Line): boolean => differs(l) && why(l) === undefined
for (const [k, g] of [...groups].sort((a, b) => Number(unexplained(b[1].first)) - Number(unexplained(a[1].first)) || b[1].n - a[1].n).slice(0, Number(process.argv[3] ?? 80))) console.log(String(g.n).padStart(6), k, process.argv[4] ? `\n         ${g.first.test} what: ${g.first.what}\n         by ${g.first.by} gain: ${g.first.gain} loss: ${g.first.loss}\n         ${(g.first.detail ?? '').slice(0, Number(process.argv[4]))}` : '')

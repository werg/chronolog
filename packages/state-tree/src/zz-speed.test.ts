// @ts-nocheck
import { readFileSync } from 'node:fs'
import { it } from 'vitest'
import { TreeModule } from './module.js'
import { StateParts } from './parts.js'
it('speed', () => {
const value = { topic: { notes: { rows: Object.fromEntries(Array.from({ length: 800 }, (_, i) => [`id-${i * 7919}`, { text: `note ${i} with some words in it to have a length`, done: i % 3 === 0, order: i + 0.5, tags: ['a', 'b'] }])) } } }
for (let round = 0; round < 3; round++) for (const file of ['new','s','2'].map(n => '/tmp/claude-1001/s/177384321354/scratchpad/w/' + (n === 'new' ? 'new' : 'sz-' + n) + '.wasm')) {
  const m = new TreeModule(new WebAssembly.Module(readFileSync(file))), t = {}
  const time = (name, run) => { const from = process.cpuUsage(); const r = run(); t[name] = (process.cpuUsage(from).user / 1000).toFixed(1); return r }
  const p = new StateParts(m); let tree = time('build', () => p.of(value)); const parts = time('write', () => p.write(tree))
  time('200 edits', () => { for (let i = 0; i < 200; i++) { const n = p.with(tree, [{ path: ['topic', 'notes', 'rows', `id-${i * 7919}`, 'done'], value: i }]); p.write(n); p.begin(n); p.release(tree); tree = n } })
  const all = p.write(p.of(value)); const by = new Map(parts.map(x => [Buffer.from(x.digest).toString('hex'), x.bytes]))
  const q = new StateParts(m), o = q.open(parts.at(-1).digest)
  time('open whole', () => { for (;;) { const a = q.whole(o, []); if (a.found !== 'lacking') return a; for (const d of a.digests) q.load(d, by.get(Buffer.from(d).toString('hex'))) } })
  console.log(file.split('/').at(-1), JSON.stringify(t), 'parts', parts.length, 'bytes', parts.reduce((n, x) => n + x.bytes.length, 0))
}

}, 300000)

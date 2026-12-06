import { createInterface } from 'node:readline'
import process from 'node:process'
const { createWorkload, operations, implementation } = await import(process.argv[3] === 'session' ? './no-consensus-session-workload.ts' : './no-consensus-workload.ts')
const size = Number(process.argv[2]), cases = new Map()
for (const privateLog of [false, true]) for (const storage of ['json', 'sql']) {
  const fixture = await createWorkload({ privateLog, storage, size })
  for (const work of operations) cases.set(fixture.name + '.' + work, () => fixture.run(work))
}
for (const run of cases.values()) await run()
process.stdout.write(JSON.stringify({ implementation, cases: [...cases.keys()] }) + '\n')
for await (const name of createInterface({ input: process.stdin })) {
  const run = cases.get(name)
  if (!run) throw new Error('BENCH_UNKNOWN_WORKLOAD:' + name)
  process.stdout.write(JSON.stringify({ name, elapsed: await run() }) + '\n')
}

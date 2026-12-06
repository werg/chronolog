/** End-to-end ordinary sessions: signing, standard controls, persistence and actual application execution. */
import { performance } from 'node:perf_hooks'
import { MemoryBytesStore } from '@chronolog/records'
import { openApplicationDevice } from '../packages/peer-session/src/device.js'
import { createLogGenesis } from '../packages/peer-session/src/genesis.js'
import { ApplicationSession } from '../packages/peer-session/src/session.js'

export const implementation = { workload: import.meta.url, protocol: import.meta.resolve('@chronolog/protocol') }
export const operations = ['reopen', 'append', 'late', 'query'] as const
export type Work = typeof operations[number]
export function createWorkload(options: { readonly privateLog: boolean; readonly storage: 'json' | 'sql'; readonly size: number }) {
  const { privateLog, storage, size } = options
  if (!Number.isSafeInteger(size) || size < 8 || size > 10_000) throw new Error('BENCH_SIZE_INVALID')
  const input = `{type:'object',properties:{key:{type:'string'},value:{type:'integer'}},required:['key','value']}`
  const query = `{type:'object',properties:{from:{type:'string'},nonce:{type:'integer'}},required:['from','nonce']}`
  const source = storage === 'json' ? `import {defineReducer} from 'chronolog/reducer'; export default defineReducer({
    initialState:{}, commands:{add:{input:${input},run(state,args){return {state:{...state,[args.key]:(state[args.key]||0)+args.value}};}}},
    queries:{sum:{input:${query},run(state,args){return Object.entries(state).filter(([key])=>key>=args.from).reduce((sum,[,value])=>sum+value,0);}}}
  });` : `import {defineReducer} from 'chronolog/reducer'; import {openDb} from 'chronolog:sqlite'; export default defineReducer({
    initialState:null,commands:{add:{input:${input},run(state,args){const db=openDb(state);try{
      db.exec('CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY, value INTEGER NOT NULL)');
      db.exec('INSERT INTO items VALUES (?, ?) ON CONFLICT(id) DO UPDATE SET value = value + excluded.value',[args.key,args.value]);
      return {state:db.commit()};}finally{db.close();}}}},
    queries:{sum:{input:${query},run(state,args){const db=openDb(state);try{return db.query('SELECT COALESCE(SUM(value),0) FROM items WHERE id >= ?',[args.from]).rows[0][0];}finally{db.close();}}}}
  });`
  return { name: `session.${privateLog ? 'private' : 'public'}.${storage}`, async run(work: Work): Promise<number> {
    const store = new MemoryBytesStore(), device = await openApplicationDevice({ store, create: true })
    const genesis = await createLogGenesis({ privateLog,
      creator: { publicKey: device.identity.publicKey, wrapKey: device.wrapKey.publicKey, administrator: true, writer: true, reader: true },
      imports: { 'app/values': source }, topics: { values: { module: 'app/values' } } })
    const open = () => ApplicationSession.open({ store, device, genesis: genesis.genesis, casNodes: genesis.casNodes,
      ...(genesis.epoch0Key === undefined ? {} : { epochKeys: new Map([[0, genesis.epoch0Key]]) }), release: () => undefined })
    let session: ApplicationSession | undefined, elapsed = 0, expected = size
    try {
      session = await open()
      const add = async (index: number, time = 2 * index + 2): Promise<void> => {
        const operation = await session!.command('values:add', { key: 'key-' + String(index % 16).padStart(2, '0'), value: 1 },
          { operationId: 'item-' + index, authorTimestampMs: BigInt(time) })
        if ((await operation.materialized()).outcome !== 'accepted') throw new Error('BENCH_COMMAND_REJECTED')
      }
      const count = Math.min(8, size), seed = work === 'append' ? size - count : size
      for (let index = 0; index < seed; index++) await add(index)
      if (work === 'append') {
        const start = performance.now()
        for (let index = seed; index < size; index++) await add(index)
        elapsed = (performance.now() - start) / count
      } else if (work === 'late') {
        const start = performance.now(); await add(size, size + 1); elapsed = performance.now() - start; expected++
      } else if (work === 'reopen') {
        await session.close()
        const start = performance.now(); session = await open(); elapsed = performance.now() - start
      } else {
        const start = performance.now()
        for (let index = 0; index < size; index++) await session.query('values:sum', { from: index % 2 ? 'key-04' : '', nonce: index })
        elapsed = (performance.now() - start) / size
      }
      const result = await session.query('values:sum', { from: '', nonce: size })
      if (result.value !== expected) throw new Error('BENCH_SESSION_RESULT:' + storage + '/' + work + ':' + JSON.stringify(result.value) + '!=' + expected)
      return elapsed
    } finally { await session?.close(); await device.close() }
  } }
}

import { expect, it, vi } from 'vitest'
import { several, type Ask, type One, type World, type WorkerContext } from './device.js'
import type { Known } from './guard.js'

/** A log of which only what it tells of changes is there. */
const log = () => {
  const hears = new Set<(change: { readonly changedTopics: readonly string[] }) => void>(), status = new Set<() => void>(), authority = { version: 1 }
  const into = <T>(set: Set<T>) => (f: T) => { set.add(f); return () => set.delete(f) }
  return { hears, status, authority, context: { app: { onChange: into(hears), onStatus: into(status), session: { authority } } } as unknown as WorkerContext }
}
const world = (state: number, more: Partial<Pick<World, 'known' | 'passkey'>> = {}) => ({
  known: async (): Promise<Known> => ({ me: `me${state}`, state }), concerns: (topics: readonly string[]) => topics.includes('ledger'), send: vi.fn<World['send']>(async () => null), close: vi.fn<World['close']>(), ...more,
}) satisfies World
const sign = () => null, ask: Ask = async () => null, later = async () => {}

it('gives each command to the one that it names, and tells of changes in other logs', async () => {
  const own = log(), other = log(), a = world(1), b = world(2), changed = vi.fn()
  let those: One[] = [{ name: 'Club', context: own.context, world: () => a }, { name: 'Shop', context: other.context, world: () => b }]
  const all = await several(async () => those)(own.context, later), end = all.watch!(changed)
  expect(await all.known()).toEqual({ me: '', state: [{ name: 'Club', me: 'me1', state: 1 }, { name: 'Shop', me: 'me2', state: 2 }] })
  expect(await all.send('x', { name: 'Shop', it: 7 }, sign, ask)).toBeNull()
  expect(b.send).toHaveBeenCalledWith('x', 7, sign, ask); expect(a.send).not.toHaveBeenCalled()

  // The page's own log is heard as ever, and only the other by itself
  expect([all.concerns(['ledger']), all.concerns(['board']), own.hears.size]).toEqual([true, false, 0])
  for (const tell of other.hears) { tell({ changedTopics: ['board'] }); tell({ changedTopics: ['ledger'] }) }
  expect(changed).toHaveBeenCalledTimes(1)

  // A status says much. Only another set of rules or people makes everything be read again
  for (const tell of other.status) { tell(); other.authority.version++; tell(); tell() }
  expect(changed).toHaveBeenCalledTimes(2)

  // One goes, and one that is new comes before it
  const c = world(3)
  those = [{ name: 'New', context: own.context, world: () => c }, those[0]!]
  expect((await all.known())!.state).toEqual([{ name: 'New', me: 'me3', state: 3 }, { name: 'Club', me: 'me1', state: 1 }])
  expect(b.close).toHaveBeenCalledTimes(1); expect(other.hears.size + other.status.size).toBe(0)
  expect(await all.send('y', { name: 'Shop', it: 7 }, sign, ask)).toContain('Shop')
  end(); all.close()
  expect(a.close).toHaveBeenCalledTimes(1); expect(c.close).toHaveBeenCalledTimes(1)
})

it('opens each once, however many ask at a time, and shows the others if one fails', async () => {
  const own = log(), make = vi.fn(() => world(1)), fails = world(2, { known: async () => { throw new Error('gone') } })
  const all = await several(async () => [{ name: 'Club', context: own.context, world: make }, { name: 'Shop', context: own.context, world: () => fails }])(own.context, later)
  for (const known of await Promise.all([all.known(), all.known(), all.known()])) expect(known!.state).toEqual([{ name: 'Club', me: 'me1', state: 1 }])
  expect(make).toHaveBeenCalledTimes(1)
  all.close()
})

it('takes no name twice, and none with a colon', async () => {
  const own = log(), named = (...names: string[]) => several(async () => names.map(name => ({ name, context: own.context, world: () => world(1) })))(own.context, later)
  await expect(named('Club', 'Club')).rejects.toThrow('no two the same')
  await expect(named('Club: Pay')).rejects.toThrow('without a colon')
})

it('asks for one passkey after the other', async () => {
  const own = log(), key = (creator: string) => { const it = { creator, has: false, async use() { it.has = true } }; return it }, keys = [key('a'), key('b')]
  const all = await several(async () => keys.map((passkey, i) => ({ name: `n${i}`, context: own.context, world: () => world(i, { passkey }) })))(own.context, later)
  expect(all.passkey?.creator).toBe('a'); await all.passkey!.use(new Uint8Array())
  expect(all.passkey?.creator).toBe('b'); await all.passkey!.use(new Uint8Array())
  expect(all.passkey?.has).toBe(true)
})

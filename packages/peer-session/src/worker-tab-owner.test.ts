import { afterEach, expect, it, vi } from 'vitest'
import { serveTabWorkerOwner, type TabWorkerScope } from './worker-tab-owner.js'
import { TAB_OWNER_PROTOCOL } from './browser-tab-owner.js'
import type { LogApplicationSession, LogChange } from './log-application.js'
import type { LogChangeSource } from './log-session.js'

const cleanups: Array<() => unknown> = []
afterEach(async () => { for (const cleanup of cleanups.splice(0).reverse()) await cleanup() })

function fakeScope(): TabWorkerScope & { readonly posted: unknown[]; deliver(data: unknown): void } {
  const listeners = new Set<(event: Event) => void>(), posted: unknown[] = []
  return {
    posted,
    postMessage: message => { posted.push(message) },
    addEventListener: (_type, listener) => { listeners.add(listener) },
    removeEventListener: (_type, listener) => { listeners.delete(listener) },
    deliver: data => { for (const listener of listeners) listener({ data, ports: [] } as unknown as Event) },
  }
}

function fakeSession() {
  const changeListeners = new Set<(change: LogChange) => void>()
  const syncs: Array<() => void> = []
  let syncCalls = 0
  const session = {
    onChange: (listener: (change: LogChange) => void) => { changeListeners.add(listener); return () => changeListeners.delete(listener) },
    syncFromStore: () => { syncCalls++; return new Promise<void>(resolve => { syncs.push(() => resolve()) }) },
    close: async () => {},
  }
  return {
    session: session as unknown as LogApplicationSession,
    emit: (source: LogChangeSource) => { for (const listener of changeListeners) listener({ kind: 'materialized', changedTopics: ['t'], source, revision: { digest: 'x', evidence: 'e' } }) },
    finishSync: () => syncs.shift()?.(),
    get syncCalls() { return syncCalls },
  }
}

const tick = () => new Promise(resolve => setTimeout(resolve, 20))

async function boot(profileId: string) {
  const scope = fakeScope(), fake = fakeSession()
  const handle = serveTabWorkerOwner({ scope, profileId, openSession: async () => ({ session: fake.session }) })
  cleanups.push(() => handle.close())
  scope.deliver({ protocol: TAB_OWNER_PROTOCOL, type: 'boot', id: 'b', profileId })
  await tick()
  expect(scope.posted.at(-1)).toMatchObject({ type: 'ready', id: 'b' })
  const sibling = new BroadcastChannel(`chronolog:sync:${profileId}`), heard: unknown[] = []
  sibling.addEventListener('message', event => { heard.push(event.data) })
  cleanups.push(() => sibling.close())
  return { scope, fake, handle, sibling, heard }
}

it('announces local changes made while a store sync is running, but not changes taken from the store', async () => {
  const { fake, sibling, heard } = await boot('b2-origin')
  sibling.postMessage({ type: 'facts-updated', sender: 'other' })
  await tick()
  expect(fake.syncCalls).toBe(1)
  // A local write lands while the sync is still in flight: siblings must hear about it.
  fake.emit('local')
  await tick()
  expect(heard).toHaveLength(1)
  // The sync's own change came from the store and is not echoed back.
  fake.emit('store')
  fake.finishSync()
  await tick()
  expect(heard).toHaveLength(1)
})

it('coalesces overlapping sibling notices into one running and one queued store sync', async () => {
  const { fake, sibling, handle } = await boot('b2-coalesce')
  for (let i = 0; i < 5; i++) sibling.postMessage({ type: 'facts-updated', sender: 'other' })
  await tick()
  expect(fake.syncCalls).toBe(1)
  fake.finishSync(); await tick()
  expect(fake.syncCalls).toBe(2)
  fake.finishSync(); await tick()
  expect(fake.syncCalls).toBe(2)
  handle.wake(); await tick()
  expect(fake.syncCalls).toBe(3)
  fake.finishSync()
})

it('answers identity requests through createIdentity without opening a session and passes service context to openSession', async () => {
  const scope = fakeScope(), fake = fakeSession()
  let opened: Record<string, unknown> | undefined, servicesClosed = false
  const handle = serveTabWorkerOwner({
    scope,
    profileId: 'p',
    services: () => ({ context: { openDirectConnection: 'rtc' }, close: () => { servicesClosed = true } }),
    createIdentity: async () => 'a'.repeat(3904),
    openSession: async ctx => { opened = ctx; return { session: fake.session } },
  })
  scope.deliver({ protocol: TAB_OWNER_PROTOCOL, type: 'identity', id: 'i', profileId: 'p' })
  await tick()
  expect(scope.posted.at(-1)).toMatchObject({ type: 'identity', id: 'i', publicKey: 'a'.repeat(3904) })
  expect(opened).toBeUndefined()
  scope.deliver({ protocol: TAB_OWNER_PROTOCOL, type: 'boot', id: 'b', profileId: 'p' })
  await tick()
  expect(opened).toMatchObject({ openDirectConnection: 'rtc' })
  await handle.close()
  expect(servicesClosed).toBe(true)
})

it('answers a tab of another build with the reason, and gives a tab of this one that of an old worker', async () => {
  const scope = fakeScope(), openSession = vi.fn()
  const handle = serveTabWorkerOwner({ scope, profileId: 'p', openSession })
  cleanups.push(() => handle.close())
  scope.deliver({ protocol: 'chronolog/tab-owner/3', type: 'boot', id: 'b', profileId: 'p' })
  await tick()
  expect(scope.posted).toMatchObject([{ protocol: TAB_OWNER_PROTOCOL, type: 'failure', id: 'b', code: 'PROTOCOL_MISMATCH' }])
  expect(openSession).not.toHaveBeenCalled()
  // Nothing of this protocol at all is left alone
  scope.deliver({ protocol: 'something/else/3', type: 'boot', id: 'c' })
  await tick()
  expect(scope.posted).toHaveLength(1)
})

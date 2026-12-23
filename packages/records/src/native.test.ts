import { spawn } from 'node:child_process'
import { once } from 'node:events'
import { rm } from 'node:fs/promises'
import { ownedTempDir } from '../../../tools/lib/owned-temp.mjs'
import { join } from 'node:path'
import { expect, it } from 'vitest'
import { NativeBytesStore } from './native.js'

it('accounts incremental writes, replacements and failures under exclusive ownership across reopen', async () => {
  const directory = ownedTempDir('chronolog-bytes-'), path = join(directory, 'peer.sqlite')
  let store = await NativeBytesStore.open(path, { quotaBytes: 1024 })
  try {
    for (let index = 0; index < 64; index++) await store.put(`record/${index}`, new Uint8Array(16))
    expect(store.usageBytes()).toBe(1024)
    await expect(store.put('overflow', new Uint8Array(1))).rejects.toThrow('BYTES_STORE_QUOTA_EXCEEDED')
    expect(await store.get('overflow')).toBeNull()
    expect(store.usageBytes()).toBe(1024)
    const replacement = Buffer.alloc(7, 5)
    const writing = store.put('record/0', replacement)
    replacement.fill(9)
    await writing
    const captured = await store.get('record/0')
    expect(captured).toEqual(new Uint8Array(7).fill(5))
    captured!.fill(1)
    expect(await store.get('record/0')).toEqual(new Uint8Array(7).fill(5))
    expect(store.usageBytes()).toBe(1015)
    await expect(NativeBytesStore.open(path)).rejects.toMatchObject({ code: 'BYTES_STORE_IN_USE', message: 'BYTES_STORE_IN_USE' })
    await store.close()
    store = await NativeBytesStore.open(path, { quotaBytes: 1024 })
    expect(store.usageBytes()).toBe(1015)
    expect(await store.get('record/0')).toEqual(new Uint8Array(7).fill(5))
    await store.put('after-reopen', new Uint8Array(9))
    expect(store.usageBytes()).toBe(1024)
  } finally { await store.close(); await rm(directory, { recursive: true, force: true }) }
})

it('rolls back interrupted streamed restores', async () => {
  const target = await NativeBytesStore.open(':memory:')
  try {
    await expect(target.putStreamIfEmpty((async function* () { yield { key: 'identity', value: Uint8Array.of(1) }; throw Error('input interrupted') })())).rejects.toThrow('input interrupted')
    expect(await target.entries()).toEqual([])
    expect(await target.putStreamIfEmpty((async function* () { yield { key: 'identity', value: Uint8Array.of(2) } })())).toBe(true)
  } finally { await target.close() }
})

it('releases the durable SQLite fence when its owning process is killed', async () => {
  const directory = ownedTempDir('chronolog-worker-crash-'), path = join(directory, 'peer.sqlite')
  const moduleUrl = new URL('./native.ts', import.meta.url).href
  const code = `import { NativeBytesStore } from ${JSON.stringify(moduleUrl)};
    const store = await NativeBytesStore.open(${JSON.stringify(path)});
    await store.put('identity', Uint8Array.of(19)); process.send('ready'); setInterval(() => {}, 1000);`
  const child = spawn(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', code], { stdio: ['ignore', 'ignore', 'pipe', 'ipc'] })
  let stderr = ''
  child.stderr?.on('data', (bytes: Buffer) => { stderr += bytes.toString() })
  try {
    await Promise.race([once(child, 'message'), once(child, 'exit').then(([code]) => { throw Error(`owner exited before acquiring storage: ${String(code)} ${stderr}`) })])
    await expect(NativeBytesStore.open(path)).rejects.toMatchObject({ code: 'BYTES_STORE_IN_USE', message: 'BYTES_STORE_IN_USE' })
    const exited = once(child, 'exit'); child.kill('SIGKILL'); await exited
    const recovered = await NativeBytesStore.open(path)
    try { expect(await recovered.get('identity')).toEqual(Uint8Array.of(19)) } finally { await recovered.close() }
  } finally {
    if (child.exitCode === null && child.signalCode === null) { const exited = once(child, 'exit'); child.kill('SIGKILL'); await exited }
    await rm(directory, { recursive: true, force: true })
  }
})

it('deletes many keys in batched transactions: absent and repeated keys, quota and reopen', async () => {
  const directory = ownedTempDir('chronolog-delete-many-'), path = join(directory, 'peer.sqlite')
  let store = await NativeBytesStore.open(path)
  try {
    const keys = Array.from({ length: 2_500 }, (_, i) => `k/${String(i).padStart(5, '0')}`)
    for (let at = 0; at < keys.length; at += 128) await store.putMany(keys.slice(at, at + 128).map(key => ({ key, value: Uint8Array.of(1, 2) })))
    expect(store.usageBytes()).toBe(5_000)
    // Past one 1,024-key transaction, with a repeated and an absent key.
    await store.deleteMany([...keys.slice(0, 2_400), keys[0]!, 'absent'])
    expect(store.usageBytes()).toBe(200)
    await store.close()
    store = await NativeBytesStore.open(path)
    expect(await store.keys('k/')).toEqual(keys.slice(2_400))
    expect(store.usageBytes()).toBe(200)
    await store.deleteMany([])
  } finally { await store.close(); await rm(directory, { recursive: true, force: true }) }
})

it('lists keys by prefix without reading values, across key pages', async () => {
  const store = await NativeBytesStore.open(':memory:')
  try {
    const keys = Array.from({ length: 9000 }, (_, i) => `v2/log/enc-env/${String(i).padStart(5, '0')}`)
    for (let i = 0; i < keys.length; i += 128) await store.putMany(keys.slice(i, i + 128).map(key => ({ key, value: Uint8Array.of(1) })))
    for (const key of ['v2/log', 'v2/log/genesis', 'v2/lox', 'cas/pub/x']) await store.put(key, Uint8Array.of(2))
    expect(await store.keys('v2/log/enc-env/')).toEqual(keys)
    expect(await store.keys('v2/log/')).toEqual([...keys, 'v2/log/genesis'])
    expect((await store.keys()).length).toBe(9004)
    expect(await store.keys('zz')).toEqual([])
  } finally { await store.close() }
})

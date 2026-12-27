import { describe, expect, it } from 'vitest'
import { MemoryBytesStore, ContentAddressedStore } from '@chronolog/records'
import { SharedRequest } from './shared-request.js'
import { LogApplicationSession } from './log-application.js'
import { connectLogService, createLogServiceHandler, openLogServiceHost, signHostRequest } from './log-service.js'
import { createLog, createLogIdentity } from './log-session.js'

const HERE = 'http://service.test'

describe('one request that several wait for', () => {
  it('who comes later hears what it told so far, and one that leaves takes it from nobody', async () => {
    let tell!: (event: number) => void, finish!: (value: string) => void, stopped!: AbortSignal
    const request = new SharedRequest<string, number>((signal, say) => { stopped = signal; tell = say; return new Promise(resolve => { finish = resolve }) })
    const heard: number[][] = [[], []], leaves = new AbortController()
    const first = request.join(leaves.signal, n => heard[0]!.push(n))
    tell(1)
    const second = request.join(undefined, n => heard[1]!.push(n))
    leaves.abort(new Error('LEFT'))
    await expect(first).rejects.toThrow('LEFT')
    expect([stopped.aborted, request.left]).toEqual([false, false])
    tell(2)
    finish('done')
    await expect(second).resolves.toBe('done')
    expect(heard).toEqual([[1], [1, 2]])
  })

  it('ends once the last one left', async () => {
    let stopped!: AbortSignal
    const request = new SharedRequest<never>(signal => { stopped = signal; return new Promise((_, reject) => { signal.addEventListener('abort', () => { reject(new Error('STOPPED')) }) }) })
    const leaves = [new AbortController(), new AbortController()], waiting = leaves.map(one => request.join(one.signal))
    leaves[0]!.abort(new Error('LEFT 0'))
    await expect(waiting[0]).rejects.toThrow('LEFT 0')
    expect(stopped.aborted).toBe(false)
    leaves[1]!.abort(new Error('LEFT 1'))
    await expect(waiting[1]).rejects.toThrow('LEFT 1')
    expect([stopped.aborted, request.left]).toEqual([true, true])
  })
})

describe('packs that several ask for at once', () => {
  async function page() {
    const owner = createLogIdentity(), host = openLogServiceHost({ origins: [HERE], identity: createLogIdentity(), store: new MemoryBytesStore() })
    const genesis = await createLog(host.service, { creator: owner }), from = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const leaves: string[] = []
    for (let i = 0; i < 80; i++) leaves.push(await from.put(new Uint8Array(4096).fill(1 + i, 0, 3000 + i), [], 'public'))
    const root = await from.put(new TextEncoder().encode('root'), leaves, 'public')
    const nodes = await from.collectSubgraph([root], { allowedPartition: 'public', compression: 'deflate-raw' })
    await host.service.putContent(signHostRequest({
      to: HERE, logId: genesis.logId, action: 'put_content', issuedAtMs: Date.now(), signer: owner,
      body: { nodes: nodes.map(n => ({ hash: n.hash, encoded: n.bytes, partition: 'public' as const })), roots: [root] },
    }))
    const handler = createLogServiceHandler(host), asked: string[] = []
    let gives = true
    const client = connectLogService(`${HERE}/log`, {
      signals: false,
      fetch: async (input, init) => {
        const path = new URL(input).pathname.split('/').at(-1)!, answer = (await handler(new Request(input, init)))!
        if (path !== 'getBlob' && path !== 'getContent') return answer
        asked.push(path)
        const bytes = await answer.arrayBuffer()
        await new Promise(done => setTimeout(done, 20))
        init?.signal?.throwIfAborted()
        return gives ? new Response(bytes, { status: answer.status, headers: answer.headers }) : new Response('no', { status: 403 })
      },
    })
    const reader = await LogApplicationSession.open({ genesis, identity: createLogIdentity(), host: client, store: new MemoryBytesStore(), syncIntervalMs: 0, prefetch: false })
    // As a fold that faulted on it: what it links is known, and none of that is here
    await reader.session.fetchContent([root], undefined, { links: false })
    asked.length = 0
    return { reader, root, leaves, asked, refuse: (yes: boolean) => { gives = !yes } }
  }

  it('make one request, and each hears of all that came', async () => {
    const { reader, root, asked } = await page()
    try {
      const bytes = [0, 0]
      const both = await Promise.all([0, 1].map(i => reader.session.fetchContent([root], undefined, { onBytes: n => { bytes[i]! += n } })))
      expect(asked).toEqual(['getBlob'])
      expect(both).toEqual([80, 80])
      expect(bytes[0]).toBeGreaterThan(0)
      expect(bytes[1]).toBe(bytes[0])
    } finally { await reader.close() }
  })

  it('one that stops waiting does not end the other\'s', async () => {
    const { reader, root, asked } = await page()
    try {
      const leaves = new AbortController()
      const first = reader.session.fetchContent([root], undefined, { signal: leaves.signal }), second = reader.session.fetchContent([root])
      setTimeout(() => { leaves.abort(new Error('LEFT')) }, 5)
      await expect(first).rejects.toThrow('LEFT')
      await expect(second).resolves.toBe(80)
      expect(asked).toEqual(['getBlob'])
    } finally { await reader.close() }
  })

  it('hear alike that it failed, and the next one asks again', async () => {
    const { reader, root, asked, refuse } = await page()
    try {
      const ask = () => reader.session.fetchContent([root])
      refuse(true)
      // Without the pack both go on to ask for the nodes, together too
      expect((await Promise.allSettled([ask(), ask()])).map(({ status }) => status)).toEqual(['rejected', 'rejected'])
      expect(asked).toEqual(['getBlob', 'getContent', 'getContent'])
      refuse(false)
      asked.length = 0
      await expect(ask()).resolves.toBe(80)
      expect(asked).toEqual(['getBlob'])
    } finally { await reader.close() }
  })

  it('a list with one that nobody has brings the others', async () => {
    const { reader, leaves, asked } = await page()
    try {
      const nobodys = 'ab'.repeat(32)
      await expect(reader.session.fetchContent([...leaves.slice(0, 5), nobodys], undefined, { links: false })).rejects.toThrow(`CONTENT_MISSING:${nobodys}`)
      expect(asked).toEqual(['getContent'])
      await expect(reader.session.fetchContent(leaves.slice(0, 5), undefined, { links: false })).resolves.toBe(0)
      expect(asked).toEqual(['getContent'])
    } finally { await reader.close() }
  })
})

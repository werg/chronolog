import { describe, expect, it } from 'vitest'
import { CasMissingNodeError, ContentAddressedStore, MemoryBytesStore } from '@chronolog/records'
import { createWorkerReducerHost, fromWireError, toWireError } from './reducer-host.js'
import type { ReducerInvocationInput } from './quickjs-sandbox.js'
import { HostFaultError } from './sandbox-errors.js'

describe('a reducer worker says what it lacks', () => {
  it('with the file it lacks all of, so the session fetches it whole', () => {
    const [node, file] = ['a'.repeat(64), 'b'.repeat(64)]
    const got = fromWireError(structuredClone(toWireError(new CasMissingNodeError(node, 'public', file))))
    expect(got).toMatchObject({ code: 'CAS_MISSING_NODE', hash: node, partition: 'public', treeRoot: file })
  })
  it('a fault of its device as that, and with the same words', () => {
    const got = fromWireError(structuredClone(toWireError(new HostFaultError('no memory'))))
    expect(got).toBeInstanceOf(HostFaultError)
    expect(got.message).toBe('HOST_FAULT: no memory')
  })
})

it('a call that could not be sent leaves no topics behind that the worker never got', async () => {
  const sent: { readonly t: string }[] = []
  let refuses = false, toHost: (message: unknown) => void = () => undefined
  const host = createWorkerReducerHost({
    maxWorkers: 1, startupTimeoutMs: 5_000,
    spawn: () => {
      setTimeout(() => { toHost({ t: 'ready' }) }, 0)
      return {
        postMessage: raw => {
          const message = raw as { readonly t: string; readonly id?: number }
          if (message.t === 'invoke' && refuses) throw new Error('DataCloneError')
          sent.push(structuredClone(message))
          if (message.t === 'invoke') queueMicrotask(() => { toHost({ t: 'done', id: message.id, value: { ok: true, value: null }, puts: [], reads: [], topics: ['t'], perf: {} }) })
        },
        onMessage: listener => { toHost = listener }, onError: () => undefined, terminate: () => undefined,
      }
    },
  })
  try {
    const sandbox = host.sandbox({})
    host.start()
    await expect.poll(() => host.workersReady).toBe(true)
    const cas = new ContentAddressedStore({ store: new MemoryBytesStore() })
    const call = (n: number) => sandbox.invoke({
      imports: {}, builtins: {}, moduleSpecifier: 'app', exportName: 'default', method: 'query', state: null, logId: 'a'.repeat(64), topics: { t: { n } },
      cas, casPartition: 'public', payload: null, maxFuel: 1_000, maxMemoryBytes: 1 << 24, readOnly: true,
    } satisfies ReducerInvocationInput)
    await call(1)
    refuses = true
    await expect(call(2)).rejects.toThrow('DataCloneError')
    refuses = false
    sent.length = 0
    await call(2)
    // It begins anew, and so gets the topics as the first call did
    expect(sent.map(m => m.t).filter(t => t === 'open' || t === 'invoke')).toEqual(['open', 'invoke'])
  } finally { await host.close() }
})

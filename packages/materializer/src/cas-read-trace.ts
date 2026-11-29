import type { CasNode, CasPartition, ContentAddressedStore } from '@chronolog/records'

export interface CasReadDependency { readonly hash: string; readonly partition: CasPartition }
export interface CasTraceObserver {
  readonly read: (dependency: CasReadDependency, node: CasNode | null) => void
  readonly write: (hash: string) => void
}

/** Observe reads through this view while preserving the underlying store's batching and writes. */
export function traceCasReads(cas: ContentAddressedStore, record: (dependency: CasReadDependency) => void, observer?: CasTraceObserver): ContentAddressedStore {
  const found = (hash: string, partition: CasPartition | 'any', node: CasNode | null = null): void => {
    const dependency = { hash, partition: partition === 'any' ? cas.hasSync(hash, 'public') ? 'public' : 'private' : partition } as const
    record(dependency)
    observer?.read(dependency, node)
  }
  return new Proxy(cas, {
    get(target, property) {
      if (property === 'getSync') return (...args: Parameters<ContentAddressedStore['getSync']>) => {
        const result = target.getSync(...args)
        if (result !== null) found(args[0], args[1] ?? 'any', result)
        return result
      }
      if (property === 'get') return async (...args: Parameters<ContentAddressedStore['get']>) => {
        const result = await target.get(...args)
        if (result !== null) found(args[0], args[1] ?? 'any', result)
        return result
      }
      if (property === 'getRaw') return async (...args: Parameters<ContentAddressedStore['getRaw']>) => {
        const result = await target.getRaw(...args)
        if (result !== null) found(args[0], args[1] ?? 'any', observer === undefined ? null : target.getSync(args[0], args[1]))
        return result
      }
      if (observer !== undefined) {
        if (property === 'putSync') return (...args: Parameters<ContentAddressedStore['putSync']>) => {
          const hash = target.putSync(...args); observer.write(hash); return hash
        }
        if (property === 'putPreparedSync') return (...args: Parameters<ContentAddressedStore['putPreparedSync']>) => {
          const hash = target.putPreparedSync(...args); observer.write(hash); return hash
        }
        if (property === 'put') return async (...args: Parameters<ContentAddressedStore['put']>) => {
          const hash = await target.put(...args); observer.write(hash); return hash
        }
        if (property === 'putPrepared') return async (...args: Parameters<ContentAddressedStore['putPrepared']>) => {
          const hash = await target.putPrepared(...args); observer.write(hash); return hash
        }
        if (property === 'putVerified') return async (...args: Parameters<ContentAddressedStore['putVerified']>) => {
          const result = await target.putVerified(...args); observer.write(args[0]); return result
        }
        if (property === 'putRaw') return async (...args: Parameters<ContentAddressedStore['putRaw']>) => {
          const result = await target.putRaw(...args); observer.write(args[0]); return result
        }
        if (property === 'putManyVerified') return async (...args: Parameters<ContentAddressedStore['putManyVerified']>) => {
          const result = await target.putManyVerified(...args)
          for (const item of args[0]) observer.write(item.hash)
          return result
        }
      }
      if (property === 'hasSync') return (...args: Parameters<ContentAddressedStore['hasSync']>) => {
        const result = target.hasSync(...args)
        if (result) found(args[0], args[1] ?? 'any')
        return result
      }
      const value = Reflect.get(target, property, target) as unknown
      return typeof value === 'function' ? value.bind(target) as unknown : value
    },
  })
}

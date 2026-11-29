import type { CasPartition, ContentAddressedStore } from '@chronolog/records'

export interface CasReadDependency { readonly hash: string; readonly partition: CasPartition }

/** Observe reads through this view while preserving the underlying store's batching and writes. */
export function traceCasReads(cas: ContentAddressedStore, record: (dependency: CasReadDependency) => void): ContentAddressedStore {
  const found = (hash: string, partition: CasPartition | 'any') => record({ hash, partition: partition === 'any' ? cas.hasSync(hash, 'public') ? 'public' : 'private' : partition })
  return new Proxy(cas, {
    get(target, property) {
      if (property === 'getSync') return (...args: Parameters<ContentAddressedStore['getSync']>) => {
        const result = target.getSync(...args)
        if (result !== null) found(args[0], args[1] ?? 'any')
        return result
      }
      if (property === 'get') return async (...args: Parameters<ContentAddressedStore['get']>) => {
        const result = await target.get(...args)
        if (result !== null) found(args[0], args[1] ?? 'any')
        return result
      }
      if (property === 'getRaw') return async (...args: Parameters<ContentAddressedStore['getRaw']>) => {
        const result = await target.getRaw(...args)
        if (result !== null) found(args[0], args[1] ?? 'any')
        return result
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

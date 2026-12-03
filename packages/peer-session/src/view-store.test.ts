import { describe, expect, it } from 'vitest'
import { MLDSA65_PUBLIC_KEY_BYTES } from '@chronolog/protocol'
import { createViewStore, type OperationReference, type ViewStorage } from './view-store.js'

function storage(): ViewStorage {
  const entries = new Map<string, string>()
  return { get length() { return entries.size }, key: i => [...entries.keys()][i] ?? null,
    getItem: key => entries.get(key) ?? null, setItem: (key, value) => { entries.set(key, value) }, removeItem: key => { entries.delete(key) } }
}
const reference: OperationReference = { applicationId: '11'.repeat(32), author: 'ab'.repeat(MLDSA65_PUBLIC_KEY_BYTES), operationId: 'save-1', opId: '22'.repeat(32) }
const open = (store: ViewStorage) => createViewStore({ storage: store, applicationId: reference.applicationId, profileId: 'profile', viewId: 'view' })

describe('retained ML-DSA-65 operation references', () => {
  it('retains the full signer across reopen, conflict checks and removal', () => {
    const bytes = storage(), view = open(bytes)
    view.retainOperation(reference, { draft: 'reviewed' })
    const reopened = open(bytes)
    expect(reopened.pending()).toEqual([{ reference, viewId: 'view', context: { draft: 'reviewed' } }])
    expect(reopened.inspectOperation(reference)?.reference.author).toBe(reference.author)
    const otherAuthor = reference.author.slice(0, -2) + 'cd'
    expect(() => reopened.retainOperation({ ...reference, author: otherAuthor })).toThrow('OPERATION_REFERENCE_CONFLICT')
    reopened.removeOperation(reference)
    expect(reopened.pending()).toEqual([])
  })

  it('rejects malformed signing identities and keeps operation hashes distinct', () => {
    const view = open(storage())
    for (const author of ['ab'.repeat(32), reference.author.slice(2), reference.author + '00', reference.author.toUpperCase(), 'zz' + reference.author.slice(2)]) {
      expect(() => view.retainOperation({ ...reference, author })).toThrow('OPERATION_SCOPE_MISMATCH')
    }
    expect(() => view.retainOperation({ ...reference, opId: reference.author })).toThrow('OPERATION_SCOPE_MISMATCH')
    expect(() => view.retainOperation({ ...reference, applicationId: '33'.repeat(32) })).toThrow('OPERATION_SCOPE_MISMATCH')
  })
})

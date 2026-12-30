import { describe, expect, it } from 'vitest'
import { CasMissingNodeError } from '@chronolog/records'
import { fromWireError, toWireError } from './reducer-host.js'

describe('a reducer worker says what it lacks', () => {
  it('with the file it lacks all of, so the session fetches it whole', () => {
    const [node, file] = ['a'.repeat(64), 'b'.repeat(64)]
    const got = fromWireError(structuredClone(toWireError(new CasMissingNodeError(node, 'public', file))))
    expect(got).toMatchObject({ code: 'CAS_MISSING_NODE', hash: node, partition: 'public', treeRoot: file })
  })
})

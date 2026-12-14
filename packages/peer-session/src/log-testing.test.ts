import { bytesToHex, sha256Sync, utf8 } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { createLogSessionTest } from './log-testing.js'

describe('@chronolog/peer-session/testing consumer harness', () => {
  it('supports unified LogService/LogSession public + private domains via createLogSessionTest', async () => {
    const programHash = bytesToHex(sha256Sync(utf8('test/notes/v1')))
    const notesProgram = {
      hash: programHash,
      reduce(state: unknown, command: string, input: unknown) {
        const list = Array.isArray(state) ? (state as string[]) : []
        if (command === 'add') {
          const rawText = (input as { text?: unknown }).text
          const text = typeof rawText === 'string' ? rawText : ''
          return { state: [...list, text] }
        }
        throw new Error(`UNKNOWN:${command}`)
      },
    }
    const t = await createLogSessionTest({
      peers: ['alice', 'bob'],
      programs: [notesProgram],
      bindings: [
        { domain: 'public', topic: 'feed', programHash, initialState: [] },
        { domain: 'private', topic: 'notes', programHash, initialState: [] },
      ],
    })
    await t.command({ domain: 'public', topic: 'feed', command: 'add', input: { text: 'hello' }, as: 'alice', authorTimeMs: 1_700_000_005_000 })
    await t.command({ domain: 'private', topic: 'notes', command: 'add', input: { text: 'secret' }, as: 'bob', authorTimeMs: 1_700_000_006_000 })
    await t.syncAll()
    expect(t.assertConverged<string[]>('public', 'feed')).toEqual(['hello'])
    expect(t.assertConverged<string[]>('private', 'notes')).toEqual(['secret'])
    expect(t.host.canReadLabel('public')).toBe(true)
    expect(t.host.canReadLabel(t.privateGroupId!)).toBe(false)
  })
})

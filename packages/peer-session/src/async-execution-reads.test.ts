import { afterEach, expect, it } from 'vitest'
import { parseCasRef } from '@chronolog/records'
import { createGuardedTx } from './guarded-tx.js'
import { sessionFixture } from './test-fixture.js'
import type { ApplicationSession } from './session.js'

const sessions: ApplicationSession[] = []
afterEach(async () => { for (const session of sessions.splice(0).reverse()) await session.close() })

async function evictExecutionNodes(session: ApplicationSession): Promise<void> {
  // More than the CAS's default entry bound (one per KiB of its 64 MiB), with tiny ordinary nodes
  // instead of large allocations.
  for (let n = 0; n < 66_000; n++) await session.cas.put(Uint8Array.of(n & 255, (n >>> 8) & 255, n >>> 16), [], 'public')
}

it.each([false, true])('hydrates local execution reads and retains captured view revisions (private=%s)', async privateLog => {
  const fixture = await sessionFixture({ count: 1, privateLog })
  const session = await fixture.open(0)
  sessions.push(session)
  const first = await session.command('say', 'first', { operationId: 'first', authorTimestampMs: 1000n })
  await first.materialized()
  const captured = await session.readView()
  try {
    const second = await session.command('say', 'second', { operationId: 'second', authorTimestampMs: 1001n })
    await second.materialized()
    const checkpoint = await session.checkpoint()
    await evictExecutionNodes(session)
    for (const ref of Object.values(checkpoint.snapshot.executionState)) {
      expect(session.cas.getSync(parseCasRef(ref))).toBeNull()
    }

    expect(await session.opOutcome(first.id)).toBe('accepted')
    expect(await session.topicLastOpId('messages')).toBe(second.id)
    expect(await session.authorLastOpId()).toBe(second.id)
    expect((await session.inspectOperation(first.id)).materialized?.outcome).toBe('accepted')
    const held = await session.operations.get('first')
    expect(held?.id).toBe(first.id)
    expect((await held!.inspect()).materialized?.outcome).toBe('accepted')

    expect(await captured.opOutcome?.(first.id)).toBe('accepted')
    expect(await captured.opOutcome?.(second.id)).toBeNull()
    expect(await captured.topicLastOpId?.('messages')).toBe(first.id)
    expect(captured.revision.stateRoot).not.toBe(session.revision().stateRoot)

    await evictExecutionNodes(session)
    const guarded = createGuardedTx(session)
    await guarded.requireTopicUnchanged('messages')
    await guarded.requireOwnHistory()
    expect(guarded.assumptions()?.checks).toEqual([
      { kind: 'topic_revision', topic: 'messages', lastOpId: second.id },
      { kind: 'author_last_op', lastOpId: second.id },
    ])
  } finally { captured.release() }
})

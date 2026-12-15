import { expect, it } from 'vitest'
import { createLiveView } from './live-view.js'
import { openMessages } from './log-ux.fixture.js'

function until<T>(read: () => T | undefined, timeoutMs = 10_000): Promise<T> {
  return new Promise((resolve, reject) => {
    const started = Date.now()
    const tick = (): void => {
      const value = read()
      if (value !== undefined) { resolve(value); return }
      if (Date.now() - started > timeoutMs) { reject(new Error('UNTIL_TIMEOUT')); return }
      setTimeout(tick, 5)
    }
    tick()
  })
}

it('refreshes a held derive after a private domain advances and releases both views', async () => {
  const { session } = await openMessages(true)
  let resume = () => {}
  const gate = new Promise<void>(resolve => { resume = resolve })
  const live = createLiveView(session, async view => {
    await gate
    return view.topic<unknown[]>('messages')?.length
  }, { watchTopics: ['messages'] })
  try {
    await session.write('messages', 'say', { text: 'one' })
    await session.sync()
    resume()
    await until(() => (live.snapshot?.value === 1 && live.snapshot.revision.digest === session.revision.digest) || undefined)
  } finally { resume(); live.close(); await session.close() }
})

it('reports release errors and can refresh again', async () => {
  const { session } = await openMessages()
  let fail = true
  const failure = Error('temporary release failure')
  const reported: unknown[] = []
  const live = createLiveView({
    onChange: () => () => {},
    onStatus: () => () => {},
    async readView() {
      const view = await session.readView()
      return { revision: view.revision, async release() {
        view.release()
        if (fail) throw failure
      } }
    },
  }, () => 'ready', { onError: err => { reported.push(err) } })
  try {
    await until(() => reported.length > 0 || undefined)
    expect(live.error).toBe(failure)
    fail = false
    expect((await live.refresh()).value).toBe('ready')
    expect(live.error).toBeNull()
  } finally { live.close(); await session.close() }
})

it('a selection refreshed during a held read wins even at the same revision', async () => {
  const { session } = await openMessages()
  let selected = 'nobody', resume = () => {}, started = () => {}
  const gate = new Promise<void>(resolve => { resume = resolve })
  const reading = new Promise<void>(resolve => { started = resolve })
  const live = createLiveView(session, async () => {
    const value = selected
    started()
    await gate
    return value
  })
  const seen: string[] = []
  live.subscribe(snapshot => { seen.push(snapshot.value) })
  try {
    await reading
    selected = 'ada'
    const next = live.refresh()
    resume()
    await expect(next).resolves.toMatchObject({ value: 'ada' })
    expect(live.snapshot?.value).toBe('ada')
    expect(seen).toEqual(['ada'])
  } finally { resume(); live.close(); await session.close() }
})

it('an obsolete selection failure cannot reject a refresh, but a current one does', async () => {
  const { session } = await openMessages()
  let resume = () => {}, started = () => {}, reads = 0
  const gate = new Promise<void>(resolve => { resume = resolve })
  const reading = new Promise<void>(resolve => { started = resolve })
  const failure = Error('cannot read this selection')
  const live = createLiveView(session, async () => {
    reads++
    if (reads === 1) { started(); await gate; throw failure }
    if (reads === 2) return 'ada'
    throw failure
  })
  try {
    await reading
    const next = live.refresh()
    resume()
    await expect(next).resolves.toMatchObject({ value: 'ada' })
    await expect(live.refresh()).rejects.toBe(failure)
    expect(live.error).toBe(failure)
  } finally { resume(); live.close(); await session.close() }
})

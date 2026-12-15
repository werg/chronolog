import { expect, it } from 'vitest'
import { createLiveView } from '../../peer-session/src/live-view.js'

it('refresh during publication agrees with opening the final selection cold and releases both reads', async () => {
  let reads = 0, releases = 0, selection = 'none'
  const session = {
    onStatus: () => () => {},
    onChange: () => () => {},
    async readView() {
      reads++
      return { revision: { digest: 'unchanged' }, release() { releases++ } }
    },
  }
  const open = () => createLiveView(session, () => selection)
  const warm = open()
  const seen: string[] = []
  let refreshed: Promise<{ value: string }> | undefined
  warm.subscribe(({ value }) => {
    seen.push(value)
    if (value === 'none') {
      selection = 'ada'
      refreshed = warm.refresh()
    }
  })
  try {
    await warm.ready()
    const cold = open()
    try {
      expect(await refreshed).toEqual(await cold.ready())
      expect(seen).toEqual(['none', 'ada'])
      expect(reads).toBe(3)
      expect(releases).toBe(reads)
    } finally { cold.close() }
  } finally { warm.close() }
})

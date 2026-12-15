import { expect, it } from 'vitest'
import { utf8 } from '@chronolog/canonical'
import { putBlobDag } from '@chronolog/records'
import { setup } from './wasi-process-derive-fixture.js'

// Keep the shared runner cold until the first table installs its store guard.
it('tables on one thread share the runner but each reads only its own store', async () => {
  const a = await setup()
  await a.table.resolve(a.request)
  expect(a.table.known(a.request)?.output).toMatchObject({ exitCode: 7 })
  // Another log's store: its input exists only there, so a run that read through the first
  // table's store would miss it
  const b = await setup()
  const stdin = await putBlobDag(b.cas, utf8('only in the second store'), 'public')
  expect(await a.cas.get(stdin.hash, 'public')).toBeNull()
  const request = { ...b.request, inputs: { ...b.request.inputs, inputs: { stdin: `cas:sha256-${stdin.hash}` } } }
  expect(await b.table.resolve(request).then(() => null, (error: unknown) => String(error))).toBeNull()
  expect(b.table.known(request)?.output).toMatchObject({ exitCode: 7 })
})

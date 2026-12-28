import { readFile } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { expect, it } from 'vitest'
import { buildTry } from './build.js'
import { madeText } from './made.fixture.js'

// The package's built files are links, which a Windows checkout doesn't follow; its published archive has the files
it.skipIf(process.platform === 'win32')('gives a server of files all that the page fetches, the interpreter for its new log too', async () => {
  const files = await buildTry({ program: await madeText('Board.program'), module: 'Board', title: 'Tasks' }), worker = files['worker.mjs'] as string
  const asked = [...worker.matchAll(/new URL\("([^"]*quickjs\.wasm)", ?import\.meta\.url\)/gu)].map(([, path]) => new URL(path!, 'http://localhost/worker.mjs').pathname.slice(1))
  expect(new Set(asked)).toEqual(new Set(['wasm/quickjs.wasm']))
  expect(files['wasm/quickjs.wasm']).toEqual(await readFile(createRequire(import.meta.url).resolve('@chronolog/peer-session/quickjs.wasm')))
}, 60_000)

/** The examples of docs/SHOWN.md, as they stand there: each checks its own results. */
import console from 'node:console'
import { readFile } from 'node:fs/promises'
import { expect, it, vi } from 'vitest'

const root = new URL('../../../', import.meta.url)

it.each([
  ['people-from-home', ['Ann came in by her Home', 'and is out with it']],
  ['row-from-another-log', ['Order 41 is paid', 'and no other with the same payment']],
  ['release-line', ['1.1.0 runs, and nobody had to do anything']],
])('%s runs, and the page shows it as it is', async (name, says) => {
  const said = vi.spyOn(console, 'log').mockImplementation(() => {}), at = new URL(`examples/${name}.mjs`, root)
  try {
    await import(/* @vite-ignore */ at.href)
    expect(said.mock.calls.map(([line]) => line as unknown)).toEqual(says)
  } finally { said.mockRestore() }
  const code = await readFile(at, 'utf8'), page = await readFile(new URL('docs/SHOWN.md', root), 'utf8')
  const shown = code.slice(code.indexOf('try {\n') + 6, code.indexOf('\n} finally {')).split('\n').map(line => line.replace(/^ {2}/u, '')).join('\n')
  expect(page).toContain(shown)
}, 90_000)

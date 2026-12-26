import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { join } from 'node:path'

/**
 * werift's npm package ships no LICENSE file; this is the upstream one
 * (github.com/shinyoshiaki/werift-webrtc, LICENSE), carried with the bundle as MIT requires.
 */
const WERIFT_LICENSE = `MIT License

Copyright (c) 2020 shinyoshiaki

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
`

interface NpmPackageManifest {
  readonly name: string
  readonly version: string
  readonly license?: string
}

/** Collect notices for each inlined npm package version in the esbuild input graph. */
export async function bundledNpmNotices(root: string, inputs: readonly string[]): Promise<string> {
  const directories = new Set<string>()
  for (const input of inputs) {
    const at = input.lastIndexOf('node_modules/')
    if (at < 0) continue
    const rest = input.slice(at + 'node_modules/'.length).split('/')
    const first = rest[0]
    if (!first) continue
    const name = first.startsWith('@') ? `${first}/${rest[1] ?? ''}` : first
    directories.add(join(root, input.slice(0, at + 'node_modules/'.length) + name))
  }
  const sections = new Set<string>()
  for (const dir of directories) {
    const pkg = JSON.parse(await readFile(join(dir, 'package.json'), 'utf8')) as NpmPackageManifest
    let text: string | null = null
    for (const file of ['LICENSE', 'LICENSE.md', 'LICENSE.txt', 'LICENCE', 'license', 'license.md', 'LICENSE-MIT']) {
      text = await readFile(join(dir, file), 'utf8').catch((error: unknown) => {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
        return null
      })
      if (text !== null) break
    }
    if (text === null && pkg.name === 'werift') text = WERIFT_LICENSE
    assert(text !== null, `bundled package ${pkg.name}@${pkg.version} has no licence text`)
    let section = `${pkg.name}@${pkg.version} (${pkg.license ?? 'UNLICENSED'})\n\n${text.trim()}\n`
    const extra = await readFile(join(dir, 'THIRD_PARTY_LICENSES_LIBWEBRTC.txt'), 'utf8').catch(() => null)
    if (extra !== null) section += `\n${extra.trim()}\n`
    sections.add(section)
  }
  return [...sections].sort().join('\n' + '-'.repeat(78) + '\n\n')
}

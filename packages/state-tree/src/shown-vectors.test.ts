import { readFileSync, writeFileSync } from 'node:fs'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor } from '@chronolog/kernel'
import { expect, it } from 'vitest'
import { shownCases, type ShownCases } from './shown-cases.fixture.js'
import { checkShown, ShownError, type SourceRecord } from './shown.js'

// `vectors/shown-v1.json`: what entries show of another log and what comes of it, for other implementations to check as this one does. rust/core/shown reads it too.
const FILE = new URL('../vectors/shown-v1.json', import.meta.url)
if (process.env['SHOWN_VECTORS'] === 'write') writeFileSync(FILE, `${JSON.stringify(await shownCases(7, 2_500, 6))}\n`)

it('the vectors come out as they say, with every way a part can go', () => {
  const { pieces, cases } = JSON.parse(readFileSync(FILE, 'utf8')) as ShownCases, ways = new Set<string>()
  for (const [i, { record, bytes, at, out }] of cases.entries()) {
    const held = record === null ? null : decodeKernelCbor(hexToBytes(record)) as SourceRecord
    let got: string
    try { got = bytesToHex(encodeKernelCbor(checkShown(hexToBytes(bytes.map(b => (typeof b === 'number' ? pieces[b]! : b)).join('')), held, at))) } catch (error) { if (!(error instanceof ShownError)) throw error; got = error.code }
    expect(got, `case ${i}`).toBe(out)
    ways.add(out.startsWith('shown:') ? out : 'taken')
  }
  expect([...ways].sort()).toEqual(['shown:early', 'shown:ended', 'shown:few', 'shown:form', 'shown:kind', 'shown:old', 'shown:path', 'shown:proof', 'shown:root', 'shown:source', 'shown:step', 'shown:word', 'taken'])
}, 60_000)

import { readFileSync, writeFileSync } from 'node:fs'
import { bytesToHex, hexToBytes } from '@chronolog/canonical'
import { decodeKernelCbor, encodeKernelCbor } from '@chronolog/kernel'
import { expect, it } from 'vitest'
import { BESIDE, joined, shownCases, type ShownCases } from './shown-cases.fixture.js'
import { zkCases, type ZkCases, zkOutcome } from './shown-zk-cases.fixture.js'
import { checkShown, ShownError, type SourceRecord } from './shown.js'

// `vectors/shown-v1.json`: what entries show of another log and what comes of it, for other implementations to check as this one does. rust/core/shown reads it too.
const FILE = new URL('../vectors/shown-v1.json', import.meta.url), ZK_FILE = new URL('../vectors/shown-zk-v1.json', import.meta.url)
if (process.env['SHOWN_VECTORS'] === 'write') {
  writeFileSync(FILE, `${JSON.stringify(await shownCases(7, 2_500, 6))}\n`)
  writeFileSync(ZK_FILE, `${JSON.stringify(zkCases())}\n`)
}

it('the vectors come out as they say, with every way a part can go', () => {
  const { pieces, cases } = JSON.parse(readFileSync(FILE, 'utf8')) as ShownCases, ways = new Set<string>()
  for (const [i, { record, bytes, at, out }] of cases.entries()) {
    const held = record === null ? null : decodeKernelCbor(hexToBytes(record)) as SourceRecord
    let got: string
    try { got = bytesToHex(encodeKernelCbor(checkShown(joined(pieces, bytes), held, at))) } catch (error) { if (!(error instanceof ShownError)) throw error; got = error.code }
    expect(got, `case ${i}`).toBe(out)
    ways.add(out.startsWith('shown:') ? out : 'taken')
  }
  expect([...ways].sort()).toEqual(['shown:early', 'shown:ended', 'shown:few', 'shown:form', 'shown:kind', 'shown:old', 'shown:path', 'shown:proof', 'shown:root', 'shown:source', 'shown:step', 'shown:word', 'taken'])
}, 60_000)

it('a private row is taken with one mark, whatever else is shown with it', () => {
  // The last cases: the same row alone, and with rows for which the proof is a list of proofs
  const { cases } = JSON.parse(readFileSync(FILE, 'utf8')) as ShownCases
  const marks = cases.slice(-BESIDE.length).map(c => (decodeKernelCbor(hexToBytes(c.out)) as { takes: { mark: Uint8Array }[] }).takes[0]!.mark).map(bytesToHex)
  expect(new Set(marks).size).toBe(1)
})

it('parts with a proof in zero knowledge come out as the vectors say', () => {
  const { pieces, cases } = JSON.parse(readFileSync(ZK_FILE, 'utf8')) as ZkCases, refused: Record<string, string> = {}
  for (const { name, bytes, at, out } of cases) {
    expect(zkOutcome(joined(pieces, bytes), at), name).toBe(out)
    if (out.startsWith('shown:')) refused[name] = out
  }
  expect(refused).toEqual({
    'seat of a time too long ago': 'shown:old', 'lasting of a time too long ago': 'shown:old', 'message of a time too long ago': 'shown:old', 'a message of the outbox, of a time too long ago': 'shown:old',
    'a message of the outbox, for somebody else': 'shown:proof', 'a list of one, by another root': 'shown:proof', 'a list of one whose item is not there': 'shown:proof', 'another list': 'shown:proof',
    'a total that is taken': 'shown:form', 'a balance that is taken': 'shown:form', 'a total that is taken with a mark': 'shown:form', 'a seat that is taken without a mark': 'shown:form',
  })
})

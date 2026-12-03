import { readFile } from 'node:fs/promises'
import { resolve } from 'node:path'
import process from 'node:process'
import console from 'node:console'

const root = resolve(process.argv[2] ?? 'artifacts/proof-work')
const include = []
for (const fixture of ['projection', 'admission']) {
  const manifest = JSON.parse(await readFile(resolve(root, fixture, 'manifest.json'), 'utf8'))
  if (!Array.isArray(manifest.segments) || manifest.segments.length === 0 || !Array.isArray(manifest.keccak) || manifest.keccak.length === 0) throw new Error('Each signed fixture must exercise both RISC-V and Keccak proof obligations')
  for (const [kind, assets] of [['segment', manifest.segments], ['keccak', manifest.keccak]]) {
    for (let index = 0; index < assets.length; index++) include.push({ fixture, kind, index })
  }
}
if (include.length > 256) throw new Error('Proof fixture exceeds the GitHub Actions matrix limit')
console.log(`matrix=${JSON.stringify({ include })}`)

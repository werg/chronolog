/** Recovery codes: what is written down reads back, what is miswritten is caught, and a code gives keys as a passkey does. */
import { bytesToHex } from '@chronolog/canonical'
import { expect, it } from 'vitest'
import { codeOf, codeSecret, newCode } from './approval-code.js'
import { NotShown } from './approval-view.js'
import { approvalPurpose } from './approval-ways.js'

const PURPOSE = approvalPurpose('c'.repeat(64))
const key = async (typed: string) => bytesToHex(await (await codeSecret(typed)).derive(PURPOSE))
const words = (typed: string) => codeSecret(typed).then(() => 'taken', (e: unknown) => (e instanceof NotShown ? e.message : String(e)))

it('reads back as it is written, in any way of writing it', async () => {
  const groups = await newCode(), text = groups.join(' ')
  expect(groups.map(g => g.length)).toEqual(Array(8).fill(4))
  expect(text).toMatch(/^[ACDEFGHJKMNPQRTVWXY34679 ]+$/u)
  const same = await key(text)
  for (const typed of [groups.join(''), text.toLowerCase(), groups.join('-'), ` ${groups.join('\n')} `]) expect(await key(typed)).toBe(same)
  expect(await key((await newCode()).join(' '))).not.toBe(same)
})

it('stands for the same key everywhere, for every secret, the smallest and the largest too', async () => {
  // Written down somewhere: these never change
  const code = (await codeOf(new Uint8Array(16).fill(7))).join(' ')
  expect([code, await key(code)]).toMatchInlineSnapshot(`
    [
      "AMTR Y6N9 QDJ6 3PWT TEAQ MV6D Y4PW 67EH",
      "ec7fc805ce026d42431f9b4344f3416821a1e06bb100da3e686c963494961a4e",
    ]
  `)
  for (const fill of [0, 255]) expect(await words((await codeOf(new Uint8Array(16).fill(fill))).join(' '))).toBe('taken')
  const secret = new Uint8Array(16).fill(7)
  await codeOf(secret)
  expect(secret).toEqual(new Uint8Array(16))
})

it('catches one wrong character, two that changed places, and one too few, and never says the code again', async () => {
  const text = (await codeOf(new Uint8Array(16).fill(9))).join('')
  for (let i = 0; i < text.length; i++) {
    const wrong = text.slice(0, i) + (text[i] === 'A' ? 'C' : 'A') + text.slice(i + 1), turned = text.slice(0, i) + (text[i + 1] ?? '') + text[i]! + text.slice(i + 2)
    expect(await words(wrong)).toMatch(/Compare each character/u)
    if (turned !== text) expect(await words(turned)).toMatch(/Compare each character/u)
  }
  expect(await words(text.slice(1))).toBe('The code has 32 characters, and this has 31.')
  for (const c of '01258BILOSUZ') expect(await words(c + text.slice(1))).toBe(`There is no “${c}” in these codes. Look at that place again.`)
  expect(await words('')).toMatch(/has 0/u)
})

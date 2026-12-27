/** What `tools/build-ui-lean.ts` made of the apps in `lean`, for tests: `made('Board.release')`. So a test needs no Lean. */
import { readFile } from 'node:fs/promises'
import { gunzipSync } from 'node:zlib'

/** A release is compressed as it is, and the rest only here. */
export const madeFile = (name: string): string => (name.endsWith('.release') ? name : `${name}.gz`)
export async function made(name: string): Promise<Uint8Array> {
  const bytes = await readFile(new URL(`../fixtures/${madeFile(name)}`, import.meta.url))
  return new Uint8Array(name.endsWith('.release') ? bytes : gunzipSync(bytes))
}
export const madeText = async (name: string): Promise<string> => new TextDecoder().decode(await made(name))

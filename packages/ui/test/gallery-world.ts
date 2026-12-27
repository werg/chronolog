/** What the Gallery is over: its topic, and one of the two pictures that it shows. */
import { overTopic, type TryWorld } from '../src/try.js'

export function over({ rules, picture }: { readonly rules: Uint8Array; readonly picture: Uint8Array }): TryWorld {
  const topic = overTopic('app', new TextDecoder().decode(rules))
  return { ...topic, async setUp(app, people) { await app.content.put(picture, { visibility: 'public' }); return await topic.setUp(app, people) } }
}

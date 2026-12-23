/** How a batch program takes over the topics that it is bound to: at one place in the order of the log, all of them or none, and with the same roots on every device. */
import { templateOf } from '@chronolog/canonical'
import { TopicTree, type DomainFoldEngine } from '@chronolog/kernel'
import type { BatchBinding } from './batch-binding.js'

/** The state its program begins with, where nothing ran before it. */
export async function adoptTopics(engine: DomainFoldEngine, next: BatchBinding): Promise<void> {
  const names = next.binding.topics, held = names.filter(name => engine.getBinding(name) !== undefined)
  if (held.length > 0) throw new Error(`TOPIC_PROGRAM_NOT_FOLLOWED:${held[0]!}`)
  const own = (topic: string): boolean => names.includes(topic) || names.includes(templateOf(topic) ?? '')
  const first = await next.first()
  // A program that begins with topics it isn't bound to begins with none
  engine.bindBatch(names, next.hash, first.every(([topic]) => own(topic)) ? first.map(([topic, state]) => [topic, new TopicTree(state)] as const) : [])
}

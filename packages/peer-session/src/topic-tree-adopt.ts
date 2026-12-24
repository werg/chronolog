/** How a batch program takes over the topics that it is bound to: at one place in the order of the log, all of them or none, and with the same roots on every device. */
import { TopicTree, type DomainFoldEngine } from '@chronolog/kernel'
import type { BatchBinding } from './batch-binding.js'
import { isBatch } from './batch-config.js'
import type { BindRegister } from './datalog-authority.js'
import type { LogProgram } from './log-programs.js'

export interface Binder {
  /** The program of a binding, ready to run. */
  readonly program: (binding: BindRegister) => Promise<LogProgram>
  /** Binds a module of JavaScript where nothing else ran, or another one did, whose state is in this form (`FollowedLine`). Not null: why it can't follow. */
  readonly module: (binding: BindRegister, form: string | null | undefined) => Promise<string | null>
}

/**
 * Go through each change of `binding` that `engine` hasn't come to, one after the other as the log has them: a device that comes later may not leave one out, since
 * a program follows the one before it. Each is tried once, at its place. A program that can't follow is refused, and the one before it goes on.
 */
export async function followBindings(engine: DomainFoldEngine, binding: BindRegister, binder: Binder): Promise<void> {
  const steps = [...binding.earlier ?? [], binding]
  for (const [i, step] of steps.entries()) {
    const at = engine.followed.get(binding.topics.find(t => engine.followed.has(t)) ?? '')
    if (step.revision <= (at?.revision ?? -1)) continue
    const running = step.topics.map(t => engine.getBinding(t)).find(hash => hash !== undefined), next = await binder.program(step)
    const before = steps.slice(0, i).filter(s => s.programHash === running), held = before.length === 0 ? undefined : await binder.program(before[0]!)
    let refused: string | null = null
    if (isBatch(next) ? running === undefined || isBatch(held) : !isBatch(held)) {
      if (isBatch(next)) refused = await takeOver(engine, step, next, held as BatchBinding | undefined, before)
      else {
        if (!engine.hasProgram(next.hash)) engine.registerProgram(next)
        refused = await binder.module(step, at?.form)
      }
    } else refused = 'module' // The one keeps trees and the other values
    if (!engine.hasProgram(next.hash)) engine.registerProgram(next)
    engine.followed = new Map([...engine.followed, ...step.topics.map(t => [t, { revision: step.revision, refused, form: refused === null ? step.follows?.stateSchemaVersion : at?.form }] as const)])
  }
}

/**
 * Null when `next` runs the topics now, otherwise why it can't. That follows from the topics, the two modules and their configs alone, so every device finds the
 * same. What this device lacks or fails at is thrown, and then nothing has changed.
 */
async function takeOver(engine: DomainFoldEngine, step: BindRegister, next: BatchBinding, held: BatchBinding | undefined, beginnings: readonly BindRegister[]): Promise<string | null> {
  const trees = held === undefined ? [] : (await engine.batchTopics()).filter(([topic]) => engine.programAt(topic) === held.hash)
  // One that never began, since it can't run or doesn't take what it was to begin with, leaves nothing to go on from
  if (held === undefined || trees.length === 0 && (await Promise.all(beginnings.map(b => held.first(b.initialState, b.sinceMs)))).every(first => 'refused' in first)) {
    const first = await next.first(step.initialState, step.sinceMs)
    engine.bindBatch(step.topics, next.hash, 'refused' in first ? [] : first.map(([topic, state]) => [topic, new TopicTree(state)] as const))
    return null
  }
  if (held.hash === next.hash) return null
  const how = await next.follows(held.binding)
  if (typeof how !== 'string') return how.refused
  const changed: (readonly [string, TopicTree])[] = []
  for (const [topic, tree] of trees) {
    let { state, waiting } = tree
    if (how === 'converts' && state !== null) {
      const adopted = await next.adopt(held.binding, topic, state, step.sinceMs)
      if ('refused' in adopted) return adopted.refused
      state = adopted.state
    }
    // What the last program failed to put in, this one may be able to
    if (waiting.length > 0) {
      const all = waiting, merged = await next.merge(topic, state, all, step.sinceMs)
      state = merged.state
      waiting = merged.waiting.map(i => all[i]!)
    }
    if (state !== tree.state || waiting.length !== tree.waiting.length) changed.push([topic, new TopicTree(state, waiting)])
  }
  engine.bindBatch(step.topics, next.hash, changed)
  return null
}

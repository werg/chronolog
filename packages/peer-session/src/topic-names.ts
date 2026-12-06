/**
 * Plain application topic names for key-group topics.
 *
 * A topic owned by a non-default key group is stored under its self-identifying name
 * `g.<group>.<name>` (`privateGroupTopic`), bound inside the group's own encrypted partition
 * (`chronolog.reducers.<group>`), so its name never reaches public `$reducers`. Applications keep
 * writing and reading it as `<name>`: a replica resolves the plain name to the one decrypted
 * group partition that binds `g.<group>.<name>`. A replica that does not hold the group cannot
 * resolve it (the name stays unbound for it); two held groups binding the same plain name is an
 * error (`TOPIC_AMBIGUOUS`), never a guess.
 */
import { DEFAULT_KEY_GROUP, isControlTopic, privateGroupTopic, selfIdentifiedGroupOf, type JsonValue, controlFamilyTopic, controlFamilyGroupOf } from '@chronolog/protocol'

const PLAIN_NAME = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/u

/** Read access to committed topic states: a plain snapshot record or a kernel. */
export type TopicSource =
  | Readonly<Record<string, JsonValue>>
  | KernelTopicSource

interface KernelTopicSource {
  topicNames(): readonly string[]
  topic(name: string): JsonValue | null
  topicHash(name: string): string | undefined
}

function isKernelSource(src: TopicSource): src is KernelTopicSource {
  return typeof (src as { topicNames?: unknown }).topicNames === 'function'
}
const namesOf = (src: TopicSource): readonly string[] => isKernelSource(src) ? src.topicNames() : Object.keys(src)
const stateOf = (src: TopicSource, name: string): JsonValue | undefined =>
  isKernelSource(src) ? (src.topic(name) ?? undefined) : (Object.hasOwn(src, name) ? src[name] : undefined)

const hasState = (src: TopicSource, name: string): boolean =>
  isKernelSource(src) ? src.topicHash(name) !== undefined : Object.hasOwn(src, name)

const objectOf = (v: unknown): Record<string, unknown> | null =>
  v !== null && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : null

function boundIn(topics: TopicSource, configTopic: string, name: string): boolean {
  const bindings = objectOf(objectOf(stateOf(topics, configTopic))?.topics)
  return bindings !== null && Object.hasOwn(bindings, name)
}

/** The key groups (other than `default`) whose decrypted partitions bind `g.<group>.<name>`. */
export function groupsBindingName(topics: TopicSource, name: string): string[] {
  const out: string[] = []
  for (const key of namesOf(topics)) {
    const group = controlFamilyGroupOf('reducers', key)
    if (group === null || group === DEFAULT_KEY_GROUP) continue
    if (boundIn(topics, key, privateGroupTopic(group, name))) out.push(group)
  }
  return out.sort()
}

/** Resolve an application topic name as this replica sees it (see the module comment). */
export function resolveTopicName(topics: TopicSource, name: string): string {
  if (typeof name !== 'string' || !PLAIN_NAME.test(name) || isControlTopic(name) || selfIdentifiedGroupOf(name) !== null) return name
  if (hasState(topics, name) || boundIn(topics, '$reducers', name) || boundIn(topics, controlFamilyTopic('reducers', DEFAULT_KEY_GROUP), name)) return name
  const groups = groupsBindingName(topics, name)
  if (groups.length > 1) throw new Error(`TOPIC_AMBIGUOUS:${name}: key groups ${groups.join(', ')} both define it; address one as g.<group>.${name}`)
  return groups.length === 1 ? privateGroupTopic(groups[0]!, name) : name
}

/** The plain name of a group topic (`g.<group>.<name>` -> `<name>`), or the name itself. */
export function plainTopicName(topic: string): string {
  const group = selfIdentifiedGroupOf(topic)
  if (group === null || !topic.startsWith('g.')) return topic
  return topic.slice(`g.${group}.`.length)
}

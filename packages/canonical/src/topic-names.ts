/** Whether a name in a binding stands for every topic that fits it (`templateOf`), and is itself no topic. */
export const isTemplate = (name: string): boolean => name.includes('*')
const NAME_PART = /^(?!\.\.?$)[A-Za-z0-9._-]{1,64}$/u
/** Longest name of a topic that a command makes. */
const MADE_NAME_BYTES = 512

/**
 * The name that binds `topic` with others like it in its `domain`: every part is `*` but the first, or the whole name of the domain where
 * that is longer (`account/*` makes `account/7f…`, and in `team/ledger` it is `team/ledger/*`). So one lookup finds it, however many topics
 * and templates there are. Undefined where no command makes such a name.
 */
export function templateOf(topic: string, domain: string): string | undefined {
  const parts = topic.split('/'), kept = domain === ROOT_TOPIC ? 1 : domain.split('/').length
  return parts.length > kept && topic.length <= MADE_NAME_BYTES && parts.every(p => NAME_PART.test(p)) ? `${parts.slice(0, kept).join('/')}${'/*'.repeat(parts.length - kept)}` : undefined
}

/** Whether `topic` is one of those that `template` binds. */
export const fitsTemplate = (topic: string, template: string): boolean => isTemplate(template) && templateOf(topic, template.slice(0, template.indexOf('/*'))) === template

const TOPIC_NAME = /^(?!\/)[^\s\0]{1,512}(?<!\/)$/u, RESERVED = /^(?:authority|votes)(?:\/|$)/u
/** Whether a topic can have the name `name`: its place in the tree, from the root on (docs/TOPIC_TREE.md). `authority` and `votes` are no topics, nor is anything below them. */
export const isTopicName = (name: string): boolean => TOPIC_NAME.test(name) && name.isWellFormed() && !RESERVED.test(name)

/** Whether `name` can be bound in some domain: a topic, or a template (`account/*`), whose `*` stand for every part from one on. Which parts a domain keeps says `templateOf`. */
export const isBindName = (name: string): boolean => isTopicName(name) && (!isTemplate(name) || (/^[^*]+(?:\/\*)+$/u.test(name) && templateOf(name.replaceAll('*', '_'), ROOT_TOPIC) !== undefined))

/** The topic at the root: the log itself, and the domain of every topic that no other name above it begins one for. */
export const ROOT_TOPIC = '/'
/** The domain of the rules. */
export const AUTHORITY_DOMAIN = 'authority'

/**
 * Which domain a name is in, given the names (but the root) that begin one: the nearest of them at or above it, else the root. The
 * name of a domain is a name in it, those of the rules (`authority`) and of the votes on a domain (`votes/<domain>`) included.
 */
export const domainLookup = (begin: { readonly has: (name: string) => boolean }) => (name: string): string => {
  if (name === AUTHORITY_DOMAIN || name.startsWith('votes/')) return name
  for (let at = name; at !== ''; at = at.slice(0, Math.max(0, at.lastIndexOf('/')))) if (begin.has(at)) return at
  return ROOT_TOPIC
}

/** A name as one part of a key: it holds no `/`, so no key of one domain begins with that of another. `decodeURIComponent` reads it. */
export const nameInKey = (name: string): string => encodeURIComponent(name)

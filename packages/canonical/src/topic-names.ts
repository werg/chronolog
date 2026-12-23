/** Whether a name in a binding stands for every topic that fits it (`templateOf`), and is itself no topic. */
export const isTemplate = (name: string): boolean => name.includes('*')
const NAME_PART = /^(?!\.\.?$)[A-Za-z0-9._-]{1,64}$/u
/** Longest name of a topic that a command makes. */
const MADE_NAME_BYTES = 160

/**
 * The name that binds `topic` with others like it: every part after the first is `*`
 * (`account/*` makes `account/7f…`). So one lookup finds it, however many topics and templates there
 * are. Undefined where no command makes such a name.
 */
export function templateOf(topic: string): string | undefined {
  const parts = topic.split('/')
  return parts.length > 1 && topic.length <= MADE_NAME_BYTES && parts.every(p => NAME_PART.test(p)) ? `${parts[0]!}${'/*'.repeat(parts.length - 1)}` : undefined
}

/** Whether a program can be bound to `name`: a topic, or a template (`account/*`), whose `*` stands for every part after the first. */
export const isBindName = (name: string): boolean => name !== '' && (!isTemplate(name) || templateOf(name.replaceAll('*', '_')) === name)

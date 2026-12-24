import { type Deadlines, DEADLINES_PER_COMMAND } from '@chronolog/kernel'

/**
 * `ctx.before(time)` and `ctx.deadline(time)` of one command. A time to come that stands in the command's own input is set as a deadline by asking for it. One that the
 * program has from elsewhere was set by whoever put it into the state, or the fold refuses the command (`Deadlines`).
 */
export class CommandDeadlines {
  readonly #dateMs: number
  readonly #input: unknown
  #given: ReadonlySet<number> | null = null
  readonly #set = new Set<number>()
  readonly #relied = new Set<number>()

  constructor(dateMs: number, input: unknown) { this.#dateMs = dateMs; this.#input = input }

  /** `ctx.deadline`: the time, set as a deadline. `ctx.before`: whether the entry's date is before it. */
  ask(sets: boolean, time: number): number | boolean {
    if (!Number.isSafeInteger(time)) throw new Error(`ctx.${sets ? 'deadline' : 'before'}: a time is a whole number of milliseconds`)
    const ahead = this.#dateMs < time
    if (ahead) (sets || (this.#given ??= numbersIn(this.#input)).has(time) ? this.#set : this.#relied).add(time)
    if (this.#set.size > DEADLINES_PER_COMMAND) throw new Error(`ctx.deadline: a command sets at most ${DEADLINES_PER_COMMAND}`)
    return sets ? time : ahead
  }

  get asked(): Deadlines | undefined {
    return this.#set.size + this.#relied.size === 0 ? undefined : { set: [...this.#set], relied: [...this.#relied] }
  }
}

function numbersIn(input: unknown): Set<number> {
  const out = new Set<number>(), rest = [input]
  for (let value = rest.pop(); rest.length > 0 || value !== undefined; value = rest.pop()) {
    if (typeof value === 'number') out.add(value)
    else if (value !== null && typeof value === 'object') for (const v of Object.values(value)) rest.push(v)
  }
  return out
}

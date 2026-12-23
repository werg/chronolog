/**
 * A run stops at each question to the log it has not asked before, and starts again with the
 * answer: every host does, whatever it holds. Many questions, or questions late in a long run,
 * repeat much work. The first questions are free. After them a run may repeat as much as
 * `REPEATED_WORK` times its fuel limit, and is then refused (`wasi:too_many_queries`). The question it
 * is refused at is part of what is recorded: with these numbers `WASI_PROC_V3_DESCRIPTOR_FORMAT` changes.
 */
const FREE_QUERIES = 255
const REPEATED_WORK = 4
/** Added to the bound, so that a run with little fuel may ask as many questions as others. */
const REPEATED_WORK_BASE = 100_000_000_000
/** What starting again costs beside the run's fuel, and what each earlier question costs again, in fuel. */
const RESTART_FUEL = 5_000_000
const REPEATED_QUERY_FUEL = 20_000

/** A run asked the log too often, or too late, for the work that repeats (`RepeatedQueries`). */
export class TooManyQueriesError extends Error {
  constructor() {
    super('WASI_PROC_V3_TOO_MANY_QUERIES')
    this.name = 'TooManyQueriesError'
  }
}

/** The work one attempt's questions repeat. It depends on the run alone: their order, and the fuel used before each. */
export class RepeatedQueries {
  readonly #keys = new Set<string>()
  #count = 0
  #repeated = 0
  /** `fuel`: what the run may use, and has used when it asks. */
  constructor(private readonly fuel: { readonly limit: number; readonly used: number }) {}
  /** Count the question `key` the first time it is asked. */
  ask(key: string): void {
    if (this.#keys.has(key)) return
    this.#keys.add(key)
    this.stop()
  }
  /** Count one stop of the run that is no question of its own: content of a private domain (`ContentNames`). */
  stop(): void {
    this.#repeated += this.fuel.used + RESTART_FUEL + this.#count++ * REPEATED_QUERY_FUEL
    if (this.#count > FREE_QUERIES && this.#repeated > this.fuel.limit * REPEATED_WORK + REPEATED_WORK_BASE) throw new TooManyQueriesError()
  }
}

// The platform's side of a Space: writes passes as Home's checker says, and signs for one connection who speaks and what was shown. Then the app's own SQL runs.
import { createHmac, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { check } from '@chronolog/state-tree'
import type { ShownRuntime } from '../web/shown.ts'
import { Checker } from './checker.ts'
import { pointHolds, type SignedPoint } from './home.ts'

export interface PostgresQueryResult<Row = Record<string, unknown>> extends Array<Row> {
  readonly count: number
}

export interface PostgresConnection {
  <Row = Record<string, unknown>>(strings: TemplateStringsArray, ...values: unknown[]): Promise<PostgresQueryResult<Row>>
  unsafe(query: string): Promise<PostgresQueryResult>
  release(): void
}

export interface PostgresClient {
  <Row = Record<string, unknown>>(strings: TemplateStringsArray, ...values: unknown[]): Promise<PostgresQueryResult<Row>>
  unsafe(query: string): Promise<PostgresQueryResult>
  reserve(): Promise<PostgresConnection>
  end(): Promise<void>
}

export type PostgresFactory = (url: string, options?: Record<string, unknown>) => PostgresClient

export interface SpaceHomeConfig {
  readonly url: string
  readonly log: string
  readonly signer: string
  readonly shown: ShownRuntime
  readonly maxAgeMs?: number
}

export interface ShownLogSource {
  readonly signer: string
  readonly path: (arg: string) => readonly (string | number)[]
}

export interface ShownValueEvidence {
  readonly question: string
  readonly arg: string
  readonly log: string
  readonly point: SignedPoint
  readonly path: readonly (string | number)[]
  readonly proof: string
}

const bytes = (h: string): Uint8Array => new Uint8Array(Buffer.from(h, 'hex'))

export class Space {
  readonly sql: PostgresClient
  readonly home: SpaceHomeConfig
  readonly key: { readonly kid: string; readonly secret: Buffer }
  readonly logs = new Map<string, ShownLogSource>()
  writes: Promise<unknown> = Promise.resolve()
  checker!: Checker
  clock: ReturnType<typeof setInterval> | undefined

  constructor(postgres: PostgresFactory, url: string, home: SpaceHomeConfig) {
    this.sql = postgres(url, { max: 6, onnotice: () => {}, fetch_types: false })
    this.home = home
    this.key = { kid: 'k1', secret: randomBytes(32) }
  }

  async setUp(): Promise<void> {
    await this.sql.unsafe(readFileSync(new URL('./space.sql', import.meta.url), 'utf8'))
    await this.sql`insert into shown.keys values (${this.key.kid}, ${this.key.secret})`
    const { maxAgeMs = 3_600_000 } = this.home
    await this.sql`insert into shown.sources values ('editors', now(), ${`${maxAgeMs} milliseconds`})`
    this.writes = Promise.resolve()
    const write = (run: () => Promise<unknown>): Promise<unknown> => (this.writes = this.writes.then(run))
    this.checker = new Checker({
      audience: 'editors',
      asker: 'space-1',
      ...this.home,
      passed: p => {
        void write(() => this.sql`insert into shown.passes values ('editors', ${p.account}, ${p.channel}, ${new Date(p.until)}, ${p.place}, ${p.seat})
          on conflict (question, channel) do update set account = excluded.account, until = excluded.until, place = excluded.place, seat = excluded.seat`)
      },
      ended: p => {
        void write(() => this.sql`delete from shown.passes where question = 'editors' and channel = ${p.channel}`)
      },
    })
    await this.checker.follow()
    this.clock = setInterval(() => {
      void this.checker.tick()
      void write(() => this.sql`update shown.sources set seen_at = ${new Date(this.checker.seen)} where question = 'editors'`)
    }, 200)
  }

  #mac(text: string): string {
    return `${this.key.kid}.${createHmac('sha256', this.key.secret).update(text).digest('hex')}`
  }

  /** A path to a value under a point of its log, checked here; what the app's SQL gets is this one value. */
  #shown({ question, arg, log, point, path, proof }: ShownValueEvidence) {
    const source = this.logs.get(log)
    if (!source || point.log !== log || !pointHolds(point, source.signer)) throw new Error('POINT_NOT_SIGNED')
    if (JSON.stringify(path) !== JSON.stringify(source.path(arg))) throw new Error('NOT_THE_PATH')
    const answer = check(bytes(point.authority.root), [...path], bytes(proof))
    if (answer.found !== 'value') throw new Error('NOT_THERE')
    return { question, arg, log, place: point.authority.place, item: `${log}/${JSON.stringify(path)}`, value: answer.value }
  }

  /** One transaction of the app for a signed-in account on one channel. `shown`: evidence the page sent along. */
  async run<T>(
    { account, channel }: { readonly account: string | null; readonly channel: string },
    shown: readonly ShownValueEvidence[],
    work: (sql: PostgresConnection) => Promise<T>,
  ): Promise<T> {
    const values = shown.map(s => this.#shown(s))
    const connection = await this.sql.reserve()
    try {
      await connection`begin`
      const [pidRow] = await connection<{ pid: number }>`select pg_backend_pid() as pid`
      const pid = pidRow!.pid
      const who = JSON.stringify({ account, channel })
      const said: Record<string, unknown>[] = []
      for (const v of values) {
        const body = { ...v, until: Date.now() + 60_000 }
        // the same text that jsonb gives back
        const [textRow] = await connection<{ text: string }>`select ${JSON.stringify(body)}::text::jsonb::text as text`
        const text = textRow!.text
        said.push({ ...body, sig: this.#mac(['value-v1', `pid:${pid}`, `account:${account === null ? '-' : `${account.length}:${account}`}`, text].join('\n')) })
      }
      await connection`select set_config('shown.who', ${who}, true), set_config('shown.who_sig', ${this.#mac(['who-v1', `pid:${pid}`, who].join('\n'))}, true), set_config('shown.values', ${JSON.stringify(said)}, true)`
      await connection`set local role shown_app`
      const result = await work(connection)
      await connection`commit`
      return result
    } catch (e) {
      await connection`rollback`
      throw e
    } finally {
      connection.release()
    }
  }

  async close(): Promise<void> {
    clearInterval(this.clock)
    this.checker?.stop()
    await this.writes
    await this.sql.end()
  }
}

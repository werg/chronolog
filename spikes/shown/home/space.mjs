// @ts-nocheck: a prototype whose types are not written down; what becomes of it in packages/ is TypeScript
/* global Buffer, URL, clearInterval, setInterval */
// The platform's side of a Space: writes passes as Home's checker says, and signs for one connection who speaks and what was shown. Then the app's own SQL runs.
import { createHmac, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { check } from '@chronolog/state-tree'
import { Checker } from './checker.mjs'
import { pointHolds } from './home.mjs'

const bytes = (h) => new Uint8Array(Buffer.from(h, 'hex'))
export class Space {
  constructor(postgres, url, home) {
    this.sql = postgres(url, { max: 6, onnotice: () => {}, fetch_types: false })
    this.home = home
    this.key = { kid: 'k1', secret: randomBytes(32) }
    this.logs = new Map() // log → { signer, points: Map place → root }
  }
  async setUp() {
    await this.sql.unsafe(readFileSync(new URL('./space.sql', import.meta.url), 'utf8'))
    await this.sql`insert into shown.keys values (${this.key.kid}, ${this.key.secret})`
    const { maxAgeMs = 3_600_000 } = this.home
    await this.sql`insert into shown.sources values ('editors', now(), ${`${maxAgeMs} milliseconds`})`
    this.writes = Promise.resolve()
    const write = (run) => (this.writes = this.writes.then(run))
    this.checker = new Checker({ audience: 'editors', asker: 'space-1', ...this.home,
      passed: (p) => write(() => this.sql`insert into shown.passes values ('editors', ${p.account}, ${p.channel}, ${new Date(p.until)}, ${p.place}, ${p.seat})
        on conflict (question, channel) do update set account = excluded.account, until = excluded.until, place = excluded.place, seat = excluded.seat`),
      ended: (p) => write(() => this.sql`delete from shown.passes where question = 'editors' and channel = ${p.channel}`) })
    await this.checker.follow()
    this.clock = setInterval(() => { this.checker.tick(); write(() => this.sql`update shown.sources set seen_at = ${new Date(this.checker.seen)} where question = 'editors'`) }, 200)
  }
  #mac(text) { return `${this.key.kid}.${createHmac('sha256', this.key.secret).update(text).digest('hex')}` }

  /** A path to a value under a point of its log, checked here; what the app's SQL gets is this one value. */
  #shown({ question, arg, log, point, path, proof }) {
    const source = this.logs.get(log)
    if (!source || point.log !== log || !pointHolds(point, source.signer)) throw new Error('POINT_NOT_SIGNED')
    if (JSON.stringify(path) !== JSON.stringify(source.path(arg))) throw new Error('NOT_THE_PATH')
    const answer = check(bytes(point.authority.root), path, bytes(proof))
    if (answer.found !== 'value') throw new Error('NOT_THERE')
    return { question, arg, log, place: point.authority.place, item: `${log}/${JSON.stringify(path)}`, value: answer.value }
  }
  /** One transaction of the app for a signed-in account on one channel. `shown`: evidence the page sent along. */
  async run({ account, channel }, shown, work) {
    const values = shown.map((s) => this.#shown(s))
    const connection = await this.sql.reserve()
    try {
      await connection`begin`
      const [{ pid }] = await connection`select pg_backend_pid() as pid`
      const who = JSON.stringify({ account, channel })
      const said = []
      for (const v of values) {
        const body = { ...v, until: Date.now() + 60_000 }
        // the same text that jsonb gives back
        const [{ text }] = await connection`select ${JSON.stringify(body)}::text::jsonb::text as text`
        said.push({ ...body, sig: this.#mac(['value-v1', `pid:${pid}`, `account:${account === null ? '-' : `${account.length}:${account}`}`, text].join('\n')) })
      }
      await connection`select set_config('shown.who', ${who}, true), set_config('shown.who_sig', ${this.#mac(['who-v1', `pid:${pid}`, who].join('\n'))}, true), set_config('shown.values', ${JSON.stringify(said)}, true)`
      await connection`set local role shown_app`
      const result = await work(connection)
      await connection`commit`
      return result
    } catch (e) { await connection`rollback`; throw e } finally { connection.release() }
  }
  async close() { clearInterval(this.clock); this.checker?.stop(); await this.writes; await this.sql.end() }
}

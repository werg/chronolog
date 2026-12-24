/**
 * The service side of `page-load.bench.ts`, in its own process: `LogService` over SQLite (as a
 * Durable Object holds it) behind the HTTP wire on loopback. Its CPU stays out of the measured
 * device's counters, and the device's waits on it are real requests. Its change notices go out over sockets.
 *
 *   pnpm tsx bench/page-load-host.ts [--port 0] [--delay-ms 0]
 *
 * Prints one line, `READY <port> <voterId>`, once it serves. `--delay-ms` holds each answer
 * that long (a round trip to an edge, say). `GET /control/counters` answers the service's perf
 * counters; `POST /control/vote` votes on every log it holds now.
 */
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import { DatabaseSync } from 'node:sqlite'
import { perfCounters, resetPerfCounters } from '@chronolog/canonical'
import {
  LOG_STORAGE_SCHEMA_SQL,
  createLogIdentity,
  createLogServiceHandler,
  createSqlLogStorage,
  openLogServiceHost,
} from '@chronolog/peer-session/log-service'
import { serveLogSignalSockets } from '../tools/lib/log-signal-sockets.js'

const arg = (name: string): string | undefined => {
  const i = process.argv.indexOf(`--${name}`)
  return i >= 0 ? process.argv[i + 1] : undefined
}
const DELAY_MS = Number(arg('delay-ms') ?? 0)

const db = new DatabaseSync(':memory:')
db.exec(LOG_STORAGE_SCHEMA_SQL)
const store = createSqlLogStorage({
  run: (sql, params) => { db.prepare(sql).run(...(params as never[])) },
  all: (sql, params) => db.prepare(sql).all(...(params as never[])) as Record<string, unknown>[],
  transaction: fn => { db.exec('BEGIN'); try { const r = fn(); db.exec('COMMIT'); return r } catch (e) { db.exec('ROLLBACK'); throw e } },
})
const opened = openLogServiceHost({ origins: at => new URL(at).hostname === '127.0.0.1', identity: createLogIdentity(), store })
const host = opened.service
const handler = createLogServiceHandler(opened, { prefix: '/log' })

async function body(req: IncomingMessage): Promise<Uint8Array | undefined> {
  if (req.method === 'GET' || req.method === 'HEAD') return undefined
  const chunks: Buffer[] = []
  for await (const chunk of req) chunks.push(chunk as Buffer)
  return new Uint8Array(Buffer.concat(chunks))
}

async function serve(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const url = `http://127.0.0.1${req.url ?? '/'}`
  if (req.url === '/control/counters') {
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify(perfCounters()))
    return
  }
  if (req.url === '/control/reset') { resetPerfCounters(); res.writeHead(204).end(); return }
  if (req.url === '/control/vote') {
    const votes = await host.vote()
    res.writeHead(200, { 'content-type': 'application/json' }).end(JSON.stringify({ votes: votes.length }))
    return
  }
  const headers = new Headers()
  for (const [k, v] of Object.entries(req.headers)) if (typeof v === 'string') headers.set(k, v)
  const bytes = await body(req)
  const request = new Request(url, { method: req.method ?? 'GET', headers, ...(bytes !== undefined ? { body: bytes as unknown as BodyInit } : {}) })
  const response = await handler(request)
  if (DELAY_MS > 0) await new Promise(r => setTimeout(r, DELAY_MS))
  if (response === null) { res.writeHead(404).end(); return }
  const out = new Uint8Array(await response.arrayBuffer())
  const h: Record<string, string> = {}
  response.headers.forEach((v, k) => { h[k] = v })
  res.writeHead(response.status, h).end(out)
}

const server = createServer((req, res) => {
  serve(req, res).catch(err => { if (!res.headersSent) res.writeHead(500); res.end(String(err?.stack ?? err)) })
})
server.keepAliveTimeout = 60_000
serveLogSignalSockets(server, '/log/signals', opened)
server.listen(Number(arg('port') ?? 0), '127.0.0.1', () => {
  const address = server.address()
  const port = typeof address === 'object' && address !== null ? address.port : 0
  console.log(`READY ${port} ${host.info().voterId}`)
})

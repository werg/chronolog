// End-to-end tests for tools/chronolog-peer.mjs. Each peer is a real process; sync runs over loopback Iroh.
// Run with `pnpm test:peer`.
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { createSocket } from 'node:dgram'
import { existsSync, statSync } from 'node:fs'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import process from 'node:process'
import { after, before, describe, test } from 'node:test'
import { clearTimeout, setTimeout } from 'node:timers'
import { fileURLToPath, URL } from 'node:url'
import { openDht } from './chronolog-peer-dht.mjs'

const CLI = fileURLToPath(new URL('./chronolog-peer.mjs', import.meta.url))
const TIMEOUT_MS = 120_000

let root
let dhtNode
// Every spawned process is tracked so a failing test cannot leak one and keep the runner alive.
const children = new Set()

before(async () => {
  // Socket paths must stay under the Unix limit, so keep the temp root short.
  root = await mkdtemp(join(tmpdir(), 'cp-'))
  // A private DHT of one node: the tests never touch the public mainline DHT.
  dhtNode = await openDht({ bootstrap: false })
})

after(async () => {
  for (const child of children) child.kill('SIGKILL')
  dhtNode?.destroy()
  if (root) await rm(root, { recursive: true, force: true })
})

function spawnPeer(args) {
  const child = spawn(process.execPath, ['--import', 'tsx', CLI, ...args], {
    env: { ...process.env, NODE_NO_WARNINGS: '1' },
  })
  children.add(child)
  child.once('exit', () => children.delete(child))
  return child
}

function run(args) {
  return new Promise((resolve, reject) => {
    const child = spawnPeer(args)
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', chunk => { stdout += chunk })
    child.stderr.on('data', chunk => { stderr += chunk })
    const timer = setTimeout(() => child.kill('SIGKILL'), TIMEOUT_MS)
    child.on('error', reject)
    child.on('close', code => {
      clearTimeout(timer)
      resolve({ code, stdout, stderr })
    })
  })
}

async function mustRun(args) {
  const result = await run(args)
  assert.equal(result.code, 0, `chronolog-peer ${args.join(' ')} failed:\n${result.stderr}\n${result.stdout}`)
  return result.stdout
}

/** Run a command that must fail, and return its error output. */
async function mustFail(args, pattern) {
  const result = await run(args)
  assert.notEqual(result.code, 0, `chronolog-peer ${args.join(' ')} should have failed:\n${result.stdout}`)
  assert.match(result.stderr, pattern)
  return result.stderr
}

/** Start a long-running peer. A serving peer is ready once its ticket file exists; a follower once it has synchronized. */
async function startPeer(args, { ticketFile } = {}) {
  const child = spawnPeer(args)
  let output = ''
  child.stdout.on('data', chunk => { output += chunk })
  child.stderr.on('data', chunk => { output += chunk })
  const exited = new Promise(done => child.once('exit', done))
  const peer = {
    child,
    ticket: null,
    output: () => output,
    async stop() {
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGTERM')
      await exited
    },
  }
  if (ticketFile) {
    peer.ticket = await waitFor(async () => {
      if (child.exitCode !== null) throw new Error(`peer exited before writing its ticket:\n${output}`)
      if (!existsSync(ticketFile)) return null
      return (await readFile(ticketFile, 'utf8')).trim() || null
    }, `ticket file ${ticketFile}`, () => output)
  }
  return peer
}

function serve(dir, ...extra) {
  const ticketFile = join(dir, 'ticket')
  return rm(ticketFile, { force: true }).then(() => startPeer(['serve', dir, '--local', '--ticket-file', ticketFile, ...extra], { ticketFile }))
}

async function waitFor(check, label, detail = () => '', ms = TIMEOUT_MS) {
  const deadline = Date.now() + ms
  for (;;) {
    const value = await check()
    if (value) return value
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${label}\n${detail()}`)
    await new Promise(done => setTimeout(done, 250))
  }
}

async function notesOf(dir) {
  return JSON.parse(await mustRun(['read', dir]))
}

/** A UDP port that is free right now, for a peer that must come back on the same address. */
function freeUdpPort() {
  return new Promise((resolve, reject) => {
    const socket = createSocket('udp4')
    socket.once('error', reject)
    socket.bind(0, '127.0.0.1', () => {
      const { port } = socket.address()
      socket.close(() => resolve(port))
    })
  })
}

const mode = file => statSync(file).mode & 0o777

/** Fresh device directories under a test name, initialized. */
async function devices(name, ...people) {
  const dirs = Object.fromEntries(people.map(person => [person, join(root, `${name}-${person}`)]))
  for (const dir of Object.values(dirs)) await mustRun(['init', dir])
  return dirs
}

const member = dir => join(dir, 'member.json')
const bundle = dir => join(dir, 'join.json')

describe('command line', () => {
  test('rejects bad input with a message that says what to do', async () => {
    const d = await devices('cli', 'alice', 'bob')
    await mustFail(['init'], /usage: chronolog-peer init <dir>/)
    await mustFail(['frobnicate'], /unknown command frobnicate/)
    await mustFail(['read', d.alice, '--verbose'], /unknown option --verbose/)
    await mustFail(['serve', d.alice, '--port', 'x'], /--port expects a port/)
    await mustFail(['read', join(root, 'cli-nobody')], /has no device\. Run `chronolog-peer init/)
    await mustFail(['read', d.alice], /holds no log\. Run `create` or `join` first/)
    await mustFail(['create', d.alice], /create needs at least one --member/)
    await mustFail(['create', d.alice, '--member', join(root, 'missing.json')], /missing\.json does not exist \(expected a member file/)
    await mustFail(['join', d.bob, member(d.alice)], /is not a join bundle/)

    await mustRun(['create', d.alice, '--member', member(d.bob)])
    await mustFail(['create', d.alice, '--member', member(d.bob)], /already holds log/)
    await mustRun(['join', d.bob, bundle(d.alice)])
    await mustFail(['write', d.bob], /usage: chronolog-peer write/)
    await mustRun(['write', d.bob, '--', '--dashes'])
    assert.deepEqual(await notesOf(d.bob), ['--dashes'])
    // Bob is a member but not an administrator.
    const carol = join(root, 'cli-carol')
    await mustRun(['init', carol])
    await mustFail(['admit', d.bob, member(carol)], /admit rejected: /)
    await mustFail(['rotate', d.alice], /rotate applies to private logs only/)
    await mustFail(['sync', d.bob, 'not-a-ticket'], /not an endpoint ticket/)
  })

  test('keeps the device directory private and refuses a second peer for it', async () => {
    const d = await devices('perm', 'alice', 'bob')
    await mustRun(['create', d.alice, '--member', member(d.bob)])
    assert.equal(mode(d.alice), 0o700)
    assert.equal(mode(join(d.alice, 'device.sqlite')) & 0o077, 0)
    const serving = await serve(d.alice)
    try {
      assert.equal(mode(join(d.alice, 'control.sock')), 0o600)
      assert.equal(mode(join(d.alice, 'endpoint.key')), 0o600)
      await mustFail(['serve', d.alice, '--local'], /a peer is already running for/)
      // Nothing secret reaches the terminal: not the endpoint key, not the device's key material.
      const endpointKey = (await readFile(join(d.alice, 'endpoint.key'), 'utf8')).trim()
      assert.ok(!serving.output().includes(endpointKey))
    } finally {
      await serving.stop()
    }
    assert.ok(!existsSync(join(d.alice, 'control.sock')), 'a stopped peer removes its control socket')
  })
})

describe('public log: two devices over loopback', () => {
  test('create, join, write, and sync both ways through a serving peer', async () => {
    const d = await devices('pub', 'alice', 'bob')
    await mustRun(['create', d.alice, '--member', member(d.bob)])
    await mustRun(['join', d.bob, bundle(d.alice)])
    await mustRun(['write', d.alice, 'hello from alice'])

    const alice = await serve(d.alice)
    try {
      await mustRun(['sync', d.bob, alice.ticket, '--local'])
      assert.deepEqual(await notesOf(d.bob), ['hello from alice'])
      // Writes through the control socket while the device is held open.
      await mustRun(['write', d.alice, 'second via control socket'])
      await mustRun(['write', d.bob, 'reply from bob'])
    } finally {
      await alice.stop()
    }

    const bob = await serve(d.bob)
    try {
      await mustRun(['sync', d.alice, bob.ticket, '--local'])
    } finally {
      await bob.stop()
    }
    const expected = ['hello from alice', 'second via control socket', 'reply from bob']
    assert.deepEqual(await notesOf(d.alice), expected)
    assert.deepEqual(await notesOf(d.bob), expected)
  })

  test('a device that is not a member is refused at the link and cannot write', async () => {
    const d = await devices('pubout', 'alice', 'bob', 'outsider')
    await mustRun(['create', d.alice, '--member', member(d.bob)])
    await mustRun(['join', d.outsider, bundle(d.alice)])
    await mustRun(['write', d.alice, 'public note'])
    const alice = await serve(d.alice)
    try {
      await mustFail(['sync', d.outsider, alice.ticket, '--local'], /this device is not a member of the log/)
      await waitFor(() => alice.output().includes('PEER_MEMBER_REQUIRED'), 'the serving peer to refuse the non-member', alice.output)
      await mustFail(['write', d.outsider, 'intruder'], /write rejected: writer_required/)
    } finally {
      await alice.stop()
    }
    // A public log's notes are public: the outsider received them before the serving peer closed the link.
    assert.deepEqual(await notesOf(d.outsider), ['public note'])
    assert.deepEqual(await notesOf(d.alice), ['public note'])
  })
})

describe('admission after genesis', () => {
  test('an administrator admits a new member, who then reads and writes', async () => {
    const d = await devices('adm', 'alice', 'carol', 'dave')
    await mustRun(['create', d.alice, '--member', member(d.carol)])
    await mustRun(['write', d.alice, 'before admission is visible to the admitted member'])

    // Dave is not in genesis. Admission is an administrator operation.
    await mustRun(['admit', d.alice, member(d.dave)])
    await mustRun(['join', d.dave, bundle(d.alice)])

    const alice = await serve(d.alice)
    try {
      await mustRun(['sync', d.dave, alice.ticket, '--local'])
      assert.deepEqual(await notesOf(d.dave), ['before admission is visible to the admitted member'])
      await mustRun(['write', d.dave, 'written by dave'])
      await mustRun(['sync', d.dave, alice.ticket, '--local'])
    } finally {
      await alice.stop()
    }
    assert.deepEqual(await notesOf(d.alice), ['before admission is visible to the admitted member', 'written by dave'])
  })
})

describe('private log', () => {
  test('members read private notes; a non-member is refused; a removed member gets no new notes', async () => {
    const d = await devices('priv', 'alice', 'bob', 'dave', 'outsider')
    await mustRun(['create', d.alice, '--member', member(d.bob), '--private'])
    assert.ok(!existsSync(join(d.alice, 'keys.json')), 'epoch keys stay in the device, not in a side file')
    await mustRun(['write', d.alice, 'top secret'])
    for (const dir of [d.bob, d.dave, d.outsider]) await mustRun(['join', dir, bundle(d.alice)])

    // Bob is a genesis member, but his device learns the key only from the first sync.
    await mustFail(['write', d.bob, 'too early'], /holds no key for the log yet\. Sync with a member first/)
    const alice = await serve(d.alice)
    try {
      await mustRun(['sync', d.bob, alice.ticket, '--local'])
      assert.deepEqual(await notesOf(d.bob), ['top secret'])

      // Admission after genesis on a private log grants a key lockbox. `admit` runs through the live control socket.
      await mustRun(['admit', d.alice, member(d.dave), '--reader-only'])
      await mustRun(['sync', d.dave, alice.ticket, '--local'])
      assert.deepEqual(await notesOf(d.dave), ['top secret'])
      await mustFail(['write', d.dave, 'reader only'], /write rejected: writer_required/)

      // A device that was never a member is refused at the connection, and holds no notes.
      await mustFail(['sync', d.outsider, alice.ticket, '--local'], /this device is not a member of the log/)
      await waitFor(() => alice.output().includes('PEER_MEMBER_REQUIRED'), 'the serving peer to refuse the non-member', alice.output)
      assert.deepEqual(await notesOf(d.outsider), [], 'a non-member must not read private notes')

      // Removal rotates the key in the same operation. Dave is refused from then on and never sees later notes.
      assert.match(await mustRun(['remove', d.alice, member(d.dave)]), /Removed .*The log key rotated to epoch 1\./)
      assert.match(await mustRun(['rotate', d.alice]), /Rotated to key epoch 2/)
      await mustRun(['write', d.alice, 'after dave left'])
      await mustFail(['sync', d.dave, alice.ticket, '--local'], /this device is not a member of the log/)
      assert.deepEqual(await notesOf(d.dave), ['top secret'])
      await mustRun(['sync', d.bob, alice.ticket, '--local'])
      assert.deepEqual(await notesOf(d.bob), ['top secret', 'after dave left'])
    } finally {
      await alice.stop()
    }
  })
})

describe('live follow', () => {
  test('a follower receives notes as they are written, and redials when the serving peer restarts', async () => {
    const d = await devices('live', 'alice', 'bob')
    await mustRun(['create', d.alice, '--member', member(d.bob)])
    await mustRun(['join', d.bob, bundle(d.alice)])

    // A fixed port and the endpoint key kept in the directory give the restarted peer the same ticket address.
    const port = String(await freeUdpPort())
    let alice = await serve(d.alice, '--port', port)
    const follower = await startPeer(['follow', d.bob, alice.ticket, '--local'])
    try {
      await waitFor(() => follower.output().includes('followed: synchronized'), 'the follower to synchronize', follower.output)
      await mustRun(['write', d.alice, 'live note'])
      await waitFor(() => follower.output().includes('note: "live note"'), 'the live note at the follower', follower.output)

      await alice.stop()
      await waitFor(() => follower.output().includes('followed: disconnected'), 'the follower to see the link drop', follower.output)
      alice = await serve(d.alice, '--port', port)
      await mustRun(['write', d.alice, 'after restart'])
      await waitFor(() => follower.output().includes('note: "after restart"'), 'the follower to redial and receive the note', follower.output)
      // The follower holds Bob's device; Bob's write goes through its control socket and over the live link.
      await mustRun(['write', d.bob, 'from bob'])
      await waitFor(() => alice.output().includes('note: "from bob"'), 'Bob\'s note at the serving peer', alice.output)
    } finally {
      await follower.stop()
      await alice.stop()
    }
  })
})

describe('sync through a running peer', () => {
  test('sync hands the dial to the peer that holds the device, instead of failing on the lock', async () => {
    const d = await devices('ctl', 'alice', 'bob')
    await mustRun(['create', d.alice, '--member', member(d.bob)])
    await mustRun(['join', d.bob, bundle(d.alice)])
    await mustRun(['write', d.alice, 'from alice'])

    const alice = await serve(d.alice)
    // Bob's peer holds Bob's device open until it is stopped below.
    const bob = await serve(d.bob)
    try {
      const out = await mustRun(['sync', d.bob, alice.ticket])
      assert.match(out, /through the running peer/)
      assert.deepEqual(await notesOf(d.bob), ['from alice'])

      // A stale socket left by a killed peer is ignored, and the one-shot command opens the device itself.
      bob.child.kill('SIGKILL')
      await bob.stop()
      assert.ok(existsSync(join(d.bob, 'control.sock')), 'a killed peer leaves its socket behind')
      const direct = await mustRun(['sync', d.bob, alice.ticket, '--local'])
      assert.doesNotMatch(direct, /through the running peer/)
    } finally {
      await bob.stop()
      await alice.stop()
    }
  })
})

describe('DHT rendezvous', () => {
  test('a serving peer publishes its ticket; a joiner finds it from the log alone', async () => {
    const d = await devices('dht', 'alice', 'bob')
    const bootstrap = ['--dht-bootstrap', `127.0.0.1:${dhtNode.address().port}`]
    await mustRun(['create', d.alice, '--member', member(d.bob)])
    await mustRun(['write', d.alice, 'found through the DHT'])
    await mustRun(['join', d.bob, bundle(d.alice)])

    const alice = await serve(d.alice, '--dht', ...bootstrap)
    try {
      await waitFor(() => /DHT: published ticket to [1-9]/.test(alice.output()), 'DHT publish', alice.output)
      await mustRun(['sync', d.bob, '--local', ...bootstrap])
      assert.deepEqual(await notesOf(d.bob), ['found through the DHT'])
    } finally {
      await alice.stop()
    }
  })
})

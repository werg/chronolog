import { describe, expect, it } from 'vitest'
import type { JsonValue } from '@chronolog/protocol'
import { MemoryBytesStore } from '@chronolog/records'
import { createSqliteCasDriver } from 'chronolog-db'
import { openApplicationDevice } from './device.js'
import { createLogGenesis } from './genesis.js'
import { privateGroupTopic, controlFamilyTopic } from './index.js'
import { planPrivateReducerSync } from './reducer-sync.js'
import { createApplicationSession } from './runtime.js'

const NOTES_REDUCER = `
export default {
  reduce(state, tx) {
    const list = Array.isArray(state?.items) ? [...state.items] : [];
    if (tx.payload?.action === 'add' && typeof tx.payload.text === 'string') {
      list.push({ id: tx.opId, text: tx.payload.text });
      return { ok: true, state: { items: list } };
    }
    return { ok: false, code: 'bad_action' };
  },
  query(state) {
    return Array.isArray(state?.items) ? state.items : [];
  },
  describe() {
    return { commands: [{ name: 'add', description: 'Add a note', input: { type: 'object', properties: { text: { type: 'string' } } } }], queries: [] };
  },
};
`

const NOTES_REDUCER_V2 = `
export default {
  reduce(state, tx) {
    const list = Array.isArray(state?.items) ? [...state.items] : [];
    if (tx.payload?.action === 'add') {
      list.push({ id: tx.opId, text: 'v2:' + String(tx.payload.text) });
      return { ok: true, state: { items: list } };
    }
    return { ok: false, code: 'bad_action' };
  },
  query(state) { return Array.isArray(state?.items) ? state.items : []; },
};
`

const SQL_REDUCER = `
import { openDb } from 'chronolog:sqlite';
export default {
  reduce(state, tx) {
    const db = openDb(state || null);
    try {
      db.exec('CREATE TABLE IF NOT EXISTS secret_rows (id TEXT PRIMARY KEY, val TEXT NOT NULL)');
      if (tx.payload?.action === 'put') {
        db.exec('INSERT OR REPLACE INTO secret_rows(id, val) VALUES (?, ?)', [String(tx.payload.id), String(tx.payload.val)]);
        return { ok: true, state: db.commit() };
      }
      return { ok: false, code: 'unknown' };
    } finally {
      db.close();
    }
  },
  query(state) {
    if (!state) return [];
    const db = openDb(state);
    try {
      return db.query('SELECT id, val FROM secret_rows ORDER BY id').rows;
    } finally {
      db.close();
    }
  },
};
`

describe('private app reducers (chronolog.reducers.<group>)', () => {
  it('keeps app reducers, schemas, and topic names off public $reducers and hydrates cold peers from blind mailbox alone', async () => {
    const [admin, peer, host] = await Promise.all([0, 1, 2].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))

    const gen = await createLogGenesis({
      privateLog: true,
      creator: { publicKey: admin!.identity.publicKey, wrapKey: admin!.wrapKey.publicKey, administrator: true, writer: true, reader: true, publisher: true },
      members: [{ publicKey: peer!.identity.publicKey, wrapKey: peer!.wrapKey.publicKey, writer: true, reader: true }],
    })

    // Genesis itself contains zero app topics and zero app imports.
    const pubReducersAtGenesis = gen.genesis.initialTopics.$reducers as { imports: Record<string, string>; topics: Record<string, unknown> }
    expect(Object.keys(pubReducersAtGenesis.topics).every(t => t.startsWith('$'))).toBe(true)
    expect(Object.keys(pubReducersAtGenesis.imports).every(s => s.startsWith('chronolog/'))).toBe(true)

    const sAdmin = await createApplicationSession({
      device: admin!,
      genesis: gen.genesisBytes,
      casNodes: gen.casNodes,
      epochKeys: new Map([[0, gen.epoch0Key!]]),
    })
    const sHost = await createApplicationSession({
      device: host!,
      genesis: gen.genesisBytes,
      casNodes: gen.casNodes.filter(n => n.partition === 'public'),
      blindHostMode: true,
    })
    const sPeer = await createApplicationSession({
      device: peer!,
      genesis: gen.genesisBytes,
      casNodes: gen.casNodes.filter(n => n.partition === 'public'),
    })
    try {
      await sAdmin.rotateEpoch()

      // Bind private app reducer in `chronolog.reducers.default` and write to `notes`.
      const regOp = await sAdmin.updatePrivateReducers({
        imports: { 'app/notes': NOTES_REDUCER },
        topics: { notes: { module: 'app/notes' } },
      })
      expect((await regOp.materialized()).outcome).toBe('accepted')

      const addOp = await sAdmin.submit({
        awaitMaterialized: true,
        updates: [{ topic: 'notes', input: { action: 'add', text: 'top secret journal entry' } }],
      })
      expect((await addOp.materialized()).outcome).toBe('accepted')
      expect((await sAdmin.query('notes')).value).toHaveLength(1)

      // Blind host sees ONLY public control facts — zero app topics, zero app imports, zero private CAS.
      const hostFacts = await sAdmin.exportFacts({ includePrivateCas: false })
      await sHost.mergeFacts(hostFacts)
      const hostReducers = sHost.topic('$reducers') as { imports: Record<string, string>; topics: Record<string, unknown> }
      expect(Object.keys(hostReducers.topics).every(t => t.startsWith('$'))).toBe(true)
      expect(Object.keys(hostReducers.imports).every(s => s.startsWith('chronolog/'))).toBe(true)
      expect(sHost.topic('notes')).toBeNull()
      expect(sHost.topic(controlFamilyTopic('reducers', 'default'))).toBeNull()

      // Cold peer syncs ONLY from the blind host (publicOps + encryptedEnvelopes + public CAS only — ZERO private CAS!).
      await sPeer.mergeFacts({
        ...hostFacts,
        casNodes: hostFacts.casNodes.filter(n => n.partition === 'public'),
      })

      const peerNotes = (await sPeer.query('notes')).value as Array<{ text: string }>
      expect(peerNotes).toHaveLength(1)
      expect(peerNotes[0]!.text).toBe('top secret journal entry')
      expect(sPeer.partitionRoots()).toEqual(sAdmin.partitionRoots())

      // Describe discovers the private app topic cleanly.
      const desc = await sPeer.describe()
      expect(desc.commands.some(c => c.name === 'add')).toBe(true)
    } finally {
      await sAdmin.close()
      await sHost.close()
      await sPeer.close()
    }
  })

  it('triggers lazy SQLite-CAS loading for private SQLite reducers', async () => {
    const [admin, peer] = await Promise.all([0, 1].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    const gen = await createLogGenesis({
      privateLog: true,
      creator: { publicKey: admin!.identity.publicKey, wrapKey: admin!.wrapKey.publicKey, administrator: true, writer: true, reader: true },
      members: [{ publicKey: peer!.identity.publicKey, wrapKey: peer!.wrapKey.publicKey, writer: true, reader: true }],
    })

    const sqliteDriver = await createSqliteCasDriver()
    const sAdmin = await createApplicationSession({
      device: admin!,
      genesis: gen.genesisBytes,
      casNodes: gen.casNodes,
      epochKeys: new Map([[0, gen.epoch0Key!]]),
      sqliteDriver,
    })
    const sPeer = await createApplicationSession({
      device: peer!,
      genesis: gen.genesisBytes,
      casNodes: gen.casNodes.filter(n => n.partition === 'public'),
    })
    try {
      await sAdmin.rotateEpoch()

      const plan = await planPrivateReducerSync({
        current: null,
        imports: { 'app/sql': SQL_REDUCER },
        topics: { vault: { module: 'app/sql' } },
      })
      expect(plan.input).not.toBeNull()
      const reg = await sAdmin.submit({
        awaitMaterialized: true,
        updates: [{ topic: controlFamilyTopic('reducers', 'default'), input: plan.input as unknown as JsonValue }],
      })
      expect((await reg.materialized()).outcome).toBe('accepted')

      const put = await sAdmin.submit({
        awaitMaterialized: true,
        updates: [{ topic: 'vault', input: { action: 'put', id: 'k1', val: 'classified' } }],
      })
      expect((await put.materialized()).outcome).toBe('accepted')
      expect((await sAdmin.query('vault')).value).toEqual([['k1', 'classified']])

      // Cold peer without eager sqliteDriver still loads SQLite lazily when replaying encrypted reducers.
      const blindFacts = await sAdmin.exportFacts({ includePrivateCas: false })
      await sPeer.mergeFacts({
        ...blindFacts,
        casNodes: blindFacts.casNodes.filter(n => n.partition === 'public'),
      })
      expect((await sPeer.query('vault')).value).toEqual([['k1', 'classified']])
      expect(sPeer.partitionRoots()).toEqual(sAdmin.partitionRoots())
    } finally {
      await sAdmin.close()
      await sPeer.close()
    }
  })

  it('isolates subgroup reducers & seals in chronolog.reducers.<G> and chronolog.seals.<G>', async () => {
    const [admin, exec, member] = await Promise.all([0, 1, 2].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    const gen = await createLogGenesis({
      privateLog: true,
      creator: { publicKey: admin!.identity.publicKey, wrapKey: admin!.wrapKey.publicKey, administrator: true, writer: true, reader: true },
      members: [
        { publicKey: exec!.identity.publicKey, wrapKey: exec!.wrapKey.publicKey, writer: true, reader: true },
        { publicKey: member!.identity.publicKey, wrapKey: member!.wrapKey.publicKey, writer: true, reader: true },
      ],
    })

    const sAdmin = await createApplicationSession({
      device: admin!,
      genesis: gen.genesisBytes,
      casNodes: gen.casNodes,
      epochKeys: new Map([[0, gen.epoch0Key!]]),
    })
    const sExec = await createApplicationSession({
      device: exec!,
      genesis: gen.genesisBytes,
      casNodes: gen.casNodes.filter(n => n.partition === 'public'),
    })
    const sMember = await createApplicationSession({
      device: member!,
      genesis: gen.genesisBytes,
      casNodes: gen.casNodes.filter(n => n.partition === 'public'),
    })
    try {
      await sAdmin.rotateEpoch()

      // Create restricted key group for execs only (no topics named in public `$reducers`!).
      const { groupId } = await sAdmin.groups.create({ members: [admin!.identity.publicKey, exec!.identity.publicKey] })
      const secretTopic = privateGroupTopic(groupId, 'board_notes')

      const bindExec = await sAdmin.updatePrivateReducers({
        group: groupId,
        imports: { 'exec/notes': NOTES_REDUCER },
        topics: { [secretTopic]: { module: 'exec/notes' } },
      })
      expect((await bindExec.materialized()).outcome).toBe('accepted')

      const writeExec = await sAdmin.submit({
        awaitMaterialized: true,
        updates: [{ topic: secretTopic, input: { action: 'add', text: 'exec-only memo' } }],
      })
      expect((await writeExec.materialized()).outcome).toBe('accepted')

      // Seal the private reducer: goes to `chronolog.seals.<groupId>`, NOT public `$seals.reducers`!
      const sealOp = await sAdmin.seal({ reducers: [secretTopic] })
      expect((await sealOp.materialized()).outcome).toBe('accepted')
      expect(Object.keys(sAdmin.seals().reducers)).toEqual([])

      // Attempting to upgrade the sealed private reducer is rejected!
      const upgradeOp = await sAdmin.updatePrivateReducers({
        group: groupId,
        imports: { 'exec/notes': NOTES_REDUCER_V2 },
      })
      const upgradeOutcome = await upgradeOp.materialized()
      expect(upgradeOutcome.outcome).toBe('rejected')
      expect(upgradeOutcome.rejectionCode).toBe('seal:reducer_locked')

      // Public `$reducers` remains completely free of subgroup topics and imports.
      const pubReducers = sAdmin.topic('$reducers') as { topics: Record<string, unknown>; imports: Record<string, string> }
      expect(Object.keys(pubReducers.topics).every(t => t.startsWith('$'))).toBe(true)

      const blindFacts = await sAdmin.exportFacts({ includePrivateCas: false })

      // Exec peer decrypts the subgroup reducer & memo cleanly.
      await sExec.mergeFacts(blindFacts)
      const execNotes = (await sExec.query(secretTopic)).value as Array<{ text: string }>
      expect(execNotes).toHaveLength(1)
      expect(execNotes[0]!.text).toBe('exec-only memo')

      // Non-exec member sees neither the subgroup reducer nor its memo, and agrees on `public` & `default` partition roots!
      await sMember.mergeFacts(blindFacts)
      expect(sMember.topic(secretTopic)).toBeNull()
      expect(sMember.topic(controlFamilyTopic('reducers', groupId))).toBeNull()
      expect(sMember.partitionRoots().public).toEqual(sAdmin.partitionRoots().public)
    } finally {
      await sAdmin.close()
      await sExec.close()
      await sMember.close()
    }
  })

  it('rejects tampered inline module hashes in chronolog.reducers.<group>', async () => {
    const admin = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const gen = await createLogGenesis({
      privateLog: true,
      creator: { publicKey: admin.identity.publicKey, wrapKey: admin.wrapKey.publicKey, administrator: true, writer: true, reader: true },
    })
    const sAdmin = await createApplicationSession({
      device: admin,
      genesis: gen.genesisBytes,
      casNodes: gen.casNodes,
      epochKeys: new Map([[0, gen.epoch0Key!]]),
    })
    try {
      await sAdmin.rotateEpoch()

      const badRef = 'cas:sha256-' + '0'.repeat(64)
      const badOp = await sAdmin.submit({
        awaitMaterialized: true,
        updates: [{
          topic: controlFamilyTopic('reducers', 'default'),
          input: {
            imports: { 'app/bad': badRef },
            topics: { bad: { module: 'app/bad' } },
            modules: { [badRef]: 'export default { reduce: () => ({ ok: true, state: 1 }) }' },
          },
        }],
      })
      const outcome = await badOp.materialized()
      expect(outcome.outcome).toBe('rejected')
      expect(outcome.rejectionCode).toBe('private_reducers_invalid_module')
    } finally {
      await sAdmin.close()
    }
  })

  it('binds the publications reducer on chronolog.publications.<group>: releases of the group\'s private content only', async () => {
    const [admin, exec, member] = await Promise.all([0, 1, 2].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    const gen = await createLogGenesis({
      privateLog: true,
      creator: { publicKey: admin!.identity.publicKey, wrapKey: admin!.wrapKey.publicKey, administrator: true, writer: true, reader: true, publisher: true },
      members: [
        { publicKey: exec!.identity.publicKey, wrapKey: exec!.wrapKey.publicKey, writer: true, reader: true },
        { publicKey: member!.identity.publicKey, wrapKey: member!.wrapKey.publicKey, writer: true, reader: true },
      ],
    })
    // A host-selected application id other than the log id (as Tendriller pages have).
    const applicationId = 'ab'.repeat(32)
    const sAdmin = await createApplicationSession({
      applicationId,
      device: admin!,
      genesis: gen.genesisBytes,
      casNodes: gen.casNodes,
      epochKeys: new Map([[0, gen.epoch0Key!]]),
    })
    const sExec = await createApplicationSession({
      applicationId,
      device: exec!,
      genesis: gen.genesisBytes,
      casNodes: gen.casNodes.filter(n => n.partition === 'public'),
    })
    const sMember = await createApplicationSession({
      applicationId,
      device: member!,
      genesis: gen.genesisBytes,
      casNodes: gen.casNodes.filter(n => n.partition === 'public'),
    })
    try {
      await sAdmin.rotateEpoch()
      const { groupId } = await sAdmin.groups.create({ members: [admin!.identity.publicKey, exec!.identity.publicKey] })
      // The release files are the group's private content: convergent ciphertext in public CAS.
      const appBytes = new TextEncoder().encode('export const title = "Board Review";')
      const content = await sAdmin.content.put(appBytes, { visibility: 'private', group: groupId, deduplicate: true, releaseKey: '12'.repeat(32), mediaType: 'text/javascript' })
      expect(content.group).toBe(groupId)
      const hash = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', appBytes)), b => b.toString(16).padStart(2, '0')).join('')
      const file = { path: 'app.mjs', hash, size: appBytes.byteLength, type: 'text/javascript; charset=utf-8', content: content as unknown as JsonValue }
      const pubOp = await sAdmin.submit({
        awaitMaterialized: true,
        updates: [{ topic: controlFamilyTopic('publications', groupId), input: { action: 'publish', branch: 'supervisor', entry: 'app.mjs', files: [file], treeRoot: `cas:sha256-${'c'.repeat(64)}` } }],
      })
      expect((await pubOp.materialized()).outcome).toBe('accepted')

      // L1: a file encrypted for another group (here the default one) never enters G's releases.
      const wrongGroup = await sAdmin.content.put(appBytes, { visibility: 'private', deduplicate: true, releaseKey: '12'.repeat(32), mediaType: 'text/javascript' })
      const mismatch = await sAdmin.submit({
        awaitMaterialized: true,
        updates: [{ topic: controlFamilyTopic('publications', groupId), input: { action: 'publish', branch: 'supervisor', entry: 'app.mjs', files: [{ ...file, content: wrongGroup as unknown as JsonValue }], treeRoot: `cas:sha256-${'c'.repeat(64)}` } }],
      })
      expect((await mismatch.materialized()).rejectionCode).toBe('publication_content_group_mismatch')
      // A private release names every file as content; public $publications never takes content refs.
      const bare = await sAdmin.submit({
        awaitMaterialized: true,
        updates: [{ topic: controlFamilyTopic('publications', groupId), input: { action: 'publish', branch: 'supervisor', entry: 'app.mjs', files: [{ path: 'app.mjs', hash, size: appBytes.byteLength, type: 'text/javascript' }], treeRoot: `cas:sha256-${'c'.repeat(64)}` } }],
      })
      expect((await bare.materialized()).rejectionCode).toBe('invalid_publication_file')
      const leak = await sAdmin.submit({
        visibility: 'public',
        awaitMaterialized: true,
        updates: [{ topic: '$publications', input: { action: 'publish', entry: 'app.mjs', files: [file], treeRoot: `cas:sha256-${'c'.repeat(64)}` } }],
      })
      expect((await leak.materialized()).rejectionCode).toBe('invalid_publication_file')

      const blindFacts = await sAdmin.exportFacts({ includePrivateCas: false })
      await sExec.mergeFacts(blindFacts)
      await sMember.mergeFacts(blindFacts)

      const execView = (await sExec.query(controlFamilyTopic('publications', groupId), { branch: 'supervisor' })).value as { revision: number; current: { entry: string; files: { content: { id: string } }[] } }
      expect(execView.revision).toBe(1)
      expect(execView.current.files[0]!.content.id).toBe(content.id)
      // The exec member opens the file with G's key; the plain member holds no G key.
      await sExec.mergeFacts({ publicOps: [], encryptedEnvelopes: [], retentions: [], evidence: [], casNodes: await sAdmin.exportCasNodes([content.id], false, { subgraph: true }) })
      expect(new TextDecoder().decode((await sExec.content.get(content))!)).toBe('export const title = "Board Review";')
      expect(sMember.topic(controlFamilyTopic('publications', groupId))).toBeNull()
      await sMember.mergeFacts({ publicOps: [], encryptedEnvelopes: [], retentions: [], evidence: [], casNodes: await sAdmin.exportCasNodes([content.id], false, { subgraph: true }) })
      await expect(sMember.content.get(content)).rejects.toThrow(/CONTENT_KEY_MISSING/u)
      // Public $publications never saw the secret branch name!
      expect(JSON.stringify(sAdmin.topic('$publications'))).not.toContain('supervisor')
    } finally {
      await sAdmin.close()
      await sExec.close()
      await sMember.close()
    }
  })
  it('never lets a private import map shadow a public (sealable) import', async () => {
    const admin = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const gen = await createLogGenesis({
      privateLog: true,
      creator: { publicKey: admin.identity.publicKey, wrapKey: admin.wrapKey.publicKey, administrator: true, writer: true, reader: true },
      imports: { 'app/notes': NOTES_REDUCER },
      topics: { notes: { module: 'app/notes' } },
    })
    const sAdmin = await createApplicationSession({ device: admin, genesis: gen.genesisBytes, casNodes: gen.casNodes, epochKeys: new Map([[0, gen.epoch0Key!]]) })
    try {
      await sAdmin.rotateEpoch()
      const shadow = await sAdmin.updatePrivateReducers({ imports: { 'app/notes': NOTES_REDUCER_V2 } })
      await shadow.materialized()
      const write = await sAdmin.submit({ awaitMaterialized: true, updates: [{ topic: 'notes', input: { action: 'add', text: 'memo' } }] })
      expect((await write.materialized()).outcome).toBe('accepted')
      // The public binding's code ran (`memo`), not the private shadow's (`v2:memo`).
      expect(((await sAdmin.query('notes')).value as Array<{ text: string }>).map(n => n.text)).toEqual(['memo'])
    } finally {
      await sAdmin.close()
    }
  })

  it('rejects a public $reducers binding that moves a self-named group topic to another group', async () => {
    const [admin, exec] = await Promise.all([0, 1].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    const gen = await createLogGenesis({
      privateLog: true,
      creator: { publicKey: admin!.identity.publicKey, wrapKey: admin!.wrapKey.publicKey, administrator: true, writer: true, reader: true },
      members: [{ publicKey: exec!.identity.publicKey, wrapKey: exec!.wrapKey.publicKey, writer: true, reader: true }],
      imports: { 'app/notes': NOTES_REDUCER },
    })
    const sAdmin = await createApplicationSession({ device: admin!, genesis: gen.genesisBytes, casNodes: gen.casNodes, epochKeys: new Map([[0, gen.epoch0Key!]]) })
    try {
      await sAdmin.rotateEpoch()
      const { groupId } = await sAdmin.groups.create({ members: [admin!.identity.publicKey, exec!.identity.publicKey] })
      // A second group the admin alone holds: moving G's topics there would hide them from exec
      // and expose them to whoever that group's members are.
      const { groupId: other } = await sAdmin.groups.create({ members: [admin!.identity.publicKey] })
      for (const topic of [privateGroupTopic(groupId, 'secret'), controlFamilyTopic('reducers', groupId), controlFamilyTopic('publications', groupId)]) {
        const op = await sAdmin.updateReducers({ topics: { [topic]: { module: 'app/notes', group: other } } })
        const outcome = await op.materialized()
        expect(outcome.outcome).toBe('rejected')
        expect([topic, outcome.rejectionCode, (outcome as { rejectionDetail?: string }).rejectionDetail]).toEqual([topic, 'reducers:self_named_group_mismatch', topic])
      }
      // Bound to its own group, the same binding is accepted.
      const own = await sAdmin.updateReducers({ topics: { [privateGroupTopic(groupId, 'secret')]: { module: 'app/notes', group: groupId } } })
      expect((await own.materialized()).outcome).toBe('accepted')
    } finally {
      await sAdmin.close()
    }
  })
  it('answers a query_match assumption on a privately bound topic with its private reducer', async () => {
    const admin = await openApplicationDevice({ store: new MemoryBytesStore(), create: true })
    const gen = await createLogGenesis({
      privateLog: true,
      creator: { publicKey: admin.identity.publicKey, wrapKey: admin.wrapKey.publicKey, administrator: true, writer: true, reader: true },
    })
    const sAdmin = await createApplicationSession({ device: admin, genesis: gen.genesisBytes, casNodes: gen.casNodes, epochKeys: new Map([[0, gen.epoch0Key!]]) })
    try {
      await sAdmin.rotateEpoch()
      const reg = await sAdmin.updatePrivateReducers({ imports: { 'app/notes': NOTES_REDUCER }, topics: { notes: { module: 'app/notes' } } })
      expect((await reg.materialized()).outcome).toBe('accepted')
      const first = await sAdmin.submit({ awaitMaterialized: true, updates: [{ topic: 'notes', input: { action: 'add', text: 'one' } }] })
      expect((await first.materialized()).outcome).toBe('accepted')
      const items = (await sAdmin.query('notes')).value as JsonValue
      // The private reducer's query answers (a list), not the raw state ({ items }).
      const assumed = await sAdmin.submit({
        awaitMaterialized: true,
        updates: [{ topic: 'notes', input: { action: 'add', text: 'two' } }],
        assumptions: { checks: [{ kind: 'query_match', topic: 'notes', query: {}, expect: items }] },
      })
      expect((await assumed.materialized()).outcome).toBe('accepted')
    } finally {
      await sAdmin.close()
    }
  })

  it('refuses default-key snapshot export and foreign snapshot adoption when non-default key groups exist', async () => {
    const [admin, reader] = await Promise.all([0, 1].map(() => openApplicationDevice({ store: new MemoryBytesStore(), create: true })))
    const gen = await createLogGenesis({
      privateLog: true,
      creator: { publicKey: admin!.identity.publicKey, wrapKey: admin!.wrapKey.publicKey, administrator: true, writer: true, reader: true },
      members: [{ publicKey: reader!.identity.publicKey, wrapKey: reader!.wrapKey.publicKey, writer: false, reader: true }],
    })
    const sAdmin = await createApplicationSession({ device: admin!, genesis: gen.genesisBytes, casNodes: gen.casNodes, epochKeys: new Map([[0, gen.epoch0Key!]]) })
    const sReader = await createApplicationSession({ device: reader!, genesis: gen.genesisBytes, casNodes: gen.casNodes.filter(n => n.partition === 'public') })
    try {
      await sAdmin.rotateEpoch()
      const reg = await sAdmin.updatePrivateReducers({ imports: { 'app/notes': NOTES_REDUCER }, topics: { shared: { module: 'app/notes' } } })
      expect((await reg.materialized()).outcome).toBe('accepted')
      await (await sAdmin.submit({ awaitMaterialized: true, updates: [{ topic: 'shared', input: { action: 'add', text: 'public-to-group' } }] })).materialized()
      // Before any non-default key group exists, a default-group snapshot export works.
      const beforeGroup = await sAdmin.exportMaterializedSnapshot()
      expect(beforeGroup).not.toBeNull()

      // Create an owner-only key group with its own privately bound topic (`chronolog.reducers.<group>`).
      const { groupId } = await sAdmin.groups.create({
        members: [admin!.identity.publicKey],
        imports: { 'app/notes': NOTES_REDUCER },
        topics: { secret: { module: 'app/notes' } },
      })
      const secretWrite = await sAdmin.submit({
        awaitMaterialized: true,
        updates: [{ topic: privateGroupTopic(groupId, 'secret'), input: { action: 'add', text: 'OWNER-ONLY-SECRET' } }],
      })
      expect((await secretWrite.materialized()).outcome).toBe('accepted')

      // Snapshot export and delta MUST return null so subgroup topics never leak under the default key.
      expect(await sAdmin.exportMaterializedSnapshot()).toBeNull()
      expect(await sAdmin.snapshotDelta(null)).toBeNull()

      // A default-only reader syncing facts sees `shared`, never `secret`.
      await sReader.mergeFacts(await sAdmin.exportFacts({ includePrivateCas: false }))
      expect(((await sReader.query('shared')).value as Array<{ text: string }>).map(n => n.text)).toEqual(['public-to-group'])
      expect(sReader.topic('secret')).toBeNull()
      expect(sReader.topic(privateGroupTopic(groupId, 'secret'))).toBeNull()

      // Defense in depth: even a hand-crafted foreign bundle carrying non-default group data is refused.
      const { encodeSnapshotBundle, openSnapshotBundle, snapshotCoverage } = await import('./snapshot-codec.js')
      const epochKey = sAdmin.groups.key('default', sAdmin.currentEpoch('default'))!
      const baseOpened = (await openSnapshotBundle(beforeGroup!, sAdmin.logId, true, ep => sAdmin.groups.key('default', ep) ?? undefined))!
      const leakedBundle = await encodeSnapshotBundle({
        logId: sAdmin.logId,
        cache: {
          ...baseOpened.cache,
          topics: {
            ...baseOpened.cache.topics,
            [privateGroupTopic(groupId, 'secret')]: { items: [{ text: 'LEAKED-SECRET' }] },
          },
          frontierOpIds: [...baseOpened.cache.frontierOpIds, 'f'.repeat(64)],
        },
        casNodes: baseOpened.casNodes,
        partitions: baseOpened.header.partitions,
        envelopes: snapshotCoverage([]),
        evidence: [],
        sealer: admin!.identity,
        encryption: { epoch: sAdmin.currentEpoch('default'), key: epochKey },
      })
      expect(await sReader.importMaterializedSnapshot(leakedBundle)).toBe(false)
      expect(sReader.topic(privateGroupTopic(groupId, 'secret'))).toBeNull()
    } finally {
      await sReader.close()
      await sAdmin.close()
    }
  })
})

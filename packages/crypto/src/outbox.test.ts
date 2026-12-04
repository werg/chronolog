import { describe, expect, it } from 'vitest'
import { bytesToHex, utf8, buildOutboxTree, outboxMessageCommitment, verifyOutboxPath, OUTBOX_MAX_CIPHERTEXT_BYTES } from '@chronolog/protocol'
import { generateMlKemKeyPair,deriveEpochRecipientKeyPair } from './mlkem.js'
import { sealOutboxBatch, openOutboxMessage } from './outbox.js'

const source = '11'.repeat(32), author = '22'.repeat(1952)
async function fixture() {
  const recipient = generateMlKemKeyPair(), sender = generateMlKemKeyPair()
  const messages = [utf8('first confidential message'), utf8('second'), new Uint8Array()]
  const sealed = await sealOutboxBatch({ source, author, target: '33'.repeat(32), channel: 'invitations', generation: '44'.repeat(32),
    wrapKey: bytesToHex(sender.publicKey), recipientPublicKey: recipient.publicKey, recipientEpoch: 5, messages })
  const open = (index = 0) => ({ source, author, batch: sealed.batch, leaf: sealed.leaves[index]!, path: sealed.paths[index]!,
    recipientPublicKey: recipient.publicKey, recipientPrivateKey: recipient.secretKey })
  return { recipient, messages, sealed, open }
}

describe('PQ outbox batches', () => {
  it('derives shared recipient keys independently of mailbox signing and binds scope, group and epoch',async()=>{
    const key=new Uint8Array(32).fill(17),before=key.slice(),context={scopeLogId:source,group:'default',epoch:2}
    const first=deriveEpochRecipientKeyPair(key,context),second=deriveEpochRecipientKeyPair(key,context)
    expect(first).toEqual(second)
    expect(first.secretKey).toHaveLength(64)
    expect(key).toEqual(before)
    for(const changed of [{...context,scopeLogId:'aa'.repeat(32)},{...context,group:'bb'.repeat(32)},{...context,epoch:3}]) {
      const other=deriveEpochRecipientKeyPair(key,changed)
      expect(other.publicKey).not.toEqual(first.publicKey)
      other.secretKey.fill(0)
    }
    const sealed=await sealOutboxBatch({source,author,target:source,channel:'messages',generation:'44'.repeat(32),wrapKey:bytesToHex(generateMlKemKeyPair().publicKey),recipientPublicKey:first.publicKey,recipientEpoch:2,messages:[utf8('shared')]})
    const opened=await openOutboxMessage({source,author,batch:sealed.batch,leaf:sealed.leaves[0]!,path:sealed.paths[0]!,recipientPublicKey:second.publicKey,recipientPrivateKey:second.secretKey})
    expect(opened.bytes).toEqual(utf8('shared'))
    first.secretKey.fill(0);second.secretKey.fill(0)
    expect(()=>deriveEpochRecipientKeyPair(key,{...context,epoch:-1})).toThrow()
  })
  it('accepts the exact documented byte limit and rejects one byte more before sealing', async () => {
    const recipient = generateMlKemKeyPair()
    const options = { source, author, target: '33'.repeat(32), channel: 'messages', generation: '44'.repeat(32),
      wrapKey: bytesToHex(recipient.publicKey), recipientPublicKey: recipient.publicKey, recipientEpoch: 0 }
    const bytes = new Uint8Array(OUTBOX_MAX_CIPHERTEXT_BYTES - 48)
    const sealed = await sealOutboxBatch({ ...options, messages: [bytes] })
    expect(sealed.leaves[0]!.ciphertext.length).toBe(OUTBOX_MAX_CIPHERTEXT_BYTES * 2)
    const opened = await openOutboxMessage({ source, author, batch: sealed.batch, leaf: sealed.leaves[0]!, path: sealed.paths[0]!,
      recipientPublicKey: recipient.publicKey, recipientPrivateKey: recipient.secretKey })
    expect(opened.bytes).toEqual(bytes)
    await expect(sealOutboxBatch({ ...options, messages: [new Uint8Array(bytes.length + 1)] })).rejects.toThrow('OUTBOX_MESSAGE_LIMIT')
  })
  it('opens independently delivered leaves from a single KEM and preserves caller key material', async () => {
    const { recipient, messages, sealed, open } = await fixture(), seed = recipient.secretKey.slice()
    expect(sealed.batch.encapsulation).toHaveLength(2176)
    for (const [index, expected] of messages.entries()) {
      const message = await openOutboxMessage(open(index))
      expect(message.bytes).toEqual(expected)
      expect(outboxMessageCommitment(message.bytes, message.salt)).toBe(sealed.leaves[index]!.commitment)
      expect(sealed.paths[index]!.siblings).toHaveLength(2)
    }
    expect(recipient.secretKey).toEqual(seed)
  })

  it('binds source, target, author, channel, grant generation, recipient epoch and membership path', async () => {
    const { open } = await fixture(), input = open()
    for (const changes of [{ source: 'ff'.repeat(32) }, { author: 'ff'.repeat(1952) }]) await expect(openOutboxMessage({ ...input, ...changes })).rejects.toThrow()
    for (const changes of [{ target: 'ff'.repeat(32) }, { channel: 'other' }, { generation: 'ff'.repeat(32) }, { recipientEpoch: 6 },
      { recipient: 'ff'.repeat(32) }, { nonce: 'ff'.repeat(32) }]) await expect(openOutboxMessage({ ...input, batch: { ...input.batch, ...changes } })).rejects.toThrow()
    await expect(openOutboxMessage({ ...input, path: { ...input.path, index: 1 } })).rejects.toThrow('OUTBOX_PATH_MISMATCH')
    await expect(openOutboxMessage({ ...input, path: { ...input.path, siblings: [] } })).rejects.toThrow('OUTBOX_INVALID')
    const other = generateMlKemKeyPair()
    await expect(openOutboxMessage({ ...input, recipientPrivateKey: other.secretKey })).rejects.toThrow()
  })

  it('rejects sender-committed ciphertext that opens to a different content commitment', async () => {
    const { sealed, open } = await fixture(), input = open()
    const leaves = [{ ...sealed.leaves[0]!, commitment: 'ff'.repeat(32) }, ...sealed.leaves.slice(1)]
    const tree = buildOutboxTree(leaves)
    const batch = { ...input.batch, root: tree.root }
    verifyOutboxPath(batch, leaves[0]!, tree.paths[0]!)
    await expect(openOutboxMessage({ ...input, batch, leaf: leaves[0]!, path: tree.paths[0]! })).rejects.toThrow()
  })

  it('hides repeated plaintext commitments and handles power-of-two and singleton trees', async () => {
    const a = await fixture(), b = await fixture()
    expect(a.sealed.leaves[0]!.commitment).not.toBe(b.sealed.leaves[0]!.commitment)
    for (const count of [1, 2, 4, 17, 256]) {
      const leaves = Array.from({ length: count }, () => a.sealed.leaves[0]!)
      const tree = buildOutboxTree(leaves), batch = { ...a.sealed.batch, count, root: tree.root }
      for (const path of tree.paths) verifyOutboxPath(batch, leaves[path.index]!, path)
      expect(() => verifyOutboxPath(batch, leaves[0]!, { index: count, siblings: tree.paths[0]!.siblings })).toThrow()
    }
  })
})

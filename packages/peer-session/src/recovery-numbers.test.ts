/**
 * Whoever is between a device that lost everything and the people who help it back can show each of them somebody else. What
 * the log's service says of either side is taken here as it likes to have it.
 */
import { bytesToHex, equalBytes } from '@chronolog/canonical'
import { MemoryBytesStore } from '@chronolog/records'
import { describe, expect, it } from 'vitest'
import type { StandingRecovery } from './authority-standing.js'
import { answerRecoveryNumber, recoveryCode, RecoveryNumbers, recoveryTopic } from './log-recovery.js'
import { createLogIdentity, type LogPrincipalIdentity } from './log-session.js'
import { MAX_BROKEN_NUMBERS, NumberAttempts } from './short-number.js'

const LOG = 'ab'.repeat(32), KEYRING = 'cd'.repeat(32), wrapHex = (who: LogPrincipalIdentity) => bytesToHex(who.wrapPublicKey)
const [phone, helper, falsePhone, falseHelper] = [createLogIdentity(), createLogIdentity(), createLogIdentity(), createLogIdentity()]

/** What a device is told of the one guardian that answered it. */
const told = (guardian: LogPrincipalIdentity, valueHex: string): Pick<StandingRecovery, 'keyringHex' | 'numbers'> => ({
  keyringHex: KEYRING, numbers: [{ principalHex: guardian.id, shareIndex: 1, valueHex, opened: false, shared: false }],
})
async function asks(identity: LogPrincipalIdentity, store = new MemoryBytesStore()) {
  const numbers = new RecoveryNumbers({ store, logId: LOG, identity }), [commitmentHex] = await numbers.commitments(false)
  return { store, numbers, commitmentHex: commitmentHex! }
}
const answers = (guardian: LogPrincipalIdentity, device: LogPrincipalIdentity, commitmentHex: string, attempts = new NumberAttempts(recoveryTopic(LOG)), wrapKeyHex = wrapHex(device)) => {
  const side = answerRecoveryNumber({ logId: LOG, guardian, guards: { keyringHex: KEYRING, shareIndex: 1 }, request: { principalHex: device.id, wrapKeyHex, commitmentHex } })
  return { ...side, valueHex: bytesToHex(side.begin(attempts).answer.value) }
}

describe('the number a helper and a device compare', () => {
  it('is the same on both where nobody is in between, also when either opens its page anew', async () => {
    const { store, numbers, commitmentHex } = await asks(phone), side = answers(helper, phone, commitmentHex)
    const first = await numbers.open(told(helper, side.valueHex)), again = await (await asks(phone, store)).numbers.open(told(helper, side.valueHex))
    expect(again).toEqual(first)
    expect(answers(helper, phone, commitmentHex).numberOf(first.say[0]!.valueHex)).toBe(first.shown[0]!.number)
  })

  it('leaves somebody who speaks to each in the other\'s place one guess in 10,000', async () => {
    let same = 0
    for (let i = 0; i < 300; i++) {
      const real = await asks(phone), wrong = await asks(falsePhone)
      const toHelper = answers(helper, falsePhone, wrong.commitmentHex), toPhone = answers(falseHelper, phone, real.commitmentHex)
      const onPhone = await real.numbers.open(told(falseHelper, toPhone.valueHex)), { say } = await wrong.numbers.open(told(helper, toHelper.valueHex))
      if (toHelper.numberOf(say[0]!.valueHex) === onPhone.shown[0]!.number) same++
    }
    expect(same).toBeLessThan(3)
  })

  it('is shown for one answer only: whoever sends a second one, having seen what the device opened, gets no other number', async () => {
    const { store, numbers, commitmentHex } = await asks(phone)
    expect((await numbers.open(told(falseHelper, answers(falseHelper, phone, commitmentHex).valueHex))).shown[0]!.number).toMatch(/^\d{4}$/u)
    const second = await new RecoveryNumbers({ store, logId: LOG, identity: phone }).open(told(helper, answers(helper, phone, commitmentHex).valueHex))
    expect(second).toEqual({ shown: [{ principalHex: helper.id, number: null, shared: false }], say: [] })
    // A request that is made anew has other values
    expect(await numbers.opened()).toBe(true)
    expect((await numbers.commitments(true))[0]).not.toBe(commitmentHex)
  })

  it('stands for the key the share is sealed to, not only for the one that signs', async () => {
    const { numbers, commitmentHex } = await asks(phone), side = answers(helper, phone, commitmentHex, undefined, wrapHex(falsePhone))
    const { say } = await numbers.open(told(helper, side.valueHex))
    expect(() => side.numberOf(say[0]!.valueHex)).toThrow(/NUMBER_CHANGED/u)
    expect(recoveryCode(LOG, phone.id, wrapHex(phone))).not.toBe(recoveryCode(LOG, phone.id, wrapHex(falsePhone)))
  })

  it('is given for few requests in a row, whoever makes them', async () => {
    const attempts = new NumberAttempts(recoveryTopic(LOG))
    for (let i = 0; i < MAX_BROKEN_NUMBERS; i++) answers(helper, falsePhone, (await asks(falsePhone)).commitmentHex, attempts)
    const { commitmentHex } = await asks(phone)
    expect(() => answers(helper, phone, commitmentHex, attempts)).toThrow(/NUMBER_LINK_ONLY/u)
  })

  it('takes a value from the helper that follows from its key, and that nobody else can work out', () => {
    const at = '11'.repeat(32), value = (who: LogPrincipalIdentity, commitmentHex = at) => Buffer.from(answers(who, phone, commitmentHex).valueHex, 'hex')
    expect(equalBytes(value(helper), value(helper))).toBe(true)
    expect(equalBytes(value(helper), value(falseHelper)) || equalBytes(value(helper), value(helper, '22'.repeat(32)))).toBe(false)
  })
})

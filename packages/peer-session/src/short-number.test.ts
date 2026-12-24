import { utf8 } from '@chronolog/canonical'
import { describe, expect, it } from 'vitest'
import { MAX_BROKEN_NUMBERS, NumberAnswerer, NumberAsker, NumberAttempts, type NumberAnswer, type NumberHistory, type NumberOpening } from './short-number.js'

const TOPIC = 'home', KEY = utf8('the key of the new device'), HOME = utf8('the id of the home'), FALSE = utf8('something false')
const flipped = (bytes: Uint8Array) => bytes.map((b, i) => (i === 0 ? b ^ 1 : b))
/** One exchange, with whatever somebody in between does to each message. Null: a side refused it. */
function exchange(inBetween: { commitment?: (c: Uint8Array) => Uint8Array; answer?: (a: NumberAnswer) => NumberAnswer; opening?: (o: NumberOpening) => NumberOpening } = {}): { asker: string; answerer: string } | null {
  const same = <T>(x: T): T => x, asker = new NumberAsker(TOPIC, KEY)
  const answerer = new NumberAnswerer(TOPIC, HOME, { commitment: (inBetween.commitment ?? same)(asker.commitment) })
  try {
    const { opening, number } = asker.open((inBetween.answer ?? same)(answerer.answer))
    return { asker: number, answerer: answerer.check((inBetween.opening ?? same)(opening)).number }
  } catch { return null }
}

describe('a short number that two devices show', () => {
  it('is the same on both, and each hears what the other said', () => {
    const asker = new NumberAsker(TOPIC, KEY), answerer = new NumberAnswerer(TOPIC, HOME, asker), opened = asker.open(answerer.answer), checked = answerer.check(opened.opening)
    expect(opened.number).toMatch(/^\d{4}$/u)
    expect([opened.number, opened.heard, checked.heard]).toEqual([checked.number, HOME, KEY])
  })

  it('is refused, or another one, whatever somebody in between changes at whichever step', () => {
    const refused = [
      exchange({ commitment: flipped }),
      exchange({ answer: a => ({ ...a, commitment: flipped(a.commitment) }) }),
      exchange({ opening: o => ({ ...o, says: FALSE }) }),
      exchange({ opening: o => ({ ...o, value: flipped(o.value) }) }),
      exchange({ opening: o => ({ ...o, value: o.value.slice(1) }) }),
      exchange({ answer: a => ({ ...a, value: a.value.slice(1) }) }),
    ]
    expect(refused).toEqual(refused.map(() => null))
    // What changes the answer can't be refused, since nothing came before it: there the digits differ, but for one time in 10,000
    for (const change of [(a: NumberAnswer) => ({ ...a, says: FALSE }), (a: NumberAnswer) => ({ ...a, value: flipped(a.value) })]) {
      const runs = Array.from({ length: 200 }, () => exchange({ answer: change })!)
      expect(runs.filter(run => run.asker === run.answerer).length).toBeLessThan(3)
    }
  })

  it('gives somebody who speaks to both sides in their place one guess in 10,000', () => {
    // To the asker they are the one who answers, to the answerer the one who asks: they commit before they know the other value
    let same = 0
    for (let i = 0; i < 2_000; i++) {
      const asker = new NumberAsker(TOPIC, KEY), falseAsker = new NumberAsker(TOPIC, FALSE)
      const answerer = new NumberAnswerer(TOPIC, HOME, falseAsker), falseAnswerer = new NumberAnswerer(TOPIC, FALSE, asker)
      const { number } = asker.open(falseAnswerer.answer)
      if (answerer.check(falseAsker.open(answerer.answer).opening).number === number) same++
    }
    expect(same).toBeLessThan(5)
  })

  it('spreads evenly over all numbers', () => {
    const counts = new Array<number>(10).fill(0)
    for (let i = 0; i < 5_000; i++) counts[Number(exchange()!.asker[0])]!++
    for (const n of counts) expect(n).toBeGreaterThan(380)
  })

  it('takes one answer and no second one, also after the page was opened anew, and none of another topic', () => {
    const asker = new NumberAsker(TOPIC, KEY), answerer = new NumberAnswerer(TOPIC, HOME, asker), { number } = asker.open(answerer.answer)
    for (const one of [asker, new NumberAsker(TOPIC, KEY, asker.kept)]) {
      expect(one.open(answerer.answer).number).toBe(number)
      expect(() => one.open(new NumberAnswerer(TOPIC, HOME, asker).answer)).toThrow(/NUMBER_USED/u)
    }
    const other = new NumberAsker('another', KEY), here = new NumberAnswerer(TOPIC, HOME, other)
    expect(() => here.check(other.open(here.answer).opening)).toThrow(/NUMBER_CHANGED/u)
  })
})

describe('one guess stays one guess', () => {
  it('ends at the link or the picture code once a person saw two different numbers, also after the page was opened anew', () => {
    let kept: NumberHistory | undefined
    const attempts = new NumberAttempts(TOPIC, undefined, h => { kept = h })
    attempts.compared(attempts.answer(HOME, new NumberAsker(TOPIC, KEY)), false)
    expect(attempts.linkOnly).toBe(true)
    const again = new NumberAttempts(TOPIC, kept)
    expect(() => again.answer(HOME, new NumberAsker(TOPIC, KEY))).toThrow(/NUMBER_LINK_ONLY/u)
    again.provenOtherwise()
    expect(again.linkOnly).toBe(false)
  })

  it('ends there, too, for somebody who breaks off again and again, and an open exchange counts as broken off', () => {
    const attempts = new NumberAttempts(TOPIC)
    for (let i = 0; i < MAX_BROKEN_NUMBERS; i++) attempts.answer(HOME, new NumberAsker(TOPIC, KEY))
    expect(() => attempts.answer(HOME, new NumberAsker(TOPIC, KEY))).toThrow(/NUMBER_LINK_ONLY/u)
  })

  it('forgives one that broke off once a person has compared the next', () => {
    const attempts = new NumberAttempts(TOPIC), first = attempts.answer(HOME, new NumberAsker(TOPIC, KEY)), second = attempts.answer(HOME, new NumberAsker(TOPIC, KEY))
    expect(() => attempts.compared(first, true)).toThrow(/NUMBER_USED/u)
    attempts.compared(second, true)
    expect(attempts.history).toMatchObject({ broken: 0, mismatch: false })
  })

  it('takes a request up again with a secret of the device, as the same attempt, until its person has compared', () => {
    let kept: NumberHistory | undefined
    const secret = utf8('a secret of this device'), asker = new NumberAsker(TOPIC, KEY), now = () => new NumberAttempts(TOPIC, kept, h => { kept = h })
    const first = now().answer(HOME, asker, secret), again = now(), second = again.answer(HOME, asker, secret)
    expect([second.answer, again.history.broken]).toEqual([first.answer, 1])
    expect(new NumberAnswerer(TOPIC, HOME, asker, utf8('that of another')).answer.value).not.toEqual(first.answer.value)
    again.compared(second, true)
    expect([now().foundSame(asker), now().answer(HOME, asker, secret).answer]).toEqual([true, first.answer])
    // Not after two different numbers
    const next = new NumberAsker(TOPIC, KEY), attempts = now()
    attempts.compared(attempts.answer(HOME, next, secret), false)
    for (const one of [asker, next]) expect(() => now().answer(HOME, one, secret)).toThrow(/NUMBER_LINK_ONLY/u)
  })

  it('answers no request twice', () => {
    const attempts = new NumberAttempts(TOPIC), asker = new NumberAsker(TOPIC, KEY)
    attempts.compared(attempts.answer(HOME, asker), true)
    expect(() => attempts.answer(HOME, asker)).toThrow(/NUMBER_USED/u)
  })
})

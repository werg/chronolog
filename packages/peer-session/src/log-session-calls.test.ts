import { readdirSync, readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import ts from 'typescript'
import { expect, it } from 'vitest'
import { SHORTENED_NAMES } from '../../../tools/lib/session-entries.ts'
import { passOn } from './log-session-calls.js'

interface Counter { readonly count: number; step: number; add(...by: readonly number[]): number }

class Session {
  private readonly parts: { readonly counter: Counter }
  constructor(counter: Counter) { this.parts = { counter } }
  static { passOn<Counter, Session, Session['parts']>(this.prototype, session => session.parts, pass => pass.of<Counter>(parts => parts.counter, { count: 0, step: 0, add: 1 })) }
}

it('passes calls, reads and sets on to the part, also through a wrapper of the session', () => {
  const counter = { count: 0, step: 1, add(...by: readonly number[]) { return this.count += by.reduce((sum, n) => sum + n * this.step, 0) } }
  const session = new Session(counter) as unknown as Counter
  for (const [n, here] of [session, Object.create(session) as Counter, new Proxy(session, {})].entries()) {
    here.step = n + 1
    expect(here.add(1, 2)).toBe(counter.count)
    expect(here.count).toBe(counter.count)
  }
  expect(counter).toMatchObject({ count: 3 + 6 + 9, step: 3 })
  expect(Object.keys(session)).toEqual(['parts'])
})

// A build shortens them (tools/lib/session-entries.ts): one that is also in a string, or that something else has by chance, would part from itself
it('names that a build shortens are members of the parts of a session, and in no string that names one', () => {
  const wrong: string[] = []
  let members = 0
  for (const file of readdirSync(import.meta.dirname).filter(name => name.endsWith('.ts') && !name.endsWith('.test.ts'))) {
    const source = ts.createSourceFile(file, readFileSync(resolve(import.meta.dirname, file), 'utf8'), ts.ScriptTarget.Latest, true)
    const ofSession = /^log-(?:session|application|service)(?:-[a-z-]+)?\.ts$/u.test(file)
    const look = (node: ts.Node): void => {
      const { parent } = node
      if (ts.isStringLiteralLike(node) && SHORTENED_NAMES.test(node.text)) {
        // `Pick<Part, 'name_'>` is gone once compiled
        if (ofSession ? !ts.isLiteralTypeNode(parent) : ts.isElementAccessExpression(parent)) wrong.push(`${file}: '${node.text}'`)
      } else if (ts.isIdentifier(node) && SHORTENED_NAMES.test(node.text)) {
        if (ofSession && ts.isClassElement(parent)) members++
        else if (!ofSession && (ts.isPropertyAccessExpression(parent) || ts.isPropertyAssignment(parent) || ts.isShorthandPropertyAssignment(parent) || ts.isClassElement(parent) || ts.isTypeElement(parent) || ts.isBindingElement(parent))) wrong.push(`${file}: ${node.text}`)
      }
      ts.forEachChild(node, look)
    }
    look(source)
  }
  expect(wrong).toEqual([])
  expect(members).toBeGreaterThan(500)
})

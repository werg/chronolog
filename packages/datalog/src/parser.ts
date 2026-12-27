import { hexToBytes } from '@chronolog/canonical'

import type { DatalogValue } from './values.js'
import { vBool, vBytes, vFloat, vInt, vNull, vString } from './values.js'

export type RelationRole = 'base' | 'derived'
export type CompareOp = '==' | '!=' | '<' | '<=' | '>' | '>='
export type ArithmeticOp = '+' | '-' | '*' | '/' | '%'
export type AggregateOp = 'count' | 'min' | 'max' | 'sum'
export type ExprCallName = 'min_val' | 'max_val' | 'hash' | 'len' | 'concat'

export interface SourceSpan {
  readonly line: number
  readonly column: number
}

export interface RelationDecl {
  readonly kind: 'relation'
  readonly name: string
  readonly columns: readonly string[]
  readonly arity: number
  readonly role?: RelationRole
  readonly ingress: boolean
  readonly span: SourceSpan
}

export type Expr =
  | { readonly kind: 'var'; readonly name: string; readonly span: SourceSpan }
  | { readonly kind: 'wildcard'; readonly span: SourceSpan }
  | { readonly kind: 'literal'; readonly value: DatalogValue; readonly span: SourceSpan }
  | { readonly kind: 'record'; readonly fields: readonly { readonly key: string; readonly value: Expr }[]; readonly span: SourceSpan }
  | { readonly kind: 'tuple'; readonly elements: readonly Expr[]; readonly span: SourceSpan }
  | { readonly kind: 'field'; readonly target: Expr; readonly field: string; readonly span: SourceSpan }
  | { readonly kind: 'bucket'; readonly time: Expr; readonly windowMs: Expr; readonly span: SourceSpan }
  | { readonly kind: 'binary'; readonly op: ArithmeticOp; readonly left: Expr; readonly right: Expr; readonly span: SourceSpan }
  | { readonly kind: 'unary'; readonly op: '-'; readonly operand: Expr; readonly span: SourceSpan }
  | { readonly kind: 'call'; readonly name: ExprCallName; readonly args: readonly Expr[]; readonly span: SourceSpan }

export interface Atom {
  readonly predicate: string
  readonly args: readonly Expr[]
  readonly span: SourceSpan
}

export type BodyLiteral =
  | { readonly kind: 'atom'; readonly atom: Atom; readonly span: SourceSpan }
  | { readonly kind: 'not'; readonly atom: Atom; readonly span: SourceSpan }
  | { readonly kind: 'compare'; readonly op: CompareOp; readonly left: Expr; readonly right: Expr; readonly span: SourceSpan }
  | { readonly kind: 'bind'; readonly variable: string; readonly expr: Expr; readonly span: SourceSpan }
  | {
      readonly kind: 'aggregate'
      readonly op: AggregateOp
      readonly target: readonly Expr[]
      readonly body: readonly BodyLiteral[]
      readonly bindVar?: string
      readonly compare?: { readonly op: CompareOp; readonly rhs: Expr }
      readonly span: SourceSpan
    }
  | {
      readonly kind: 'rank'
      readonly key: Expr
      readonly order: Expr
      readonly rankVar: string
      readonly body?: readonly BodyLiteral[]
      readonly span: SourceSpan
    }

export interface FactStmt {
  readonly kind: 'fact'
  readonly predicate: string
  readonly args: readonly Expr[]
  readonly span: SourceSpan
}

export interface RuleStmt {
  readonly kind: 'rule'
  readonly head: { readonly predicate: string; readonly args: readonly Expr[]; readonly span: SourceSpan }
  readonly body: readonly BodyLiteral[]
  readonly ingress: boolean
  readonly span: SourceSpan
}

export interface DatalogProgram {
  readonly declarations: readonly RelationDecl[]
  readonly facts: readonly FactStmt[]
  readonly rules: readonly RuleStmt[]
}

export class DatalogParseError extends Error {
  constructor(
    message: string,
    readonly span: SourceSpan,
  ) {
    super(`${message} (at ${span.line}:${span.column})`)
    this.name = 'DatalogParseError'
  }
}

const PUNCTUATION = {
  '(': 'LPAREN', ')': 'RPAREN', '{': 'LBRACE', '}': 'RBRACE', ',': 'COMMA', '.': 'DOT', ';': 'SEMI', ':': 'COLON', ':-': 'NECK', '<-': 'NECK',
  '==': 'EQEQ', '!=': 'NEQ', '<=': 'LTE', '>=': 'GTE', '<': 'LT', '>': 'GT', '=': 'EQ', '+': 'PLUS', '-': 'MINUS', '*': 'STAR', '/': 'SLASH', '%': 'PERCENT', '!': 'BANG', '@': 'AT',
} as const
type TokenKind = (typeof PUNCTUATION)[keyof typeof PUNCTUATION] | 'IDENT' | 'VAR' | 'WILDCARD' | 'INT' | 'FLOAT' | 'STRING' | 'BYTES' | 'EOF'

interface Token {
  readonly kind: TokenKind
  readonly text: string
  readonly span: SourceSpan
}

const BLANK = /(?:[ \t\r\n]+|\/\/[^\n]*|\/\*[^]*?\*\/)+/uy
const TOKEN = /(?<punctuation>:-|<-|[=!<>]=|\/(?!\*)|[(){},.;:<>=+\-*%!@])|"(?<string>[^"\\]*(?:\\(?:["\\nrt]|u[0-9a-fA-F]{4})[^"\\]*)*)"|(?<number>\d+(?:\.\d+)?(?:[eE][+-]?\d+|(?![eE])))|hex:(?![g-zG-Z_])(?<bytes>(?:[0-9a-fA-F]{2})*)(?![0-9a-fA-F])|(?<name>[A-Za-z_][A-Za-z0-9_]*)/uy
const ESCAPES: Readonly<Record<string, string>> = { n: '\n', r: '\r', t: '\t' }

function tokenize(source: string): readonly Token[] {
  const tokens: Token[] = []
  let at = 0, line = 1, lineStart = 0
  const match = (pattern: RegExp): RegExpExecArray | null => {
    pattern.lastIndex = at
    return pattern.exec(source)
  }
  const pass = (text: string): void => {
    for (let n = text.indexOf('\n'); n >= 0; n = text.indexOf('\n', n + 1)) { line += 1; lineStart = at + n + 1 }
    at += text.length
  }
  for (;;) {
    pass(match(BLANK)?.[0] ?? '')
    const span: SourceSpan = { line, column: at - lineStart + 1 }
    if (at === source.length) return [...tokens, { kind: 'EOF', text: '', span }]
    const found = match(TOKEN)
    if (found === null) throw new DatalogParseError(`Can't read '${source.slice(at, at + 12)}'`, span)
    const { punctuation, string, number, bytes, name } = found.groups!
    if (punctuation !== undefined) tokens.push({ kind: PUNCTUATION[punctuation as keyof typeof PUNCTUATION], text: punctuation, span })
    else if (string !== undefined) {
      const text = string.replace(/\\(?:u(.{4})|(.))/gu, (_, hex: string | undefined, sign: string) => hex !== undefined ? String.fromCharCode(parseInt(hex, 16)) : ESCAPES[sign] ?? sign)
      tokens.push({ kind: 'STRING', text, span })
    } else if (number !== undefined) tokens.push({ kind: /^\d+$/u.test(number) ? 'INT' : 'FLOAT', text: number, span })
    else if (bytes !== undefined) tokens.push({ kind: 'BYTES', text: bytes.toLowerCase(), span })
    else if (name === 'NOT') tokens.push({ kind: 'IDENT', text: 'not', span })
    else tokens.push({ kind: name === '_' ? 'WILDCARD' : /^[_A-Z]/u.test(name!) ? 'VAR' : 'IDENT', text: name!, span })
    pass(found[0])
  }
}

/**
 * Maximum syntactic nesting depth (parenthesised / unary / binary-chain / field-chain expressions,
 * nested aggregate and rank bodies). A fixed cap makes acceptance independent of the host's stack
 * size: deeper programs are rejected with a `DatalogParseError` on every platform.
 */
export const MAX_PARSE_DEPTH = 256

const AGGREGATE_OPS = new Set<string>(['count', 'min', 'max', 'sum'])
/** Words that read like a question to the host. There are none, and a relation of that name would be empty without anybody noticing. */
const RESERVED = new Set<string>(['attests', 'derives', 'suite_check', 'predicate'])
const EXPR_CALL_NAMES = new Set<string>(['min_val', 'max_val', 'hash', 'len', 'concat'])

class Parser {
  private pos = 0
  private depth = 0

  constructor(private readonly tokens: readonly Token[]) {}

  private peek(offset = 0): Token {
    const idx = Math.min(this.pos + offset, this.tokens.length - 1)
    return this.tokens[idx]!
  }

  private next(): Token {
    const tok = this.peek()
    if (this.pos < this.tokens.length - 1) this.pos += 1
    return tok
  }

  private expect(kind: TokenKind, expected?: string): Token {
    const tok = this.peek()
    if (tok.kind !== kind) {
      throw new DatalogParseError(
        `Expected ${expected ?? kind}, found '${tok.text || tok.kind}'`,
        tok.span,
      )
    }
    return this.next()
  }

  /** Enter one nesting level (`extra` counts loop-built chain links at the current level). */
  private checkDepth(extra: number, span: SourceSpan): void {
    if (this.depth + extra > MAX_PARSE_DEPTH) {
      throw new DatalogParseError(`Nesting exceeds the maximum depth of ${MAX_PARSE_DEPTH}`, span)
    }
  }

  private nested<T>(fn: () => T): T {
    this.depth += 1
    try {
      this.checkDepth(0, this.peek().span)
      return fn()
    } finally {
      this.depth -= 1
    }
  }

  private parseArgs(): Expr[] {
    this.expect('LPAREN', '(')
    const args: Expr[] = []
    if (this.peek().kind !== 'RPAREN') {
      do {
        args.push(this.parseExpr())
      } while (this.peek().kind === 'COMMA' && (this.next(), true))
    }
    this.expect('RPAREN', ')')
    return args
  }

  private expectTerminator(): void {
    const tok = this.peek()
    if (tok.kind === 'DOT' || tok.kind === 'SEMI') {
      this.next()
      return
    }
    throw new DatalogParseError(
      `Expected '.' or ';' statement terminator, found '${tok.text || tok.kind}'`,
      tok.span,
    )
  }

  parseProgram(): DatalogProgram {
    const declarations: RelationDecl[] = []
    const facts: FactStmt[] = []
    const rules: RuleStmt[] = []

    while (this.peek().kind !== 'EOF') {
      const tok = this.peek()
      if (tok.kind === 'IDENT' && tok.text === 'relation') {
        declarations.push(this.parseRelationDecl())
      } else {
        const stmt = this.parseFactOrRule()
        if (stmt.kind === 'fact') facts.push(stmt)
        else rules.push(stmt)
      }
    }

    return { declarations, facts, rules }
  }

  private parseRelationDecl(): RelationDecl {
    const start = this.expect('IDENT', 'relation')
    const nameTok = this.relationName()
    this.expect('LPAREN', '(')
    const columns: string[] = []
    if (this.peek().kind !== 'RPAREN') {
      do {
        const colTok = this.peek()
        if (colTok.kind === 'VAR' || colTok.kind === 'IDENT') {
          this.next()
          columns.push(colTok.text)
        } else {
          throw new DatalogParseError(
            `Expected column name in relation declaration, found '${colTok.text}'`,
            colTok.span,
          )
        }
      } while (this.peek().kind === 'COMMA' && (this.next(), true))
    }
    this.expect('RPAREN', ')')

    let role: RelationRole | undefined
    let ingress = false

    while (this.peek().kind !== 'DOT' && this.peek().kind !== 'SEMI' && this.peek().kind !== 'EOF') {
      if (this.peek().kind === 'AT') this.next()
      const mod = this.expect('IDENT', 'relation modifier')
      if (mod.text === 'ingress') {
        ingress = true
      } else if (mod.text === 'base' || mod.text === 'derived') {
        role = mod.text
      } else {
        throw new DatalogParseError(`Unknown relation modifier '${mod.text}'`, mod.span)
      }
    }

    this.expectTerminator()

    return {
      kind: 'relation',
      name: nameTok.text,
      columns,
      arity: columns.length,
      ingress,
      span: start.span,
      ...(role !== undefined ? { role } : {}),
    }
  }

  private parseFactOrRule(): FactStmt | RuleStmt {
    const startSpan = this.peek().span
    let ingress = false

    while (this.peek().kind === 'AT') {
      this.next()
      const ann = this.expect('IDENT', 'annotation name')
      if (ann.text === 'ingress') {
        ingress = true
      } else {
        throw new DatalogParseError(`Unknown rule annotation '@${ann.text}'`, ann.span)
      }
    }

    const predTok = this.relationName()
    const args = this.parseArgs()

    if (this.peek().kind === 'NECK') {
      this.next()
      const body = this.parseBodyList()
      this.expectTerminator()
      return {
        kind: 'rule',
        head: { predicate: predTok.text, args, span: predTok.span },
        body,
        ingress,
        span: startSpan,
      }
    }

    if (ingress) {
      throw new DatalogParseError('Annotations are only permitted on rules, not ground facts', startSpan)
    }

    this.expectTerminator()
    return {
      kind: 'fact',
      predicate: predTok.text,
      args,
      span: predTok.span,
    }
  }

  private parseBodyList(stopAtParen = false): BodyLiteral[] {
    return this.nested(() => this.parseBodyListInner(stopAtParen))
  }

  private parseBodyListInner(stopAtParen: boolean): BodyLiteral[] {
    const literals: BodyLiteral[] = []
    do {
      literals.push(this.parseBodyLiteral())
    } while (
      this.peek().kind === 'COMMA' &&
      (!stopAtParen || this.peek(1).kind !== 'RPAREN') &&
      (this.next(), true)
    )
    return literals
  }

  private isAggregateLookahead(): boolean {
    const tok = this.peek()
    if (tok.kind !== 'IDENT' || !AGGREGATE_OPS.has(tok.text)) return false
    if (this.peek(1).kind !== 'LPAREN') return false
    // Scan ahead inside parens at depth 1 for a COLON separating target from body.
    let depth = 0
    for (let offset = 1; ; offset += 1) {
      const t = this.peek(offset)
      if (t.kind === 'EOF') return false
      if (t.kind === 'LPAREN') depth += 1
      else if (t.kind === 'RPAREN') {
        depth -= 1
        if (depth === 0) return false
      } else if (t.kind === 'COLON' && depth === 1) {
        return true
      }
    }
  }

  private parseBodyLiteral(): BodyLiteral {
    const tok = this.peek()

    // Negation: `not ...` or `! ...`
    if ((tok.kind === 'IDENT' && tok.text === 'not') || tok.kind === 'BANG') {
      this.next()
      const atom = this.parseAtom()
      return { kind: 'not', atom, span: tok.span }
    }

    // Rank literal: `rank(Key, Order, RankVar)` or `rank(Key, Order, RankVar : body...)`
    if (tok.kind === 'IDENT' && tok.text === 'rank' && this.peek(1).kind === 'LPAREN') {
      return this.parseRankLiteral()
    }

    // Inline aggregate comparison: `count(X : body...) >= Expr`
    if (this.isAggregateLookahead()) {
      const agg = this.parseAggregateCore()
      const cmpOp = this.tryParseCompareOp()
      if (cmpOp === null) {
        throw new DatalogParseError(
          `Expected comparison operator after aggregate '${agg.op}(...)'`,
          this.peek().span,
        )
      }
      const rhs = this.parseExpr()
      return {
        ...agg,
        compare: { op: cmpOp, rhs },
      }
    }

    // Variable binding to aggregate or expression: `Var = count(...)` or `Var = expr`
    if (tok.kind === 'VAR' && this.peek(1).kind === 'EQ') {
      const varTok = this.next()
      this.next() // '='
      if (this.isAggregateLookahead()) {
        const agg = this.parseAggregateCore()
        return { ...agg, bindVar: varTok.text }
      }
      const expr = this.parseExpr()
      return { kind: 'bind', variable: varTok.text, expr, span: varTok.span }
    }

    // Positive atom vs comparison expression:
    // If current token is IDENT followed by LPAREN and NOT a scalar call (`bucket`, `min_val`, `max_val`, `hash`, `len`, `concat`, `field`),
    // it is a positive atom.
    if (
      tok.kind === 'IDENT' &&
      this.peek(1).kind === 'LPAREN' &&
      tok.text !== 'bucket' &&
      tok.text !== 'field' &&
      !EXPR_CALL_NAMES.has(tok.text)
    ) {
      const atom = this.parseAtom()
      return { kind: 'atom', atom, span: tok.span }
    }

    // Otherwise, parse a comparison `expr op expr`
    const left = this.parseExpr()
    const op = this.tryParseCompareOp()
    if (op === null) {
      throw new DatalogParseError(
        `Expected comparison operator or predicate call, found '${this.peek().text || this.peek().kind}'`,
        this.peek().span,
      )
    }
    const right = this.parseExpr()
    return { kind: 'compare', op, left, right, span: tok.span }
  }

  private parseAggregateCore(): {
    readonly kind: 'aggregate'
    readonly op: AggregateOp
    readonly target: readonly Expr[]
    readonly body: readonly BodyLiteral[]
    readonly span: SourceSpan
  } {
    const opTok = this.expect('IDENT', 'aggregate operator')
    const op = opTok.text as AggregateOp
    this.expect('LPAREN', '(')
    const target: Expr[] = []
    do {
      target.push(this.parseExpr())
    } while (this.peek().kind === 'COMMA' && (this.next(), true))
    this.expect('COLON', ':')
    const body = this.parseBodyList(true)
    this.expect('RPAREN', ')')
    if (op !== 'count' && target.length !== 1) {
      throw new DatalogParseError(`Aggregate '${op}' requires exactly 1 target expression`, opTok.span)
    }
    return { kind: 'aggregate', op, target, body, span: opTok.span }
  }

  private parseRankLiteral(): BodyLiteral {
    const start = this.expect('IDENT', 'rank')
    this.expect('LPAREN', '(')
    const key = this.parseExpr()
    this.expect('COMMA', ',')
    const order = this.parseExpr()
    this.expect('COMMA', ',')
    const rankVarTok = this.expect('VAR', 'RankVar variable')
    let body: BodyLiteral[] | undefined
    if (this.peek().kind === 'COLON') {
      this.next()
      body = this.parseBodyList(true)
    }
    this.expect('RPAREN', ')')
    return {
      kind: 'rank',
      key,
      order,
      rankVar: rankVarTok.text,
      span: start.span,
      ...(body !== undefined ? { body } : {}),
    }
  }

  private relationName(): Token {
    const tok = this.expect('IDENT', 'relation name')
    if (RESERVED.has(tok.text)) throw new DatalogParseError(`'${tok.text}' can't name a relation: rules ask the host nothing`, tok.span)
    return tok
  }

  private parseAtom(): Atom {
    const predTok = this.relationName()
    const args = this.parseArgs()
    return { predicate: predTok.text, args, span: predTok.span }
  }

  private tryParseCompareOp(): CompareOp | null {
    const tok = this.peek()
    switch (tok.kind) {
      case 'EQEQ': this.next(); return '=='
      case 'NEQ': this.next(); return '!='
      case 'LT': this.next(); return '<'
      case 'LTE': this.next(); return '<='
      case 'GT': this.next(); return '>'
      case 'GTE': this.next(); return '>='
      default: return null
    }
  }

  private parseExpr(): Expr {
    return this.nested(() => this.parseAdditive())
  }

  private parseAdditive(): Expr {
    let left = this.parseMultiplicative()
    let chain = 0
    while (this.peek().kind === 'PLUS' || this.peek().kind === 'MINUS') {
      const opTok = this.next()
      this.checkDepth((chain += 1), opTok.span)
      const right = this.parseMultiplicative()
      left = {
        kind: 'binary',
        op: opTok.kind === 'PLUS' ? '+' : '-',
        left,
        right,
        span: opTok.span,
      }
    }
    return left
  }

  private parseMultiplicative(): Expr {
    let left = this.parseUnary()
    let chain = 0
    while (
      this.peek().kind === 'STAR' ||
      this.peek().kind === 'SLASH' ||
      this.peek().kind === 'PERCENT'
    ) {
      const opTok = this.next()
      this.checkDepth((chain += 1), opTok.span)
      const right = this.parseUnary()
      const op: ArithmeticOp =
        opTok.kind === 'STAR' ? '*' : opTok.kind === 'SLASH' ? '/' : '%'
      left = { kind: 'binary', op, left, right, span: opTok.span }
    }
    return left
  }

  private parseUnary(): Expr {
    if (this.peek().kind === 'MINUS') {
      const opTok = this.next()
      const operand = this.nested(() => this.parseUnary())
      if (operand.kind === 'literal' && operand.value.kind === 'int') {
        return { kind: 'literal', value: vInt(-operand.value.value), span: opTok.span }
      }
      if (operand.kind === 'literal' && operand.value.kind === 'float') {
        return { kind: 'literal', value: vFloat(-operand.value.value), span: opTok.span }
      }
      return { kind: 'unary', op: '-', operand, span: opTok.span }
    }
    return this.parsePostfix()
  }

  private parsePostfix(): Expr {
    let expr = this.parsePrimary()
    let chain = 0
    // Dot field access: `Rec.subject` (must be on the same line and not followed by `(`)
    while (
      this.peek().kind === 'DOT' &&
      this.peek(1).kind === 'IDENT' &&
      this.peek().span.line === expr.span.line &&
      this.peek(1).span.line === this.peek().span.line &&
      this.peek(2).kind !== 'LPAREN'
    ) {
      const dotTok = this.next()
      this.checkDepth((chain += 1), dotTok.span)
      const fieldTok = this.next()
      expr = { kind: 'field', target: expr, field: fieldTok.text, span: dotTok.span }
    }
    return expr
  }

  private parsePrimary(): Expr {
    const tok = this.peek()

    if (tok.kind === 'VAR') {
      this.next()
      return { kind: 'var', name: tok.text, span: tok.span }
    }

    if (tok.kind === 'WILDCARD') {
      this.next()
      return { kind: 'wildcard', span: tok.span }
    }

    if (tok.kind === 'INT') {
      this.next()
      return { kind: 'literal', value: vInt(BigInt(tok.text)), span: tok.span }
    }

    if (tok.kind === 'FLOAT') {
      this.next()
      const n = Number(tok.text)
      if (!Number.isFinite(n)) {
        throw new DatalogParseError(`Float literal out of range: ${tok.text}`, tok.span)
      }
      return { kind: 'literal', value: vFloat(n), span: tok.span }
    }

    if (tok.kind === 'STRING') {
      this.next()
      return { kind: 'literal', value: vString(tok.text), span: tok.span }
    }

    if (tok.kind === 'BYTES') {
      this.next()
      return { kind: 'literal', value: vBytes(hexToBytes(tok.text)), span: tok.span }
    }

    // Record literal: `{ key: expr, ... }`
    if (tok.kind === 'LBRACE') {
      this.next()
      const fields: { readonly key: string; readonly value: Expr }[] = []
      if (this.peek().kind !== 'RBRACE') {
        do {
          const keyTok = this.peek()
          let key: string
          if (keyTok.kind === 'IDENT' || keyTok.kind === 'STRING' || keyTok.kind === 'VAR') {
            this.next()
            key = keyTok.text
          } else {
            throw new DatalogParseError(
              `Expected record field name, found '${keyTok.text}'`,
              keyTok.span,
            )
          }
          this.expect('COLON', ':')
          const value = this.parseExpr()
          fields.push({ key, value })
        } while (this.peek().kind === 'COMMA' && this.peek(1).kind !== 'RBRACE' && (this.next(), true))
        if (this.peek().kind === 'COMMA') this.next()
      }
      this.expect('RBRACE', '}')
      return { kind: 'record', fields, span: tok.span }
    }

    // Parenthesized expression or tuple `(e1, e2, ...)`
    if (tok.kind === 'LPAREN') {
      this.next()
      const first = this.parseExpr()
      if (this.peek().kind === 'COMMA') {
        const elements: Expr[] = [first]
        while (this.peek().kind === 'COMMA') {
          this.next()
          elements.push(this.parseExpr())
        }
        this.expect('RPAREN', ')')
        return { kind: 'tuple', elements, span: tok.span }
      }
      this.expect('RPAREN', ')')
      return first
    }

    if (tok.kind === 'IDENT') {
      if (tok.text === 'true') {
        this.next()
        return { kind: 'literal', value: vBool(true), span: tok.span }
      }
      if (tok.text === 'false') {
        this.next()
        return { kind: 'literal', value: vBool(false), span: tok.span }
      }
      if (tok.text === 'null') {
        this.next()
        return { kind: 'literal', value: vNull(), span: tok.span }
      }

      // `bucket(TimeExpr, WindowMsExpr)`
      if (tok.text === 'bucket' && this.peek(1).kind === 'LPAREN') {
        this.next()
        this.expect('LPAREN', '(')
        const time = this.parseExpr()
        this.expect('COMMA', ',')
        const windowMs = this.parseExpr()
        this.expect('RPAREN', ')')
        return { kind: 'bucket', time, windowMs, span: tok.span }
      }

      // `field(RecExpr, "key")` functional form
      if (tok.text === 'field' && this.peek(1).kind === 'LPAREN') {
        this.next()
        this.expect('LPAREN', '(')
        const target = this.parseExpr()
        this.expect('COMMA', ',')
        const keyTok = this.expect('STRING', 'field name string literal')
        this.expect('RPAREN', ')')
        return { kind: 'field', target, field: keyTok.text, span: tok.span }
      }

      // Pure expression calls: `min_val(a, b)`, `max_val(a, b)`, `hash(e)`, `len(e)`, `concat(a, b)`
      if (EXPR_CALL_NAMES.has(tok.text) && this.peek(1).kind === 'LPAREN') {
        const name = tok.text as ExprCallName
        this.next()
        const args = this.parseArgs()
        return { kind: 'call', name, args, span: tok.span }
      }

      // Bare lowercase symbol constant (e.g., `write`, `accepted`, `open`) -> string value
      this.next()
      return { kind: 'literal', value: vString(tok.text), span: tok.span }
    }

    throw new DatalogParseError(
      `Unexpected token '${tok.text || tok.kind}' in expression`,
      tok.span,
    )
  }
}

export function parseProgram(source: string): DatalogProgram {
  const tokens = tokenize(source)
  return new Parser(tokens).parseProgram()
}

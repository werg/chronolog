import { hexToBytes } from '@chronolog/canonical'

import type { DatalogValue } from './values.js'
import { vBool, vBytes, vFloat, vInt, vNull, vString } from './values.js'

export type ProofKeyMode = 'hash-keyed' | 'order-keyed'
export type EnforcementKind = 'cryptographic' | 'service'
export type RelationRole = 'base' | 'derived' | 'imported'
export type CompareOp = '==' | '!=' | '<' | '<=' | '>' | '>='
export type ArithmeticOp = '+' | '-' | '*' | '/' | '%'
export type AggregateOp = 'count' | 'min' | 'max' | 'sum'
export type BuiltinName = 'attests' | 'derives' | 'field' | 'suite_check' | 'predicate'
export type ExprCallName = 'min_val' | 'max_val' | 'hash' | 'len' | 'concat'

export interface SourceSpan {
  readonly line: number
  readonly column: number
}

export interface ProofKeySpec {
  readonly mode: ProofKeyMode
  /** Column names or 0-based column indices. Resolved to indices in stratifier/analyzer. */
  readonly columns: readonly (string | number)[]
  readonly domainSep?: string
}

export interface WindowSpec {
  readonly timeColumn: string | number
  readonly windowMs: bigint
  readonly retainBuckets: bigint
}

export interface RelationDecl {
  readonly kind: 'relation'
  readonly name: string
  readonly columns: readonly string[]
  readonly arity: number
  readonly role?: RelationRole
  readonly proofKey?: ProofKeySpec
  readonly ingress: boolean
  readonly enforcement?: EnforcementKind
  readonly window?: WindowSpec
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

export type Atom =
  | { readonly kind: 'rel'; readonly predicate: string; readonly args: readonly Expr[]; readonly span: SourceSpan }
  | { readonly kind: 'imported'; readonly source: Expr; readonly predicate: string; readonly args: readonly Expr[]; readonly span: SourceSpan }
  | { readonly kind: 'view'; readonly domain: Expr; readonly predicate: string; readonly args: readonly Expr[]; readonly span: SourceSpan }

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
  | {
      readonly kind: 'builtin'
      readonly name: BuiltinName
      readonly args: readonly Expr[]
      readonly negated: boolean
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
  readonly enforcement?: EnforcementKind
  readonly span: SourceSpan
}

export interface CheckStmt {
  readonly kind: 'check'
  readonly mode: 'if' | 'all' | 'reject'
  readonly label?: string
  readonly body: readonly BodyLiteral[]
  readonly span: SourceSpan
}

export interface DatalogProgram {
  readonly declarations: readonly RelationDecl[]
  readonly facts: readonly FactStmt[]
  readonly rules: readonly RuleStmt[]
  readonly checks: readonly CheckStmt[]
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

type TokenKind =
  | 'IDENT'
  | 'VAR'
  | 'WILDCARD'
  | 'INT'
  | 'FLOAT'
  | 'STRING'
  | 'BYTES'
  | 'LPAREN'
  | 'RPAREN'
  | 'LBRACE'
  | 'RBRACE'
  | 'LBRACKET'
  | 'RBRACKET'
  | 'COMMA'
  | 'DOT'
  | 'SEMI'
  | 'COLON'
  | 'NECK'
  | 'EQEQ'
  | 'NEQ'
  | 'LTE'
  | 'GTE'
  | 'LT'
  | 'GT'
  | 'EQ'
  | 'PLUS'
  | 'MINUS'
  | 'STAR'
  | 'SLASH'
  | 'PERCENT'
  | 'BANG'
  | 'AT'
  | 'EOF'

interface Token {
  readonly kind: TokenKind
  readonly text: string
  readonly span: SourceSpan
}

function isDigit(c: number): boolean {
  return c >= 48 && c <= 57
}

function isLower(c: number): boolean {
  return c >= 97 && c <= 122
}

function isUpper(c: number): boolean {
  return c >= 65 && c <= 90
}

function isIdentContinue(c: number): boolean {
  return isLower(c) || isUpper(c) || isDigit(c) || c === 95
}

function isHexDigit(c: number): boolean {
  return isDigit(c) || (c >= 97 && c <= 102) || (c >= 65 && c <= 70)
}

export function tokenize(source: string): readonly Token[] {
  const tokens: Token[] = []
  let i = 0
  let line = 1
  let column = 1

  const advance = (): string => {
    const ch = source[i]!
    i += 1
    if (ch === '\n') {
      line += 1
      column = 1
    } else {
      column += 1
    }
    return ch
  }

  while (i < source.length) {
    const ch = source[i]!
    const code = ch.charCodeAt(0)

    // Whitespace
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n') {
      advance()
      continue
    }

    // Line comment //
    if (ch === '/' && source[i + 1] === '/') {
      while (i < source.length && source[i] !== '\n') advance()
      continue
    }

    // Block comment /* ... */
    if (ch === '/' && source[i + 1] === '*') {
      const startSpan: SourceSpan = { line, column }
      advance()
      advance()
      let closed = false
      while (i < source.length) {
        if (source[i] === '*' && source[i + 1] === '/') {
          advance()
          advance()
          closed = true
          break
        }
        advance()
      }
      if (!closed) {
        throw new DatalogParseError('Unterminated block comment', startSpan)
      }
      continue
    }

    const span: SourceSpan = { line, column }

    // Two-character operators
    const two = source.slice(i, i + 2)
    if (two === ':-' || two === '<-') {
      advance(); advance()
      tokens.push({ kind: 'NECK', text: two, span })
      continue
    }
    if (two === '==') { advance(); advance(); tokens.push({ kind: 'EQEQ', text: two, span }); continue }
    if (two === '!=') { advance(); advance(); tokens.push({ kind: 'NEQ', text: two, span }); continue }
    if (two === '<=') { advance(); advance(); tokens.push({ kind: 'LTE', text: two, span }); continue }
    if (two === '>=') { advance(); advance(); tokens.push({ kind: 'GTE', text: two, span }); continue }

    // Single-character punctuation/operators
    switch (ch) {
      case '(': advance(); tokens.push({ kind: 'LPAREN', text: ch, span }); continue
      case ')': advance(); tokens.push({ kind: 'RPAREN', text: ch, span }); continue
      case '{': advance(); tokens.push({ kind: 'LBRACE', text: ch, span }); continue
      case '}': advance(); tokens.push({ kind: 'RBRACE', text: ch, span }); continue
      case '[': advance(); tokens.push({ kind: 'LBRACKET', text: ch, span }); continue
      case ']': advance(); tokens.push({ kind: 'RBRACKET', text: ch, span }); continue
      case ',': advance(); tokens.push({ kind: 'COMMA', text: ch, span }); continue
      case '.': advance(); tokens.push({ kind: 'DOT', text: ch, span }); continue
      case ';': advance(); tokens.push({ kind: 'SEMI', text: ch, span }); continue
      case ':': advance(); tokens.push({ kind: 'COLON', text: ch, span }); continue
      case '<': advance(); tokens.push({ kind: 'LT', text: ch, span }); continue
      case '>': advance(); tokens.push({ kind: 'GT', text: ch, span }); continue
      case '=': advance(); tokens.push({ kind: 'EQ', text: ch, span }); continue
      case '+': advance(); tokens.push({ kind: 'PLUS', text: ch, span }); continue
      case '-': advance(); tokens.push({ kind: 'MINUS', text: ch, span }); continue
      case '*': advance(); tokens.push({ kind: 'STAR', text: ch, span }); continue
      case '/': advance(); tokens.push({ kind: 'SLASH', text: ch, span }); continue
      case '%': advance(); tokens.push({ kind: 'PERCENT', text: ch, span }); continue
      case '!': advance(); tokens.push({ kind: 'BANG', text: ch, span }); continue
      case '@': advance(); tokens.push({ kind: 'AT', text: ch, span }); continue
      default:
        break
    }

    // String literal "..."
    if (ch === '"') {
      advance()
      let str = ''
      let closed = false
      while (i < source.length) {
        const c = advance()
        if (c === '"') {
          closed = true
          break
        }
        if (c === '\\') {
          if (i >= source.length) {
            throw new DatalogParseError('Unterminated escape sequence in string literal', span)
          }
          const esc = advance()
          switch (esc) {
            case '"': str += '"'; break
            case '\\': str += '\\'; break
            case 'n': str += '\n'; break
            case 'r': str += '\r'; break
            case 't': str += '\t'; break
            case 'u': {
              const hex = source.slice(i, i + 4)
              if (hex.length !== 4 || !/^[0-9a-fA-F]{4}$/.test(hex)) {
                throw new DatalogParseError('Invalid \\uXXXX unicode escape', { line, column })
              }
              for (let k = 0; k < 4; k += 1) advance()
              str += String.fromCharCode(parseInt(hex, 16))
              break
            }
            default:
              throw new DatalogParseError(`Unknown string escape \\${esc}`, { line, column })
          }
        } else {
          str += c
        }
      }
      if (!closed) {
        throw new DatalogParseError('Unterminated string literal', span)
      }
      tokens.push({ kind: 'STRING', text: str, span })
      continue
    }

    // Numbers (INT or FLOAT)
    if (isDigit(code)) {
      let num = ''
      while (i < source.length && isDigit(source.charCodeAt(i))) {
        num += advance()
      }
      let isFloat = false
      if (source[i] === '.' && i + 1 < source.length && isDigit(source.charCodeAt(i + 1))) {
        isFloat = true
        num += advance() // '.'
        while (i < source.length && isDigit(source.charCodeAt(i))) {
          num += advance()
        }
      }
      if (source[i] === 'e' || source[i] === 'E') {
        isFloat = true
        num += advance()
        if (source[i] === '+' || source[i] === '-') num += advance()
        if (i >= source.length || !isDigit(source.charCodeAt(i))) {
          throw new DatalogParseError('Invalid float exponent', span)
        }
        while (i < source.length && isDigit(source.charCodeAt(i))) {
          num += advance()
        }
      }
      tokens.push({ kind: isFloat ? 'FLOAT' : 'INT', text: num, span })
      continue
    }

    // Hex bytes literal: hex:<even hex digits>
    if (
      source.startsWith('hex:', i) &&
      (i + 4 === source.length ||
        !isIdentContinue(source.charCodeAt(i + 4)) ||
        isHexDigit(source.charCodeAt(i + 4)))
    ) {
      advance(); advance(); advance(); advance() // 'hex:'
      let hex = ''
      while (i < source.length && isHexDigit(source.charCodeAt(i))) {
        hex += advance()
      }
      if (hex.length % 2 !== 0) {
        throw new DatalogParseError(`Hex byte literal must have even length: hex:${hex}`, span)
      }
      tokens.push({ kind: 'BYTES', text: hex.toLowerCase(), span })
      continue
    }

    // Wildcard or _Var
    if (ch === '_') {
      let ident = advance()
      while (i < source.length && isIdentContinue(source.charCodeAt(i))) {
        ident += advance()
      }
      tokens.push({ kind: ident === '_' ? 'WILDCARD' : 'VAR', text: ident, span })
      continue
    }

    // Variable (uppercase start) — except `NOT` keyword
    if (isUpper(code)) {
      let ident = advance()
      while (i < source.length && isIdentContinue(source.charCodeAt(i))) {
        ident += advance()
      }
      if (ident === 'NOT') {
        tokens.push({ kind: 'IDENT', text: 'not', span })
      } else {
        tokens.push({ kind: 'VAR', text: ident, span })
      }
      continue
    }

    // Lowercase identifier
    if (isLower(code)) {
      let ident = advance()
      while (i < source.length && isIdentContinue(source.charCodeAt(i))) {
        ident += advance()
      }
      tokens.push({ kind: 'IDENT', text: ident, span })
      continue
    }

    throw new DatalogParseError(`Unexpected character '${ch}'`, span)
  }

  tokens.push({ kind: 'EOF', text: '', span: { line, column } })
  return tokens
}

/**
 * Maximum syntactic nesting depth (parenthesised / unary / binary-chain / field-chain expressions,
 * nested aggregate and rank bodies). A fixed cap makes acceptance independent of the host's stack
 * size: deeper programs are rejected with a `DatalogParseError` on every platform.
 */
export const MAX_PARSE_DEPTH = 256

const AGGREGATE_OPS = new Set<string>(['count', 'min', 'max', 'sum'])
const BUILTIN_NAMES = new Set<string>(['attests', 'derives', 'field', 'suite_check', 'predicate'])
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
    const checks: CheckStmt[] = []

    while (this.peek().kind !== 'EOF') {
      const tok = this.peek()
      if (tok.kind === 'IDENT' && tok.text === 'relation') {
        declarations.push(this.parseRelationDecl())
      } else if (tok.kind === 'IDENT' && (tok.text === 'check' || tok.text === 'reject')) {
        checks.push(this.parseCheckStmt())
      } else {
        const stmt = this.parseFactOrRule()
        if (stmt.kind === 'fact') {
          facts.push(stmt)
        } else {
          rules.push(stmt)
        }
      }
    }

    return { declarations, facts, rules, checks }
  }

  private parseRelationDecl(): RelationDecl {
    const start = this.expect('IDENT', 'relation')
    const nameTok = this.expect('IDENT', 'relation name')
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
    let proofKey: ProofKeySpec | undefined
    let ingress = false
    let enforcement: EnforcementKind | undefined
    let window: WindowSpec | undefined

    while (this.peek().kind !== 'DOT' && this.peek().kind !== 'SEMI' && this.peek().kind !== 'EOF') {
      if (this.peek().kind === 'AT') this.next()
      const mod = this.expect('IDENT', 'relation modifier')
      if (mod.text === 'ingress') {
        ingress = true
      } else if (mod.text === 'base' || mod.text === 'derived' || mod.text === 'imported') {
        role = mod.text
      } else if (mod.text === 'enforcement') {
        this.expect('LPAREN', '(')
        const kindTok = this.expect('IDENT', 'cryptographic or service')
        if (kindTok.text !== 'cryptographic' && kindTok.text !== 'service') {
          throw new DatalogParseError(
            `Invalid enforcement kind '${kindTok.text}'; expected 'cryptographic' or 'service'`,
            kindTok.span,
          )
        }
        enforcement = kindTok.text
        this.expect('RPAREN', ')')
      } else if (mod.text === 'proof_key') {
        proofKey = this.parseProofKeySpec()
      } else if (mod.text === 'window') {
        window = this.parseWindowSpec()
      } else {
        throw new DatalogParseError(`Unknown relation modifier '${mod.text}'`, mod.span)
      }
    }

    this.expectTerminator()

    const decl: RelationDecl = {
      kind: 'relation',
      name: nameTok.text,
      columns,
      arity: columns.length,
      ingress,
      span: start.span,
      ...(role !== undefined ? { role } : {}),
      ...(proofKey !== undefined ? { proofKey } : {}),
      ...(enforcement !== undefined ? { enforcement } : {}),
      ...(window !== undefined ? { window } : {}),
    }
    return decl
  }

  private parseProofKeySpec(): ProofKeySpec {
    this.expect('LPAREN', '(')
    const modeStart = this.expect('IDENT', 'hash-keyed or order-keyed')
    let mode: ProofKeyMode
    if (modeStart.text === 'hash_keyed') {
      mode = 'hash-keyed'
    } else if (modeStart.text === 'order_keyed') {
      mode = 'order-keyed'
    } else if (modeStart.text === 'hash' || modeStart.text === 'order') {
      this.expect('MINUS', '-')
      const keyedTok = this.expect('IDENT', 'keyed')
      if (keyedTok.text !== 'keyed') {
        throw new DatalogParseError(`Expected 'keyed' after '${modeStart.text}-'`, keyedTok.span)
      }
      mode = modeStart.text === 'hash' ? 'hash-keyed' : 'order-keyed'
    } else {
      throw new DatalogParseError(
        `Invalid proof_key mode '${modeStart.text}'; expected 'hash-keyed' or 'order-keyed'`,
        modeStart.span,
      )
    }

    if (this.peek().kind === 'COLON' || this.peek().kind === 'COMMA') {
      this.next()
    } else {
      throw new DatalogParseError("Expected ':' or ',' after proof_key mode", this.peek().span)
    }

    const columns: (string | number)[] = []
    const parseColList = (): void => {
      do {
        const tok = this.peek()
        if (tok.kind === 'VAR' || tok.kind === 'IDENT') {
          this.next()
          columns.push(tok.text)
        } else if (tok.kind === 'INT') {
          this.next()
          columns.push(Number(tok.text))
        } else {
          throw new DatalogParseError(
            `Expected proof_key column name or index, found '${tok.text}'`,
            tok.span,
          )
        }
      } while (this.peek().kind === 'COMMA' && (this.next(), true))
    }

    if (this.peek().kind === 'LBRACKET') {
      this.next()
      if (this.peek().kind !== 'RBRACKET') parseColList()
      this.expect('RBRACKET', ']')
    } else {
      parseColList()
    }

    let domainSep: string | undefined
    if (this.peek().kind === 'COMMA') {
      this.next()
      const sepTok = this.expect('STRING', 'domain separator string')
      domainSep = sepTok.text
    }

    this.expect('RPAREN', ')')
    if (columns.length === 0) {
      throw new DatalogParseError('proof_key must specify at least one column', modeStart.span)
    }
    return {
      mode,
      columns,
      ...(domainSep !== undefined ? { domainSep } : {}),
    }
  }

  private parseWindowSpec(): WindowSpec {
    this.expect('LPAREN', '(')
    const colTok = this.peek()
    let timeColumn: string | number
    if (colTok.kind === 'VAR' || colTok.kind === 'IDENT') {
      this.next()
      timeColumn = colTok.text
    } else if (colTok.kind === 'INT') {
      this.next()
      timeColumn = Number(colTok.text)
    } else {
      throw new DatalogParseError('Expected time column name or index in window(...)', colTok.span)
    }
    this.expect('COMMA', ',')
    const msTok = this.expect('INT', 'positive integer window duration in ms')
    const windowMs = BigInt(msTok.text)
    if (windowMs <= 0n) {
      throw new DatalogParseError('window duration must be positive', msTok.span)
    }
    let retainBuckets = 0n
    if (this.peek().kind === 'COMMA') {
      this.next()
      const retTok = this.expect('INT', 'non-negative integer retainBuckets')
      retainBuckets = BigInt(retTok.text)
    }
    this.expect('RPAREN', ')')
    return { timeColumn, windowMs, retainBuckets }
  }

  private parseCheckStmt(): CheckStmt {
    const start = this.expect('IDENT', 'check or reject')
    let label: string | undefined
    if (this.peek().kind === 'STRING') {
      label = this.next().text
    }
    let mode: 'if' | 'all' | 'reject'
    if (start.text === 'reject') {
      const ifTok = this.expect('IDENT', 'if')
      if (ifTok.text !== 'if') {
        throw new DatalogParseError(`Expected 'if' after 'reject', found '${ifTok.text}'`, ifTok.span)
      }
      mode = 'reject'
    } else {
      const modeTok = this.expect('IDENT', 'if or all')
      if (modeTok.text !== 'if' && modeTok.text !== 'all') {
        throw new DatalogParseError(
          `Expected 'if' or 'all' after 'check', found '${modeTok.text}'`,
          modeTok.span,
        )
      }
      mode = modeTok.text
    }

    const body = this.parseBodyList()
    this.expectTerminator()
    return {
      kind: 'check',
      mode,
      body,
      span: start.span,
      ...(label !== undefined ? { label } : {}),
    }
  }

  private parseFactOrRule(): FactStmt | RuleStmt {
    const startSpan = this.peek().span
    let ingress = false
    let enforcement: EnforcementKind | undefined

    while (this.peek().kind === 'AT') {
      this.next()
      const ann = this.expect('IDENT', 'annotation name')
      if (ann.text === 'ingress') {
        ingress = true
      } else if (ann.text === 'enforcement') {
        this.expect('LPAREN', '(')
        const k = this.expect('IDENT', 'cryptographic or service')
        if (k.text !== 'cryptographic' && k.text !== 'service') {
          throw new DatalogParseError(`Invalid enforcement kind '${k.text}'`, k.span)
        }
        enforcement = k.text
        this.expect('RPAREN', ')')
      } else {
        throw new DatalogParseError(`Unknown rule annotation '@${ann.text}'`, ann.span)
      }
    }

    const predTok = this.expect('IDENT', 'predicate name')
    this.expect('LPAREN', '(')
    const args: Expr[] = []
    if (this.peek().kind !== 'RPAREN') {
      do {
        args.push(this.parseExpr())
      } while (this.peek().kind === 'COMMA' && (this.next(), true))
    }
    this.expect('RPAREN', ')')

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
        ...(enforcement !== undefined ? { enforcement } : {}),
      }
    }

    if (ingress || enforcement !== undefined) {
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
      const nextTok = this.peek()
      if (
        nextTok.kind === 'IDENT' &&
        BUILTIN_NAMES.has(nextTok.text) &&
        this.peek(1).kind === 'LPAREN'
      ) {
        return this.parseBuiltinLiteral(true, tok.span)
      }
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

    // Builtin literal: `attests(...)`, `derives(...)`, `field(R, K, V)`, `suite_check(...)`, `predicate(...)`
    // Note: `field(R, K) == V` is an expression comparison (2-arg field), while `field(R, K, V)` is a 3-arg builtin!
    if (tok.kind === 'IDENT' && BUILTIN_NAMES.has(tok.text) && this.peek(1).kind === 'LPAREN') {
      if (tok.text === 'field' && this.countCallArgsAtCurrentPos() === 2) {
        // Fall through to expression comparison (e.g. `field(Rec, "subject") == "device"`).
      } else {
        return this.parseBuiltinLiteral(false, tok.span)
      }
    }

    // Positive atom vs comparison expression:
    // If current token is IDENT followed by LPAREN and NOT a scalar call (`bucket`, `min_val`, `max_val`, `hash`, `len`, `concat`, `field`),
    // it is a positive atom (`pred(...)`, `imported(...)`, `view(...)`).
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

  private countCallArgsAtCurrentPos(): number {
    // Assumes peek(0) is IDENT and peek(1) is LPAREN.
    let depth = 0
    let commas = 0
    let sawContent = false
    for (let offset = 1; ; offset += 1) {
      const t = this.peek(offset)
      if (t.kind === 'EOF') return 0
      if (t.kind === 'LPAREN' || t.kind === 'LBRACE' || t.kind === 'LBRACKET') {
        depth += 1
        if (depth > 1) sawContent = true
      } else if (t.kind === 'RPAREN' || t.kind === 'RBRACE' || t.kind === 'RBRACKET') {
        depth -= 1
        if (depth === 0) return sawContent ? commas + 1 : 0
      } else if (t.kind === 'COMMA' && depth === 1) {
        commas += 1
      } else if (depth === 1) {
        sawContent = true
      }
    }
  }

  private parseBuiltinLiteral(negated: boolean, span: SourceSpan): BodyLiteral {
    const nameTok = this.expect('IDENT', 'builtin name')
    const name = nameTok.text as BuiltinName
    this.expect('LPAREN', '(')
    const args: Expr[] = []
    if (this.peek().kind !== 'RPAREN') {
      do {
        args.push(this.parseExpr())
      } while (this.peek().kind === 'COMMA' && (this.next(), true))
    }
    this.expect('RPAREN', ')')

    if (name === 'attests' && args.length < 2) {
      throw new DatalogParseError('attests(...) requires at least 2 arguments (Issuer, Payload)', span)
    }
    if (name === 'derives' && args.length !== 2) {
      throw new DatalogParseError('derives(...) requires exactly 2 arguments (Derivation, Output)', span)
    }
    if (name === 'field' && args.length !== 3) {
      throw new DatalogParseError('field(...) builtin requires 3 arguments (Record, FieldName, Value)', span)
    }
    if (name === 'suite_check' && args.length < 2) {
      throw new DatalogParseError('suite_check(...) requires at least 2 arguments (SuiteHash, ...)', span)
    }
    if (name === 'predicate' && args.length < 2) {
      throw new DatalogParseError('predicate(...) requires at least 2 arguments (ProgramHash, Input, ...)', span)
    }

    return { kind: 'builtin', name, args, negated, span }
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

  private parseAtom(): Atom {
    const predTok = this.expect('IDENT', 'relation name')
    this.expect('LPAREN', '(')

    // Special scoped forms: `imported(Source, pred(args...))` and `view(Domain, pred(args...))`
    if (predTok.text === 'imported' || predTok.text === 'view') {
      const savedPos = this.pos
      try {
        const firstArg = this.parseExpr()
        if (
          this.peek().kind === 'COMMA' &&
          this.peek(1).kind === 'IDENT' &&
          this.peek(2).kind === 'LPAREN'
        ) {
          this.next() // ','
          const innerPred = this.expect('IDENT', 'inner relation name')
          this.expect('LPAREN', '(')
          const innerArgs: Expr[] = []
          if (this.peek().kind !== 'RPAREN') {
            do {
              innerArgs.push(this.parseExpr())
            } while (this.peek().kind === 'COMMA' && (this.next(), true))
          }
          this.expect('RPAREN', ')')
          this.expect('RPAREN', ')')
          if (predTok.text === 'imported') {
            return {
              kind: 'imported',
              source: firstArg,
              predicate: innerPred.text,
              args: innerArgs,
              span: predTok.span,
            }
          }
          return {
            kind: 'view',
            domain: firstArg,
            predicate: innerPred.text,
            args: innerArgs,
            span: predTok.span,
          }
        }
      } catch {
        // Fall back to regular relation atom
      }
      this.pos = savedPos
    }

    const args: Expr[] = []
    if (this.peek().kind !== 'RPAREN') {
      do {
        args.push(this.parseExpr())
      } while (this.peek().kind === 'COMMA' && (this.next(), true))
    }
    this.expect('RPAREN', ')')
    return { kind: 'rel', predicate: predTok.text, args, span: predTok.span }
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
        this.expect('LPAREN', '(')
        const args: Expr[] = []
        if (this.peek().kind !== 'RPAREN') {
          do {
            args.push(this.parseExpr())
          } while (this.peek().kind === 'COMMA' && (this.next(), true))
        }
        this.expect('RPAREN', ')')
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

export function atomRelationKey(atom: Atom): string {
  switch (atom.kind) {
    case 'rel':
      return atom.predicate
    case 'imported':
      return `imported::${atom.predicate}`
    case 'view':
      return `view::${atom.predicate}`
  }
}

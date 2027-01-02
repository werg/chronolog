/**
 * Finds the names of roles where a word of the log belongs: in what programs, SQL, sessions and declarations ask for (docs/RIGHTS_IN_PROGRAMS.md). A role is
 * given to people (`role: 'writer'`), and a right is asked for by a word (`ctx.can('write')`), so only what is asked is looked at, and not every string.
 *
 * It follows a name as far as the text of a file shows it: through constants, lists, callbacks, defaults, and through functions that hand their parameter on to a
 * question, those of other files too. Programs inside of strings are read like files.
 */
import { isWord } from '@chronolog/protocol'
import ts from 'typescript'

export interface OldWord { readonly file: string; readonly line: number; readonly said: string }

const ROLE_NAMES: ReadonlySet<string> = new Set(['administrator', 'publisher', 'writer', 'member', 'reader', 'admin', 'deliver_keys'])
const isRoleName = (text: string): boolean => ROLE_NAMES.has(text) || text.startsWith('scope:')
/** Stands for what is put into a text and that nobody can read here. It is a name, so a program that it is put into still reads. */
const SOME = '_x_'
const isNoWord = (text: string): boolean => isRoleName(text) || !(text.includes(SOME) || isWord(text))
/** Names that mean nothing any more, wherever they stand. */
const GONE = /\b(?:requiredScope|requiredCapability|adminOnly|allowPublicWrite|authorityGrants|declaredCapabilities|UNAUTHORIZED_WRITE|LOG_PROGRAM_CAPABILITIES|LOG_PROGRAM_CAPABILITY_NAMES|LOG_AUTHORITY_ACTIONS|LOG_CAPABILITIES|logCapabilitiesOf|STANDARD_ROLES|GenesisGrant|KeyLimit|BranchPolicy|branchWriteAllowed|evaluateBranchRead|resolveBranchForPrincipal|inviteIdOf|setBranchPolicy|setIssuers|setDefaultRole|setResponsible|acceptJob|admitLimited)\b|\.(?:isAdministrator|isWriter)\(/gu
const SQL = /chronolog_can\(\s*\\*(['"])([^'"\\]*)\\*\1/gu
/** Who is asked, whatever it is called as: `ctx.can`, `app.can`, `rules.holders`, `need(…)`. */
const ASKING: ReadonlySet<string> = new Set(['can', 'need', 'holders'])
const WORTH_READING = new RegExp('\\b(?:can|need|holders)\\(|\\bneeds\\b["\']?:|["\'`](?:' + [...ROLE_NAMES].join('|') + '|scope:)', 'u')
/** What makes of a list another one of the same things. */
const SAME_THINGS: ReadonlySet<string> = new Set(['filter', 'slice', 'sort', 'toSorted', 'concat', 'reverse', 'toReversed'])

/** What an expression can come to, as far as the file says: texts, and parameters of functions with a name. */
interface Sources { readonly texts: readonly string[]; readonly params: readonly { readonly of: string; readonly index: number }[] }
const NOTHING: Sources = { texts: [], params: [] }
const both = (...all: readonly Sources[]): Sources => ({ texts: all.flatMap(s => s.texts), params: all.flatMap(s => s.params) })

interface Call { readonly line: number; readonly name: string; readonly onContext: boolean; readonly args: readonly Sources[] }
interface ReadFile { readonly file: string; readonly calls: readonly Call[]; readonly imported: ReadonlyMap<string, string>; readonly found: readonly OldWord[] }

const inner = (node: ts.Expression): ts.Expression =>
  ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isSatisfiesExpression(node) || ts.isNonNullExpression(node) ? inner(node.expression) : node
const nameOf = (name: ts.Node | undefined): string | undefined =>
  name === undefined ? undefined : ts.isIdentifier(name) || ts.isStringLiteralLike(name) || ts.isPrivateIdentifier(name) ? name.text : undefined
const calleeOf = (call: ts.CallExpression): string | undefined => {
  const callee = inner(call.expression)
  return ts.isPropertyAccessExpression(callee) ? callee.name.text : ts.isElementAccessExpression(callee) ? nameOf(inner(callee.argumentExpression)) : nameOf(callee)
}
const templateText = (node: ts.TemplateExpression): string => node.head.text + node.templateSpans.map(span => SOME + span.literal.text).join('')
/** What a function is called by: its own name, or that of what it is given to. */
function functionName(fn: ts.Node): string | undefined {
  if ((ts.isFunctionDeclaration(fn) || ts.isFunctionExpression(fn) || ts.isMethodDeclaration(fn)) && fn.name !== undefined) return nameOf(fn.name)
  let at = fn.parent
  while (ts.isParenthesizedExpression(at) || ts.isAsExpression(at) || ts.isSatisfiesExpression(at)) at = at.parent
  return ts.isVariableDeclaration(at) || ts.isPropertyAssignment(at) || ts.isPropertyDeclaration(at) ? nameOf(at.name) : undefined
}
type Declared = ts.VariableDeclaration | ts.ParameterDeclaration | ts.BindingElement
const isScope = (node: ts.Node): boolean =>
  ts.isSourceFile(node) || ts.isBlock(node) || ts.isCaseBlock(node) || ts.isFunctionLike(node) || ts.isForStatement(node) || ts.isForOfStatement(node) || ts.isForInStatement(node)

function read(file: string, text: string, firstLine: number, out: ReadFile[]): void {
  const source = ts.createSourceFile(file.endsWith('.tsx') ? 'x.tsx' : 'x.ts', text, ts.ScriptTarget.Latest, true)
  const lineOf = (node: ts.Node): number => firstLine + source.getLineAndCharacterOfPosition(node.getStart(source)).line
  const scopes = new Map<ts.Node, Map<string, Declared>>(), imported = new Map<string, string>(), calls: Call[] = [], found: OldWord[] = []

  const declare = (node: ts.Node): void => {
    if ((ts.isVariableDeclaration(node) || ts.isParameter(node) || ts.isBindingElement(node)) && ts.isIdentifier(node.name)) {
      let scope: ts.Node = node.parent
      while (!isScope(scope)) scope = scope.parent
      const names = scopes.get(scope) ?? new Map<string, Declared>()
      scopes.set(scope, names.set(node.name.text, node))
    }
    if (ts.isImportSpecifier(node)) imported.set(node.name.text, (node.propertyName ?? node.name).text)
    ts.forEachChild(node, declare)
  }
  declare(source)
  const declared = (name: string, from: ts.Node): Declared | undefined => {
    for (let at: ts.Node | undefined = from; at !== undefined; at = at.parent) {
      const known = scopes.get(at)?.get(name)
      if (known !== undefined) return known
    }
    return undefined
  }

  /** What a call gives on of what it is made from: `Object.freeze(list)`, `list.filter(…)`, `new Set(list)`. Of any other nothing is known. */
  const passedOn = (node: ts.Expression): ts.Expression | undefined => {
    if (ts.isNewExpression(node)) return nameOf(node.expression) === 'Set' ? node.arguments?.[0] : undefined
    if (!ts.isCallExpression(node)) return undefined
    const callee = inner(node.expression), name = calleeOf(node)
    if (ts.isIdentifier(callee)) return name === 'String' ? node.arguments[0] : undefined
    if (!ts.isPropertyAccessExpression(callee)) return undefined
    if (nameOf(callee.expression) === 'Object') return name === 'freeze' || name === 'values' ? node.arguments[0] : undefined
    return SAME_THINGS.has(name ?? '') ? callee.expression : undefined
  }
  /** The object or the list that an expression is, if the file writes it out. */
  const literalOf = (expression: ts.Expression | undefined, seen: ReadonlySet<ts.Node>): ts.ObjectLiteralExpression | ts.ArrayLiteralExpression | undefined => {
    if (expression === undefined || seen.has(inner(expression))) return undefined
    const node = inner(expression), on = new Set([...seen, node])
    if (ts.isObjectLiteralExpression(node) || ts.isArrayLiteralExpression(node)) return node
    return literalOf(ts.isIdentifier(node) ? declared(node.text, node)?.initializer : passedOn(node), on)
  }
  const elementsOf = (expression: ts.Expression | undefined, seen: ReadonlySet<ts.Node>): readonly ts.Expression[] => {
    const list = literalOf(expression, seen)
    if (list === undefined || !ts.isArrayLiteralExpression(list)) return []
    return list.elements.flatMap(e => ts.isSpreadElement(e) ? elementsOf(e.expression, new Set([...seen, list])) : [e])
  }
  /** The list that a name goes through one by one: of a loop, or of a function that is given to `some`, `map` and the like. */
  const listBehind = (from: Declared): ts.Expression | undefined => {
    if (ts.isVariableDeclaration(from)) return ts.isForOfStatement(from.parent.parent) ? from.parent.parent.expression : undefined
    if (!ts.isParameter(from) || from.parent.parameters[0] !== from) return undefined
    const call = from.parent.parent, callee = ts.isCallExpression(call) && (call.arguments as readonly ts.Node[]).includes(from.parent) ? inner(call.expression) : undefined
    return callee !== undefined && ts.isPropertyAccessExpression(callee) ? callee.expression : undefined
  }
  /** What a name stands for, its default aside. */
  const valuesOf = (from: Declared, seen: ReadonlySet<ts.Node>): readonly ts.Expression[] => {
    if (seen.has(from)) return []
    const on = new Set([...seen, from])
    if (!ts.isBindingElement(from)) return [...elementsOf(listBehind(from), on), ...(ts.isVariableDeclaration(from) && from.initializer !== undefined ? [from.initializer] : [])]
    // One of what is taken apart: `[name, word]`, `{ word }`
    const pattern = from.parent, whole = pattern.parent
    return [...valuesOf(whole, on), ...(ts.isVariableDeclaration(whole) || whole.initializer === undefined ? [] : [whole.initializer])].flatMap(value => {
      const made = literalOf(value, on)
      if (made === undefined) return []
      if (ts.isArrayLiteralExpression(made)) return ts.isArrayBindingPattern(pattern) ? elementsOf(made, on).slice(pattern.elements.indexOf(from)).slice(0, 1) : []
      const wanted = nameOf(from.propertyName ?? from.name)
      return made.properties.flatMap(p => ts.isPropertyAssignment(p) && nameOf(p.name) === wanted ? [p.initializer] : [])
    })
  }

  const sources = (expression: ts.Expression | undefined, seen: ReadonlySet<ts.Node> = new Set()): Sources => {
    if (expression === undefined || seen.has(inner(expression))) return NOTHING
    const node = inner(expression), on = new Set([...seen, node]), of = (...parts: readonly (ts.Expression | undefined)[]): Sources => both(...parts.map(part => sources(part, on)))
    if (ts.isStringLiteralLike(node)) return { texts: [node.text], params: [] }
    // What is put in counts as some text
    if (ts.isTemplateExpression(node)) return { texts: [templateText(node)], params: [] }
    if (ts.isConditionalExpression(node)) return of(node.whenTrue, node.whenFalse)
    if (ts.isBinaryExpression(node)) {
      const { kind } = node.operatorToken
      if (kind === ts.SyntaxKind.BarBarToken || kind === ts.SyntaxKind.QuestionQuestionToken) return of(node.left, node.right)
      if (kind === ts.SyntaxKind.AmpersandAmpersandToken) return of(node.right)
      if (kind !== ts.SyntaxKind.PlusToken) return NOTHING
      const [left, right] = [of(node.left), of(node.right)], some = ({ texts }: Sources): readonly string[] => texts.length > 0 ? texts : [SOME]
      // (a few of them: a long sum of choices has too many)
      return { texts: some(left).flatMap(a => some(right).map(b => a + b)).slice(0, 16), params: [] }
    }
    if (ts.isArrayLiteralExpression(node)) return of(...node.elements.map(e => ts.isObjectLiteralExpression(inner(e)) ? undefined : e))
    if (ts.isSpreadElement(node)) return of(node.expression)
    if (ts.isObjectLiteralExpression(node)) return of(...node.properties.map(p => ts.isPropertyAssignment(p) ? p.initializer : undefined))
    if (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) {
      // One of what is written here, or any of it where it doesn't say which
      const wanted = ts.isPropertyAccessExpression(node) ? node.name.text : nameOf(inner(node.argumentExpression)), made = literalOf(node.expression, on)
      if (made === undefined) return NOTHING
      if (ts.isArrayLiteralExpression(made)) return ts.isElementAccessExpression(node) ? of(made) : NOTHING
      return of(...made.properties.map(p => ts.isPropertyAssignment(p) && (wanted === undefined || nameOf(p.name) === wanted) ? p.initializer : undefined))
    }
    if (!ts.isIdentifier(node)) return of(passedOn(node))
    const from = declared(node.text, node)
    if (from === undefined || on.has(from)) return NOTHING
    const further = new Set([...on, from]), list = listBehind(from), called = ts.isParameter(from) && list === undefined ? functionName(from.parent) : undefined
    return both(
      ...valuesOf(from, on).map(value => sources(value, further)),
      ts.isVariableDeclaration(from) ? NOTHING : sources(from.initializer, further),
      // Of a list that is handed in, whoever hands it in says what is in it
      { texts: [], params: [...sources(list, further).params, ...(called === undefined || !ts.isParameter(from) ? [] : [{ of: called, index: from.parent.parameters.indexOf(from) }])] },
    )
  }

  const say = (node: ts.Node, said: string): void => { found.push({ file, line: lineOf(node), said }) }
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const name = calleeOf(node), callee = inner(node.expression), given = node.arguments.map(arg => sources(arg))
      if (name !== undefined) {
        calls.push({
          line: lineOf(node), name, onContext: ts.isPropertyAccessExpression(callee) && nameOf(callee.expression) === 'ctx',
          // Where and whose a right is stands in an object: names of topics and people
          args: given.map((of, i) => ts.isObjectLiteralExpression(inner(node.arguments[i]!)) ? NOTHING : of),
        })
      }
      // The word may be bound in place of written
      if (given.some(({ texts }) => texts.some(text => /chronolog_can\(\s*\?/u.test(text)))) for (const { texts } of given) for (const text of texts) if (isRoleName(text)) say(node, `chronolog_can(?) of '${text}'`)
    }
    if (ts.isPropertyAssignment(node) && ts.isObjectLiteralExpression(node.parent)) {
      const name = nameOf(node.name), beside = new Set(node.parent.properties.map(p => nameOf(p.name))), { texts } = sources(node.initializer)
      const wrong = name === 'needs' && (beside.has('run') || beside.has('input')) ? texts.filter(isNoWord)
        : ['needs', 'word', 'words', 'moderator', 'adds', 'capability', 'protectedBranches'].includes(name ?? '') || (name === 'roles' && beside.has('from') && beside.has('to')) ? texts.filter(isRoleName)
          // Who writes a branch (`write: { mode }`) and who may do what to a process (`permissions`)
          : name === 'write' || name === 'permissions' ? texts.filter(text => text === 'admins' || text === 'publishers')
            : []
      for (const text of wrong) say(node, `${name}: '${text}'`)
    }
    const text = ts.isStringLiteralLike(node) ? node.text : ts.isTemplateExpression(node) ? templateText(node) : ''
    if (text.length > 12 && /[;{(]/u.test(text) && WORTH_READING.test(text)) read(file, text, lineOf(node), out)
    ts.forEachChild(node, visit)
  }
  visit(source)
  out.push({ file, calls, imported, found })
}

/** Old words in `files`, by the texts of their paths. Markdown is read for what it shows as code. */
export function oldWords(files: ReadonlyMap<string, string>): OldWord[] {
  const found: OldWord[] = [], parsed: ReadFile[] = []
  for (const [file, text] of files) {
    const at = (index: number): number => text.slice(0, index).split('\n').length
    for (const match of text.matchAll(GONE)) found.push({ file, line: at(match.index), said: match[0] })
    for (const match of text.matchAll(SQL)) if (!match[2]!.includes('${') && !isWord(match[2]!)) found.push({ file, line: at(match.index), said: `chronolog_can('${match[2]!}')` })
    if (file.endsWith('.md')) {
      for (const match of text.matchAll(/\b(can|need)\(\s*(['"`])([^'"`]*)\2/gu)) if (!isWord(match[3]!)) found.push({ file, line: at(match.index), said: `${match[1]!}('${match[3]!}')` })
      for (const match of text.matchAll(/^```(?:js|ts|tsx|javascript|typescript|mjs)\b[^\n]*\n([\s\S]*?)^```/gmu)) if (WORTH_READING.test(match[1]!)) read(file, match[1]!, at(match.index) + 1, parsed)
    } else if (WORTH_READING.test(text)) read(file, text, 1, parsed)
  }

  // Whoever hands a parameter on to a question asks it too
  const everywhere = new Map<string, Set<number>>(), within = parsed.map(() => new Map<string, Set<number>>())
  const askedOf = (i: number, { name, args }: Call): readonly Sources[] => {
    if (ASKING.has(name)) return args
    const other = parsed[i]!.imported.get(name), asks = within[i]!.get(name) ?? (other === undefined ? undefined : everywhere.get(other))
    return asks === undefined ? [] : args.filter((_, index) => asks.has(index))
  }
  for (let more = true; more;) {
    more = false
    for (const [i, { calls }] of parsed.entries()) for (const call of calls) for (const { params } of askedOf(i, call)) for (const { of, index } of params) for (const known of [within[i]!, everywhere]) {
      const asks = known.get(of) ?? new Set<number>()
      if (asks.has(index)) continue
      known.set(of, asks.add(index))
      more = true
    }
  }
  for (const [i, { file, calls, found: own }] of parsed.entries()) {
    found.push(...own)
    for (const call of calls) {
      const asked = askedOf(i, call)
      // A program's own question has the word first, and nothing but words there
      const wrong = new Set([...asked.flatMap(a => a.texts).filter(isRoleName), ...call.onContext && (call.name === 'can' || call.name === 'need') ? (call.args[0]?.texts ?? []).filter(isNoWord) : []])
      for (const text of wrong) found.push({ file, line: call.line, said: `${call.name}('${text}')` })
    }
  }
  const all = new Map(found.map(f => [`${f.file}:${f.line} ${f.said}`, f]))
  return [...all.values()].sort((a, b) => a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line)
}

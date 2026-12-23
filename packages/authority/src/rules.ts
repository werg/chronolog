/**
 * Authority rule sets as data (docs/AUTHORITY_MODEL.md §2.6, docs/SOVEREIGN_DOMAINS.md §5). A rule
 * set is Datalog source named by its content address. Every page starts under the standard set
 * (`STANDARD_AUTHORITY_RULES`); a page may bind its own, carried inline in its `authority_rules`
 * fact. Every set, standard or not, passes the same analysis before the authority engine runs it.
 */
import { analyzeProgram, parseProgram } from '@chronolog/datalog'
import type { AnalyzedProgram, BodyLiteral } from '@chronolog/datalog'

/** The most UTF-8 bytes a rule set's source may carry inline. */
export const AUTHORITY_RULES_MAX_BYTES = 64 * 1024
/** The most rules and relations a rule set may declare. */
export const AUTHORITY_RULES_MAX_RULES = 512
export const AUTHORITY_RULES_MAX_RELATIONS = 256

/**
 * The base relations the runtime feeds an authority rule set, with their arities. A set reads the
 * ones it declares `base`; the runtime feeds only those, and any other base relation stays empty.
 * - `grant(Subject, Role, Target, Until)`, `role_cap(Role, Cap)`;
 * - `group_member(Group, Member, Until)`, where the member is a set of people itself;
 * - `target_parent(Target, Parent)`, `target_cut(Target)`.
 * A subject is a set of people: a group, `@signed-in`, an organization, keyrings, or those granted a
 * role on a target directly (`directCohort`). Who is in one is not the rule set's to say, so a set
 * is evaluated over groups and roles however many members a page has. Expiries are authority
 * milliseconds, `NEVER` for none.
 */
export const AUTHORITY_INPUTS: Readonly<Record<string, number>> = Object.freeze({
  grant: 4,
  role_cap: 2,
  group_member: 3,
  target_parent: 2,
  target_cut: 1,
})

/** The relations every rule set derives, with their arities: what the evaluator looks up. */
export const AUTHORITY_OUTPUTS: Readonly<Record<string, number>> = Object.freeze({
  subject_cap: 4,
  group_closure: 3,
})

/** Why a rule set is refused (`AUTHORITY_RULES_INVALID: <code>`). */
export class AuthorityRulesError extends Error {
  constructor(readonly code: string, message: string) {
    super(`AUTHORITY_RULES_INVALID: ${code}: ${message}`)
    this.name = 'AuthorityRulesError'
  }
}

/** A rule set that passed analysis: its program and the runtime inputs it reads. */
export interface AuthorityRuleSet {
  readonly ref: string
  readonly analyzed: AnalyzedProgram
  /** Runtime inputs the set declares `base` (a subset of `AUTHORITY_INPUTS`). */
  readonly inputs: ReadonlySet<string>
}

const derivedArity = (analyzed: AnalyzedProgram, name: string): number | null => {
  const info = analyzed.relations.get(name)
  return info === undefined || info.role !== 'derived' || !analyzed.program.rules.some(r => r.head.predicate === name) ? null : info.arity
}

function callsBuiltin(body: readonly BodyLiteral[]): string | null {
  for (const lit of body) {
    if (lit.kind === 'builtin') return lit.name
    if ((lit.kind === 'aggregate' || lit.kind === 'rank') && lit.body !== undefined) {
      const inner = callsBuiltin(lit.body)
      if (inner !== null) return inner
    }
  }
  return null
}

/**
 * Analyze a rule set's source, or throw `AuthorityRulesError`. The shared analyzer checks syntax,
 * safety, stratified negation and bounded recursion. On top of it an authority set must:
 * - stay within its size caps, declare no checks and call no host builtin (its inputs are data);
 * - keep the ingress profile (no Cartesian scans, keyed negations), so evaluation stays O(changed);
 * - declare every runtime input it reads with the runtime's arity, and never derive one;
 * - derive `subject_cap/4` and `group_closure/3`.
 * What a set may not do to the page's registers (seals, dominance, removal, the non-bricking probe)
 * is the runtime's to keep, whatever the set derives.
 */
export function analyzeAuthorityRules(ref: string, source: string): AuthorityRuleSet {
  if (new TextEncoder().encode(source).length > AUTHORITY_RULES_MAX_BYTES) {
    throw new AuthorityRulesError('TOO_LARGE', `a rule set holds at most ${AUTHORITY_RULES_MAX_BYTES} bytes`)
  }
  let analyzed: AnalyzedProgram
  try {
    analyzed = analyzeProgram(parseProgram(source))
  } catch (err) {
    const code = (err as { code?: unknown }).code
    throw new AuthorityRulesError(typeof code === 'string' ? code : 'PARSE', err instanceof Error ? err.message : String(err))
  }
  const program = analyzed.program
  if (program.rules.length > AUTHORITY_RULES_MAX_RULES || analyzed.relations.size > AUTHORITY_RULES_MAX_RELATIONS) {
    throw new AuthorityRulesError('TOO_LARGE', `a rule set holds at most ${AUTHORITY_RULES_MAX_RULES} rules and ${AUTHORITY_RULES_MAX_RELATIONS} relations`)
  }
  if (program.checks.length > 0) throw new AuthorityRulesError('CHECKS', 'an authority rule set derives, it does not check')
  for (const rule of program.rules) {
    const builtin = callsBuiltin(rule.body)
    if (builtin !== null) throw new AuthorityRulesError('HOST_HOOK', `${builtin} is not provided to authority rules`)
  }
  if (!analyzed.ingressValid) {
    const v = analyzed.ingressViolations[0]!
    throw new AuthorityRulesError(v.code, `rule ${v.ruleIndex} (${v.headPredicate}): ${v.message}`)
  }
  const inputs = new Set<string>()
  for (const [name, info] of analyzed.relations) {
    const arity = AUTHORITY_INPUTS[name]
    if (arity === undefined) continue
    if (info.role !== 'base') throw new AuthorityRulesError('INPUT_DERIVED', `${name} is a runtime input: declare it base, never derive it`)
    if (info.arity !== arity) throw new AuthorityRulesError('INPUT_ARITY', `${name} has ${arity} columns, not ${info.arity}`)
    inputs.add(name)
  }
  for (const [name, arity] of Object.entries(AUTHORITY_OUTPUTS)) {
    if (derivedArity(analyzed, name) !== arity) throw new AuthorityRulesError('OUTPUT_MISSING', `the set must derive ${name}/${arity}`)
  }
  return { ref, analyzed, inputs }
}

const ANALYZED = new Map<string, AuthorityRuleSet>()

/**
 * The analyzed rule set for `ref` with `source`, memoized per ref (a ref names one source: the
 * caller checked the inline body against it, or it is the standard set). Throws `AuthorityRulesError`.
 */
export function authorityRuleSet(ref: string, source: string): AuthorityRuleSet {
  let set = ANALYZED.get(ref)
  if (set === undefined) {
    set = analyzeAuthorityRules(ref, source)
    if (ANALYZED.size >= 64) ANALYZED.delete(ANALYZED.keys().next().value!)
    ANALYZED.set(ref, set)
  }
  return set
}

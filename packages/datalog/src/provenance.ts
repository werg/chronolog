/**
 * Why something in a result holds: the smallest proof of a tuple, found from the relations when somebody asks. Most only ask
 * what holds, so this is apart from the evaluator that every page loads (docs/PERFORMANCE.md, "What a page loads").
 */
import { atomRelationKey, type Atom, type BodyLiteral, type EnforcementKind } from './parser.js'
import {
  atomPatternArgs, evaluateBodyWithOuter, evaluateExpr as evalExpr, evaluateRuleBody, fullAtomTuple, FuelMeter, matchAtomInRelation,
  type CanAnswer, type DatalogBinding as Binding, type NegatedAtomObligation, type ProofNode, type ProvenanceProof, type ReferenceResult, type SupportingFact, type VerifiedHookEvidence,
} from './reference.js'
import { compareValues, computeHashKeyHex, tupleKeyHex, valuesEqual, type DatalogTuple, type DatalogValue } from './values.js'

/** The smallest proof that `tuple` is in `relation`, or null if it isn't. */
export const proveTuple = (result: ReferenceResult, relation: string, tuple: DatalogTuple): ProvenanceProof | null => new ProofSearch(result).prove(relation, tuple)

/**
 * Standard `can(principal, action, resource)` query with enforcement kind
 * and its minimal provenance proof, as the `evaluator` of `proveAuthorityCan` answers it.
 */
export function answerCan(result: ReferenceResult, principal: DatalogValue, action: DatalogValue, resource: DatalogValue): CanAnswer {
  const tuple: DatalogTuple = [principal, action, resource]
  const relInfo = result.analyzed.relations.get('can')
  const defaultEnf: EnforcementKind = relInfo?.enforcement ?? 'cryptographic'
  if (!result.contains('can', tuple)) {
    return {
      allowed: false,
      principal,
      action,
      resource,
      enforcement: defaultEnf,
      provenance: null,
      usedPredicateProgram: false,
    }
  }
  const proof = proveTuple(result, 'can', tuple)
  return {
    allowed: true,
    principal,
    action,
    resource,
    enforcement: proof?.enforcement ?? defaultEnf,
    provenance: proof,
    usedPredicateProgram: proof?.usedPredicateProgram ?? false,
  }
}

class ProofSearch {
  readonly #of: ReferenceResult
  constructor(of: ReferenceResult) { this.#of = of }

  /**
   * On-demand top-down provenance proof search.
   * Reconstructs the minimal deterministic supporting base facts + exact-key
   * negated atom obligations directly from materialized relations without
   * storing provenance columns in relation state.
   */
  prove(relation: string, tuple: DatalogTuple): ProvenanceProof | null {
    if (!this.#of.contains(relation, tuple)) return null
    const meter = new FuelMeter(this.#of.schedule, undefined)
    const visiting = new Set<string>()
    const candidate = this.#searchProof(relation, tuple, visiting, meter)
    if (candidate === null) return null

    const factsMap = new Map<string, SupportingFact>()
    const negMap = new Map<string, NegatedAtomObligation>()
    const hookMap = new Map<string, VerifiedHookEvidence>()
    let usedPred = false
    let enforcement: EnforcementKind =
      this.#of.analyzed.relations.get(relation)?.enforcement ?? 'cryptographic'

    const collect = (node: ProofNode): void => {
      const info = this.#of.analyzed.relations.get(node.relation)
      if (info?.enforcement === 'service') enforcement = 'service'

      if (node.kind !== 'derived') {
        const fullKey = `${node.kind}:${node.relation}:${tupleKeyHex(node.scope !== undefined ? [node.scope, ...node.tuple] : node.tuple)}`
        if (!factsMap.has(fullKey)) {
          factsMap.set(fullKey, {
            kind: node.kind,
            relation: node.relation,
            tuple: node.tuple,
            keyHex: tupleKeyHex(node.tuple),
            ...(node.scope !== undefined ? { scope: node.scope } : {}),
          })
        }
        return
      }

      const rule = this.#of.analyzed.program.rules[node.ruleIndex]
      if (rule?.enforcement === 'service') enforcement = 'service'

      for (const neg of node.negated) {
        const nk = `${neg.relation}:${neg.keyMode}:${neg.canonicalKeyHex}`
        if (!negMap.has(nk)) negMap.set(nk, neg)
      }
      for (const h of node.hooks) {
        if (h.name === 'predicate') usedPred = true
        const hk = `${h.name}:${h.negated ? '!' : ''}:${tupleKeyHex(h.args)}`
        if (!hookMap.has(hk)) hookMap.set(hk, h)
      }
      for (const child of node.children) collect(child)
    }

    collect(candidate.node)

    const supportingFacts = Array.from(factsMap.entries())
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .map(e => e[1])

    const negatedAtoms = Array.from(negMap.entries())
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .map(e => e[1])

    const verifiedHooks = Array.from(hookMap.entries())
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .map(e => e[1])

    return {
      goal: { relation, tuple },
      supportingFacts,
      negatedAtoms,
      verifiedHooks,
      enforcement,
      usedPredicateProgram: usedPred,
      tree: candidate.node,
    }
  }

  #searchProof(
    relation: string,
    tuple: DatalogTuple,
    visiting: Set<string>,
    meter: FuelMeter,
  ): {
    readonly node: ProofNode
    readonly factKeys: readonly string[]
    readonly depth: number
  } | null {
    const key = `${relation}:${tupleKeyHex(tuple)}`
    if (visiting.has(key)) return null

    // Leaf checks: base, imported, or view fact (smallest possible proof!).
    if (this.#of.baseFacts.get(relation)?.has(tuple)) {
      const fk = `base:${key}`
      return {
        node: { kind: 'base', relation, tuple },
        factKeys: [fk],
        depth: 0,
      }
    }
    if (relation.startsWith('imported::') && this.#of.importedFacts.get(relation)?.has(tuple)) {
      const fk = `imported:${key}`
      const scope = tuple[0]!
      const inner = tuple.slice(1)
      return {
        node: { kind: 'imported', relation: relation.slice('imported::'.length), scope, tuple: inner },
        factKeys: [fk],
        depth: 0,
      }
    }
    if (relation.startsWith('view::') && this.#of.viewFacts.get(relation)?.has(tuple)) {
      const fk = `view:${key}`
      const scope = tuple[0]!
      const inner = tuple.slice(1)
      return {
        node: { kind: 'view', relation: relation.slice('view::'.length), scope, tuple: inner },
        factKeys: [fk],
        depth: 0,
      }
    }

    visiting.add(key)
    let best: {
      readonly node: ProofNode
      readonly factKeys: readonly string[]
      readonly depth: number
    } | null = null

    try {
      for (let ruleIndex = 0; ruleIndex < this.#of.analyzed.program.rules.length; ruleIndex += 1) {
        const rule = this.#of.analyzed.program.rules[ruleIndex]!
        if (rule.head.predicate !== relation) continue
        if (rule.head.args.length !== tuple.length) continue

        const headBinding: Binding = new Map()
        let headMatches = true
        for (let i = 0; i < tuple.length; i += 1) {
          const arg = rule.head.args[i]!
          if (arg.kind === 'var') {
            const existing = headBinding.get(arg.name)
            if (existing !== undefined && !valuesEqual(existing, tuple[i]!)) {
              headMatches = false
              break
            }
            headBinding.set(arg.name, tuple[i]!)
          } else if (arg.kind === 'literal') {
            if (!valuesEqual(arg.value, tuple[i]!)) {
              headMatches = false
              break
            }
          }
          // Complex head expressions (e.g. `foo(X + 1)`) are checked after body evaluation.
        }
        if (!headMatches) continue

        // Find all full body bindings matching this rule and producing `tuple`: seeded with the head's
        // bindings unless the body ranks or aggregates (a seed would narrow those candidate sets).
        const seeded = rule.body.every(l => l.kind === 'atom' || l.kind === 'not' || l.kind === 'compare' || l.kind === 'bind')
        const bodyMatches = evaluateRuleBody(
          rule.body,
          this.#of.relations,
          null,
          -1,
          this.#of.hooks,
          meter,
          () => {},
          seeded ? [headBinding] : undefined,
        )

        for (const binding of bodyMatches) {
          // Verify head evaluates exactly to `tuple`.
          let matchesTuple = true
          for (let i = 0; i < rule.head.args.length; i += 1) {
            const hv = evalExpr(rule.head.args[i]!, binding, meter)
            if (hv === null || !valuesEqual(hv, tuple[i]!)) {
              matchesTuple = false
              break
            }
          }
          if (!matchesTuple) continue

          const witness = this.#witness(rule.body, binding, visiting, meter)
          if (witness === null) continue

          const node: ProofNode = {
            kind: 'derived',
            relation,
            tuple,
            ruleIndex,
            children: witness.children,
            negated: witness.negated,
            hooks: witness.hooks,
          }
          const cand = {
            node,
            factKeys: witness.factKeys,
            depth: witness.maxDepth + 1,
          }

          if (best === null || isBetterProof(cand, best)) {
            best = cand
          }
        }
      }
    } finally {
      visiting.delete(key)
    }

    return best
  }

  #witness(
    body: readonly BodyLiteral[],
    binding: Binding,
    visiting: Set<string>,
    meter: FuelMeter,
  ): {
    readonly children: readonly ProofNode[]
    readonly negated: readonly NegatedAtomObligation[]
    readonly hooks: readonly VerifiedHookEvidence[]
    readonly factKeys: readonly string[]
    readonly maxDepth: number
  } | null {
    const children: ProofNode[] = []
    const negated: NegatedAtomObligation[] = []
    const hooks: VerifiedHookEvidence[] = []
    const factKeySet = new Set<string>()
    let maxDepth = 0

    const recordChild = (p: { readonly node: ProofNode; readonly factKeys: readonly string[]; readonly depth: number }): void => {
      children.push(p.node)
      if (p.depth > maxDepth) maxDepth = p.depth
      for (const fk of p.factKeys) factKeySet.add(fk)
    }

    for (const lit of body) {
      if (lit.kind === 'atom') {
        const relKey = atomRelationKey(lit.atom)
        const tup = fullAtomTuple(lit.atom, binding, meter)
        if (tup === null) {
          // Atom had a wildcard argument; find minimal matching tuple in relation!
          const matching = matchAtomInRelation(lit.atom, this.#of.relations.get(relKey), binding, meter)
          let bestChild: { readonly node: ProofNode; readonly factKeys: readonly string[]; readonly depth: number } | null = null
          for (const m of matching) {
            const p = this.#searchProof(relKey, m.tuple, visiting, meter)
            if (p !== null && (bestChild === null || isBetterProof(p, bestChild))) {
              bestChild = p
            }
          }
          if (bestChild === null) return null
          recordChild(bestChild)
        } else {
          const p = this.#searchProof(relKey, tup, visiting, meter)
          if (p === null) return null
          recordChild(p)
        }
      } else if (lit.kind === 'not') {
        const ob = this.#obligation(lit.atom, binding, meter)
        if (ob !== null) negated.push(ob)
      } else if (lit.kind === 'builtin' && lit.name !== 'field') {
        const args: DatalogValue[] = []
        for (const a of lit.args) {
          const v = evalExpr(a, binding, meter)
          if (v === null) return null
          args.push(v)
        }
        hooks.push({ name: lit.name, args, negated: lit.negated })
      } else if (lit.kind === 'aggregate') {
        // Prove all witness tuples matching the aggregate's subbody under outer `binding`.
        const subMatches = evaluateBodyWithOuter(lit.body, binding, this.#of.relations, this.#of.hooks, meter, () => {})
        for (const subBinding of subMatches) {
          const subWitness = this.#witness(lit.body, subBinding, visiting, meter)
          if (subWitness === null) return null
          for (const c of subWitness.children) children.push(c)
          for (const n of subWitness.negated) negated.push(n)
          for (const h of subWitness.hooks) hooks.push(h)
          for (const fk of subWitness.factKeys) factKeySet.add(fk)
          if (subWitness.maxDepth > maxDepth) maxDepth = subWitness.maxDepth
        }
      } else if (lit.kind === 'rank' && lit.body !== undefined) {
        const subMatches = evaluateBodyWithOuter(lit.body, binding, this.#of.relations, this.#of.hooks, meter, () => {})
        const myKeyVal = evalExpr(lit.key, binding, meter)
        const myRankVal = binding.get(lit.rankVar)
        if (myKeyVal !== null && myRankVal?.kind === 'int') {
          const partition = subMatches
            .map(b => ({ b, k: evalExpr(lit.key, b, meter), o: evalExpr(lit.order, b, meter) }))
            .filter(x => x.k !== null && x.o !== null && valuesEqual(x.k, myKeyVal))
          partition.sort((a, b) => compareValues(a.o!, b.o!))
          const limit = Number(myRankVal.value)
          for (let i = 0; i < Math.min(limit, partition.length); i += 1) {
            const subWitness = this.#witness(lit.body, partition[i]!.b, visiting, meter)
            if (subWitness === null) return null
            for (const c of subWitness.children) children.push(c)
            for (const n of subWitness.negated) negated.push(n)
            for (const h of subWitness.hooks) hooks.push(h)
            for (const fk of subWitness.factKeys) factKeySet.add(fk)
            if (subWitness.maxDepth > maxDepth) maxDepth = subWitness.maxDepth
          }
        }
      }
    }

    const factKeys = Array.from(factKeySet).sort()
    return { children, negated, hooks, factKeys, maxDepth }
  }

  #obligation(
    atom: Atom,
    binding: Binding,
    meter: FuelMeter,
  ): NegatedAtomObligation | null {
    const relKey = atomRelationKey(atom)
    const info = this.#of.analyzed.relations.get(relKey)
    const args = atomPatternArgs(atom)

    if (info?.proofKey !== undefined) {
      const offset = atom.kind === 'rel' ? 0 : 1
      const keyValues: DatalogValue[] = []
      if (offset === 1) {
        const scopeVal = evalExpr(args[0]!, binding, meter)
        if (scopeVal === null) return null
        keyValues.push(scopeVal)
      }
      for (const colIdx of info.proofKey.columnIndices) {
        const val = evalExpr(args[colIdx + offset]!, binding, meter)
        if (val === null) return null
        keyValues.push(val)
      }
      const canonicalKeyHex = tupleKeyHex(keyValues)
      const domainSep = info.proofKey.domainSep
      const hashedKeyHex =
        info.proofKey.mode === 'hash-keyed'
          ? computeHashKeyHex(domainSep, keyValues)
          : undefined
      return {
        relation: relKey,
        keyMode: info.proofKey.mode,
        keyColumns: info.proofKey.columnIndices,
        keyValues,
        domainSep,
        canonicalKeyHex,
        ...(hashedKeyHex !== undefined ? { hashedKeyHex } : {}),
      }
    }

    // Full-tuple exact-key obligation when no proof_key was explicitly declared.
    const keyValues: DatalogValue[] = []
    const keyColumns: number[] = []
    for (let i = 0; i < args.length; i += 1) {
      const val = evalExpr(args[i]!, binding, meter)
      if (val === null) return null
      keyValues.push(val)
      keyColumns.push(i)
    }
    const domainSep = `chronolog/prolly/rel/${relKey}/v1`
    return {
      relation: relKey,
      keyMode: 'hash-keyed',
      keyColumns,
      keyValues,
      domainSep,
      hashedKeyHex: computeHashKeyHex(domainSep, keyValues),
      canonicalKeyHex: tupleKeyHex(keyValues),
    }
  }
}

function isBetterProof(
  a: { readonly factKeys: readonly string[]; readonly depth: number },
  b: { readonly factKeys: readonly string[]; readonly depth: number },
): boolean {
  if (a.factKeys.length !== b.factKeys.length) return a.factKeys.length < b.factKeys.length
  if (a.depth !== b.depth) return a.depth < b.depth
  const len = Math.min(a.factKeys.length, b.factKeys.length)
  for (let i = 0; i < len; i += 1) {
    if (a.factKeys[i]! !== b.factKeys[i]!) return a.factKeys[i]! < b.factKeys[i]!
  }
  return false
}

import { parseProgram } from './parser.js'
import { analyzeProgram } from './stratify.js'
import type { AnalyzedProgram } from './stratify.js'
import type { DatalogTuple } from './values.js'
import { vInt, vString } from './values.js'

const MAX_I64 = 9_223_372_036_854_775_807n

/**
 * A delegation workload for differential tests and benchmarks: capability grants with validity
 * windows, revocations, capability implication, transitive delegation, and committee-threshold
 * settlement. It exercises recursion, negation and aggregation in one stratified program, so the
 * Reference Interpreter and the SQL/DBSP+DRed evaluator can be compared on it (and their Prolly
 * commitments). It is a test workload, not an authority rule set: page logs use their
 * `authority_rules` (docs/AUTHORITY_MODEL.md).
 */
export const DELEGATION_WORKLOAD_RULES = `
relation config(Key, Value) base proof_key(hash-keyed: Key);
relation grant(GrantHash, Issuer, Subject, Cap, Resource, From, Until) base proof_key(hash-keyed: GrantHash);
relation revoke(GrantHash, RevokedAt) base proof_key(hash-keyed: GrantHash);
relation implies(ParentCap, ChildCap) base;
relation statement_sig(StmtId, Contract, Epoch, Height, Signer) base;
relation committee(Contract, Epoch, Signer) base;
relation threshold(Contract, Epoch, Threshold) base proof_key(hash-keyed: Contract, Epoch);

relation active_revoke(GrantHash) derived proof_key(hash-keyed: GrantHash) ingress;
relation delegate_edge(Issuer, Delegatee, Resource) derived ingress;
relation can(Principal, Action, Resource) derived proof_key(hash-keyed: Principal, Action, Resource) ingress;
relation settled(StmtId, Contract, Epoch, Height) derived proof_key(hash-keyed: StmtId, Contract, Epoch, Height) ingress;

active_revoke(GrantHash) :-
  revoke(GrantHash, RevokedAt),
  config("eval_pos", Pos),
  RevokedAt <= Pos.

delegate_edge(Issuer, Subject, Resource) :-
  grant(GrantHash, Issuer, Subject, "delegate", Resource, From, Until),
  config("eval_pos", Pos),
  From <= Pos,
  Pos < Until,
  not active_revoke(GrantHash).

can(Subject, Cap, Resource) :-
  grant(GrantHash, _Issuer, Subject, Cap, Resource, From, Until),
  Cap != "delegate",
  config("eval_pos", Pos),
  From <= Pos,
  Pos < Until,
  not active_revoke(GrantHash).

can(Subject, ChildCap, Resource) :-
  can(Subject, ParentCap, Resource),
  implies(ParentCap, ChildCap).

can(Delegatee, Cap, Resource) :-
  can(Issuer, Cap, Resource),
  delegate_edge(Issuer, Delegatee, Resource).

can(Delegatee, Cap, Resource) :-
  can(Issuer, Cap, Resource),
  delegate_edge(Issuer, Delegatee, "*").

settled(StmtId, Contract, Epoch, Height) :-
  statement_sig(StmtId, Contract, Epoch, Height, _),
  threshold(Contract, Epoch, Thr),
  committee(Contract, Epoch, _),
  count(Signer : statement_sig(StmtId, Contract, Epoch, Height, Signer), committee(Contract, Epoch, Signer)) >= Thr.
`

export interface WorkloadGrant {
  readonly hash: string
  readonly issuer: string
  readonly subject: string
  readonly cap: string
  readonly resource: string
  readonly from: bigint | number
  readonly until: bigint | number
}

export interface WorkloadRevoke {
  readonly grantHash: string
  readonly from: bigint | number
}

export interface WorkloadImplies {
  readonly parentCap: string
  readonly childCap: string
}

export interface WorkloadStatementSig {
  readonly stmtId: string
  readonly contract: string
  readonly epoch: bigint | number
  readonly height: bigint | number
  readonly signer: string
}

export interface WorkloadCommittee {
  readonly contract: string
  readonly epoch: bigint | number
  readonly signer: string
}

export interface WorkloadThreshold {
  readonly contract: string
  readonly epoch: bigint | number
  readonly threshold: bigint | number
}

export interface DelegationWorkloadInput {
  readonly grants?: readonly WorkloadGrant[]
  readonly revokes?: readonly WorkloadRevoke[]
  readonly implies?: readonly WorkloadImplies[]
  readonly statements?: readonly WorkloadStatementSig[]
  readonly committees?: readonly WorkloadCommittee[]
  readonly thresholds?: readonly WorkloadThreshold[]
  /** Evaluation position (`config("eval_pos", …)`). Defaults to `i64::MAX`. */
  readonly evalPos?: bigint | number
}

/** The base facts `DELEGATION_WORKLOAD_RULES` reads for `input`. */
export function delegationWorkloadFacts(input: DelegationWorkloadInput): Record<string, DatalogTuple[]> {
  const evalPos =
    input.evalPos === undefined
      ? MAX_I64
      : typeof input.evalPos === 'bigint'
        ? input.evalPos
        : BigInt(Math.trunc(input.evalPos))

  return {
    config: [[vString('eval_pos'), vInt(evalPos)]],
    grant: (input.grants ?? []).map(g => [
      vString(g.hash),
      vString(g.issuer),
      vString(g.subject),
      vString(g.cap),
      vString(g.resource),
      vInt(typeof g.from === 'bigint' ? g.from : BigInt(Math.trunc(g.from))),
      vInt(typeof g.until === 'bigint' ? g.until : BigInt(Math.trunc(g.until))),
    ]),
    revoke: (input.revokes ?? []).map(r => [
      vString(r.grantHash),
      vInt(typeof r.from === 'bigint' ? r.from : BigInt(Math.trunc(r.from))),
    ]),
    implies: (input.implies ?? []).map(d => [vString(d.parentCap), vString(d.childCap)]),
    statement_sig: (input.statements ?? []).map(s => [
      vString(s.stmtId),
      vString(s.contract),
      vInt(typeof s.epoch === 'bigint' ? s.epoch : BigInt(Math.trunc(s.epoch))),
      vInt(typeof s.height === 'bigint' ? s.height : BigInt(Math.trunc(s.height))),
      vString(s.signer),
    ]),
    committee: (input.committees ?? []).map(c => [
      vString(c.contract),
      vInt(typeof c.epoch === 'bigint' ? c.epoch : BigInt(Math.trunc(c.epoch))),
      vString(c.signer),
    ]),
    threshold: (input.thresholds ?? []).map(t => [
      vString(t.contract),
      vInt(typeof t.epoch === 'bigint' ? t.epoch : BigInt(Math.trunc(t.epoch))),
      vInt(typeof t.threshold === 'bigint' ? t.threshold : BigInt(Math.trunc(t.threshold))),
    ]),
  }
}

/** `DELEGATION_WORKLOAD_RULES`, analyzed with the strict ingress profile. */
export function delegationWorkloadProgram(): AnalyzedProgram {
  return analyzeProgram(parseProgram(DELEGATION_WORKLOAD_RULES), { enforceIngressProfile: true })
}

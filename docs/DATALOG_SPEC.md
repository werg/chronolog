# Chronolog Datalog Formal Specification (Phase 1)

> Status: Phase 1 normative specification for `@chronolog/datalog`.
> Companion implementation: [packages/datalog/src/](../packages/datalog/src/index.ts).
> Architecture context: `REDESIGN.md` §4.1, §4.7, §5.1–§5.7, §6.5, §7, §9.2, §10.

## 1. Purpose and Equivalence Contract

Chronolog's authority subsystem expresses membership, capabilities, settlement verification,
takeover governance, publishing rules, builder trust, sovereign fuel budgets, ingress rate limits,
notification revocation, and Paranoid trust axes in **one deterministic, terminating, stratifiable
Datalog language**.

Three evaluators implement this specification:

1. **Reference Interpreter** (`@chronolog/datalog`, Phase 1): direct executable semantics.
2. **SQL/DBSP + DRed Evaluator** (Phase 2): compiles arbitrary rule sets to fuel-metered SQLite-CAS
   with incremental Z-set maintenance and recursive deletion.
3. **Ascent Native/WASM Jets** (Phase 2): ahead-of-time compiled jets for the standard presets.

**Normative Parity Law.** For every well-formed program $P$, input fact store $F$, imported/view
cuts $(I, V)$, hook oracle $H$, clock time $\tau$, `CostSchedule` $W$, and fuel cap $B$:

- Either all three evaluators terminate with identical canonical tuple sets for every relation and
  bit-identical canonical prolly-tree `authorityRoot`s, OR all three abort with
  `FuelExhaustedError` (`vm:fuel_exhausted`) at the same logical `UsageVector` boundary (see §7 for
  which evaluators currently meet the fuel half of this law).
- An accelerator that cannot reproduce the reference for a program or input MUST refuse with a
  deterministic error (the jet's `DatalogJetUnsupportedError`, `DATALOG_JET_UNSUPPORTED`) rather
  than return a different answer; callers then use the reference.
- Provenance proofs are **never** stored inside hashed relation state; they are reconstructed on
  demand by deterministic top-down search over materialized relations.

---

## 2. Value Universe and Canonical Encoding

### 2.1 Value Domain $\mathcal{V}$

Every Datalog term evaluates to a value $v \in \mathcal{V}$ drawn from seven disjoint kinds:

| Tag | Kind | Mathematical Domain | Normalization |
| --- | --- | --- | --- |
| `0` | `null` | $\{\mathsf{null}\}$ | unique singleton |
| `1` | `bool` | $\{\mathsf{false}, \mathsf{true}\}$ | — |
| `2` | `int` | $\mathbb{Z}$ (arbitrary-precision signed integer) | exact `bigint` |
| `3` | `float` | IEEE-754 binary64 | `-0.0` normalized to `+0.0`; any `NaN` canonicalized to quiet NaN `0x7ff8000000000000` |
| `4` | `string` | Valid UTF-8 scalar sequences | rejects unpaired UTF-16 surrogates |
| `5` | `bytes` | Finite byte sequences $\{0..255\}^*$ | immutable copy |
| `6` | `record` | Finite map $\mathsf{string} \rightharpoonup \mathcal{V}$ | keys sorted in UTF-8 byte order; canonical CBOR record |

Typed field access on records is total-safe:
$$\mathsf{field}(v, k) = \begin{cases} m(k) & \text{if } v = \mathsf{record}(m) \land k \in \mathrm{dom}(m) \\ \bot & \text{otherwise} \end{cases}$$

### 2.2 Canonical CBOR Encoding $\mathrm{enc}(v)$

Values encode deterministically via `@chronolog/canonical`'s canonical CBOR profile (RFC 8949
preferred serialization, shortest integers, length-first canonical map keys) as tagged 1- or
2-element CBOR arrays:

- $\mathrm{enc}(\mathsf{null}) = \mathrm{cbor}([0])$
- $\mathrm{enc}(\mathsf{bool}(b)) = \mathrm{cbor}([1, b])$
- $\mathrm{enc}(\mathsf{int}(z)) = \mathrm{cbor}([2, z])$
- $\mathrm{enc}(\mathsf{float}(f)) = \mathrm{cbor}([3, \mathrm{be64}(\mathrm{norm}(f))])$ (8-byte big-endian IEEE-754 bytes; avoids CBOR float major-type incompatibilities)
- $\mathrm{enc}(\mathsf{string}(s)) = \mathrm{cbor}([4, s])$
- $\mathrm{enc}(\mathsf{bytes}(b)) = \mathrm{cbor}([5, b])$
- $\mathrm{enc}(\mathsf{record}(m)) = \mathrm{cbor}([6, \{ k \mapsto \mathrm{enc\_cbor}(m(k)) \mid k \in \mathrm{dom}(m) \}])$

A tuple $\vec{t} = (v_0, \dots, v_{n-1})$ encodes as $\mathrm{enc}(\vec{t}) = \mathrm{cbor}([\mathrm{enc\_cbor}(v_0), \dots, \mathrm{enc\_cbor}(v_{n-1})])$.

### 2.3 Deterministic Total Order $\prec$ and Typed Ordering $<_{\mathrm{ord}}$

- **Structural Equality ($=$):** $u = v \iff \mathrm{enc}(u) = \mathrm{enc}(v)$. Note that `int(1) != float(1.0)`, `-0.0 == +0.0`, and canonical `NaN == NaN` under set identity.
- **Canonical Total Order ($\prec$):** Used for canonical relation iteration, `rank` tie-breaking,
  and deterministic proof selection:
  1. Compare kind tag: $\mathsf{null} \prec \mathsf{bool} \prec \mathsf{int} \prec \mathsf{float} \prec \mathsf{string} \prec \mathsf{bytes} \prec \mathsf{record}$.
  2. Within the same kind:
     - `bool`: $\mathsf{false} \prec \mathsf{true}$.
     - `int`: standard integer order.
     - `float`: standard numeric order with $-\infty \prec \dots \prec +\infty \prec \mathsf{NaN}$.
     - `string`: lexicographic **UTF-8 byte order** (identical to SQLite `BINARY` and Rust `str::cmp`).
     - `bytes`: lexicographic unsigned byte order.
     - `record`: lexicographic over UTF-8-sorted `(key, value)` entries, then entry count.
- **Typed Relational Comparison ($<_{\mathrm{ord}}$):** Used for `<`, `<=`, `>`, `>=`, `min`, `max`,
  `min_val`, `max_val`. Defined only when both operands share the same ordered kind
  (`int`, `float`, `string`, or `bytes`) and neither is `NaN`; otherwise returns $\bot$ (the literal
  does not match).

### 2.4 Prolly-Tree Proof Keys

Each proof-relevant relation declares a `proof_key(mode: c_0, ..., c_{m-1})` with mode:

- **`hash-keyed`** (default for exact-match & privacy-sensitive relations such as `revoke`,
  `revoked_device`, `lockbox`):
  $$\mathrm{key}_{\mathrm{hash}}(\vec{k}) = \mathrm{SHA256}(\mathrm{u32be}(|\mathrm{sep}|) \mathbin{\|} \mathrm{sep} \mathbin{\|} \mathtt{0x00} \mathbin{\|} \mathrm{enc}(\vec{k}))$$
  where default $\mathrm{sep} = \text{"chronolog/prolly/rel/<name>/v1"}$. Absence proofs bracket two
  opaque 256-bit hashes, disclosing zero plaintext identifiers.
- **`order-keyed`** (for relations intentionally supporting range queries such as `release(Branch, Height)`):
  keyed directly by $\mathrm{enc}(\vec{k})$ in canonical sort order.

---

## 3. Surface Syntax (Biscuit-Style)

```ebnf
Program      ::= (RelationDecl | FactStmt | RuleStmt | CheckStmt)*
Terminator   ::= '.' | ';'

RelationDecl ::= 'relation' Ident '(' ColList? ')' RelMod* Terminator
RelMod       ::= '@'?( 'base' | 'derived' | 'imported'
                     | 'ingress'
                     | 'enforcement' '(' ('cryptographic' | 'service') ')'
                     | 'proof_key' '(' ('hash-keyed' | 'order-keyed') (':' | ',') ColRefList ')'
                     | 'window' '(' ColRef ',' Int (',' Int)? ')' )

FactStmt     ::= Ident '(' ExprList? ')' Terminator

RuleStmt     ::= RuleAnn* Ident '(' ExprList? ')' (':-' | '<-') BodyList Terminator
RuleAnn      ::= '@' 'ingress' | '@' 'enforcement' '(' ('cryptographic' | 'service') ')'

CheckStmt    ::= ('check' String? ('if' | 'all') | 'reject' String? 'if') BodyList Terminator

BodyList     ::= BodyLiteral (',' BodyLiteral)*
BodyLiteral  ::= Atom
               | ('not' | 'NOT' | '!') (Atom | BuiltinCall)
               | Var '=' Aggregate
               | Aggregate CompareOp Expr
               | Var '=' Expr
               | 'rank' '(' Expr ',' Expr ',' Var (':' BodyList)? ')'
               | BuiltinCall
               | Expr CompareOp Expr

Atom         ::= 'imported' '(' Expr ',' Ident '(' ExprList? ')' ')'
               | 'view'     '(' Expr ',' Ident '(' ExprList? ')' ')'
               | Ident '(' ExprList? ')'

Aggregate    ::= ('count' | 'min' | 'max' | 'sum') '(' ExprList ':' BodyList ')'
BuiltinCall  ::= ('attests' | 'derives' | 'field' | 'suite_check' | 'predicate') '(' ExprList? ')'
CompareOp    ::= '==' | '!=' | '<' | '<=' | '>' | '>='

Expr         ::= Expr ('+' | '-') Term | Term
Term         ::= Term ('*' | '/' | '%') Unary | Unary
Unary        ::= '-' Unary | Postfix
Postfix      ::= Primary ('.' Ident)*
Primary      ::= Var | '_' | Int | Float | String | 'hex:' HexBytes | 'true' | 'false' | 'null'
               | Ident                                           (* bare lowercase symbol -> string *)
               | '{' (FieldKey ':' Expr (',' FieldKey ':' Expr)*)? '}'
               | '(' Expr (',' Expr)+ ')'                        (* composite tuple for rank *)
               | '(' Expr ')'
               | 'bucket' '(' Expr ',' Expr ')'
               | 'field'  '(' Expr ',' String ')'
               | ('min_val' | 'max_val' | 'hash' | 'len' | 'concat') '(' ExprList? ')'
```

---

**Nesting limit.** Parenthesised, unary, binary-chain and field-chain expressions and nested
aggregate / rank bodies may nest at most `MAX_PARSE_DEPTH = 256` levels (a left-associative chain
`a + b + c` counts one level per operator). Deeper programs fail with `DatalogParseError` on every
platform, independent of the host's stack size.

## 4. Static Well-Formedness and Stratification

### 4.1 Range Restriction (Safety)

Let $\mathrm{Bound}(B)$ be the smallest set of variables closed under:
- Every variable appearing in a positive `Atom` of $B$.
- $X$ in `X = e` or `X == e` / `e == X` when $\mathrm{Vars}(e) \subseteq \mathrm{Bound}(B)$.
- $X$ in `X = agg(...)` or `rank(..., X)`.
- $X$ in `field(r, k, X)` when $\mathrm{Vars}(r) \cup \mathrm{Vars}(k) \subseteq \mathrm{Bound}(B)$ (and output var of `predicate(..., X)`).

A program is **safe** iff:
1. Every relation has consistent arity across all declarations, facts, rule heads, and body atoms.
2. Every base fact is ground (contains no variables or `_`).
3. Every rule head contains no `_` wildcard and $\mathrm{Vars}(\text{head}) \subseteq \mathrm{Bound}(\text{body})$.
4. Every variable in a negated atom `not A`, comparison, builtin input, aggregate outer reference,
   or `rank` key/order expression is in $\mathrm{Bound}(\text{body})$ (or bound locally within an
   aggregate/scoped-rank subbody).

### 4.2 Stratification Judgment

Construct the directed dependency graph $G = (R, E)$ over all relations $R$ with weighted edges:

- Positive atom $p$ in a rule for $h$ (not under `rank`): $(p \to h, w = 0)$.
- Negated atom `not p` in a rule for $h$: $(p \to h, w = 1)$.
- Any atom $p$ inside an aggregate in a rule for $h$: $(p \to h, w = 1)$.
- Any atom $p$ in a rule containing rule-level `rank(...)` (or inside scoped `rank(... : sub)`):
  $(p \to h, w = 1)$, because `rank` is non-monotone in its input set.

**Stratifiability Condition.** $P$ is **stratifiable** iff no strongly connected component of $G$
contains an edge of weight $w = 1$. Otherwise compilation MUST fail with `StratificationError`.

When stratifiable, assign each relation $r \in R$ its minimal stratum:
$$\mathrm{stratum}(r) = \max\bigl(\{0\} \cup \{ \mathrm{stratum}(p) + w \mid (p \to r, w) \in E \}\bigr)$$

### 4.3 Enforcement Taint Propagation

Each relation carries an enforcement kind $\mathrm{enf}(r) \in \{\mathsf{cryptographic}, \mathsf{service}\}$:
- Default is $\mathsf{cryptographic}$.
- Any relation declared `enforcement(service)` or derived by a rule annotated `@enforcement(service)`
  or depending (transitively) on a $\mathsf{service}$ relation has $\mathrm{enf}(r) = \mathsf{service}$.

---

## 5. Ingress-Profile Classifier

Rules reachable backwards from any `ingress`-declared relation or `@ingress`-annotated rule are
classified as either **`incremental`** or **`scanning`**. Under `enforceIngressProfile: true`, any
ingress-reachable rule classified as `scanning` is rejected with `IngressProfileError`.

A rule $r$ is `incremental` iff all five conditions hold:

1. **Connected Indexed Join (`CARTESIAN_JOIN`):** Let $\mathcal{A}^+$ be the rule's positive atoms.
   Every atom $a \in \mathcal{A}^+$ must be reachable from the join seed either by sharing an
   equijoin variable (including through `=` / `==` / `field` equivalence chains) OR by being
   **key-bound** (all arguments bound/constant, or all declared `proof_key` columns of $a$'s
   relation bound/constant). Disconnected Cartesian joins and inequality-only cross-joins are
   classified `scanning`.
2. **Exact-Key or Projected `NOT EXISTS` (`UNKEYED_NEGATION`):** For every negated atom
   `not R(a_0, ..., a_{k-1})` (including inside aggregates):
   - If $R$ declares `proof_key(mode: c_0, ..., c_{m-1})`, every column $a_{c_j}$ MUST be bound by
     constants or positively-bound variables (never `_` or unbound). Non-key columns may be `_`
     (projected exact-key absence proof against $R$'s prolly tree) or bound.
   - If $R$ declares no `proof_key`, ALL arguments $a_i$ MUST be bound (zero wildcards).
3. **Anchored Aggregates (`SCANNING_AGGREGATE`):** Every aggregate subbody's positive atoms must
   connect to at least one bound outer variable or key-bound lookup (no unanchored full-table
   aggregate scan per outer tuple).
4. **Tumbling Rate Windows (`UNBOUNDED_WINDOW_SCAN`):** Aggregates must not filter time streams via
   unbounded sliding-range arithmetic (`T >= Now - W`) without a tumbling `bucket(Time, WindowMs)`
   key.
5. **Predicate Program Restriction (`PREDICATE_PROGRAM_IN_INGRESS`):** External `predicate(...)`
   hooks are rejected in strict ingress rules unless `allowPredicateProgramsInIngress: true`.

---

## 6. Operational Semantics

### 6.1 Tumbling Windows and Deterministic Bucket GC

The pure bucket function maps a timestamp $t \in \mathbb{Z}$ and positive window duration $w > 0$
to its mathematical floor bucket:
$$\mathrm{bucket}(t, w) = \left\lfloor \frac{t}{w} \right\rfloor = \begin{cases}
t \operatorname{div} w & \text{if } t \bmod w = 0 \text{ or } t \ge 0 \\
(t \operatorname{div} w) - 1 & \text{otherwise}
\end{cases}$$

Before stratum evaluation at clock time $\tau$, for every base relation $R$ declaring
`window(timeCol, w, retainBuckets)`:
- Compute $b_{\mathrm{now}} = \mathrm{bucket}(\tau, w)$.
- Evict every tuple $\vec{t} \in R$ with $\vec{t}[\text{timeCol}] = \mathsf{int}(t)$ and
  $\mathrm{bucket}(t, w) < b_{\mathrm{now}} - \mathrm{retainBuckets}$.

This keeps rate-limiting state strictly $O(\text{active window})$ rather than $O(\text{all history})$.

### 6.2 Stratum Fixpoint Evaluation

Given initial relations $M_0$ (base facts + imported cuts + domain view cuts, after bucket GC),
evaluate strata $s = 0, 1, \dots, s_{\max}$ sequentially:

$$M_{s+1} = \mathrm{lfp}\bigl(T_s,\; M_s\bigr)$$

where $T_s$ is the immediate consequence operator of stratum $s$'s rules, computed via **semi-naive
evaluation** until $\Delta = \emptyset$. Every evaluator runs this one algorithm
(`evaluateStratum` in `reference.ts`; the Rust jet's `evaluate_program_bin` is its port):

1. **Pass 0.** Every rule fires once against $\mathrm{total}$; its new head tuples form $\Delta$
   and are merged into $\mathrm{total}$ after the pass. A recursive stratum also seeds $\Delta$
   with the asserted facts (program and input facts) of its relations.
2. **Rounds.** While $\Delta \neq \emptyset$, every rule fires once per positive atom $k$ (in body
   order) whose relation belongs to the stratum and has a non-empty $\Delta$: atom $k$ reads
   $\Delta_k$, atoms before it read $\mathrm{prev} = \mathrm{total} \setminus \Delta$ (the delta's
   tuples are skipped, never copied out) and atoms after it read $\mathrm{total}$. Atom $k$ joins
   first when all its arguments are variables, wildcards or literals; otherwise the body keeps its
   order. The round's new tuples are merged after it and become the next $\Delta$.
3. **Bodies.** Positive atoms join first in body order, then the other literals as their variables
   become bound (aggregates and scoped `rank` last). A body with a positive atom whose relation
   (its $\Delta$ for atom $k$) is empty yields nothing and runs no literal.
4. **Atom matching.** Under a binding, an atom's *ground* positions are the arguments that evaluate
   to a value (a wildcard never does). A fully ground atom is one membership lookup. Otherwise the
   ground positions select one bucket of a hash index on those columns of the relation (built on
   first use, maintained on every insertion; with no ground position, the whole relation), visited
   in canonical tuple order ($\prec$), and only the open positions are pattern-matched.

So a join probes its partner relation per binding instead of scanning it, and a delegation chain of
$|E|$ edges deriving $|\mathit{can}|$ tuples costs $O(|E| + |\mathit{can}|)$ steps.

Termination is guaranteed because:
- Base, imported, and view domains are finite.
- Arithmetic/expressions only execute in well-founded order; standard rules without unbounded
  value-creating recursion terminate in finitely many steps, and `FuelMeter` strictly bounds all
  executions.

### 6.3 Negation, Aggregates, and Ordered `rank`

- **Stratified Negation (`not A`):** Under substitution $\sigma$, `not A` holds iff no tuple in
  $M[A]$ matches $\sigma(A)$.
- **Stratified Aggregates (`agg(Target : Body)`):** Under outer substitution $\sigma$, let $S_\sigma$
  be the set of all distinct bindings extending $\sigma$ that satisfy `Body`:
  - `count(e_1, ..., e_k : Body)`: returns $\mathsf{int}(|\{ (\llbracket e_1 \rrbracket_\theta, \dots, \llbracket e_k \rrbracket_\theta) \mid \theta \in S_\sigma \}|)$. Empty $S_\sigma \implies \mathsf{int}(0)$.
  - `sum(e : Body)`: sums $\llbracket e \rrbracket_\theta$ over all distinct $\theta \in S_\sigma$. Empty $S_\sigma \implies \mathsf{int}(0)$.
  - `min(e : Body)` / `max(e : Body)`: extreme value under $<_{\mathrm{ord}}$ over $S_\sigma$. Empty $S_\sigma \implies \bot$ (no match).
- **Ordered `rank(Key, OrderExpr, RankVar)`:**
  - Evaluate all pre-rank body literals (not referencing `RankVar`) to obtain deduplicated candidate
    bindings $C$.
  - Partition $C$ by $\llbracket \text{Key} \rrbracket_\theta$.
  - Within each partition, sort candidates deterministically by
    $(\llbracket \text{OrderExpr} \rrbracket_\theta,\; \mathrm{canonicalKey}(\theta))$: the order value
    under $\prec$, then $\mathrm{canonicalKey}(\theta)$, the bytes of
    $\mathrm{enc}((\mathsf{string}(x_1), \theta(x_1), \dots, \mathsf{string}(x_n), \theta(x_n)))$ over the
    variables bound in $\theta$ sorted by name, compared lexicographically as unsigned bytes. (So ties
    follow canonical CBOR order — shorter strings first, non-negative before negative integers — not $\prec$.)
  - Assign 1-based `int` ranks $1, 2, \dots, |P|$ to `RankVar`, then filter with post-rank literals
    (e.g. `Rank <= MaxUses`).

### 6.4 Builtin Hooks

- `attests(Issuer, Payload, ...)`: verifies external attestation via hook $H.\mathrm{attests}$.
- `derives(Drv, Output)`: verifies memoized derivation match via hook $H.\mathrm{derives}$.
- `field(Rec, Key, Val)`: unifies `Val` with $\mathsf{field}(\text{Rec}, \text{Key})$.
- `suite_check(SuiteHash, ...)`: dispatches pinned crypto-suite verification (e.g. group-key commit /
  exclusion checks) to $H.\mathrm{suiteCheck}$.
- `predicate(ProgHash, In..., Out?)`: invokes pinned pure predicate program via $H.\mathrm{predicate}$
  and taints the result with `usedPredicateProgram = true`.

### 6.5 Biscuit Checks

Evaluated against final materialized state $M$:
- `check if B`: passes iff $\exists \theta$ satisfying $B$.
- `reject if B`: passes iff $\neg \exists \theta$ satisfying $B$.
- `check all B`: let $B = B_{\text{pos}} \cup B_{\text{cond}}$; passes iff for every $\theta$
  satisfying positive atoms $B_{\text{pos}}$, $\theta$ satisfies all remaining constraints $B_{\text{cond}}$.

---

## 7. Logical `UsageVector` Metering

Every evaluator tracks the fixed deterministic `UsageVector` (`REDESIGN.md` §6.5):

```text
UsageVector = { wasmOps, jsTicks, sqlSteps, pageReads, pageWrites, casBytes, bytesHashed, sigVerifies }
```

Given an integer `CostSchedule` $W$:
$$\mathrm{totalFuel}(U, W) = \sum_{k} U_k \cdot W_k$$

Logical charges in the Reference Interpreter, over the algorithm of §6.2:
- Expression evaluation / pattern match step: `jsTicks += 1` (including evaluating each
  non-wildcard atom argument to find the ground positions)
- Atom probe (one per atom and binding; one for a body cut short by an empty relation):
  `pageReads += 1`
- Candidate tuple: `sqlSteps += 1` per tuple of the probed index bucket (the whole relation when no
  position is ground; tuples of `total` skipped as members of $\Delta$ count too), exactly 1 for a
  fully ground atom over a non-empty relation, and 0 for an empty relation. A negated atom probes
  the same way and counts its whole bucket; every aggregate row and rule-level `rank` entry also
  costs `sqlSteps += 1`
- New canonical tuple materialized: `pageWrites += 1`, `casBytes += |enc(tuple)|`
- Cryptographic hash (`hash(...)`): `bytesHashed += |enc(value)|`
- Hook verification (`attests`, `derives`, `suite_check`): `sigVerifies += 1`
- External predicate program (`predicate`): `wasmOps += 10`

Whenever $\mathrm{totalFuel}(U, W) > \mathrm{maxFuel}$, evaluation aborts immediately with
`FuelExhaustedError` carrying the exact $(U, \mathrm{totalFuel}, \mathrm{maxFuel})$.

**Normative counter.** The `UsageVector` of evaluating $(P, F)$ is the one the Reference Interpreter
charges for a from-scratch evaluation (input loading, every stratum through `evaluateStratum`, then
checks through `evaluateChecks`); since `totalFuel` only grows, "aborts at the same boundary" means
"aborts iff this total exceeds `maxFuel`".

- `IncrementalDatalogViews` evaluates every literal, recomputed stratum and check with the reference's
  own functions. Its first apply (a from-scratch materialization) runs whole strata and charges
  exactly the normative `UsageVector`, so it exhausts at exactly the same `maxFuel`. Later applies
  maintain each stratum per strongly connected component of its rules, in dependency order (DRed
  for components of Horn / stratified-negation rules, recomputation for components with aggregates,
  `rank` or hook builtins, each only when its inputs changed), and charge the work they perform
  under the same schedule; `maxFuel` bounds that step, and an exhausted (or otherwise failing) apply
  is rolled back atomically.
- The Rust jet runs the algorithm of §6.2 and counts its steps at exactly the reference's
  `sqlSteps` charge points, so for every program it evaluates `steps` equals the reference's
  `usage.sqlSteps` (the random-program differential suite asserts this). It does not count the
  other components (`jsTicks`, `pageReads`, `pageWrites`, `casBytes`, …): its budget
  (`budgetSteps = n` succeeds iff `n >= steps`; `maxFuel` converts to
  `floor(maxFuel / schedule.sqlSteps)` steps) bounds the same work but exhausts at a different
  `maxFuel` than the reference's `totalFuel`. Hook builtins on the preset path are resolved to
  relations before the jet runs, so there its steps also count those relations' probes.

**Jet refusals.** The jet evaluates the general `CDLG\x01` IR only (no per-ruleset twin). It refuses
(`DatalogJetUnsupportedError`) integer arithmetic or inputs outside i128, rank order values that
are or contain records, composite tuples anywhere but a rank key / order, IR fields wider than the
format (relation arity > 255, more than 65535 relations / variables), non-literal ground facts,
`hash(...)`, `.field` / record expressions, and — on the general `evaluateProgram` path — any
builtin, because hooks are not resolved there (`not attests(...)` would otherwise read as true).
`authority-jet.wasm` is built only by `tools/build-authority-jet.mjs`; its manifest pins the Rust
sources' hash and a test fails when the artifact is stale.

---

## 8. On-Demand Top-Down Provenance Proof Search

Materialized relations store **pure canonical tuple sets only** — zero provenance columns enter
`authorityRoot`. Given a query `prove(R, t)` with $t \in M[R]$:

1. **Base case:** If $(R, t)$ is a base, imported, or view fact, return a leaf node with fact-set
   size 1 and depth 0.
2. **Recursive case:** Guard against cycles with a `visiting` set of active `(R, enc(t))` goals.
   For every rule $r$ with head $R$ and every ground body substitution $\sigma$ in $M$ yielding $t$:
   - Recursively prove each positive body atom (and aggregate/rank witness tuples).
   - For each negated atom `not Q(args)`, emit a `NegatedAtomObligation` carrying $Q$'s `proof_key`
     mode (`hash-keyed` with `H(domain_sep || enc(key))`, or `order-keyed` with `enc(key)`).
   - Record every verified hook invocation (`attests`, `derives`, `suite_check`, `predicate`).
3. **Minimal deterministic selection:** Among all acyclic derivation trees found for $(R, t)$,
   select the unique minimum by lexicographic key:
   $$(|\text{distinct supporting base facts}|,\; \text{tree depth},\; \mathrm{sorted}(\text{base fact keys}))$$

The `can(principal, action, resource)` query returns:
`{ allowed, principal, action, resource, enforcement, provenance, usedPredicateProgram }`.

---

## 9. Standard Authority Rule Sets

All seven standard presets in `packages/datalog/src/presets.ts` are validated against this
specification, pass stratification, pass strict `enforceIngressProfile: true` classification, and
are covered end-to-end in `packages/datalog/src/datalog.test.ts`:

1. `attestedAdmission` — self-admission with `statement.time` freshness, roles/scopes/expiry/logTargets, ranked invites (`maxUses`), guardians/social recovery, rotation-on-removal (TreeKEM lockbox absence & pinned-suite `suite_check`), and Paranoid `subject: 'device'` downgrade guard.
   A fresh attestation derives `join_requestable(Device, Account)`; it admits (`self_admitted`) unless `config("admission_mode", "approval")`, which keeps it as a join request an admitter approves. `config("owner_grant", Role)` gives the owner account's self-admitted devices `Role` instead of `owner` (absent: `owner`).

   Key groups are outside the Datalog program: `group_policy(Group, Policy)` (needs `admin`) names who holds a group's keys (roles, the owner accounts, accounts, device keys by fingerprint (`keyFingerprint`: SHA-256 of the key, 64 hex), account prefixes, excluded account prefixes; no policy: every reader). Only a member the policy admits may start the group's epoch (`group_epoch`), members deliver its keys only to admitted members, and a fact after which a member entitled before is not (removed, demoted, left out by a narrower policy) marks the group stale until a new epoch starts. The policy is public metadata on the log; it never names the group's topics' contents.

   `member_wrap_key(Principal, WrapKey)` (needs `admit`, for a current member) records the ML-KEM-768 public key of a member that is not online to publish its own, such as a keyring whose secret is kept elsewhere; members then seal it keys at once. A wrap key the member published itself (`wrap_key`) is never replaced.

   Branch read rules are outside it too: `branch_policy(Branch, Policy)` (needs `admin`) names who a page host serves a published branch to (`read.mode` `all`, `members` or `restricted` with the accounts, device keys, links such as `invite:<id>` and attested org groups it names; `hidden` answers others as not found; a `personal` branch's `owner` always reads it). The host enforces it (a service-enforced read rule, evaluated by `@chronolog/protocol`'s `evaluateBranchRead`); `null` removes it.
2. `openAdmission` — zero-OAuth public admission with role capabilities, revocations, and seals.
3. `multisigAdmission` — M-of-N threshold admission and M-of-N revocation.
4. `settlementAndHistory` — quorum `settled(S)`, all 8 history admission kinds (`open`, `signed-frontier`, `threshold-quorum`, `member-quorum`, `optimistic-challenge`, `merkle-anchor`, `pinned-checkpoint`, `pinnedFrontier`), governed & timed takeover with monotonic `recovery_fence`, competing-takeover conflict detection, committee finality protection, and same-epoch equivocation vs. epoch supersession.
5. `publishingAndBuilders` — `release`, `route`, `servable`, `service`-enforced branch read ACLs, public retention, and builder `claim`/`challenge`/`sanction`.
6. `fuelAndNotifications` — `fuel_budget` defaults, `unmetered` allowlist, tumbling fuel quotas, prepaid gas check, tumbling ingress rate windows with bucket GC, and `notify` capability with `bad_notice` K-confirmation revocation.
7. `paranoidAxes` — 3-axis trust configuration (`admission`, `data_path`, `metadata`), Paranoid preset, axis interaction rules (`arrival` order on blind clocks), service-enforcement refusal, and `subject: 'device'` downgrade guard.

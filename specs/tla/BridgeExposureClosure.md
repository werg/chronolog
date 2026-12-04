# Bridge exposure survives replay rollback

`BridgeExposureClosure.tla` checks a finite transition system with three distinct
authenticated epoch-key commitments, every possible backward-link pattern, and
two recipient classes: a source group and an exact device. The device's native
grant is independent of the source group's current bridge eligibility.

For epoch `e`, define `Reach(e)` as `e` and precisely the predecessors connected
to it by authenticated backward links. Releasing `K_e` adds `Reach(e)` to the
recipient's actual knowledge and to its independently retained exposure notices.
Source revocation, device revocation and target replay rollback change current
eligibility or the selected epoch; they do not erase either form of knowledge.

The checked safety obligation is:

```
currentKey ∈ knownKeys(recipient) ∧ ¬authorized(recipient)
  ⇒ rotationDebt(recipient)
```

A second invariant prevents inventing exposure across a legitimate chain break.
The model does not make possession an authority grant. It assumes sound signature
and AEAD verification and availability of retained notices; it does not prove
cryptography, global freshness, unbounded liveness, or eventual delivery.

`packages/verify/src/bridge-exposure-model.test.ts` checks the specification and
two deliberate mutations. Recording only the directly delivered key produces a
counterexample after revocation and rollback to a reachable ancestor. Recording
all numerically older keys produces a counterexample at a chain break. The
separate `receive-bridge-exposure-closure.test.ts` exercises actual replay,
cryptographic notices, source rewrapping and expired-descriptor retention.

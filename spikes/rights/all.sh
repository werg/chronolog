#!/usr/bin/env bash
# all.sh: the module's own tests, what a change costs, today's tests and random changes, one after the other.
cd "$(dirname "$0")/../.."; R=spikes/rights/run.sh; export PATH=$HOME/.cargo/bin:$PATH
(cd rust/core && cargo test -q -p chronolog-rights 2>&1 | tail -30)
echo "=== COST"; TAIL=60 SUM=5 $R spikes/rights/measure.test.ts
echo "=== RANDOM"; RIGHTS_PAGES=${RIGHTS_PAGES:-60} DETAIL=${DETAIL:-500} SUM=60 TAIL=12 $R spikes/rights/random.test.ts
echo "=== TESTS"; DETAIL=${DETAIL:-500} SUM=60 TAIL=12 $R ${TESTS:-packages/peer-session/src/invited-accounts.test.ts packages/peer-session/src/datalog-authority.test.ts}

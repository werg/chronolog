#!/usr/bin/env bash
# wide.sh: all other tests of today that change rights.
P=packages/peer-session/src; cd "$(dirname "$0")/../.."
RIGHTS_STATES=${RIGHTS_STATES:-10} RIGHTS_TRUTH=${RIGHTS_TRUTH:-5} DETAIL=${DETAIL:-600} SUM=90 TAIL=14 spikes/rights/run.sh $P/authority-*.test.ts $P/{approval-rule,approver-recovery,approvers.property,circles,domain-records,invited-accounts,datalog-authority,log-authority-view,log-groups,log-guest-writes,ordering-key,seat-secrets,seats-between-logs}.test.ts packages/verify/src/authority-*.test.ts

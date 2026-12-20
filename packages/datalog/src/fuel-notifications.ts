/**
 * An engine workload shaped like host intake: fuel budgets and quotas,
 * tumbling ingress rate windows, and a `notify` capability with bad_notice K-confirmation
 * revocation. Engine tests, the differential suites and benchmarks evaluate it; no log service or
 * session runs it, and it is not authority: a page's authority is the standard rule set
 * (`STANDARD_AUTHORITY_RULES`, docs/AUTHORITY_MODEL.md).
 */
export const FUEL_AND_NOTIFICATIONS_RULES = `
// ---------------------------------------------------------------------------
// fuelAndNotifications: sovereign fuel_budget (defaults, unmetered allowlist, tumbling fuel quotas,
// prepaid gas), tumbling ingress rate windows with bucket GC, and notify
// capability with bad_notice K-confirmation revocation.
// ---------------------------------------------------------------------------

relation config(Key, Value) base proof_key(hash-keyed: Key);
relation principal_active(Principal) base proof_key(hash-keyed: Principal);
relation fuel_request(Principal, Topic) base;
relation topic_default_fuel(Topic, MaxFuel) base proof_key(hash-keyed: Topic);
relation unmetered_allow(Principal, Topic) base;
relation fuel_quota_cap(Topic, WindowCap) base proof_key(hash-keyed: Topic);
relation fuel_usage(Principal, Topic, FactId, Fuel, Time) base window(Time, 60000);

relation tx_gas_request(FactId, Principal, Topic, GasLimit, MaxFeePerGas) base;
relation prepaid_balance(Principal, Balance) base proof_key(hash-keyed: Principal);
relation domain_per_fact_cap(Topic, PerFactCap) base proof_key(hash-keyed: Topic);

relation ingress_event(Principal, EventId, Time) base window(Time, 60000);

relation label_holder(Group, Principal) base proof_key(hash-keyed: Group, Principal);
relation bad_notice(Group, Sender, FactId, Reporter) base;
relation bad_notice_confirm(Group, Sender, FactId, Confirmer) base;

relation fuel_usage_bucket(Principal, Topic, Bucket, FactId, Fuel) derived ingress;
relation fuel_quota_ok(Principal, Topic, Bucket) derived ingress;
relation fuel_unmetered(Principal, Topic) derived ingress;
relation fuel_budget(Principal, Topic, Budget) derived ingress;
relation prepaid_fuel_budget(FactId, Principal, Topic, Budget) derived ingress;

relation ingress_bucket_event(Principal, Bucket, EventId) derived ingress;
relation rate_allowed(Principal, Bucket) derived ingress;

relation confirmed_bad_notice(Group, Sender, FactId) derived ingress;
relation notify_revoked(Group, Sender) derived proof_key(hash-keyed: Group, Sender) ingress;
relation can(Principal, Action, Resource) derived ingress;

// 1. Tumbling fuel quota buckets (60_000 ms tumbling window)
fuel_usage_bucket(Principal, Topic, Bucket, FactId, Fuel) :-
  fuel_usage(Principal, Topic, FactId, Fuel, Time),
  Bucket = bucket(Time, 60000).

fuel_quota_ok(Principal, Topic, Bucket) :-
  fuel_request(Principal, Topic),
  principal_active(Principal),
  fuel_quota_cap(Topic, WindowCap),
  config("clock_time", Now),
  Bucket = bucket(Now, 60000),
  sum(Fuel : fuel_usage_bucket(Principal, Topic, Bucket, F, Fuel)) <= WindowCap.

// 2. Unmetered allowlist (disabled when paranoid_fuel_metered is sealed/true)
fuel_unmetered(Principal, Topic) :-
  unmetered_allow(Principal, Topic),
  principal_active(Principal),
  not config("paranoid_fuel_metered", "true").

// 3. Default per-topic fuel_budget gated by tumbling fuel quota
fuel_budget(Principal, Topic, MaxFuel) :-
  fuel_quota_ok(Principal, Topic, _),
  topic_default_fuel(Topic, MaxFuel).

// 4. Prepaid smart-contract gas budget check
prepaid_fuel_budget(FactId, Principal, Topic, Budget) :-
  tx_gas_request(FactId, Principal, Topic, GasLimit, MaxFeePerGas),
  prepaid_balance(Principal, Balance),
  domain_per_fact_cap(Topic, PerFactCap),
  Balance >= GasLimit * MaxFeePerGas,
  Budget = min_val(GasLimit, PerFactCap).

// 5. Tumbling ingress rate windows of config("ingress_window_ms") ms
ingress_bucket_event(Principal, Bucket, EventId) :-
  ingress_event(Principal, EventId, Time),
  config("ingress_window_ms", Window),
  Bucket = bucket(Time, Window).

rate_allowed(Principal, Bucket) :-
  principal_active(Principal),
  config("clock_time", Now),
  config("ingress_window_ms", Window),
  config("ingress_rate_limit", RateLimit),
  Bucket = bucket(Now, Window),
  count(E : ingress_bucket_event(Principal, Bucket, E)) < RateLimit.

// 6. Notification capability + bad_notice K-confirmation revocation (REDESIGN.md §9.2)
confirmed_bad_notice(Group, Sender, FactId) :-
  bad_notice(Group, Sender, FactId, Reporter),
  label_holder(Group, Reporter),
  Reporter != Sender,
  bad_notice_confirm(Group, Sender, FactId, Confirmer),
  label_holder(Group, Confirmer),
  Confirmer != Sender,
  Confirmer != Reporter.

notify_revoked(Group, Sender) :-
  label_holder(Group, Sender),
  config("bad_notice_threshold", K),
  count(FactId : confirmed_bad_notice(Group, Sender, FactId)) >= K.

can(Sender, "notify", Group) :-
  label_holder(Group, Sender),
  config("clock_time", Now),
  config("ingress_window_ms", Window),
  Bucket = bucket(Now, Window),
  rate_allowed(Sender, Bucket),
  not notify_revoked(Group, Sender).
`

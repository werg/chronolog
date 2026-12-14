/**
 * Engine fixtures for the Reference vs SQL/DBSP comparison: workload programs that exercise the
 * engines on ranked invites, M-of-N approval, releases and routes, windows, `min_val` and `reject`
 * checks. They are NOT supported authority rules: authority is `STANDARD_AUTHORITY_RULES` or a
 * page's own rule set (docs/AUTHORITY_MODEL.md). Only the datalog tests and benches import this
 * file; the package does not export it and nothing at runtime loads it.
 */
import { FUEL_AND_NOTIFICATIONS_RULES } from './fuel-notifications.js'

export const ATTESTED_ADMISSION_RULES = `
// ---------------------------------------------------------------------------
// Workload: attestedAdmission
// Self-admission with authority statement.time freshness, roles, scopes,
// ranked invites (maxUses), guardians/social recovery, expiry, logTargets,
// rotation-on-removal enforcement, and Paranoid subject:'device' downgrade guard.
// ---------------------------------------------------------------------------

relation config(Key, Value) base proof_key(hash-keyed: Key);
relation trusted_issuer(Issuer) base proof_key(hash-keyed: Issuer);
relation owner_account(Account) base proof_key(hash-keyed: Account);
relation account_role(Account, Role) base;
relation role_implies(ParentRole, ChildRole) base;
relation role_capability(Role, Action) base;
relation resource_item(Resource) base;
relation trust_axis_target(Axis) base;

relation revoked_device(Device) base proof_key(hash-keyed: Device);
relation admitted(Device, Role) base proof_key(hash-keyed: Device);
relation join_attestation(Device, Account, Issuer, Payload, IssuedAt, Expires, TargetLog) base;
relation settled_join(Device, Account) base proof_key(hash-keyed: Device);
relation device_attestation_record(Device, Account, AttestRec) base;

relation grant(GrantHash, Issuer, Subject, Action, Resource, From, Until, TargetLog) base;
relation scope_grant(GrantHash, Issuer, Subject, Scope, Resource, From, Until, TargetLog) base;
relation revoke(GrantHash, Revoker, RevokedAt) base proof_key(hash-keyed: GrantHash);

relation invite(InviteId, Issuer, Role, MaxUses, Expires, TargetLog) base;
relation invite_revoked(InviteId, RevokedAt) base proof_key(hash-keyed: InviteId);
relation invite_redemption(InviteId, Device, Pos, FactId) base;

relation guardian(Account, Guardian) base;
relation recovery_threshold(Account, Threshold) base proof_key(hash-keyed: Account);
relation recovery_request(NewDevice, Account, TargetLog) base;
relation recovery_approval(Account, NewDevice, Guardian) base;

relation member_removed(Group, Device, RemovedEpoch) base proof_key(hash-keyed: Group, Device);
relation group_epoch_rotated(Group, NewEpoch, SuiteHash, ProofPayload) base;
relation lockbox(Group, Epoch, Device) base proof_key(hash-keyed: Group, Epoch, Device);
relation group_write_attempt(Group, Epoch) base;

relation self_admitted(Device, Account) derived ingress;
relation join_requestable(Device, Account) derived ingress;
relation owner_grant_set(Key) derived;
relation invite_admitted(Device, Role, InviteId, Rank) derived ingress;
relation recovered_device(Device, Account) derived ingress;
relation account_role_known(Account) derived ingress;
relation direct_role(Device, Role) derived ingress;
relation issuer_role(Device, Role) derived ingress;
relation issuer_can(Device, Action) derived ingress;
relation invite_authorized(InviteId) derived ingress;
relation grant_authorized(GrantHash) derived ingress;
relation valid_revoke(GrantHash) derived ingress;
relation member_role(Device, Role) derived ingress;
relation effective_role(Device, Role) derived ingress;
relation active_grant(GrantHash, Subject, Action, Resource) derived ingress;
relation rotation_cleared(Group, Device, RemovedEpoch) derived proof_key(hash-keyed: Group, Device, RemovedEpoch) ingress;
relation group_write_blocked(Group, Epoch) derived proof_key(hash-keyed: Group, Epoch) ingress;
relation group_epoch_valid(Group, Epoch) derived ingress;
relation can(Principal, Action, Resource) derived ingress;

// Standard role hierarchy
role_implies("owner", "admin");
role_implies("admin", "key-courier");
role_implies("key-courier", "writer");
role_implies("writer", "reader");

// Standard role capabilities
role_capability("owner", "admin");
role_capability("admin", "bind");
role_capability("admin", "admit");
role_capability("key-courier", "deliver_keys");
role_capability("writer", "write");
role_capability("reader", "read");

// 1. Self-admission while the attestation is valid by the sequenced clock: from its issue time
// (an issuer's clock may run up to max_attestation_skew ahead) until the expiry its issuer set. A log whose
// admission mode is "approval" admits a device of an account it does not name only once an
// admitter approves its join request.
self_admitted(Device, Account) :-
  join_requestable(Device, Account),
  not config("admission_mode", "approval").

// Approval gates accounts the log does not know: an account it names (an account_role, say the
// owner's) joins with its attestation alone, so losing every device never locks its owner out. A
// log whose admission trusts no host holds every account back (approval_scope "every").
self_admitted(Device, Account) :-
  join_requestable(Device, Account),
  config("admission_mode", "approval"),
  not config("approval_scope", "every"),
  account_role(Account, _).

join_requestable(Device, Account) :-
  join_attestation(Device, Account, Issuer, Payload, IssuedAt, Expires, TargetLog),
  config("log_id", LogId),
  TargetLog == LogId,
  config("clock_mode", "sequenced"),
  config("authority_time", Now),
  config("max_attestation_skew", MaxSkew),
  trusted_issuer(Issuer),
  attests(Issuer, Payload),
  IssuedAt - MaxSkew <= Now,
  Now <= Expires,
  not revoked_device(Device).

// A join accepted at its sequenced position stays admitted after its attestation expires.
self_admitted(Device, Account) :-
  settled_join(Device, Account),
  not revoked_device(Device).

// 2. Invites with deterministic ordered rank for maxUses
invite_admitted(Device, Role, InviteId, Rank) :-
  invite(InviteId, _Issuer, Role, MaxUses, Expires, TargetLog),
  invite_authorized(InviteId),
  config("log_id", LogId),
  TargetLog == LogId,
  invite_redemption(InviteId, Device, Pos, FactId),
  Pos <= Expires,
  not invite_revoked(InviteId, _),
  not revoked_device(Device),
  rank(InviteId, (Pos, FactId), Rank),
  Rank <= MaxUses.

// 3. Guardians & M-of-N social recovery
recovered_device(NewDevice, Account) :-
  recovery_request(NewDevice, Account, TargetLog),
  config("log_id", LogId),
  TargetLog == LogId,
  recovery_threshold(Account, Threshold),
  not revoked_device(NewDevice),
  count(G : recovery_approval(Account, NewDevice, G), guardian(Account, G), not revoked_device(G)) >= Threshold.

// 4. Member role derivation + recursive hierarchy.
// Direct roles come from sequenced admissions, self-admission (the account's on-log role, or the
// log's default self-admission role when the account has none) and recovery. Issuer authority for
// invites, grants and revocations rests on direct roles only, so a delegated capability can never
// mint a stronger one and the rank aggregate over redemptions stays outside any recursion.
account_role_known(Account) :- account_role(Account, _).

direct_role(Device, Role) :- admitted(Device, Role).

direct_role(Device, Role) :-
  self_admitted(Device, Account),
  account_role(Account, Role),
  Role != "owner".

// The owner account's self-admitted devices get the log's owner grant (owner unless one is set)
owner_grant_set(Key) :- config(Key, _Grant), Key == "owner_grant".

direct_role(Device, Role) :-
  self_admitted(Device, Account),
  account_role(Account, "owner"),
  config("owner_grant", Role).

direct_role(Device, Role) :-
  self_admitted(Device, Account),
  account_role(Account, Role),
  Role == "owner",
  not owner_grant_set("owner_grant").

direct_role(Device, Role) :-
  self_admitted(Device, Account),
  not account_role_known(Account),
  config("default_self_admit_role", Role).

direct_role(Device, Role) :-
  recovered_device(Device, Account),
  account_role(Account, Role).

issuer_role(Device, Role) :-
  direct_role(Device, Role),
  not revoked_device(Device).

issuer_role(Device, ChildRole) :-
  issuer_role(Device, ParentRole),
  role_implies(ParentRole, ChildRole).

issuer_can(Device, Action) :-
  issuer_role(Device, Role),
  role_capability(Role, Action).

// Members who may admit can invite writers and readers; only owners ("admin") invite admins.
invite_authorized(InviteId) :-
  invite(InviteId, Issuer, Role, _, _, _),
  issuer_can(Issuer, "admit"),
  Role != "owner",
  Role != "admin".

invite_authorized(InviteId) :-
  invite(InviteId, Issuer, _, _, _, _),
  issuer_can(Issuer, "admin").

member_role(Device, Role) :- direct_role(Device, Role).

member_role(Device, Role) :-
  invite_admitted(Device, Role, _, _).

effective_role(Device, Role) :-
  member_role(Device, Role),
  not revoked_device(Device).

effective_role(Device, ChildRole) :-
  effective_role(Device, ParentRole),
  role_implies(ParentRole, ChildRole).

// 5. Explicit grants and scoped grants with expiry, logTargets, and hash-keyed revocation.
// A grant counts only when its issuer holds the action itself (attenuation) or is an owner; a
// scope grant needs an owner. Only the grant's issuer or an owner can revoke it.
grant_authorized(GrantHash) :-
  grant(GrantHash, Issuer, _, Action, _, _, _, _),
  issuer_can(Issuer, Action).

grant_authorized(GrantHash) :-
  grant(GrantHash, Issuer, _, _, _, _, _, _),
  issuer_can(Issuer, "admin").

grant_authorized(GrantHash) :-
  scope_grant(GrantHash, Issuer, _, _, _, _, _, _),
  issuer_can(Issuer, "admin").

valid_revoke(GrantHash) :-
  revoke(GrantHash, Revoker, _),
  grant(GrantHash, Revoker, _, _, _, _, _, _).

valid_revoke(GrantHash) :-
  revoke(GrantHash, Revoker, _),
  scope_grant(GrantHash, Revoker, _, _, _, _, _, _).

valid_revoke(GrantHash) :-
  revoke(GrantHash, Revoker, _),
  issuer_can(Revoker, "admin").

active_grant(GrantHash, Subject, Action, Resource) :-
  grant(GrantHash, _Issuer, Subject, Action, Resource, From, Until, TargetLog),
  grant_authorized(GrantHash),
  config("log_id", LogId),
  TargetLog == LogId,
  config("authority_time", Now),
  From <= Now,
  Now <= Until,
  not valid_revoke(GrantHash),
  not revoked_device(Subject).

active_grant(GrantHash, Subject, Scope, Resource) :-
  scope_grant(GrantHash, _Issuer, Subject, Scope, Resource, From, Until, TargetLog),
  grant_authorized(GrantHash),
  config("log_id", LogId),
  TargetLog == LogId,
  config("authority_time", Now),
  From <= Now,
  Now <= Until,
  not valid_revoke(GrantHash),
  not revoked_device(Subject).

// 6. Rotation-on-removal requirement (lockbox absence for TreeKEM, suite_check for pinned group suites)
rotation_cleared(Group, Device, RemovedEpoch) :-
  member_removed(Group, Device, RemovedEpoch),
  group_epoch_rotated(Group, NewEpoch, "treekem", _),
  NewEpoch > RemovedEpoch,
  not lockbox(Group, NewEpoch, Device).

rotation_cleared(Group, Device, RemovedEpoch) :-
  member_removed(Group, Device, RemovedEpoch),
  group_epoch_rotated(Group, NewEpoch, SuiteHash, Payload),
  SuiteHash != "treekem",
  NewEpoch > RemovedEpoch,
  suite_check(SuiteHash, "mls_exclude", Group, NewEpoch, Device, Payload).

group_write_blocked(Group, Epoch) :-
  group_write_attempt(Group, Epoch),
  member_removed(Group, Device, RemovedEpoch),
  Epoch <= RemovedEpoch,
  not rotation_cleared(Group, Device, RemovedEpoch).

group_epoch_valid(Group, Epoch) :-
  group_write_attempt(Group, Epoch),
  not group_write_blocked(Group, Epoch).

// 7. Unified can(Principal, Action, Resource)
can(Device, Action, Resource) :-
  effective_role(Device, Role),
  role_capability(Role, Action),
  resource_item(Resource),
  config("log_id", LogId),
  Resource == LogId.

can(Subject, Action, Resource) :-
  active_grant(_, Subject, Action, Resource).

// 8. Paranoid subject:'device' downgrade guard (blocks admin agents from weakening hardened axes)
can(Device, "downgrade_axis", Axis) :-
  device_attestation_record(Device, Account, AttestRec),
  owner_account(Account),
  effective_role(Device, "admin"),
  not revoked_device(Device),
  field(AttestRec, "subject", "device"),
  trust_axis_target(Axis),
  config("downgrade_axis", Axis).
`

export const OPEN_ADMISSION_RULES = `
// ---------------------------------------------------------------------------
// Workload: openAdmission
// Zero-OAuth open admission: any device may join with one of the log's open roles; sequenced
// admissions name everyone else (the creator, admins). Grants need an issuer who holds the action
// or is an owner; only the issuer or an owner can revoke a grant.
// ---------------------------------------------------------------------------

relation config(Key, Value) base proof_key(hash-keyed: Key);
relation open_role(Role) base proof_key(hash-keyed: Role);
relation role_implies(ParentRole, ChildRole) base;
relation role_capability(Role, Action) base;
relation admitted(Device, Role) base proof_key(hash-keyed: Device);
relation open_join(Device, Role, Pos, TargetLog) base;
relation revoked_device(Device) base proof_key(hash-keyed: Device);
relation grant(GrantHash, Issuer, Subject, Action, Resource, TargetLog) base;
relation revoke(GrantHash, Revoker) base proof_key(hash-keyed: GrantHash);
relation seal(Action, Resource) base proof_key(hash-keyed: Action, Resource);

relation direct_role(Device, Role) derived ingress;
relation member_role(Device, Role) derived ingress;
relation issuer_can(Device, Action) derived ingress;
relation grant_authorized(GrantHash) derived ingress;
relation valid_revoke(GrantHash) derived ingress;
relation can(Principal, Action, Resource) derived ingress;

role_implies("owner", "admin");
role_implies("admin", "key-courier");
role_implies("key-courier", "writer");
role_implies("writer", "reader");

role_capability("owner", "admin");
role_capability("admin", "bind");
role_capability("admin", "admit");
role_capability("key-courier", "deliver_keys");
role_capability("writer", "write");
role_capability("reader", "read");

direct_role(Device, Role) :- admitted(Device, Role).

direct_role(Device, Role) :-
  open_join(Device, Role, _, TargetLog),
  config("log_id", LogId),
  TargetLog == LogId,
  open_role(Role).

member_role(Device, Role) :-
  direct_role(Device, Role),
  not revoked_device(Device).

member_role(Device, ChildRole) :-
  member_role(Device, ParentRole),
  role_implies(ParentRole, ChildRole).

issuer_can(Device, Action) :-
  member_role(Device, Role),
  role_capability(Role, Action).

grant_authorized(GrantHash) :-
  grant(GrantHash, Issuer, _, Action, _, _),
  issuer_can(Issuer, Action).

grant_authorized(GrantHash) :-
  grant(GrantHash, Issuer, _, _, _, _),
  issuer_can(Issuer, "admin").

valid_revoke(GrantHash) :-
  revoke(GrantHash, Revoker),
  grant(GrantHash, Revoker, _, _, _, _).

valid_revoke(GrantHash) :-
  revoke(GrantHash, Revoker),
  issuer_can(Revoker, "admin").

can(Device, Action, LogId) :-
  issuer_can(Device, Action),
  config("log_id", LogId),
  not seal(Action, LogId).

can(Subject, Action, Resource) :-
  grant(GrantHash, _Issuer, Subject, Action, Resource, TargetLog),
  grant_authorized(GrantHash),
  config("log_id", LogId),
  TargetLog == LogId,
  not valid_revoke(GrantHash),
  not revoked_device(Subject),
  not seal(Action, Resource).
`

export const MULTISIG_ADMISSION_RULES = `
// ---------------------------------------------------------------------------
// Workload: multisigAdmission
// M-of-N threshold admission and M-of-N threshold revocation.
// ---------------------------------------------------------------------------

relation config(Key, Value) base proof_key(hash-keyed: Key);
relation approver(Principal) base proof_key(hash-keyed: Principal);
relation revoked_approver(Principal) base proof_key(hash-keyed: Principal);
relation role_capability(Role, Action) base;
relation admit_proposal(Device, Role, TargetLog) base;
relation admit_approval(Device, Role, Approver) base;
relation revoke_proposal(Device) base;
relation revoke_approval(Device, Approver) base;

relation active_approver(Principal) derived proof_key(hash-keyed: Principal) ingress;
relation multisig_revoked(Device) derived proof_key(hash-keyed: Device) ingress;
relation admitted(Device, Role) derived ingress;
relation can(Principal, Action, Resource) derived ingress;

role_capability("admin", "bind");
role_capability("admin", "write");
role_capability("admin", "read");
role_capability("writer", "write");
role_capability("writer", "read");
role_capability("reader", "read");

active_approver(P) :-
  approver(P),
  not revoked_approver(P).

multisig_revoked(Device) :-
  revoke_proposal(Device),
  config("revocation_threshold", R),
  count(A : revoke_approval(Device, A), active_approver(A)) >= R.

admitted(Device, Role) :-
  admit_proposal(Device, Role, TargetLog),
  config("log_id", LogId),
  TargetLog == LogId,
  config("admission_threshold", M),
  not multisig_revoked(Device),
  count(A : admit_approval(Device, Role, A), active_approver(A)) >= M.

can(Device, Action, LogId) :-
  admitted(Device, Role),
  role_capability(Role, Action),
  config("log_id", LogId).
`

export const PUBLISHING_AND_BUILDERS_RULES = `
// ---------------------------------------------------------------------------
// Workload: publishingAndBuilders
// Releases, per-participant routes, servable branches (verified builds),
// service-enforced branch read ACLs, public retention, and builder
// claim / challenge / sanction lifecycle.
// ---------------------------------------------------------------------------

relation config(Key, Value) base proof_key(hash-keyed: Key);
relation release(Branch, Tree, Height) base proof_key(order-keyed: Branch, Height);
relation route(Principal, Branch, Priority) base;
relation visitor(Principal) base;
relation log_member(Principal) base proof_key(hash-keyed: Principal);
relation branch_read_request(Principal, Branch) base;

relation branch_read_policy(Branch, Mode) base proof_key(hash-keyed: Branch) enforcement(service);
relation hidden_branch(Branch) base proof_key(hash-keyed: Branch) enforcement(service);
relation branch_read_allow(Branch, Principal) base enforcement(service);
relation require_verified_build(Branch) base proof_key(hash-keyed: Branch);

relation trusted_builder(Builder) base proof_key(hash-keyed: Builder);
relation claim(Builder, Drv, Output) base;
relation challenge(Challenger, Builder, Drv, ExpectedOutput) base;
relation challenge_verdict(Drv, Builder, Verdict) base;

relation retention(LogId, Principal, Root) base;
relation retain_authorized(Principal, LogId) base proof_key(hash-keyed: Principal, LogId);
relation retention_released(LogId, Root) base proof_key(hash-keyed: LogId, Root);

relation active_release(Branch, Tree) derived ingress;
relation has_explicit_route(Principal) derived proof_key(hash-keyed: Principal) ingress;
relation resolved_branch(Principal, Branch) derived ingress;
relation sanctioned_builder(Builder) derived proof_key(hash-keyed: Builder) ingress;
relation active_builder(Builder) derived ingress;
relation verified_build(Tree) derived ingress;
relation servable(Branch, Tree) derived ingress;
relation can_read_branch(Principal, Branch) derived enforcement(service) ingress;
relation retained_root(LogId, Root) derived ingress;

// Latest release per branch via max(Height)
active_release(Branch, Tree) :-
  release(Branch, Tree, Height),
  MaxH = max(H : release(Branch, _, H)),
  Height == MaxH.

// Per-participant branch routing (lowest priority number wins; fallback to default_branch)
has_explicit_route(Principal) :-
  route(Principal, _, _).

resolved_branch(Principal, Branch) :-
  route(Principal, Branch, Priority),
  BestP = min(P : route(Principal, _, P)),
  Priority == BestP.

resolved_branch(Principal, DefaultBranch) :-
  visitor(Principal),
  config("default_branch", DefaultBranch),
  not has_explicit_route(Principal).

// Builder sanctions & verified claims
sanctioned_builder(Builder) :-
  challenge(_, Builder, Drv, _),
  challenge_verdict(Drv, Builder, "guilty").

active_builder(Builder) :-
  trusted_builder(Builder),
  not sanctioned_builder(Builder).

verified_build(Tree) :-
  claim(Builder, Drv, Tree),
  active_builder(Builder),
  derives(Drv, Tree).

// Servable branch rule (REDESIGN.md §7)
servable(Branch, Tree) :-
  active_release(Branch, Tree),
  require_verified_build(Branch),
  verified_build(Tree).

servable(Branch, Tree) :-
  active_release(Branch, Tree),
  not require_verified_build(Branch).

// Branch read ACLs (explicitly service-enforced metadata)
can_read_branch(Principal, Branch) :-
  branch_read_request(Principal, Branch),
  visitor(Principal),
  branch_read_policy(Branch, "all"),
  config("public_read_enabled", "true"),
  not hidden_branch(Branch).

can_read_branch(Principal, Branch) :-
  branch_read_request(Principal, Branch),
  log_member(Principal),
  branch_read_policy(Branch, "members"),
  config("log_id", _),
  not hidden_branch(Branch).

can_read_branch(Principal, Branch) :-
  branch_read_request(Principal, Branch),
  branch_read_policy(Branch, "restricted"),
  branch_read_allow(Branch, Principal).

// Public retention assertions
retained_root(LogId, Root) :-
  retention(LogId, Principal, Root),
  retain_authorized(Principal, LogId),
  not retention_released(LogId, Root).
`

export const PARANOID_AXES_RULES = `
// ---------------------------------------------------------------------------
// Workload: paranoidAxes
// Three independent trust axes (admission, data_path, metadata), the Paranoid
// preset, axis interaction guards, and the subject:'device' downgrade guard.
// ---------------------------------------------------------------------------

relation trust_axis(Axis, Level) base proof_key(hash-keyed: Axis);
relation clock_config(Domain, Visibility, OrderMode) base;
relation path_spec(PathId, EnforcementKind) base;
relation owner_admin_attestation(Actor, AttestRec) base;
relation downgrade_request(Actor, Axis) base;
relation revoked_device(Device) base proof_key(hash-keyed: Device);

relation paranoid_active(State) derived ingress;
relation self_admission_allowed(State) derived ingress;
relation passkey_keyring_allowed(State) derived ingress;
relation member_cosign_required(State) derived ingress;
relation service_enforcement_allowed(State) derived ingress;
relation hosted_mcp_allowed(State) derived ingress;
relation service_roots_trusted(State) derived ingress;
relation layer2_opaque_tags_allowed(State) derived ingress;
relation public_branding_allowed(State) derived ingress;
relation outer_metadata_hidden(State) derived ingress;
relation layer1_wakeups_only(State) derived ingress;
relation path_allowed(PathId) derived ingress;
relation invalid_axis_combination(Domain, Reason) derived ingress;
relation can_downgrade_axis(Actor, Axis) derived ingress;

// Paranoid preset: all three axes hardened
paranoid_active("true") :-
  trust_axis("admission", "hardened"),
  trust_axis("data_path", "hardened"),
  trust_axis("metadata", "hardened").

// Axis 1: Admission
self_admission_allowed("true") :-
  trust_axis("admission", "default").

passkey_keyring_allowed("true") :-
  trust_axis("admission", "default").

passkey_keyring_allowed("true") :-
  trust_axis("admission", "intermediate").

member_cosign_required("true") :-
  trust_axis("admission", "hardened").

// Axis 2: Data Path
service_enforcement_allowed("true") :-
  trust_axis("data_path", "default").

hosted_mcp_allowed("true") :-
  trust_axis("data_path", "default").

service_roots_trusted("true") :-
  trust_axis("data_path", "default").

// Axis 3: Metadata
layer2_opaque_tags_allowed("true") :-
  trust_axis("metadata", "default").

public_branding_allowed("true") :-
  trust_axis("metadata", "default").

outer_metadata_hidden("true") :-
  trust_axis("metadata", "hardened").

layer1_wakeups_only("true") :-
  trust_axis("metadata", "hardened").

// Path enforcement check: Hardened Data Path refuses service-enforced paths
path_allowed(PathId) :-
  path_spec(PathId, "cryptographic").

path_allowed(PathId) :-
  path_spec(PathId, "service"),
  service_enforcement_allowed("true").

// Axis interaction rule: Hardened Metadata requires arrival order on blind clocks
invalid_axis_combination(Domain, "hardened_metadata_requires_arrival_order") :-
  clock_config(Domain, "blind", OrderMode),
  trust_axis("metadata", "hardened"),
  OrderMode != "arrival".

// Downgrade guard: weakening any hardened or intermediate axis requires subject:'device'
can_downgrade_axis(Actor, Axis) :-
  downgrade_request(Actor, Axis),
  owner_admin_attestation(Actor, AttestRec),
  not revoked_device(Actor),
  field(AttestRec, "subject", "device"),
  trust_axis(Axis, "hardened").

can_downgrade_axis(Actor, Axis) :-
  downgrade_request(Actor, Axis),
  owner_admin_attestation(Actor, AttestRec),
  not revoked_device(Actor),
  field(AttestRec, "subject", "device"),
  trust_axis(Axis, "intermediate").

// Biscuit safety check: fail if an invalid axis combination is configured
reject "no_invalid_axis_combinations" if invalid_axis_combination(_, _);
`

export const ENGINE_WORKLOADS = Object.freeze({
  attestedAdmission: ATTESTED_ADMISSION_RULES,
  openAdmission: OPEN_ADMISSION_RULES,
  multisigAdmission: MULTISIG_ADMISSION_RULES,
  publishingAndBuilders: PUBLISHING_AND_BUILDERS_RULES,
  fuelAndNotifications: FUEL_AND_NOTIFICATIONS_RULES,
  paranoidAxes: PARANOID_AXES_RULES,
} as const)

export type EngineWorkloadName = keyof typeof ENGINE_WORKLOADS

export { FUEL_AND_NOTIFICATIONS_RULES }

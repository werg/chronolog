/**
 * The standard authority rule set (docs/AUTHORITY_MODEL.md §2.6). Every page starts under it; a page
 * may bind its own (`authority_rules`), analyzed by `@chronolog/authority`'s `analyzeAuthorityRules`.
 *
 * A rule set reads the runtime's base relations it declares (`AUTHORITY_INPUTS`) and derives the two
 * relations the evaluator looks up:
 * - `subject_cap(Subject, Cap, Target, Until)`: a subject holds a capability on a target until then;
 * - `group_closure(Member, Group, Until)`: a member is in a group, directly or through nested groups,
 *   until the earliest expiry along that path (one tuple per path; the evaluator takes the latest).
 *
 * Time never enters a derivation: expiry is compared when the evaluator looks a tuple up, so a write
 * never re-derives the roster. Revocation, bans, accounts and inheritance cuts are lookups too.
 */
export const STANDARD_AUTHORITY_RULES = `
// chronolog-standard-authority/v1 (docs/AUTHORITY_MODEL.md §2.6)
relation grant(Subject, Role, Target, Until) base;
relation role_cap(Role, Cap) base;
relation group_member(Group, Member, Until) base;
relation subject_cap(Subject, Cap, Target, Until) derived ingress;
relation group_closure(Member, Group, Until) derived ingress;

subject_cap(Subject, Cap, Target, Until) :- grant(Subject, Role, Target, Until), role_cap(Role, Cap).

group_closure(Member, Group, Until) :- group_member(Group, Member, Until).
group_closure(Member, Outer, Until) :-
  group_member(Group, Member, Until), group_closure(Group, Outer, Later), Until <= Later.
group_closure(Member, Outer, Until) :-
  group_member(Group, Member, Later), group_closure(Group, Outer, Until), Until < Later.
`

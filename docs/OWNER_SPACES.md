# Independent owners

A Chronolog log is one authenticated application owner. Reducer topics are components of that
owner; one signed fact updates the topics of its domain atomically. Distinct logs have distinct
genesis identities, authority, command identities, keys and replay state.

Within one page log, topics form a tree, and one that sets an order or readers begins a domain with all
that is below it ([topics as a tree](TOPIC_TREE.md)). Each domain has its own content label (public or one
key group), its own ordering lane (authored order unless it asks for another) and its own finality policy. An application can therefore
keep collaborative topics open and eventually consistent while a financial or governance domain
becomes final, without splitting into several logs. A domain that needs an order agreed by a
sequencer or a committee uses the `settled-sequence` lane ([sovereign domains](SOVEREIGN_DOMAINS.md)).

## Separate owners

The verified genesis determines the owner identity. Each log has its own session, queue,
authority and CAS grants. Existing CAS log grants apply even when private bodies are physically
deduplicated: knowing a hash or holding another owner's linked object never grants that owner's
private bytes. Reusing the same signed request handle in two logs gives two independent requests.

## Verification

`page-log-declared-content.property.test.ts` checks that a fold reads only the content a fact declares.
The Lean model (`ChronologCore.lean`) proves
abstract properties over arbitrary traces, among them that a write of another key group leaves a fold unchanged. These models
are selected abstractions; they are not a whole-stack refinement proof of a filesystem or VM.

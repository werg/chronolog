//! Chronolog's fixed-epoch adapter to the pinned TiKV Raft production core.
//!
//! Raft chooses an ordered input. Execution and its portable certificate are separate:
//! a committed log entry emits an execution request, never an assertion of execution.
//! See https://raft.github.io/raft.pdf and raft-rs RawNode's Ready contract.

use protobuf::Message as ProtobufMessage;
use raft::{
    Config, GetEntriesContext, RawNode, Ready, Storage, StorageError,
    eraftpb::{Entry, EntryType, HardState, Message, MessageType, Snapshot},
    storage::MemStorage,
};
use serde::{Deserialize, Serialize};
use slog::Logger;

pub type Result<T> = std::result::Result<T, String>;

pub const MAX_CHECKPOINT_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DurableRaftState {
    pub revision: u64,
    pub hard_state: Vec<u8>,
    pub snapshot: Vec<u8>,
    pub entries: Vec<Vec<u8>>,
    pub applied: u64,
    pub outbound_sequence: u64,
    pub outbox: Vec<OutboundIntent>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundIntent {
    pub sequence: u64,
    pub to: u64,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CommittedInput {
    pub index: u64,
    pub term: u64,
    /// Exact canonical interpretation input or proposal descriptor supplied by the common runtime.
    pub value: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PersistedEffects {
    pub outbound: Vec<OutboundIntent>,
    pub execute: Vec<CommittedInput>,
    pub execute_snapshot: Option<CheckpointInput>,
    pub reads: Vec<ReadIndexReady>,
}

/// A quorum-confirmed ReadIndex result. The application still waits for accepted execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadIndexReady {
    pub index: u64,
    pub context: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointInput {
    pub index: u64,
    pub term: u64,
    /// Canonical portable certificate and exact published interpretation value.
    pub anchor: Vec<u8>,
}

/// Atomic safety state and outbound-intent commit. Production adapters must fence this across
/// every process using the identity. Memory storage is only a simulation implementation.
pub trait RaftPersistence {
    fn commit(&mut self, expected_revision: u64, next: &DurableRaftState) -> Result<()>;
}

pub struct RaftHost {
    node: RawNode<CheckpointStorage>,
    durable: DurableRaftState,
    pending: Option<Ready>,
    poisoned: bool,
}

fn encode<M: ProtobufMessage>(value: &M) -> Result<Vec<u8>> {
    value.write_to_bytes().map_err(|error| error.to_string())
}
fn decode<M: ProtobufMessage>(bytes: &[u8]) -> Result<M> {
    M::parse_from_bytes(bytes).map_err(|error| error.to_string())
}

/// MemStorage synthesizes snapshots at *committed*, assuming synchronous application. That
/// is not our execution contract. Only an explicitly verified and durably accepted checkpoint
/// may be served to a lagging peer; its exact portable evidence must travel with the metadata.
struct CheckpointStorage {
    memory: MemStorage,
    checkpoint: Snapshot,
}
impl Storage for CheckpointStorage {
    fn initial_state(&self) -> raft::Result<raft::RaftState> {
        self.memory.initial_state()
    }
    fn entries(
        &self,
        low: u64,
        high: u64,
        max_size: impl Into<Option<u64>>,
        context: GetEntriesContext,
    ) -> raft::Result<Vec<Entry>> {
        self.memory.entries(low, high, max_size, context)
    }
    fn term(&self, index: u64) -> raft::Result<u64> {
        self.memory.term(index)
    }
    fn first_index(&self) -> raft::Result<u64> {
        self.memory.first_index()
    }
    fn last_index(&self) -> raft::Result<u64> {
        self.memory.last_index()
    }
    fn snapshot(&self, request_index: u64, _to: u64) -> raft::Result<Snapshot> {
        if self.checkpoint.is_empty() || self.checkpoint.get_metadata().index < request_index {
            return Err(raft::Error::Store(
                StorageError::SnapshotTemporarilyUnavailable,
            ));
        }
        Ok(self.checkpoint.clone())
    }
}

fn checkpoint_input(snapshot: &Snapshot) -> Result<CheckpointInput> {
    let metadata = snapshot.get_metadata();
    if metadata.index == 0
        || metadata.term == 0
        || metadata.index > 9_007_199_254_740_991
        || metadata.term > 9_007_199_254_740_991
        || snapshot.data.is_empty()
        || snapshot.data.len() > MAX_CHECKPOINT_BYTES
    {
        return Err("invalid certified checkpoint bounds".into());
    }
    Ok(CheckpointInput {
        index: metadata.index,
        term: metadata.term,
        anchor: snapshot.data.to_vec(),
    })
}
fn validate_snapshot(snapshot: &Snapshot, members: &[u64]) -> Result<()> {
    checkpoint_input(snapshot)?;
    let conf = snapshot.get_metadata().get_conf_state();
    let mut voters = conf.voters.to_vec();
    voters.sort_unstable();
    let mut expected = members.to_vec();
    expected.sort_unstable();
    if voters != expected
        || !conf.learners.is_empty()
        || !conf.voters_outgoing.is_empty()
        || !conf.learners_next.is_empty()
        || conf.auto_leave
    {
        return Err("checkpoint changes fixed-epoch committee".into());
    }
    Ok(())
}
/// Extract only structural metadata; the parent must replay and verify the portable anchor.
pub fn checkpoint_from_snapshot(bytes: &[u8]) -> Result<Option<CheckpointInput>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    checkpoint_input(&decode::<Snapshot>(bytes)?).map(Some)
}
pub fn checkpoint_from_message(bytes: &[u8]) -> Result<Option<CheckpointInput>> {
    let message = decode::<Message>(bytes)?;
    if message.get_msg_type() != MessageType::MsgSnapshot {
        return Ok(None);
    }
    checkpoint_input(message.get_snapshot()).map(Some)
}

impl RaftHost {
    fn recovery_storage(
        id: u64,
        members: &[u64],
        durable: &DurableRaftState,
    ) -> Result<CheckpointStorage> {
        if id == 0
            || !members.contains(&id)
            || members.is_empty()
            || members.contains(&0)
            || members
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != members.len()
        {
            return Err("invalid fixed-epoch committee".into());
        }
        let mut previous_sequence = 0;
        for intent in &durable.outbox {
            if intent.sequence <= previous_sequence || intent.sequence > durable.outbound_sequence {
                return Err("invalid durable outbox sequence".into());
            }
            previous_sequence = intent.sequence;
        }
        let checkpoint = if durable.snapshot.is_empty() {
            Snapshot::default()
        } else {
            let checkpoint = decode::<Snapshot>(&durable.snapshot)?;
            validate_snapshot(&checkpoint, members)?;
            checkpoint
        };
        let base = checkpoint.get_metadata().index;
        let hard = if durable.hard_state.is_empty() {
            HardState::default()
        } else {
            decode::<HardState>(&durable.hard_state)?
        };
        let entries = durable
            .entries
            .iter()
            .map(|bytes| decode::<Entry>(bytes))
            .collect::<Result<Vec<_>>>()?;
        let mut last_index = base;
        let mut last_term = checkpoint.get_metadata().term;
        for entry in &entries {
            if entry.index != last_index.checked_add(1).ok_or("log index exhausted")?
                || entry.term == 0
                || entry.term < last_term
                || entry.get_entry_type() != EntryType::EntryNormal
            {
                return Err("invalid durable fixed-epoch log suffix".into());
            }
            last_index = entry.index;
            last_term = entry.term;
        }
        if hard.commit < base
            || hard.commit > last_index
            || durable.applied > hard.commit
            || hard.term < last_term
            || (hard.vote != 0 && !members.contains(&hard.vote))
        {
            return Err("invalid durable hard state or execution watermark".into());
        }
        for intent in &durable.outbox {
            let message = decode::<Message>(&intent.bytes)?;
            if message.from != id || message.to != intent.to || !members.contains(&intent.to) {
                return Err("invalid durable transport context".into());
            }
        }
        let storage = CheckpointStorage {
            memory: MemStorage::new_with_conf_state((members.to_vec(), Vec::<u64>::new())),
            checkpoint: checkpoint.clone(),
        };
        if !checkpoint.is_empty() {
            storage
                .memory
                .wl()
                .apply_snapshot(checkpoint)
                .map_err(|error| error.to_string())?;
        }
        storage
            .memory
            .wl()
            .append(&entries)
            .map_err(|error| error.to_string())?;
        storage.memory.wl().set_hardstate(hard);
        Ok(storage)
    }

    /// Structural recovery validation does not assert application acceptance. The process
    /// adapter uses it before invoking common-runtime validation of a retained checkpoint.
    pub fn validate_recovery(
        id: u64,
        members: &[u64],
        durable: &DurableRaftState,
    ) -> Result<Option<CheckpointInput>> {
        let _ = Self::recovery_storage(id, members, durable)?;
        checkpoint_from_snapshot(&durable.snapshot)
    }

    pub fn recover(id: u64, members: &[u64], durable: DurableRaftState) -> Result<Self> {
        let storage = Self::recovery_storage(id, members, &durable)?;
        if durable.applied < storage.checkpoint.get_metadata().index {
            return Err("accept persisted checkpoint before native recovery".into());
        }
        let config = Config {
            id,
            election_tick: 10,
            heartbeat_tick: 2,
            applied: durable.applied,
            max_size_per_msg: 1024 * 1024,
            max_inflight_msgs: 256,
            check_quorum: true,
            read_only_option: raft::ReadOnlyOption::Safe,
            pre_vote: true,
            ..Default::default()
        };
        config.validate().map_err(|error| error.to_string())?;
        let logger = Logger::root(slog::Discard, slog::o!());
        let node = RawNode::new(&config, storage, &logger).map_err(|error| error.to_string())?;
        Ok(Self {
            node,
            durable,
            pending: None,
            poisoned: false,
        })
    }

    fn writable(&self) -> Result<()> {
        if self.poisoned {
            return Err("host requires recovery after persistence failure".into());
        }
        if self.pending.is_some() {
            return Err("persist pending Ready before another event".into());
        }
        if self.pending_snapshot()?.is_some() {
            return Err("accept pending checkpoint before another event".into());
        }
        Ok(())
    }

    pub fn campaign(&mut self) -> Result<()> {
        self.writable()?;
        self.node.campaign().map_err(|error| error.to_string())
    }

    /// The caller authenticates sender, recipient and epoch before supplying a native message.
    /// Membership cannot change through this API; an epoch handoff constructs another instance.
    fn decoded_received(&self, bytes: &[u8], authenticated_sender: u64) -> Result<Message> {
        self.writable()?;
        let message = decode::<Message>(bytes)?;
        if message.from != authenticated_sender
            || message.to != self.node.raft.id
            || !self
                .node
                .raft
                .prs()
                .conf()
                .voters()
                .contains(authenticated_sender)
        {
            return Err("message authentication context mismatch".into());
        }
        if message
            .entries
            .iter()
            .any(|entry| entry.get_entry_type() != EntryType::EntryNormal)
        {
            return Err("membership changes require epoch handoff".into());
        }
        if message.get_msg_type() == MessageType::MsgSnapshot {
            let members = self
                .node
                .store()
                .initial_state()
                .map_err(|error| error.to_string())?
                .conf_state
                .voters
                .to_vec();
            validate_snapshot(message.get_snapshot(), &members)?;
        }
        Ok(message)
    }
    pub fn received_checkpoint(
        &self,
        bytes: &[u8],
        authenticated_sender: u64,
    ) -> Result<Option<CheckpointInput>> {
        let message = self.decoded_received(bytes, authenticated_sender)?;
        if message.get_msg_type() == MessageType::MsgSnapshot {
            checkpoint_input(message.get_snapshot()).map(Some)
        } else {
            Ok(None)
        }
    }
    pub fn receive(&mut self, bytes: &[u8], authenticated_sender: u64) -> Result<()> {
        let message = self.decoded_received(bytes, authenticated_sender)?;
        self.node.step(message).map_err(|error| error.to_string())
    }

    /// Election jitter is an explicit host event, so replay never observes the core's RNG.
    /// A host chooses a bounded deadline for each election period and records that choice.
    pub fn tick(&mut self, election_timeout_ticks: usize) -> Result<()> {
        self.writable()?;
        if !(10..20).contains(&election_timeout_ticks) {
            return Err("election timeout outside pinned bounds".into());
        }
        self.node
            .raft
            .set_randomized_election_timeout(election_timeout_ticks);
        self.node.tick();
        Ok(())
    }

    /// Proposal bytes name the exact semantic input. This never marks them executed.
    pub fn propose(&mut self, value: Vec<u8>) -> Result<()> {
        self.writable()?;
        if value.is_empty() || value.len() > 1024 * 1024 {
            return Err("proposal size".into());
        }
        self.node
            .propose(Vec::new(), value)
            .map_err(|error| error.to_string())
    }

    /// Quorum-confirmed reads, never a clock-based leader lease. Context is caller-generated
    /// and unique to a live invocation; restart callers issue a new request.
    pub fn read_index(&mut self, context: Vec<u8>) -> Result<()> {
        self.writable()?;
        if context.len() != 32 {
            return Err("read challenge must be 32 bytes".into());
        }
        self.node.read_index(context);
        Ok(())
    }

    pub fn has_ready(&self) -> bool {
        self.pending.is_some()
            || self.node.has_ready()
            || self
                .pending_snapshot()
                .is_ok_and(|checkpoint| checkpoint.is_some())
    }
    pub fn is_leader(&self) -> bool {
        self.node.raft.state == raft::StateRole::Leader
    }
    pub fn term(&self) -> u64 {
        self.node.raft.term
    }
    pub fn durable(&self) -> &DurableRaftState {
        &self.durable
    }
    pub fn committed(&self) -> u64 {
        self.node.raft.raft_log.committed
    }
    pub fn pending_publications(&self) -> &[OutboundIntent] {
        &self.durable.outbox
    }

    pub fn pending_snapshot(&self) -> Result<Option<CheckpointInput>> {
        Ok(checkpoint_from_snapshot(&self.durable.snapshot)?
            .filter(|checkpoint| checkpoint.index > self.durable.applied))
    }
    fn pending_execution(&self) -> Result<Vec<CommittedInput>> {
        let mut execute = Vec::new();
        for bytes in &self.durable.entries {
            let entry = decode::<Entry>(bytes)?;
            if entry.index > self.durable.applied
                && entry.index <= self.committed()
                && !entry.data.is_empty()
            {
                execute.push(CommittedInput {
                    index: entry.index,
                    term: entry.term,
                    value: entry.data.to_vec(),
                });
            }
        }
        Ok(execute)
    }

    /// Plan exact metadata before the parent's certificate/replay validation. No state changes.
    pub fn checkpoint_candidate(&self, index: u64, anchor: Vec<u8>) -> Result<CheckpointInput> {
        self.writable()?;
        if self.node.has_ready() {
            return Err("persist pending Ready before checkpoint".into());
        }
        if index == 0
            || index > self.durable.applied
            || index > self.committed()
            || anchor.is_empty()
            || anchor.len() > MAX_CHECKPOINT_BYTES
        {
            return Err("checkpoint must name an accepted execution within capacity".into());
        }
        let term = self
            .node
            .store()
            .term(index)
            .map_err(|error| error.to_string())?;
        Ok(CheckpointInput {
            index,
            term,
            anchor,
        })
    }

    /// Called only after common-executor/certificate validation of this exact candidate.
    /// Persist the complete anchor and remaining suffix before discarding any old log entry.
    pub fn checkpoint(
        &mut self,
        checkpoint: CheckpointInput,
        persistence: &mut impl RaftPersistence,
    ) -> Result<()> {
        let candidate = self.checkpoint_candidate(checkpoint.index, checkpoint.anchor.clone())?;
        if candidate != checkpoint {
            return Err("checkpoint term mismatch".into());
        }
        let mut snapshot = Snapshot::default();
        snapshot.mut_metadata().index = checkpoint.index;
        snapshot.mut_metadata().term = checkpoint.term;
        snapshot.mut_metadata().set_conf_state(
            self.node
                .store()
                .initial_state()
                .map_err(|error| error.to_string())?
                .conf_state,
        );
        snapshot.data = checkpoint.anchor.into();
        let mut next = self.durable.clone();
        next.snapshot = encode(&snapshot)?;
        next.entries.retain(|bytes| {
            decode::<Entry>(bytes).is_ok_and(|entry| entry.index > checkpoint.index)
        });
        if next == self.durable {
            return Ok(());
        }
        if let Err(error) = self.commit(persistence, next) {
            self.poisoned = true;
            return Err(error);
        }
        self.poisoned = true;
        let storage = self.node.mut_store();
        if storage.checkpoint.get_metadata().index < checkpoint.index {
            storage
                .memory
                .wl()
                .apply_snapshot(snapshot.clone())
                .map_err(|error| error.to_string())?;
            let suffix = self
                .durable
                .entries
                .iter()
                .map(|bytes| decode::<Entry>(bytes))
                .collect::<Result<Vec<_>>>()?;
            storage
                .memory
                .wl()
                .append(&suffix)
                .map_err(|error| error.to_string())?;
            storage
                .memory
                .wl()
                .set_hardstate(decode(&self.durable.hard_state)?);
        }
        storage.checkpoint = snapshot;
        self.poisoned = false;
        Ok(())
    }

    /// The portable checkpoint has now been durably adopted by the common runtime. Its
    /// acceptance watermark is a separate strict transaction from receipt/persistence.
    pub fn snapshot_executed(
        &mut self,
        index: u64,
        persistence: &mut impl RaftPersistence,
    ) -> Result<()> {
        if self.poisoned || self.pending.is_some() {
            return Err("host requires persisted recovery".into());
        }
        let checkpoint =
            checkpoint_from_snapshot(&self.durable.snapshot)?.ok_or("no persisted checkpoint")?;
        if checkpoint.index != index {
            return Err("checkpoint execution position mismatch".into());
        }
        if index <= self.durable.applied {
            return Ok(());
        }
        let mut next = self.durable.clone();
        next.applied = index;
        if let Err(error) = self.commit(persistence, next) {
            self.poisoned = true;
            return Err(error);
        }
        self.node.advance_apply_to(index);
        Ok(())
    }

    fn stage_entries(next: &mut DurableRaftState, entries: &[Entry]) -> Result<()> {
        if let Some(first) = entries.first() {
            let existing = next
                .entries
                .iter()
                .map(|bytes| decode::<Entry>(bytes))
                .collect::<Result<Vec<_>>>()?;
            next.entries = existing
                .into_iter()
                .filter(|entry| entry.index < first.index)
                .map(|entry| encode(&entry))
                .collect::<Result<Vec<_>>>()?;
            next.entries
                .extend(entries.iter().map(encode).collect::<Result<Vec<_>>>()?);
        }
        Ok(())
    }

    /// Raft traffic is lossy: the core retransmits whatever a peer has not acknowledged, so a
    /// newer message to a peer supersedes its undelivered older one (heartbeats, appends,
    /// votes, responses) and the outbox stays bounded however long a peer is unreachable.
    /// Two kinds are not retransmitted on their own and are kept: a snapshot, until a newer
    /// snapshot to the same peer (its leader waits for it), and read-index requests and
    /// responses, each carrying a distinct caller context.
    fn stage_messages(
        next: &mut DurableRaftState,
        messages: Vec<Message>,
    ) -> Result<Vec<OutboundIntent>> {
        let retained = |kind: MessageType| {
            matches!(
                kind,
                MessageType::MsgReadIndex | MessageType::MsgReadIndexResp
            )
        };
        let mut outbound = Vec::new();
        let mut sequence = next.outbound_sequence;
        for message in messages {
            let kind = message.get_msg_type();
            if !retained(kind) {
                next.outbox.retain(|old| {
                    old.to != message.to
                        || decode::<Message>(&old.bytes).is_ok_and(|old| {
                            let old = old.get_msg_type();
                            retained(old)
                                || (old == MessageType::MsgSnapshot
                                    && kind != MessageType::MsgSnapshot)
                        })
                });
                outbound.retain(|old: &OutboundIntent| {
                    next.outbox.iter().any(|kept| kept.sequence == old.sequence)
                });
            }
            sequence = sequence.checked_add(1).ok_or("outbox sequence exhausted")?;
            let intent = OutboundIntent {
                sequence,
                to: message.to,
                bytes: encode(&message)?,
            };
            next.outbox.push(intent.clone());
            outbound.push(intent);
        }
        next.outbound_sequence = sequence;
        Ok(outbound)
    }

    fn commit(
        &mut self,
        persistence: &mut impl RaftPersistence,
        mut next: DurableRaftState,
    ) -> Result<()> {
        next.revision = self
            .durable
            .revision
            .checked_add(1)
            .ok_or("journal exhausted")?;
        persistence.commit(self.durable.revision, &next)?;
        self.durable = next;
        Ok(())
    }

    /// Persists both Ready phases before returning dependent network or execution effects.
    /// If either transaction fails the instance is fenced until recovered from the journal.
    pub fn persist_ready(
        &mut self,
        persistence: &mut impl RaftPersistence,
    ) -> Result<PersistedEffects> {
        if self.poisoned {
            return Err("host requires recovery".into());
        }
        if self.pending_snapshot()?.is_some() || (self.pending.is_none() && !self.node.has_ready())
        {
            return Ok(PersistedEffects {
                outbound: Vec::new(),
                execute: self.pending_execution()?,
                execute_snapshot: self.pending_snapshot()?,
                reads: Vec::new(),
            });
        }
        let mut ready = self.pending.take().unwrap_or_else(|| self.node.ready());
        let reads = ready
            .take_read_states()
            .into_iter()
            .map(|read| ReadIndexReady {
                index: read.index,
                context: read.request_ctx,
            })
            .collect();
        let mut next = self.durable.clone();
        let snapshot = ready.snapshot().clone();
        if !snapshot.is_empty() {
            next.snapshot = encode(&snapshot)?;
            next.entries.retain(|bytes| {
                decode::<Entry>(bytes)
                    .is_ok_and(|entry| entry.index > snapshot.get_metadata().index)
            });
        }
        Self::stage_entries(&mut next, ready.entries())?;
        if let Some(hard) = ready.hs() {
            next.hard_state = encode(hard)?;
        }
        let mut messages = ready.take_messages();
        messages.extend(ready.take_persisted_messages());
        let mut outbound = Self::stage_messages(&mut next, messages)?;
        let _ = ready.take_committed_entries();
        if let Err(error) = self.commit(persistence, next) {
            self.pending = Some(ready);
            self.poisoned = true;
            return Err(error);
        }
        self.poisoned = true;
        let storage = self.node.mut_store();
        if !snapshot.is_empty() {
            storage
                .memory
                .wl()
                .apply_snapshot(snapshot.clone())
                .map_err(|error| error.to_string())?;
            storage.checkpoint = snapshot;
        }
        storage
            .memory
            .wl()
            .append(ready.entries())
            .map_err(|error| error.to_string())?;
        if let Some(hard) = ready.hs() {
            storage.memory.wl().set_hardstate(hard.clone());
        }
        let mut light = self.node.advance_append(ready);
        let mut next = self.durable.clone();
        if let Some(commit) = light.commit_index() {
            let mut hard = self
                .node
                .store()
                .initial_state()
                .map_err(|error| error.to_string())?
                .hard_state;
            hard.commit = commit;
            next.hard_state = encode(&hard)?;
        }
        let later = Self::stage_messages(&mut next, light.take_messages())?;
        let _ = light.take_committed_entries();
        if next != self.durable {
            if let Err(error) = self.commit(persistence, next) {
                self.poisoned = true;
                return Err(error);
            }
            if !self.durable.hard_state.is_empty() {
                self.node
                    .mut_store()
                    .memory
                    .wl()
                    .set_hardstate(decode(&self.durable.hard_state)?);
            }
        }
        outbound.extend(later);
        // A later message of the same Ready may have superseded an earlier one.
        outbound.retain(|intent| {
            self.durable
                .outbox
                .iter()
                .any(|kept| kept.sequence == intent.sequence)
        });
        let effects = PersistedEffects {
            outbound,
            execute: self.pending_execution()?,
            execute_snapshot: self.pending_snapshot()?,
            reads,
        };
        self.poisoned = false;
        Ok(effects)
    }

    /// Retire an acknowledged transport record without reusing its durable sequence.
    /// A lost acknowledgment safely repeats the same previously persisted message.
    pub fn acknowledge(
        &mut self,
        sequence: u64,
        persistence: &mut impl RaftPersistence,
    ) -> Result<()> {
        self.writable()?;
        if sequence == 0 || sequence > self.durable.outbound_sequence {
            return Err("unknown outbound sequence".into());
        }
        if !self
            .durable
            .outbox
            .iter()
            .any(|intent| intent.sequence == sequence)
        {
            return Ok(());
        }
        let mut next = self.durable.clone();
        next.outbox.retain(|intent| intent.sequence != sequence);
        if let Err(error) = self.commit(persistence, next) {
            self.poisoned = true;
            return Err(error);
        }
        Ok(())
    }

    /// Called only after common-executor validation and durable execution/attestation intent.
    /// An engine acknowledgment or leader role never calls this on its own.
    pub fn executed(&mut self, index: u64, persistence: &mut impl RaftPersistence) -> Result<()> {
        self.writable()?;
        if index < self.durable.applied || index > self.committed() {
            return Err("execution position not committed".into());
        }
        for bytes in &self.durable.entries {
            let entry = decode::<Entry>(bytes)?;
            if entry.index > self.durable.applied && entry.index < index && !entry.data.is_empty() {
                return Err("execution prefix gap".into());
            }
        }
        let mut next = self.durable.clone();
        next.applied = index;
        if let Err(error) = self.commit(persistence, next) {
            self.poisoned = true;
            return Err(error);
        }
        self.node.advance_apply_to(index);
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
pub struct MemoryRaftJournal(pub DurableRaftState);
impl RaftPersistence for MemoryRaftJournal {
    fn commit(&mut self, expected_revision: u64, next: &DurableRaftState) -> Result<()> {
        if self.0.revision != expected_revision {
            return Err("fenced journal revision".into());
        }
        self.0 = next.clone();
        Ok(())
    }
}

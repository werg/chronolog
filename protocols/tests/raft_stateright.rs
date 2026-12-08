//! Stateright explores the actual raft-rs core through the production RaftHost adapter.
//! Bound: three replicas, one proposed value, one crash, one duplicate, six scheduled events.
//! This is a bounded safety check; no unbounded liveness claim is made.
use chronolog_consensus_cores::raft::{
    DurableRaftState, MemoryRaftJournal, OutboundIntent, RaftHost,
};
use protobuf::Message as _;
use raft::eraftpb::{Entry, HardState, Message, MessageType};
use stateright::{Checker, Model, Property};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MEMBERS: [u64; 3] = [1, 2, 3];
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Event {
    Campaign,
    Propose(Vec<u8>),
    Receive(u64, Vec<u8>),
    Persist,
    Crash,
}

fn replay(id: u64, events: &[Event]) -> (RaftHost, MemoryRaftJournal, Vec<OutboundIntent>) {
    let mut journal = MemoryRaftJournal::default();
    let mut host = RaftHost::recover(id, &MEMBERS, journal.0.clone()).unwrap();
    let mut output = Vec::new();
    for event in events {
        output.clear();
        match event {
            Event::Campaign => host.campaign().unwrap(),
            Event::Propose(bytes) => host.propose(bytes.clone()).unwrap(),
            Event::Receive(from, bytes) => host.receive(bytes, *from).unwrap(),
            Event::Persist => output = host.persist_ready(&mut journal).unwrap().outbound,
            Event::Crash => host = RaftHost::recover(id, &MEMBERS, journal.0.clone()).unwrap(),
        }
    }
    (host, journal, output)
}

fn key(from: u64, intent: &OutboundIntent) -> (u64, u64, u64, Vec<u8>) {
    (from, intent.sequence, intent.to, intent.bytes.clone())
}
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct State {
    events: Vec<Vec<Event>>,
    durable: Vec<DurableRaftState>,
    /// Every outbound intent each node has ever durably committed. Superseded intents leave
    /// the outbox, but a publication must still have been durable when it was released.
    committed: BTreeSet<(u64, u64, u64, Vec<u8>)>,
    network: Vec<(u64, OutboundIntent)>,
    steps: usize,
    crashed: bool,
    duplicated: bool,
}
impl State {
    fn new() -> Self {
        Self {
            events: vec![Vec::new(); 3],
            durable: vec![DurableRaftState::default(); 3],
            committed: BTreeSet::new(),
            network: Vec::new(),
            steps: 0,
            crashed: false,
            duplicated: false,
        }
    }
    fn event(&mut self, node: usize, event: Event) {
        self.events[node].push(event);
        let (_, journal, output) = replay(MEMBERS[node], &self.events[node]);
        self.committed.extend(
            journal
                .0
                .outbox
                .iter()
                .map(|intent| key(MEMBERS[node], intent)),
        );
        assert!(
            output
                .iter()
                .all(|intent| journal.0.outbox.contains(intent)),
            "released intents are in the committed outbox"
        );
        self.durable[node] = journal.0;
        self.network
            .extend(output.into_iter().map(|message| (MEMBERS[node], message)));
    }
    fn flush(&mut self) {
        for _ in 0..1000 {
            let mut work = false;
            for (node, _) in MEMBERS.iter().enumerate() {
                if replay(MEMBERS[node], &self.events[node]).0.has_ready() {
                    self.event(node, Event::Persist);
                    work = true;
                }
            }
            if !self.network.is_empty() {
                let (from, message) = self.network.remove(0);
                self.event(
                    (message.to - 1) as usize,
                    Event::Receive(from, message.bytes),
                );
                work = true;
            }
            if !work {
                return;
            }
        }
        panic!("simulation did not quiesce")
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Action {
    Persist(usize),
    Deliver(usize),
    Drop(usize),
    Duplicate(usize),
    Crash(usize),
}
struct ProductionRaftModel;
impl Model for ProductionRaftModel {
    type State = State;
    type Action = Action;
    fn init_states(&self) -> Vec<State> {
        let mut state = State::new();
        state.event(0, Event::Campaign);
        state.flush();
        assert!(replay(1, &state.events[0]).0.is_leader());
        state.event(0, Event::Propose(b"exact-interpretation-cut".to_vec()));
        state.event(0, Event::Persist);
        vec![state]
    }
    fn actions(&self, state: &State, actions: &mut Vec<Action>) {
        if state.steps >= 6 {
            return;
        }
        let ready: Vec<bool> = (0..3)
            .map(|node| replay(MEMBERS[node], &state.events[node]).0.has_ready())
            .collect();
        for (node, pending) in ready.iter().enumerate() {
            if *pending {
                actions.push(Action::Persist(node));
            }
            if !state.crashed {
                actions.push(Action::Crash(node));
            }
        }
        for (index, (_, message)) in state.network.iter().enumerate() {
            if !ready[(message.to - 1) as usize] {
                actions.push(Action::Deliver(index));
            }
            actions.push(Action::Drop(index));
            if !state.duplicated && state.network.len() < 5 {
                actions.push(Action::Duplicate(index));
            }
        }
    }
    fn next_state(&self, state: &State, action: Action) -> Option<State> {
        let mut next = state.clone();
        next.steps += 1;
        match action {
            Action::Persist(node) => next.event(node, Event::Persist),
            Action::Deliver(index) => {
                let (from, message) = next.network.remove(index);
                next.event(
                    (message.to - 1) as usize,
                    Event::Receive(from, message.bytes),
                );
            }
            Action::Drop(index) => {
                next.network.remove(index);
            }
            Action::Duplicate(index) => {
                next.network.push(next.network[index].clone());
                next.duplicated = true;
            }
            Action::Crash(node) => {
                next.event(node, Event::Crash);
                next.crashed = true;
            }
        }
        Some(next)
    }
    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always("committed prefixes agree", |_, state| {
                let mut entries = BTreeMap::<u64, Vec<u8>>::new();
                for durable in &state.durable {
                    let commit = HardState::parse_from_bytes(&durable.hard_state)
                        .unwrap()
                        .commit;
                    for bytes in &durable.entries {
                        let entry = Entry::parse_from_bytes(bytes).unwrap();
                        if entry.index <= commit
                            && let Some(previous) = entries.insert(entry.index, entry.data.to_vec())
                            && previous != entry.data
                        {
                            return false;
                        }
                    }
                }
                true
            }),
            Property::<Self>::always("publication has a durable outbound intent", |_, state| {
                state
                    .network
                    .iter()
                    .all(|(from, message)| state.committed.contains(&key(*from, message)))
            }),
            Property::<Self>::always(
                "undelivered raft traffic holds one superseding intent per peer",
                |_, state| {
                    state.durable.iter().all(|durable| {
                        let mut peers = BTreeSet::new();
                        durable.outbox.iter().all(|intent| {
                            let kind = Message::parse_from_bytes(&intent.bytes)
                                .unwrap()
                                .get_msg_type();
                            matches!(
                                kind,
                                MessageType::MsgSnapshot
                                    | MessageType::MsgReadIndex
                                    | MessageType::MsgReadIndexResp
                            ) || peers.insert(intent.to)
                        })
                    })
                },
            ),
        ]
    }
}

#[test]
fn stateright_checks_production_raft_and_persistence_adapter() {
    let checker = ProductionRaftModel.checker().threads(2).spawn_bfs().join();
    checker.assert_properties();
    assert!(checker.unique_state_count() > 100);
    println!(
        "Raft production-core bounded exploration: {} unique states, depth {}",
        checker.unique_state_count(),
        checker.max_depth()
    );
}

#[test]
fn production_core_elects_replicates_and_recovers_committed_input() {
    let mut state = State::new();
    state.event(0, Event::Campaign);
    state.flush();
    state.event(0, Event::Propose(b"canonical-input-1".to_vec()));
    state.flush();
    for (node, _) in MEMBERS.iter().enumerate() {
        let (host, _, _) = replay(MEMBERS[node], &state.events[node]);
        assert!(host.committed() >= 2);
    }
    state.event(0, Event::Crash);
    state.event(1, Event::Campaign);
    state.flush();
    assert!(replay(2, &state.events[1]).0.is_leader());
    state.event(1, Event::Propose(b"canonical-input-2".to_vec()));
    state.flush();
    let committed: Vec<Vec<Vec<u8>>> = state
        .durable
        .iter()
        .map(|durable| {
            let hard = HardState::parse_from_bytes(&durable.hard_state).unwrap();
            durable
                .entries
                .iter()
                .map(|bytes| Entry::parse_from_bytes(bytes).unwrap())
                .filter(|entry| entry.index <= hard.commit && !entry.data.is_empty())
                .map(|entry| entry.data.to_vec())
                .collect()
        })
        .collect();
    assert!(
        committed.iter().all(|entries| entries
            == &vec![b"canonical-input-1".to_vec(), b"canonical-input-2".to_vec()])
    );
}

#[test]
fn failed_durable_transition_releases_no_messages() {
    struct Fails;
    impl chronolog_consensus_cores::raft::RaftPersistence for Fails {
        fn commit(&mut self, _: u64, _: &DurableRaftState) -> Result<(), String> {
            Err("disk failure".into())
        }
    }
    let mut host = RaftHost::recover(1, &MEMBERS, DurableRaftState::default()).unwrap();
    host.campaign().unwrap();
    assert!(host.persist_ready(&mut Fails).is_err());
    assert!(host.pending_publications().is_empty());
    assert!(host.campaign().is_err());
}

#[test]
fn reordering_and_duplicates_use_the_production_engine() {
    let mut state = State::new();
    state.event(0, Event::Campaign);
    state.flush();
    state.event(0, Event::Propose(b"one".to_vec()));
    state.event(0, Event::Persist);
    let mut queue: VecDeque<_> = state.network.drain(..).rev().collect();
    for _ in 0..200 {
        if let Some((from, message)) = queue.pop_front() {
            let node = (message.to - 1) as usize;
            state.event(node, Event::Receive(from, message.bytes.clone()));
            state.event(node, Event::Persist);
            state.event(node, Event::Receive(from, message.bytes));
            state.event(node, Event::Persist);
            queue.extend(state.network.drain(..));
        } else {
            break;
        }
    }
    state.flush();
    for durable in &state.durable {
        assert!(
            HardState::parse_from_bytes(&durable.hard_state)
                .unwrap()
                .commit
                >= 2
        );
    }
}

#[test]
fn explicit_election_jitter_replays_identical_engine_effects() {
    fn trace() -> Vec<(DurableRaftState, Vec<OutboundIntent>)> {
        let mut journal = MemoryRaftJournal::default();
        let mut host = RaftHost::recover(1, &MEMBERS, journal.0.clone()).unwrap();
        let mut output = Vec::new();
        for _ in 0..40 {
            host.tick(13).unwrap();
            let effects = host.persist_ready(&mut journal).unwrap();
            output.push((journal.0.clone(), effects.outbound));
        }
        output
    }
    let first = trace();
    assert!(first.iter().any(|(_, outbound)| !outbound.is_empty()));
    assert_eq!(first, trace());
}

#[test]
fn execution_watermark_cannot_skip_a_committed_application_input() {
    let mut journal = MemoryRaftJournal::default();
    let mut host = RaftHost::recover(1, &[1], journal.0.clone()).unwrap();
    host.campaign().unwrap();
    host.persist_ready(&mut journal).unwrap();
    host.propose(b"first".to_vec()).unwrap();
    let first = host.persist_ready(&mut journal).unwrap().execute[0].index;
    host.propose(b"second".to_vec()).unwrap();
    let second = host
        .persist_ready(&mut journal)
        .unwrap()
        .execute
        .last()
        .unwrap()
        .index;
    assert!(
        host.executed(second, &mut journal)
            .unwrap_err()
            .contains("prefix gap")
    );
    host.executed(first, &mut journal).unwrap();
    host.executed(second, &mut journal).unwrap();
    assert_eq!(journal.0.applied, second);
}

#[test]
fn acknowledged_outbox_is_bounded_across_lifetime_and_recovery() {
    let mut store = MemoryRaftJournal::default();
    let mut host = RaftHost::recover(1, &MEMBERS, store.0.clone()).unwrap();
    let mut highest = 0;
    for event in 0..4100 {
        host.campaign().unwrap();
        let effects = host.persist_ready(&mut store).unwrap();
        for intent in effects.outbound {
            assert!(intent.sequence > highest);
            highest = intent.sequence;
            host.acknowledge(intent.sequence, &mut store).unwrap();
            // Lost final delivery acknowledgments can repeat without changing the counter.
            host.acknowledge(intent.sequence, &mut store).unwrap();
        }
        assert!(host.pending_publications().is_empty());
        if event % 100 == 0 {
            host = RaftHost::recover(1, &MEMBERS, store.0.clone()).unwrap();
        }
    }
    assert!(highest > 4096);
    assert_eq!(store.0.outbound_sequence, highest);
    assert!(store.0.outbox.is_empty());
}

//! Real raft-rs state transfer after certified log compaction. These tests exercise the
//! strict host boundary; portable crypto/replay is exercised by @chronolog/verify.
use chronolog_consensus_cores::raft::{
    CheckpointInput, DurableRaftState, MemoryRaftJournal, RaftHost, RaftPersistence,
    checkpoint_from_message, checkpoint_from_snapshot,
};
use protobuf::Message as _;
use raft::eraftpb::{Message, MessageType, Snapshot};
use std::collections::VecDeque;

const MEMBERS: [u64; 3] = [1, 2, 3];
fn drain(
    nodes: &mut [RaftHost],
    stores: &mut [MemoryRaftJournal],
    third_online: bool,
    snapshots: &mut Vec<CheckpointInput>,
) {
    let mut network = VecDeque::new();
    for _ in 0..2000 {
        let mut work = false;
        for i in 0..nodes.len() {
            if !nodes[i].has_ready() {
                continue;
            }
            let effects = nodes[i].persist_ready(&mut stores[i]).unwrap();
            if let Some(checkpoint) = effects.execute_snapshot {
                assert!(stores[i].0.applied < checkpoint.index);
                assert!(nodes[i].campaign().is_err());
                assert!(nodes[i].executed(checkpoint.index, &mut stores[i]).is_err());
                assert!(RaftHost::recover((i + 1) as u64, &MEMBERS, stores[i].0.clone()).is_err());
                snapshots.push(checkpoint.clone());
                // The independent common runtime has verified and durably accepted the
                // exact portable anchor before releasing this application acknowledgment.
                nodes[i]
                    .snapshot_executed(checkpoint.index, &mut stores[i])
                    .unwrap();
            }
            for entry in effects.execute {
                nodes[i].executed(entry.index, &mut stores[i]).unwrap();
            }
            for message in effects.outbound {
                network.push_back(((i + 1) as u64, message.to, message.bytes));
                nodes[i]
                    .acknowledge(message.sequence, &mut stores[i])
                    .unwrap();
            }
            work = true;
        }
        if let Some((from, to, bytes)) = network.pop_front() {
            if third_online || (from != 3 && to != 3) {
                nodes[(to - 1) as usize].receive(&bytes, from).unwrap();
            }
            work = true;
        }
        if !work {
            return;
        }
    }
    panic!("native Raft did not quiesce");
}

#[test]
fn lagging_follower_receives_the_actual_certified_snapshot_after_log_compaction() {
    let mut stores = vec![MemoryRaftJournal::default(); 3];
    let mut nodes: Vec<_> = MEMBERS
        .iter()
        .map(|id| RaftHost::recover(*id, &MEMBERS, DurableRaftState::default()).unwrap())
        .collect();
    let mut snapshots = Vec::new();
    nodes[0].campaign().unwrap();
    drain(&mut nodes, &mut stores, true, &mut snapshots);
    assert!(nodes[0].is_leader());
    for n in 0..8 {
        nodes[0]
            .propose(format!("exact-published-interpretation-{n}").into_bytes())
            .unwrap();
        drain(&mut nodes, &mut stores, false, &mut snapshots);
    }
    let index = stores[0].0.applied;
    assert!(index > stores[2].0.applied);
    let anchor = b"canonical-portable-checkpoint-with-real-runtime-validation-at-parent".to_vec();
    let checkpoint = nodes[0]
        .checkpoint_candidate(index, anchor.clone())
        .unwrap();
    nodes[0]
        .checkpoint(checkpoint.clone(), &mut stores[0])
        .unwrap();
    assert!(stores[0].0.entries.is_empty());
    assert_eq!(
        checkpoint_from_snapshot(&stores[0].0.snapshot).unwrap(),
        Some(checkpoint.clone())
    );
    let compacted = stores[0].0.clone();
    assert!(RaftHost::recover(1, &MEMBERS, compacted.clone()).is_ok());

    // A genuine heartbeat exchange makes the follower active again. Its missing prefix
    // must be served from the retained certified snapshot, never synthesized at commit.
    for _ in 0..10 {
        nodes[0].tick(13).unwrap();
        drain(&mut nodes, &mut stores, true, &mut snapshots);
        if stores[2].0.applied == index {
            break;
        }
    }
    assert_eq!(snapshots, vec![checkpoint]);
    assert_eq!(stores[2].0.applied, index);
    assert_eq!(
        checkpoint_from_snapshot(&stores[2].0.snapshot)
            .unwrap()
            .unwrap()
            .anchor,
        anchor
    );
    assert!(stores[2].0.entries.is_empty());
    nodes[2] = RaftHost::recover(3, &MEMBERS, stores[2].0.clone()).unwrap();
    nodes[0].propose(b"after-checkpoint".to_vec()).unwrap();
    drain(&mut nodes, &mut stores, true, &mut snapshots);
    assert!(stores.iter().all(|store| store.0.applied == index + 1));

    let mut corrupt = compacted.clone();
    let mut snapshot = Snapshot::parse_from_bytes(&corrupt.snapshot).unwrap();
    snapshot.mut_metadata().mut_conf_state().voters = vec![1, 2, 99];
    corrupt.snapshot = snapshot.write_to_bytes().unwrap();
    assert!(
        RaftHost::validate_recovery(1, &MEMBERS, &corrupt)
            .unwrap_err()
            .contains("committee")
    );
    let mut corrupt = compacted;
    corrupt.applied += 1;
    assert!(RaftHost::validate_recovery(1, &MEMBERS, &corrupt).is_err());
}

#[test]
fn compaction_lost_ack_recovers_exact_anchor_and_cannot_skip_unexecuted_state() {
    struct LostAck(MemoryRaftJournal);
    impl RaftPersistence for LostAck {
        fn commit(&mut self, expected: u64, next: &DurableRaftState) -> Result<(), String> {
            self.0.commit(expected, next)?;
            Err("lost strict acknowledgment".into())
        }
    }
    let mut store = MemoryRaftJournal::default();
    let mut node = RaftHost::recover(1, &[1], store.0.clone()).unwrap();
    node.campaign().unwrap();
    node.persist_ready(&mut store).unwrap();
    node.propose(b"candidate".to_vec()).unwrap();
    let entry = node.persist_ready(&mut store).unwrap().execute[0].clone();
    assert!(node.checkpoint_candidate(entry.index, vec![1]).is_err());
    node.executed(entry.index, &mut store).unwrap();
    let checkpoint = node
        .checkpoint_candidate(entry.index, vec![1, 2, 3])
        .unwrap();
    let mut lost = LostAck(store);
    assert!(
        node.checkpoint(checkpoint.clone(), &mut lost)
            .unwrap_err()
            .contains("lost")
    );
    assert!(node.campaign().unwrap_err().contains("recovery"));
    assert!(lost.0.0.entries.is_empty());
    let recovered = RaftHost::recover(1, &[1], lost.0.0.clone()).unwrap();
    assert_eq!(
        checkpoint_from_snapshot(&recovered.durable().snapshot).unwrap(),
        Some(checkpoint)
    );
}

#[test]
fn snapshot_message_requires_exact_fixed_epoch_metadata_and_application_evidence() {
    let mut snapshot = Snapshot::default();
    snapshot.mut_metadata().index = 7;
    snapshot.mut_metadata().term = 2;
    snapshot.mut_metadata().mut_conf_state().voters = MEMBERS.to_vec();
    snapshot.data = vec![9, 8, 7].into();
    let mut message = Message::default();
    message.set_msg_type(MessageType::MsgSnapshot);
    message.from = 1;
    message.to = 3;
    message.term = 3;
    message.set_snapshot(snapshot.clone());
    let bytes = message.write_to_bytes().unwrap();
    assert_eq!(
        checkpoint_from_message(&bytes).unwrap().unwrap().anchor,
        vec![9, 8, 7]
    );
    let mut node = RaftHost::recover(3, &MEMBERS, DurableRaftState::default()).unwrap();
    assert!(node.receive(&bytes, 2).is_err());
    snapshot.mut_metadata().mut_conf_state().learners.push(4);
    message.set_snapshot(snapshot);
    assert!(
        node.receive(&message.write_to_bytes().unwrap(), 1)
            .unwrap_err()
            .contains("committee")
    );
}

/// Runs live members to quiescence. Traffic to the dead member is never delivered or
/// acknowledged, exactly like a peer that never comes back.
fn pump_without(dead: u64, nodes: &mut [RaftHost], stores: &mut [MemoryRaftJournal]) {
    let mut network = VecDeque::new();
    for _ in 0..10_000 {
        let mut work = false;
        for i in 0..nodes.len() {
            if (i + 1) as u64 == dead || !nodes[i].has_ready() {
                continue;
            }
            let effects = nodes[i].persist_ready(&mut stores[i]).unwrap();
            for entry in effects.execute {
                nodes[i].executed(entry.index, &mut stores[i]).unwrap();
            }
            for message in effects.outbound {
                if message.to != dead {
                    network.push_back(((i + 1) as u64, message.to, message.bytes));
                    nodes[i]
                        .acknowledge(message.sequence, &mut stores[i])
                        .unwrap();
                }
            }
            work = true;
        }
        if let Some((from, to, bytes)) = network.pop_front() {
            nodes[(to - 1) as usize].receive(&bytes, from).unwrap();
            work = true;
        }
        if !work {
            return;
        }
    }
    panic!("live Raft members did not quiesce");
}

#[test]
fn dead_follower_cannot_stall_the_leader_however_much_traffic_it_misses() {
    let mut stores = vec![MemoryRaftJournal::default(); 3];
    let mut nodes: Vec<_> = MEMBERS
        .iter()
        .map(|id| RaftHost::recover(*id, &MEMBERS, DurableRaftState::default()).unwrap())
        .collect();
    nodes[0].campaign().unwrap();
    pump_without(3, &mut nodes, &mut stores);
    assert!(nodes[0].is_leader());
    let mut proposals = 0u64;
    let mut iteration = 0u64;
    // Well past the 4096 undelivered intents that used to stop the leader.
    while stores[0].0.outbound_sequence <= 3 * 4096 {
        iteration += 1;
        nodes[0].tick(13).unwrap();
        if iteration.is_multiple_of(8) {
            proposals += 1;
            nodes[0]
                .propose(format!("input-{proposals}").into_bytes())
                .unwrap();
        }
        pump_without(3, &mut nodes, &mut stores);
        assert!(nodes[0].is_leader());
        // Undelivered traffic is superseded, never accumulated.
        let to_dead: Vec<_> = stores[0]
            .0
            .outbox
            .iter()
            .map(|intent| Message::parse_from_bytes(&intent.bytes).unwrap())
            .filter(|message| message.to == 3)
            .collect();
        assert!(to_dead.len() <= 1, "{to_dead:?}");
        assert!(stores[0].0.outbox.len() <= 2);
    }
    assert!(proposals > 100);
    let committed = stores[0].0.applied;
    assert!(committed > proposals, "{committed} <= {proposals}");
    assert_eq!(stores[1].0.applied, committed);
    assert_eq!(stores[2].0.applied, 0);
    // The member that comes back catches up from the leader's retransmissions.
    nodes[0].tick(13).unwrap();
    for _ in 0..64 {
        nodes[0].tick(13).unwrap();
        drain(&mut nodes, &mut stores, true, &mut Vec::new());
        if stores[2].0.applied == committed {
            break;
        }
    }
    assert_eq!(stores[2].0.applied, committed);
}

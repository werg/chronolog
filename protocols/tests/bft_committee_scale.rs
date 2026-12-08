//! A large committee's height can run many rounds before it decides. The safety transcript
//! keeps every round of the active height, so its budget must grow with the committee.
use chronolog_consensus_cores::bft::*;
use chronolog_consensus_cores::bft_wire::*;
use malachite_core_types::{
    Height, NilOrVal, Round, SignedMessage, SignedProposal, SignedVote, Timeout, TimeoutKind,
    Validity,
};
use serde_json::{Value, json};

const COMMITTEE: u64 = 64;
const ROUNDS: u32 = 20;
const NODE: u64 = COMMITTEE; // proposes only in round 63

struct Accept;
impl BftVerification<WireContext> for Accept {
    fn authenticate_proposal(&self, _: &SignedProposal<WireContext>, _: &Member) -> bool {
        true
    }
    fn authenticate_vote(&self, _: &SignedVote<WireContext>, _: &Member) -> bool {
        true
    }
    fn validate_value(&self, _: BlockHeight, _: &ProtocolValue) -> Result<Validity, BftError> {
        Ok(Validity::Valid)
    }
}

fn value() -> ProtocolValue {
    serde_json::from_value(json!({"id":"11".repeat(32),"purpose":{"kind":"application"}})).unwrap()
}
fn authentication(sender: u64) -> Authentication {
    serde_json::from_value(json!({"sender": sender})).unwrap()
}
/// The size of an original signed consensus transport: ML-DSA-65 sender key and signature
/// in hex, around the message body it signs.
fn production_envelope(body: &Message) -> Value {
    json!({
        "message": {"body": body, "contract": "ab".repeat(32), "epoch": 0,
            "format": "chronolog-consensus-transport/v1", "kind": "bft", "recipient": null,
            "sender": "cd".repeat(1952), "slot": "native/4294967296"},
        "signature": "ef".repeat(3309),
    })
}

struct Replica {
    host: BftHost<WireContext>,
    journal: MemoryBftJournal<WireContext>,
}
impl Replica {
    fn step(&mut self, event: BftEvent<WireContext>) {
        WireState::capture(&self.host)
            .ensure_operational(COMMITTEE as usize)
            .expect("transcript budget admits the next input");
        self.host
            .step(event, &Accept, &mut self.journal)
            .expect("input applies");
    }
    fn timeout(&mut self, round: u32, kind: TimeoutKind) {
        let timeout = Timeout::new(Round::new(round), kind);
        assert!(
            self.host
                .scheduled()
                .contains(&(BlockHeight::INITIAL, timeout)),
            "round {round} {kind:?} timer scheduled"
        );
        self.step(BftEvent::Timeout(BlockHeight::INITIAL, timeout));
    }
    fn votes(&mut self, round: u32, vote_type: VotePhase, id: NilOrVal<Digest>) {
        for sender in 1..=COMMITTEE {
            let vote = VoteRecord {
                height: BlockHeight::INITIAL,
                round,
                vote_type,
                id: id.clone(),
                sender: Peer(sender),
            };
            self.step(BftEvent::Vote(SignedMessage::new(
                vote,
                authentication(sender),
            )));
        }
    }
}

#[test]
fn sixty_four_member_committee_runs_twenty_rounds_of_one_height_without_stalling() {
    let members = Members::from_peers((1..=COMMITTEE).map(Peer).collect()).unwrap();
    let journal = MemoryBftJournal::default();
    let host = BftHost::recover(
        WireContext,
        BlockHeight::INITIAL,
        members,
        Peer(NODE),
        journal.0.clone(),
        &Accept,
    )
    .unwrap();
    let mut replica = Replica { host, journal };
    replica.step(BftEvent::Start);
    for round in 0..ROUNDS {
        assert_eq!(replica.host.round(), Round::new(round));
        // No proposal arrives: everyone prevotes and precommits nil and the round times out.
        replica.timeout(round, TimeoutKind::Propose);
        replica.votes(round, VotePhase::Prevote, NilOrVal::Nil);
        replica.votes(round, VotePhase::Precommit, NilOrVal::Nil);
        replica.timeout(round, TimeoutKind::Precommit);
        WireDurable::from_durable(replica.host.durable())
            .check(COMMITTEE as usize)
            .expect("round fits the committee's transcript budget");
    }
    assert_eq!(replica.host.round(), Round::new(ROUNDS));
    let proposal = ProposalRecord {
        height: BlockHeight::INITIAL,
        round: ROUNDS,
        pol_round: None,
        value: value(),
        sender: Peer(u64::from(ROUNDS) + 1),
    };
    replica.step(BftEvent::Proposal(SignedMessage::new(
        proposal,
        authentication(u64::from(ROUNDS) + 1),
    )));
    let id = NilOrVal::Val(value().id);
    replica.votes(ROUNDS, VotePhase::Prevote, id.clone());
    replica.votes(ROUNDS, VotePhase::Precommit, id);
    assert_eq!(replica.host.decided().unwrap().1, value());

    // With every input carrying a full-size original envelope, the transcript is far past the
    // committee-independent floor and still inside the committee's budget.
    let mut wire = WireDurable::from_durable(replica.host.durable());
    assert!(wire.events.len() > usize::try_from(ROUNDS).unwrap() * 2 * COMMITTEE as usize);
    for event in &mut wire.events {
        if let WireEvent::Receive {
            body,
            authentication,
            ..
        } = event
        {
            *authentication = serde_json::from_value(production_envelope(body)).unwrap();
        }
    }
    let bytes = serde_json::to_vec(&wire).unwrap().len();
    assert!(bytes > MAX_DURABLE_BYTES, "{bytes} bytes");
    wire.check(COMMITTEE as usize)
        .expect("production-size transcript fits");
}

#[test]
fn transcript_budget_covers_the_round_budget_for_every_committee_size() {
    for members in 1..=MAX_MEMBERS {
        assert!(max_events(members) >= TRANSCRIPT_ROUNDS * round_events(members));
        assert!(max_events(members) >= MAX_EVENTS);
        assert!(max_durable_bytes(members) >= max_events(members) * EVENT_BYTES);
        assert!(max_durable_bytes(members) >= MAX_DURABLE_BYTES);
    }
    // A recover frame carries the largest committee's whole transcript.
    assert!(chronolog_consensus_cores::step::MAX_STEP_BYTES > max_durable_bytes(MAX_MEMBERS));
}

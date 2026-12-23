//! The signature fixture models authenticated Byzantine senders, not cryptographic security.
//! Real ML-DSA-65 coverage is in the protocol package's mldsa65 tests. Every transition here invokes
//! the production Malachite driver and Chronolog BftHost, including its durable replay.
use chronolog_consensus_cores::bft::*;
use malachite_core_types::*;
use malachite_driver::Output;
use stateright::{Checker, Model, Property};
use std::cell::Cell;
use std::collections::VecDeque;
use std::fmt;

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Peer(u64);
impl fmt::Display for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl Address for Peer {}
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct H(u64);
impl fmt::Display for H {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl Height for H {
    const ZERO: Self = H(0);
    const INITIAL: Self = H(1);
    fn increment_by(&self, n: u64) -> Self {
        H(self.0.checked_add(n).unwrap())
    }
    fn decrement_by(&self, n: u64) -> Option<Self> {
        self.0.checked_sub(n).map(H)
    }
    fn as_u64(&self) -> u64 {
        self.0
    }
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Revision(u64);
impl Value for Revision {
    type Id = u64;
    fn id(&self) -> u64 {
        self.0
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct ProposalRecord {
    height: H,
    round: Round,
    value: Revision,
    pol: Round,
    author: Peer,
}
impl Proposal<Ctx> for ProposalRecord {
    fn height(&self) -> H {
        self.height
    }
    fn round(&self) -> Round {
        self.round
    }
    fn value(&self) -> &Revision {
        &self.value
    }
    fn take_value(self) -> Revision {
        self.value
    }
    fn pol_round(&self) -> Round {
        self.pol
    }
    fn validator_address(&self) -> &Peer {
        &self.author
    }
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct VoteRecord {
    height: H,
    round: Round,
    value: NilOrVal<u64>,
    phase: VoteType,
    author: Peer,
}
impl Vote<Ctx> for VoteRecord {
    fn height(&self) -> H {
        self.height
    }
    fn round(&self) -> Round {
        self.round
    }
    fn value(&self) -> &NilOrVal<u64> {
        &self.value
    }
    fn take_value(self) -> NilOrVal<u64> {
        self.value
    }
    fn vote_type(&self) -> VoteType {
        self.phase
    }
    fn validator_address(&self) -> &Peer {
        &self.author
    }
    fn extension(&self) -> Option<&SignedExtension<Ctx>> {
        None
    }
    fn take_extension(&mut self) -> Option<SignedExtension<Ctx>> {
        None
    }
    fn extend(self, _: SignedExtension<Ctx>) -> Self {
        self
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Member {
    address: Peer,
    key: u64,
}
impl Validator<Ctx> for Member {
    fn address(&self) -> &Peer {
        &self.address
    }
    fn public_key(&self) -> &u64 {
        &self.key
    }
    fn voting_power(&self) -> u64 {
        1
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Members(Vec<Member>);
impl ValidatorSet<Ctx> for Members {
    fn count(&self) -> usize {
        self.0.len()
    }
    fn total_voting_power(&self) -> u64 {
        self.0.len() as u64
    }
    fn get_by_address(&self, peer: &Peer) -> Option<&Member> {
        self.0.iter().find(|member| &member.address == peer)
    }
    fn get_by_index(&self, index: usize) -> Option<&Member> {
        self.0.get(index)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Scheme;
impl SigningScheme for Scheme {
    type DecodingError = String;
    type Signature = u64;
    type PublicKey = u64;
    type PrivateKey = u64;
    fn decode_signature(bytes: &[u8]) -> Result<u64, String> {
        Ok(u64::from_le_bytes(bytes.try_into().map_err(|_| "length")?))
    }
    fn encode_signature(signature: &u64) -> Vec<u8> {
        signature.to_le_bytes().to_vec()
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Part;
impl ProposalPart<Ctx> for Part {
    fn is_first(&self) -> bool {
        true
    }
    fn is_last(&self) -> bool {
        true
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Ctx;
impl Context for Ctx {
    type Address = Peer;
    type Height = H;
    type ProposalPart = Part;
    type Proposal = ProposalRecord;
    type Validator = Member;
    type ValidatorSet = Members;
    type Value = Revision;
    type Vote = VoteRecord;
    type Extension = ();
    type SigningScheme = Scheme;
    fn select_proposer<'a>(&self, members: &'a Members, height: H, round: Round) -> &'a Member {
        &members.0[((height.0 - 1 + round.as_u32().unwrap_or(0) as u64) % members.count() as u64)
            as usize]
    }
    fn new_proposal(
        &self,
        height: H,
        round: Round,
        value: Revision,
        pol: Round,
        author: Peer,
    ) -> ProposalRecord {
        ProposalRecord {
            height,
            round,
            value,
            pol,
            author,
        }
    }
    fn new_prevote(
        &self,
        height: H,
        round: Round,
        value: NilOrVal<u64>,
        author: Peer,
    ) -> VoteRecord {
        VoteRecord {
            height,
            round,
            value,
            phase: VoteType::Prevote,
            author,
        }
    }
    fn new_precommit(
        &self,
        height: H,
        round: Round,
        value: NilOrVal<u64>,
        author: Peer,
    ) -> VoteRecord {
        VoteRecord {
            height,
            round,
            value,
            phase: VoteType::Precommit,
            author,
        }
    }
}
struct VerifiedFixture;
impl BftVerification<Ctx> for VerifiedFixture {
    fn authenticate_proposal(&self, proposal: &SignedProposal<Ctx>, validator: &Member) -> bool {
        proposal.signature == validator.key
    }
    fn authenticate_vote(&self, vote: &SignedVote<Ctx>, validator: &Member) -> bool {
        vote.signature == validator.key
    }
    fn validate_value(&self, _: H, value: &Revision) -> Result<Validity, BftError> {
        if value.0 == 99 {
            Err(BftError::Missing(vec!["candidate-pages".into()]))
        } else {
            Ok(if value.0 == 0 {
                Validity::Invalid
            } else {
                Validity::Valid
            })
        }
    }
}
/// Replays after the settlement frontier has moved past every journaled proposal: a fresh
/// validation would now refuse each value. Counts calls so tests can show none happen.
#[derive(Default)]
struct MovedFrontier {
    validations: Cell<usize>,
}
impl BftVerification<Ctx> for MovedFrontier {
    fn authenticate_proposal(&self, proposal: &SignedProposal<Ctx>, validator: &Member) -> bool {
        proposal.signature == validator.key
    }
    fn authenticate_vote(&self, vote: &SignedVote<Ctx>, validator: &Member) -> bool {
        vote.signature == validator.key
    }
    fn validate_value(&self, _: H, _: &Revision) -> Result<Validity, BftError> {
        self.validations.set(self.validations.get() + 1);
        Ok(Validity::Invalid)
    }
}
fn members(n: u64) -> Members {
    Members(
        (1..=n)
            .map(|id| Member {
                address: Peer(id),
                key: id,
            })
            .collect(),
    )
}
fn open_with(
    n: u64,
    id: u64,
    journal: &MemoryBftJournal<Ctx>,
    verification: &impl BftVerification<Ctx>,
) -> Result<BftHost<Ctx>, BftError> {
    BftHost::recover(
        Ctx,
        H(1),
        members(n),
        Peer(id),
        journal.0.clone(),
        verification,
    )
}
fn open(id: u64, journal: &MemoryBftJournal<Ctx>) -> BftHost<Ctx> {
    open_with(4, id, journal, &VerifiedFixture).unwrap()
}

struct Network {
    size: u64,
    nodes: Vec<BftHost<Ctx>>,
    journals: Vec<MemoryBftJournal<Ctx>>,
    queue: VecDeque<(usize, BftEvent<Ctx>)>,
    withhold: Vec<u64>,
}
impl Network {
    fn new() -> Self {
        Self::sized(4)
    }
    fn sized(size: u64) -> Self {
        let journals: Vec<_> = (0..size).map(|_| MemoryBftJournal::default()).collect();
        Self {
            size,
            nodes: (0..size)
                .map(|i| open_with(size, i + 1, &journals[i as usize], &VerifiedFixture).unwrap())
                .collect(),
            journals,
            queue: VecDeque::new(),
            withhold: Vec::new(),
        }
    }
    fn output(&mut self, from: usize, output: Vec<Output<Ctx>>) {
        for effect in output {
            match effect {
                Output::Propose(proposal) => {
                    let signature = proposal.author.0;
                    if self.withhold.contains(&signature) {
                        continue;
                    }
                    for node in 0..self.size as usize {
                        self.queue.push_back((
                            node,
                            BftEvent::Proposal(SignedMessage::new(proposal.clone(), signature)),
                        ));
                    }
                }
                Output::Vote(vote) => {
                    let signature = vote.author.0;
                    if self.withhold.contains(&signature) {
                        continue;
                    }
                    for node in 0..self.size as usize {
                        self.queue.push_back((
                            node,
                            BftEvent::Vote(SignedMessage::new(vote.clone(), signature)),
                        ));
                    }
                }
                Output::GetValue(height, round, _) => self
                    .queue
                    .push_back((from, BftEvent::Propose(round, Revision(height.0)))),
                _ => {}
            }
        }
    }
    fn step(&mut self, node: usize, event: BftEvent<Ctx>) {
        let output = self.nodes[node]
            .step(event, &VerifiedFixture, &mut self.journals[node])
            .unwrap();
        self.output(node, output);
    }
    fn start(&mut self) {
        for node in 0..self.size as usize {
            self.step(node, BftEvent::Start);
        }
    }
    fn flush(&mut self) {
        for _ in 0..8000 {
            if let Some((node, event)) = self.queue.pop_front() {
                self.step(node, event);
            } else {
                return;
            }
        }
        panic!("network did not quiesce")
    }
}

/// Committees that are not 3f + 1 decide with Malachite's own 2f + 1 threshold, tolerate
/// floor((n - 1) / 3) withheld members, compact the height into an exact-quorum anchor and
/// recover from it.
fn committee_decides(size: u64, withheld: &[u64]) {
    let mut network = Network::sized(size);
    network.withhold = withheld.to_vec();
    network.start();
    network.flush();
    for node in 0..size as usize {
        let (_, value) = network.nodes[node].decided().expect("committee decides");
        assert_eq!(value, Revision(1));
        let output = network.nodes[node]
            .step(
                BftEvent::Advance(value.id()),
                &VerifiedFixture,
                &mut network.journals[node],
            )
            .unwrap();
        assert!(!output.is_empty());
        let anchor = network.journals[node].0.anchor.clone().unwrap();
        assert_eq!(anchor.precommits.len() as u64, decision_quorum(size));
        let recovered = open_with(
            size,
            node as u64 + 1,
            &network.journals[node],
            &VerifiedFixture,
        )
        .unwrap();
        assert_eq!(recovered.height(), H(2));
    }
}

#[test]
fn decision_quorum_is_malachites_two_thirds_threshold_for_every_total_weight() {
    for n in 1..=256u64 {
        let quorum = decision_quorum(n);
        assert_eq!(quorum, 2 * n / 3 + 1);
        // More than two thirds, and the smallest such count.
        assert!(3 * quorum > 2 * n && 3 * (quorum - 1) <= 2 * n);
        // Any two quorums intersect in more than the tolerated Byzantine members.
        assert!(2 * quorum - n > (n - 1) / 3);
    }
}

#[test]
fn five_member_committee_decides_with_one_withheld_member() {
    committee_decides(5, &[5]);
}

#[test]
fn six_member_committee_decides_with_one_withheld_member() {
    committee_decides(6, &[6]);
}

#[test]
fn small_committees_of_every_size_decide() {
    for n in 1..=7 {
        committee_decides(n, &[]);
    }
}

#[test]
fn six_member_committee_does_not_decide_without_five_votes() {
    let mut network = Network::sized(6);
    network.withhold = vec![5, 6];
    network.start();
    network.flush();
    assert!(network.nodes.iter().all(|node| node.decided().is_none()));
}

#[test]
fn committee_must_contain_the_replica_and_be_nonempty() {
    let journal = MemoryBftJournal::default();
    assert!(open_with(5, 6, &journal, &VerifiedFixture).is_err());
    assert!(
        BftHost::recover(
            Ctx,
            H(1),
            Members(Vec::new()),
            Peer(1),
            journal.0.clone(),
            &VerifiedFixture
        )
        .is_err()
    );
}

#[test]
fn recovery_replays_recorded_proposal_verdicts_after_the_frontier_moves() {
    let mut journal = MemoryBftJournal::default();
    let mut host = open(2, &journal);
    host.step(BftEvent::Start, &VerifiedFixture, &mut journal)
        .unwrap();
    let proposal = ProposalRecord {
        height: H(1),
        round: Round::ZERO,
        value: Revision(1),
        pol: Round::Nil,
        author: Peer(1),
    };
    host.step(
        BftEvent::Proposal(SignedMessage::new(proposal.clone(), 1)),
        &VerifiedFixture,
        &mut journal,
    )
    .unwrap();
    for author in [1, 3, 4] {
        let vote = VoteRecord {
            height: H(1),
            round: Round::ZERO,
            value: NilOrVal::Val(1),
            phase: VoteType::Prevote,
            author: Peer(author),
        };
        host.step(
            BftEvent::Vote(SignedMessage::new(vote, author)),
            &VerifiedFixture,
            &mut journal,
        )
        .unwrap();
    }
    assert_eq!(host.locked().unwrap().1, Revision(1));
    // The journal holds this replica's own verdict, not only the signed proposal.
    assert!(
        journal
            .0
            .events
            .iter()
            .any(|event| matches!(event, BftEvent::ReceivedProposal(_, Validity::Valid)))
    );
    // A recorded verdict is never accepted as fresh input.
    assert!(
        host.step(
            BftEvent::ReceivedProposal(SignedMessage::new(proposal, 1), Validity::Valid),
            &VerifiedFixture,
            &mut journal,
        )
        .is_err()
    );

    // The settlement frontier has since moved: validation now refuses the value.
    let moved = MovedFrontier::default();
    let recovered = open_with(4, 2, &journal, &moved).expect("restart survives a moved frontier");
    assert_eq!(moved.validations.get(), 0);
    assert_eq!(recovered.locked(), host.locked());
    assert_eq!(recovered.durable().revision, journal.0.revision);
    assert_eq!(recovered.durable().effects, journal.0.effects);

    // Signatures are still authenticated on replay.
    struct Forged;
    impl BftVerification<Ctx> for Forged {
        fn authenticate_proposal(&self, _: &SignedProposal<Ctx>, _: &Member) -> bool {
            false
        }
        fn authenticate_vote(&self, vote: &SignedVote<Ctx>, validator: &Member) -> bool {
            vote.signature == validator.key
        }
        fn validate_value(&self, _: H, _: &Revision) -> Result<Validity, BftError> {
            Ok(Validity::Valid)
        }
    }
    assert!(open_with(4, 2, &journal, &Forged).is_err());
}

#[test]
fn full_driver_decides_with_one_withholding_validator_and_recovers_locks() {
    let mut network = Network::new();
    network.withhold = vec![4];
    network.start();
    network.flush();
    for node in 0..4 {
        assert_eq!(network.nodes[node].decided().unwrap().1, Revision(1));
        let recovered = open(node as u64 + 1, &network.journals[node]);
        assert_eq!(recovered.decided(), network.nodes[node].decided());
        assert_eq!(recovered.locked(), network.nodes[node].locked());
    }
}

#[test]
fn duplicate_votes_do_not_manufacture_quorum_or_accept_invalid_values() {
    let mut journal = MemoryBftJournal::default();
    let mut host = open(2, &journal);
    host.step(BftEvent::Start, &VerifiedFixture, &mut journal)
        .unwrap();
    let proposal = ProposalRecord {
        height: H(1),
        round: Round::ZERO,
        value: Revision(1),
        pol: Round::Nil,
        author: Peer(1),
    };
    host.step(
        BftEvent::Proposal(SignedMessage::new(proposal, 1)),
        &VerifiedFixture,
        &mut journal,
    )
    .unwrap();
    let vote = VoteRecord {
        height: H(1),
        round: Round::ZERO,
        value: NilOrVal::Val(1),
        phase: VoteType::Prevote,
        author: Peer(4),
    };
    for _ in 0..8 {
        host.step(
            BftEvent::Vote(SignedMessage::new(vote.clone(), 4)),
            &VerifiedFixture,
            &mut journal,
        )
        .unwrap();
    }
    assert!(host.locked().is_none());
    assert!(host.decided().is_none());
    let before = journal.0.revision;
    let invalid = ProposalRecord {
        height: H(1),
        round: Round::new(1),
        value: Revision(99),
        pol: Round::Nil,
        author: Peer(2),
    };
    assert!(matches!(
        host.step(
            BftEvent::Proposal(SignedMessage::new(invalid, 2)),
            &VerifiedFixture,
            &mut journal
        ),
        Err(BftError::Missing(_))
    ));
    assert_eq!(journal.0.revision, before);
}

#[test]
fn authenticated_equivocation_and_wrong_signatures_cannot_replace_a_decision() {
    let mut network = Network::new();
    network.start();
    network.flush();
    for node in 0..4 {
        let bad = VoteRecord {
            height: H(1),
            round: Round::ZERO,
            value: NilOrVal::Val(2),
            phase: VoteType::Precommit,
            author: Peer(4),
        };
        let output = network.nodes[node].step(
            BftEvent::Vote(SignedMessage::new(bad.clone(), 4)),
            &VerifiedFixture,
            &mut network.journals[node],
        );
        assert_eq!(
            output,
            Err(BftError::Missing(vec!["protocol/first-votes".into()]))
        );
        assert_eq!(network.nodes[node].decided().unwrap().1, Revision(1));
        assert!(
            network.nodes[node]
                .step(
                    BftEvent::Vote(SignedMessage::new(bad, 3)),
                    &VerifiedFixture,
                    &mut network.journals[node]
                )
                .is_err()
        );
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct ModelState {
    deliveries: Vec<u8>,
    crashed: bool,
    decisions: Vec<Option<u64>>,
    locked: Vec<Option<u64>>,
}
#[derive(Clone, Debug, PartialEq)]
enum Action {
    Vote(u8),
    Recover,
}
struct BftProductionModel;
fn model_host(deliveries: &[u8], crashed: bool) -> BftHost<Ctx> {
    let mut journal = MemoryBftJournal::default();
    let mut host = open(2, &journal);
    host.step(BftEvent::Start, &VerifiedFixture, &mut journal)
        .unwrap();
    let proposal = ProposalRecord {
        height: H(1),
        round: Round::ZERO,
        value: Revision(1),
        pol: Round::Nil,
        author: Peer(1),
    };
    host.step(
        BftEvent::Proposal(SignedMessage::new(proposal, 1)),
        &VerifiedFixture,
        &mut journal,
    )
    .unwrap();
    // What can't be taken yet is offered again after every step, as a host does
    let mut waiting: Vec<BftEvent<Ctx>> = Vec::new();
    for code in deliveries {
        let author = u64::from(code % 4) + 1;
        let phase = if *code < 4 {
            VoteType::Prevote
        } else {
            VoteType::Precommit
        };
        let value = if *code == 8 { 2 } else { 1 };
        let vote = VoteRecord {
            height: H(1),
            round: Round::ZERO,
            value: NilOrVal::Val(value),
            phase,
            author: Peer(author),
        };
        waiting.push(BftEvent::Vote(SignedMessage::new(vote, author)));
        let mut before = usize::MAX;
        while waiting.len() < before {
            before = waiting.len();
            waiting.retain(|event| {
                match host.step(event.clone(), &VerifiedFixture, &mut journal) {
                    Ok(_) => false,
                    Err(BftError::Missing(_)) => true,
                    Err(error) => panic!("{error:?}"),
                }
            });
        }
    }
    if crashed {
        // Restart after the frontier moved past the journaled proposal.
        host = open_with(4, 2, &journal, &MovedFrontier::default()).unwrap();
    }
    host
}
impl Model for BftProductionModel {
    type State = ModelState;
    type Action = Action;
    fn init_states(&self) -> Vec<ModelState> {
        vec![ModelState {
            deliveries: Vec::new(),
            crashed: false,
            decisions: vec![None],
            locked: vec![None],
        }]
    }
    fn actions(&self, state: &ModelState, actions: &mut Vec<Action>) {
        if state.deliveries.len() < 5 {
            for code in 0..9 {
                if !state.deliveries.contains(&code) {
                    actions.push(Action::Vote(code));
                }
            }
        }
        if !state.crashed {
            actions.push(Action::Recover);
        }
    }
    fn next_state(&self, state: &ModelState, action: Action) -> Option<ModelState> {
        let mut next = state.clone();
        match action {
            Action::Vote(code) => next.deliveries.push(code),
            Action::Recover => next.crashed = true,
        }
        let host = model_host(&next.deliveries, next.crashed);
        next.decisions = vec![host.decided().map(|(_, value)| value.0)];
        next.locked = vec![host.locked().map(|(_, value)| value.0)];
        Some(next)
    }
    fn properties(&self) -> Vec<Property<Self>> {
        vec![
            Property::<Self>::always(
                "decision binds validated proposal despite Byzantine messages",
                |_, state| state.decisions.iter().all(|value| *value != Some(2)),
            ),
            Property::<Self>::always("recovery preserves lock", |_, state| {
                let without = model_host(&state.deliveries, false);
                let with = model_host(&state.deliveries, true);
                without.locked() == with.locked() && without.decided() == with.decided()
            }),
            Property::<Self>::sometimes("real driver reaches a decision", |_, state| {
                state.decisions.contains(&Some(1))
            }),
        ]
    }
}

#[test]
fn stateright_checks_production_malachite_with_reordered_votes_and_recovery() {
    let checker = BftProductionModel.checker().threads(2).spawn_bfs().join();
    checker.assert_properties();
    println!(
        "Malachite production-core bounded exploration: {} unique states, depth {}",
        checker.unique_state_count(),
        checker.max_depth()
    );
}

#[test]
fn a_member_adds_nothing_to_the_journal_with_answers_it_makes_up() {
    let mut journal = MemoryBftJournal::default();
    let mut host = open(2, &journal);
    let vote = |value: u64, phase: VoteType, author: u64| {
        BftEvent::Vote(SignedMessage::new(
            VoteRecord {
                height: H(1),
                round: Round::ZERO,
                value: NilOrVal::Val(value),
                phase,
                author: Peer(author),
            },
            author,
        ))
    };
    host.step(BftEvent::Start, &VerifiedFixture, &mut journal)
        .unwrap();
    for phase in [VoteType::Prevote, VoteType::Precommit] {
        host.step(vote(1, phase, 4), &VerifiedFixture, &mut journal)
            .unwrap();
    }
    let before = (journal.0.revision, journal.0.events.len());
    for value in 2..500_002 {
        for phase in [VoteType::Prevote, VoteType::Precommit] {
            assert_eq!(
                host.step(vote(value, phase, 4), &VerifiedFixture, &mut journal),
                Err(BftError::Missing(vec!["protocol/first-votes".into()]))
            );
        }
    }
    assert_eq!((journal.0.revision, journal.0.events.len()), before);
    // One of them was true after all: it counts once others said it first
    for author in [1, 3] {
        host.step(
            vote(7, VoteType::Precommit, author),
            &VerifiedFixture,
            &mut journal,
        )
        .unwrap();
    }
    host.step(
        vote(7, VoteType::Precommit, 4),
        &VerifiedFixture,
        &mut journal,
    )
    .unwrap();
    assert_eq!(journal.0.events.len(), before.1 + 3);
}

/// Four members; what 2 says is written by hand and differs from member to member.
#[test]
fn members_agree_whatever_one_of_four_says() {
    let mut network = Network::new();
    network.withhold = vec![2];
    let proposal = |round: u32, value: u64, pol: Round, author: u64| {
        BftEvent::Proposal(SignedMessage::new(
            ProposalRecord {
                height: H(1),
                round: round.into(),
                value: Revision(value),
                pol,
                author: Peer(author),
            },
            author,
        ))
    };
    let vote = |round: u32, phase: VoteType, value: NilOrVal<u64>, author: u64| {
        let (height, round, author_id) = (H(1), round.into(), Peer(author));
        let vote = if phase == VoteType::Prevote {
            Ctx.new_prevote(height, round, value, author_id)
        } else {
            Ctx.new_precommit(height, round, value, author_id)
        };
        BftEvent::Vote(SignedMessage::new(vote, author))
    };
    let give = |network: &mut Network, node: usize, event: BftEvent<Ctx>| {
        // Whether it takes it is up to the member
        let _ = network.nodes[node].step(event, &VerifiedFixture, &mut network.journals[node]);
    };
    let honest = [0usize, 2, 3];
    for node in honest {
        give(&mut network, node, BftEvent::Start);
    }
    give(&mut network, 0, BftEvent::Propose(Round::ZERO, Revision(1)));
    for node in honest {
        give(&mut network, node, proposal(0, 1, Round::Nil, 1));
        for author in [1, 3, 4] {
            give(
                &mut network,
                node,
                vote(0, VoteType::Prevote, NilOrVal::Val(1), author),
            );
        }
    }
    for author in [1, 3, 4] {
        give(
            &mut network,
            0,
            vote(0, VoteType::Precommit, NilOrVal::Val(1), author),
        );
    }
    assert_eq!(network.nodes[0].decided().unwrap().1, Revision(1));
    for node in [2usize, 3] {
        for author in [3, 4] {
            give(
                &mut network,
                node,
                vote(0, VoteType::Precommit, NilOrVal::Val(1), author),
            );
        }
        give(
            &mut network,
            node,
            vote(0, VoteType::Precommit, NilOrVal::Nil, 2),
        );
        give(
            &mut network,
            node,
            BftEvent::Timeout(H(1), Timeout::precommit(Round::ZERO)),
        );
        assert_eq!(network.nodes[node].round(), Round::new(1));
        give(&mut network, node, proposal(1, 2, Round::ZERO, 2));
    }
    // Everybody hears what the two say from here on
    for step in [VoteType::Prevote, VoteType::Precommit] {
        for node in [2usize, 3] {
            give(&mut network, node, vote(1, step, NilOrVal::Val(2), 2));
        }
        let said: Vec<_> = [2usize, 3]
            .iter()
            .flat_map(|node| network.journals[*node].0.effects.clone())
            .filter_map(|effect| match effect {
                Output::Vote(vote) if vote.round == Round::new(1) && vote.phase == step => {
                    Some(vote)
                }
                _ => None,
            })
            .collect();
        for vote in said {
            for node in [2usize, 3] {
                let author = vote.author.0;
                give(
                    &mut network,
                    node,
                    BftEvent::Vote(SignedMessage::new(vote.clone(), author)),
                );
            }
        }
    }
    for node in [2usize, 3] {
        if let Some((_, value)) = network.nodes[node].decided() {
            assert_eq!(value, Revision(1), "member {}", node + 1);
        }
    }
}

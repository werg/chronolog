//! The signature fixture models authenticated Byzantine senders, not cryptographic security.
//! Real ML-DSA-65 coverage is in protocol/revision-evidence tests. Every transition here invokes
//! the production Malachite driver and Chronolog BftHost, including its durable replay.
use chronolog_consensus_cores::bft::*;
use malachite_core_types::*;
use malachite_driver::Output;
use stateright::{Checker, Model, Property};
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
fn members() -> Members {
    Members(
        (1..=4)
            .map(|id| Member {
                address: Peer(id),
                key: id,
            })
            .collect(),
    )
}
fn open(id: u64, journal: &MemoryBftJournal<Ctx>) -> BftHost<Ctx> {
    BftHost::recover(
        Ctx,
        H(1),
        members(),
        Peer(id),
        1,
        journal.0.clone(),
        &VerifiedFixture,
    )
    .unwrap()
}

struct Network {
    nodes: Vec<BftHost<Ctx>>,
    journals: Vec<MemoryBftJournal<Ctx>>,
    queue: VecDeque<(usize, BftEvent<Ctx>)>,
    withhold: Option<u64>,
}
impl Network {
    fn new() -> Self {
        let journals: Vec<_> = (0..4).map(|_| MemoryBftJournal::default()).collect();
        Self {
            nodes: (0..4).map(|i| open(i + 1, &journals[i as usize])).collect(),
            journals,
            queue: VecDeque::new(),
            withhold: None,
        }
    }
    fn output(&mut self, from: usize, output: Vec<Output<Ctx>>) {
        for effect in output {
            match effect {
                Output::Propose(proposal) => {
                    let signature = proposal.author.0;
                    if self.withhold == Some(signature) {
                        continue;
                    }
                    for node in 0..4 {
                        self.queue.push_back((
                            node,
                            BftEvent::Proposal(SignedMessage::new(proposal.clone(), signature)),
                        ));
                    }
                }
                Output::Vote(vote) => {
                    let signature = vote.author.0;
                    if self.withhold == Some(signature) {
                        continue;
                    }
                    for node in 0..4 {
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
        for node in 0..4 {
            self.step(node, BftEvent::Start);
        }
    }
    fn flush(&mut self) {
        for _ in 0..2000 {
            if let Some((node, event)) = self.queue.pop_front() {
                self.step(node, event);
            } else {
                return;
            }
        }
        panic!("network did not quiesce")
    }
}

#[test]
fn full_driver_decides_with_one_withholding_validator_and_recovers_locks() {
    let mut network = Network::new();
    network.withhold = Some(4);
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
        assert!(
            network.nodes[node]
                .step(
                    BftEvent::Vote(SignedMessage::new(bad.clone(), 4)),
                    &VerifiedFixture,
                    &mut network.journals[node],
                )
                .is_err()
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
        let result = host.step(
            BftEvent::Vote(SignedMessage::new(vote, author)),
            &VerifiedFixture,
            &mut journal,
        );
        if let Err(error) = result {
            assert_eq!(error, BftError::Invalid("equivocating vote".into()));
        }
    }
    if crashed {
        host = open(2, &journal);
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

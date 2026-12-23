//! Durable fixed-epoch adapter to the pinned Malachite Tendermint driver.
//!
//! The upstream driver owns vote accounting, round changes, locks, valid values and decisions.
//! Incoming votes/proposals are authenticated by the configured host service before the driver;
//! proposal validation calls the common interpretation executor. Missing input suspends a step.
use malachite_core_types::{
    Context, ExtendedCommitCertificate, Height, NilOrVal, PolkaCertificate, Proposal, Round,
    SignedProposal, SignedVote, ThresholdParam, Timeout, Validator, ValidatorSet, Validity, Value,
    ValueId, Vote, VoteType,
};
use malachite_driver::{Driver, Input, Output, ThresholdParams};
use std::collections::BTreeMap;
use std::fmt::Debug;

/// Far-future traffic remains a sender retry obligation until this bounded window advances.
pub const FUTURE_ROUND_WINDOW: u32 = 16;

/// The weight that decides in a committee weighing `total`: Malachite's own 2f+1 threshold,
/// i.e. more than two thirds, floor(2 * total / 3) + 1. Any total >= 1 is accepted; it
/// tolerates Byzantine members weighing floor((total - 1) / 3) together.
pub fn decision_quorum(total: u64) -> u64 {
    ThresholdParam::TWO_F_PLUS_ONE.min_expected(total)
}

#[derive(Clone, Debug)]
pub enum BftEvent<C: Context + Debug> {
    Start,
    Propose(Round, C::Value),
    Proposal(SignedProposal<C>),
    /// Journal form of a received proposal with the verdict this replica gave it on receipt.
    /// Replay authenticates the original signature again but does not re-run validation: the
    /// frontier the value was checked against may since have moved. Never a step input.
    ReceivedProposal(SignedProposal<C>, Validity),
    Vote(SignedVote<C>),
    Timeout(C::Height, Timeout),
    Advance(ValueId<C>),
}

/// A completed-height certificate. Original authenticated messages, not a serialized
/// decided flag, justify restarting the driver at the following height.
#[derive(Clone, Debug)]
pub struct BftDecisionAnchor<C: Context + Debug> {
    pub height: C::Height,
    pub round: Round,
    pub proposal: SignedProposal<C>,
    pub precommits: Vec<SignedVote<C>>,
    /// Original portable application certificate for explicit state transfer. Ordinary local
    /// Advance uses None; imports retain bytes for independent validation on every recovery.
    pub checkpoint: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct DurableBftState<C: Context + Debug> {
    pub revision: u64,
    /// Global journal/effect counters survive completed-height compaction.
    pub base_revision: u64,
    pub effect_offset: u64,
    pub anchor: Option<BftDecisionAnchor<C>>,
    pub events: Vec<BftEvent<C>>,
    /// Includes unsigned publication intents as well as deterministic timer/execution requests.
    /// The host signs/publishes only after this record has crossed its strict durability fence.
    pub effects: Vec<Output<C>>,
}
impl<C: Context + Debug> BftEvent<C> {
    /// The signed proposal a received-proposal event carries, in either journal form.
    pub fn received_proposal(&self) -> Option<&SignedProposal<C>> {
        match self {
            Self::Proposal(proposal) | Self::ReceivedProposal(proposal, _) => Some(proposal),
            _ => None,
        }
    }
}

impl<C: Context + Debug> Default for DurableBftState<C> {
    fn default() -> Self {
        Self {
            revision: 0,
            base_revision: 0,
            effect_offset: 0,
            anchor: None,
            events: Vec::new(),
            effects: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BftError {
    Invalid(String),
    Missing(Vec<String>),
    Unsupported(String),
    Deferred {
        height: u64,
        current_round: u32,
        maximum_round: u32,
    },
    Storage(String),
}

/// Receiver-owned services. No serialized "valid" flag is accepted as application assurance.
pub trait BftVerification<C: Context + Debug> {
    fn authenticate_proposal(&self, proposal: &SignedProposal<C>, validator: &C::Validator)
    -> bool;
    fn authenticate_vote(&self, vote: &SignedVote<C>, validator: &C::Validator) -> bool;
    fn validate_value(&self, height: C::Height, value: &C::Value) -> Result<Validity, BftError>;
    fn authenticate_checkpoint_proposal(
        &self,
        proposal: &SignedProposal<C>,
        validator: &C::Validator,
    ) -> bool {
        self.authenticate_proposal(proposal, validator)
    }
    fn authenticate_checkpoint_vote(&self, vote: &SignedVote<C>, validator: &C::Validator) -> bool {
        self.authenticate_vote(vote, validator)
    }
    /// A portable checkpoint is not a trusted serialized validation result. The host must
    /// authenticate its certificate and replay its complete published interpretation first.
    fn validate_checkpoint(&self, anchor: &BftDecisionAnchor<C>) -> Result<(), BftError> {
        if anchor.checkpoint.is_some() {
            return Err(BftError::Unsupported(
                "portable checkpoint verifier required".into(),
            ));
        }
        Ok(())
    }
}

pub trait BftPersistence<C: Context + Debug> {
    fn commit(&mut self, expected_revision: u64, next: &DurableBftState<C>) -> Result<(), String>;
}

pub struct BftHost<C: Context + Debug> {
    context: C,
    initial_height: C::Height,
    transition_started: bool,
    members: C::ValidatorSet,
    driver: Driver<C>,
    durable: DurableBftState<C>,
    poisoned: bool,
    scheduled: Vec<(C::Height, Timeout)>,
    /// Votes of members who had said something else first in the same step. The driver counts first
    /// words. These wait here until an answer has a quorum with them, and go in as its certificate.
    second_words: BTreeMap<Place<C>, Vec<SignedVote<C>>>,
}

/// A round, a step in it, and an answer.
type Place<C> = (Round, VoteType, ValueId<C>);

/// What an event is to those already in the journal.
enum Known {
    New,
    Same,
    /// The member said something else first in this step.
    SecondWord,
}

impl<C: Context + Debug> BftHost<C> {
    /// Recover with the complete safety transcript. Missing safety state must be handled as
    /// identity recovery by the caller, never silently replaced with Default.
    pub fn recover(
        context: C,
        height: C::Height,
        members: C::ValidatorSet,
        address: C::Address,
        durable: DurableBftState<C>,
        verification: &impl BftVerification<C>,
    ) -> Result<Self, BftError> {
        if members.count() == 0 || members.get_by_address(&address).is_none() {
            return Err(BftError::Invalid(
                "nonempty committee containing this replica required".into(),
            ));
        }
        let mut addresses = std::collections::BTreeSet::new();
        for index in 0..members.count() {
            let validator = members
                .get_by_index(index)
                .ok_or_else(|| BftError::Invalid("committee index".into()))?;
            if validator.voting_power() == 0 || !addresses.insert(validator.address().clone()) {
                return Err(BftError::Invalid(
                    "duplicate member or no voting power".into(),
                ));
            }
        }
        if durable.anchor.is_none() && (durable.base_revision != 0 || durable.effect_offset != 0) {
            return Err(BftError::Invalid("unanchored compacted transcript".into()));
        }
        let driver_height = if let Some(anchor) = &durable.anchor {
            Self::verify_anchor(&context, height, &members, anchor, verification)?;
            anchor.height.increment()
        } else {
            height
        };
        let driver = Driver::new(
            context.clone(),
            driver_height,
            members.clone(),
            address,
            ThresholdParams::default(),
        );
        let mut host = Self {
            context,
            initial_height: height,
            transition_started: false,
            members,
            driver,
            durable: DurableBftState::default(),
            poisoned: false,
            scheduled: Vec::new(),
            second_words: BTreeMap::new(),
        };
        let mut effects = Vec::new();
        for event in &durable.events {
            if matches!(event, BftEvent::Advance(_)) {
                return Err(BftError::Invalid(
                    "completed height requires a verified anchor".into(),
                ));
            }
            let known = host.known(event, verification)?;
            if matches!(known, Known::Same) {
                return Err(BftError::Invalid(
                    "duplicate safety transcript input".into(),
                ));
            }
            // Recorded inputs were authenticated and validated when they were journaled.
            // Signatures are checked again; recorded proposal verdicts are replayed as-is.
            let (output, _) = host.transition(event.clone(), &known, verification, true)?;
            effects.extend(output);
            host.durable.events.push(event.clone());
        }
        if effects != durable.effects
            || durable
                .base_revision
                .checked_add(durable.events.len() as u64)
                != Some(durable.revision)
        {
            return Err(BftError::Invalid(
                "safety transcript/effect mismatch".into(),
            ));
        }
        host.durable = durable;
        host.transition_started = false;
        Ok(host)
    }

    fn verify_anchor(
        context: &C,
        initial_height: C::Height,
        members: &C::ValidatorSet,
        anchor: &BftDecisionAnchor<C>,
        verification: &impl BftVerification<C>,
    ) -> Result<(), BftError> {
        let proposal = &anchor.proposal;
        if anchor.height < initial_height
            || anchor.round.is_nil()
            || proposal.height() != anchor.height
            || proposal.round() != anchor.round
            || proposal.pol_round() >= anchor.round
            || proposal.validator_address()
                != context
                    .select_proposer(members, anchor.height, anchor.round)
                    .address()
        {
            return Err(BftError::Invalid("decision anchor proposal context".into()));
        }
        let proposer = members
            .get_by_address(proposal.validator_address())
            .ok_or_else(|| BftError::Invalid("decision anchor proposer".into()))?;
        if !verification.authenticate_checkpoint_proposal(proposal, proposer) {
            return Err(BftError::Invalid(
                "decision anchor proposal signature".into(),
            ));
        }
        let quorum = decision_quorum(members.total_voting_power());
        let mut previous = None;
        let mut weight = 0u64;
        for vote in &anchor.precommits {
            if vote.height() != anchor.height
                || vote.round() != anchor.round
                || vote.vote_type() != VoteType::Precommit
                || vote.value() != &NilOrVal::Val(proposal.value().id())
                || previous
                    .as_ref()
                    .is_some_and(|peer| peer >= vote.validator_address())
            {
                return Err(BftError::Invalid(
                    "decision anchor precommit context".into(),
                ));
            }
            let validator = members
                .get_by_address(vote.validator_address())
                .ok_or_else(|| BftError::Invalid("decision anchor voter".into()))?;
            // The quorum is exact: no vote after the one that completes it.
            if weight >= quorum {
                return Err(BftError::Invalid(
                    "exact decision anchor quorum required".into(),
                ));
            }
            weight += validator.voting_power();
            if !verification.authenticate_checkpoint_vote(vote, validator) {
                return Err(BftError::Invalid(
                    "decision anchor precommit signature".into(),
                ));
            }
            previous = Some(vote.validator_address().clone());
        }
        if weight < quorum {
            return Err(BftError::Invalid(
                "exact decision anchor quorum required".into(),
            ));
        }
        verification.validate_checkpoint(anchor)?;
        if verification.validate_value(anchor.height, proposal.value())? != Validity::Valid {
            return Err(BftError::Invalid("decision anchor interpretation".into()));
        }
        Ok(())
    }

    fn decision_anchor(&self, expected: &ValueId<C>) -> Result<BftDecisionAnchor<C>, BftError> {
        let (round, value) = self
            .driver
            .decided_value()
            .ok_or_else(|| BftError::Invalid("no committed value".into()))?;
        if &value.id() != expected {
            return Err(BftError::Invalid("wrong committed value".into()));
        }
        let height = self.driver.height();
        let proposal = self
            .durable
            .events
            .iter()
            .filter_map(BftEvent::received_proposal)
            .find(|proposal| {
                proposal.height() == height
                    && proposal.round() == round
                    && proposal.value().id() == *expected
            })
            .cloned()
            .ok_or_else(|| BftError::Missing(vec!["protocol/signed-decided-proposal".into()]))?;
        let mut votes = std::collections::BTreeMap::new();
        for event in &self.durable.events {
            if let BftEvent::Vote(vote) = event
                && vote.height() == height
                && vote.round() == round
                && vote.vote_type() == VoteType::Precommit
                && vote.value() == &NilOrVal::Val(expected.clone())
            {
                votes
                    .entry(vote.validator_address().clone())
                    .or_insert_with(|| vote.clone());
            }
        }
        let quorum = decision_quorum(self.members.total_voting_power());
        let mut weight = 0u64;
        let mut precommits = Vec::new();
        for (peer, vote) in votes {
            if weight >= quorum {
                break;
            }
            weight += self
                .members
                .get_by_address(&peer)
                .map_or(0, Validator::voting_power);
            precommits.push(vote);
        }
        if weight < quorum {
            return Err(BftError::Missing(vec![
                "protocol/decision-precommits".into(),
            ]));
        }
        Ok(BftDecisionAnchor {
            height,
            round,
            proposal,
            precommits,
            checkpoint: None,
        })
    }

    /// Export original signed evidence only. A parent attaches the matching portable
    /// application certificate before another node may import this decision.
    pub fn checkpoint_anchor(&self) -> Result<BftDecisionAnchor<C>, BftError> {
        if let Some((_, value)) = self.driver.decided_value() {
            self.decision_anchor(&value.id())
        } else {
            self.durable
                .anchor
                .clone()
                .ok_or_else(|| BftError::Missing(vec!["protocol/decision-anchor".into()]))
        }
    }

    /// Install a genuinely certified decision at or above the active height. This closes
    /// lower positions without copying a foreign node's counters, signing history or effects.
    /// The process adapter withholds these next-height effects until application adoption.
    pub fn install_checkpoint(
        &mut self,
        anchor: BftDecisionAnchor<C>,
        verification: &impl BftVerification<C>,
        persistence: &mut impl BftPersistence<C>,
    ) -> Result<Vec<Output<C>>, BftError> {
        if self.poisoned {
            return Err(BftError::Storage("recovery required".into()));
        }
        if anchor.checkpoint.as_ref().is_none_or(Vec::is_empty) {
            return Err(BftError::Invalid(
                "portable checkpoint evidence required".into(),
            ));
        }
        Self::verify_anchor(
            &self.context,
            self.initial_height,
            &self.members,
            &anchor,
            verification,
        )?;
        if anchor.height < self.driver.height() {
            if self.durable.anchor.as_ref().is_some_and(|existing| {
                existing.height == anchor.height
                    && existing.proposal.value().id() == anchor.proposal.value().id()
                    && existing.checkpoint == anchor.checkpoint
            }) {
                return Ok(Vec::new());
            }
            return Err(BftError::Invalid(
                "checkpoint cannot roll back active height".into(),
            ));
        }
        if anchor.height == self.driver.height()
            && self
                .driver
                .decided_value()
                .is_some_and(|(_, value)| value.id() != anchor.proposal.value().id())
        {
            return Err(BftError::Invalid(
                "checkpoint conflicts with local decision".into(),
            ));
        }
        let mut candidate = Self {
            context: self.context.clone(),
            initial_height: self.initial_height,
            transition_started: false,
            members: self.members.clone(),
            driver: Driver::new(
                self.context.clone(),
                anchor.height.increment(),
                self.members.clone(),
                self.driver.address().clone(),
                ThresholdParams::default(),
            ),
            durable: DurableBftState::default(),
            poisoned: false,
            scheduled: Vec::new(),
            second_words: BTreeMap::new(),
        };
        let (output, _) =
            candidate.transition(BftEvent::Start, &Known::New, verification, false)?;
        let next = DurableBftState {
            revision: self
                .durable
                .revision
                .checked_add(1)
                .ok_or_else(|| BftError::Storage("journal exhausted".into()))?,
            base_revision: self.durable.revision,
            effect_offset: self
                .durable
                .effect_offset
                .checked_add(self.durable.effects.len() as u64)
                .ok_or_else(|| BftError::Storage("effect sequence exhausted".into()))?,
            anchor: Some(anchor),
            events: vec![BftEvent::Start],
            effects: output.clone(),
        };
        if let Err(error) = persistence.commit(self.durable.revision, &next) {
            self.poisoned = true;
            return Err(BftError::Storage(error));
        }
        candidate.durable = next;
        candidate.transition_started = false;
        *self = candidate;
        Ok(output)
    }

    /// Authenticate retries, then omit messages whose one-vote/proposal slot has already
    /// been consumed. A member's second word, in a vote or a proposal, is taken once first words of
    /// more than a third of the weight name the same answer. It may be what others counted, and
    /// counts for its own answer alone. Until then it is `Missing`.
    ///
    /// Any quorum has that much from members that don't lie. And first words can name only two answers
    /// that often, so what a liar makes up adds nothing to the journal.
    fn known(
        &self,
        event: &BftEvent<C>,
        verification: &impl BftVerification<C>,
    ) -> Result<Known, BftError> {
        match event {
            BftEvent::Proposal(proposal) | BftEvent::ReceivedProposal(proposal, _) => {
                let (mut other, mut same_value) = (false, false);
                for old in self
                    .durable
                    .events
                    .iter()
                    .filter_map(BftEvent::received_proposal)
                    .filter(|old| {
                        old.height() == proposal.height()
                            && old.round() == proposal.round()
                            && old.validator_address() == proposal.validator_address()
                    })
                {
                    if old.message == proposal.message {
                        self.authenticate_proposal(proposal, verification)?;
                        return Ok(Known::Same);
                    }
                    other = true;
                    same_value |= old.value().id() == proposal.value().id();
                }
                if other {
                    self.authenticate_proposal(proposal, verification)?;
                    let value = proposal.value().id();
                    if same_value {
                        return Err(BftError::Invalid("equivocating proposal".into()));
                    }
                    if ![VoteType::Prevote, VoteType::Precommit]
                        .into_iter()
                        .any(|step| self.may_decide(&(proposal.round(), step, value.clone())))
                    {
                        return Err(BftError::Missing(vec!["protocol/first-votes".into()]));
                    }
                }
            }
            BftEvent::Vote(vote) => {
                let mut other = false;
                for event in &self.durable.events {
                    let BftEvent::Vote(old) = event else {
                        continue;
                    };
                    if old.height() != vote.height()
                        || old.round() != vote.round()
                        || old.vote_type() != vote.vote_type()
                        || old.validator_address() != vote.validator_address()
                    {
                        continue;
                    }
                    if old.message == vote.message {
                        self.authenticate_vote(vote, verification)?;
                        return Ok(Known::Same);
                    }
                    other = true;
                }
                if other {
                    self.authenticate_vote(vote, verification)?;
                    // Nothing rests on who voted for no answer
                    return match vote.value() {
                        NilOrVal::Nil => Err(BftError::Invalid("equivocating vote".into())),
                        NilOrVal::Val(value) => {
                            let place = (vote.round(), vote.vote_type(), value.clone());
                            if self.weight(&place) >= self.quorum() {
                                Ok(Known::Same)
                            } else if self.may_decide(&place) {
                                Ok(Known::SecondWord)
                            } else {
                                Err(BftError::Missing(vec!["protocol/first-votes".into()]))
                            }
                        }
                    };
                }
            }
            BftEvent::Propose(round, value) => {
                if let Some(old) = self.durable.events.iter().find_map(|event| match event {
                    BftEvent::Propose(old_round, old) if old_round == round => Some(old),
                    _ => None,
                }) {
                    return if old == value {
                        Ok(Known::Same)
                    } else {
                        Err(BftError::Invalid("already proposed this round".into()))
                    };
                }
            }
            _ => {}
        }
        Ok(Known::New)
    }

    fn authenticate_proposal(
        &self,
        proposal: &SignedProposal<C>,
        verification: &impl BftVerification<C>,
    ) -> Result<(), BftError> {
        let member = self
            .members
            .get_by_address(proposal.validator_address())
            .ok_or_else(|| BftError::Invalid("unknown proposer".into()))?;
        if !verification.authenticate_proposal(proposal, member) {
            return Err(BftError::Invalid("proposal signature".into()));
        }
        Ok(())
    }

    fn authenticate_vote(
        &self,
        vote: &SignedVote<C>,
        verification: &impl BftVerification<C>,
    ) -> Result<(), BftError> {
        let member = self
            .members
            .get_by_address(vote.validator_address())
            .ok_or_else(|| BftError::Invalid("unknown voter".into()))?;
        if !verification.authenticate_vote(vote, member) {
            return Err(BftError::Invalid("vote signature".into()));
        }
        Ok(())
    }

    fn quorum(&self) -> u64 {
        decision_quorum(self.members.total_voting_power())
    }

    /// What the driver has counted for an answer.
    fn weight(&self, (round, step, value): &Place<C>) -> u64 {
        self.driver.votes().per_round(*round).map_or(0, |votes| {
            votes
                .votes()
                .get_weight(*step, &NilOrVal::Val(value.clone()))
        })
    }

    /// Whether more than a third of the weight has named this answer.
    fn may_decide(&self, place: &Place<C>) -> bool {
        u128::from(self.weight(place)) * 3 > u128::from(self.members.total_voting_power())
    }

    /// The certificate for an answer that has a quorum only with second words, once.
    fn certificate(&mut self, place: &Place<C>) -> Option<Input<C>> {
        let counted = self.weight(place);
        let second = self.second_words.get(place)?;
        let more = second.iter().fold(0, |sum: u64, vote| {
            sum + self
                .members
                .get_by_address(vote.validator_address())
                .map_or(0, Validator::voting_power)
        });
        if counted >= self.quorum() || counted + more < self.quorum() {
            return None;
        }
        let mut votes = self.second_words.remove(place)?;
        let (round, step, value) = place.clone();
        if let Some(first) = self.driver.votes().per_round(round) {
            votes.extend(first.received_votes().iter().cloned());
        }
        let height = self.driver.height();
        // Both take only the votes for this answer in this step
        Some(match step {
            VoteType::Prevote => {
                Input::PolkaCertificate(PolkaCertificate::new(height, round, value, votes))
            }
            VoteType::Precommit => Input::CommitCertificate(ExtendedCommitCertificate::from_votes(
                height, round, value, votes,
            )),
        })
    }

    /// Run the driver on one input and on the rounds it opens.
    fn drive(&mut self, input: Input<C>, outputs: &mut Vec<Output<C>>) -> Result<(), BftError> {
        let mut index = outputs.len();
        let mut next = Some(input);
        while let Some(input) = next.take() {
            outputs.extend(
                self.driver
                    .process(input)
                    .map_err(|error| BftError::Invalid(error.to_string()))?,
            );
            while index < outputs.len() && next.is_none() {
                if index >= 4096 {
                    return Err(BftError::Invalid("transition work limit".into()));
                }
                if let Output::NewRound(height, round) = outputs[index] {
                    next = Some(Input::NewRound(height, round, self.proposer(round)));
                }
                index += 1;
            }
        }
        Ok(())
    }

    pub fn height(&self) -> C::Height {
        self.driver.height()
    }
    pub fn round(&self) -> Round {
        self.driver.round()
    }
    pub fn decided(&self) -> Option<(Round, C::Value)> {
        self.driver.decided_value()
    }
    pub fn locked(&self) -> Option<(Round, C::Value)> {
        self.driver
            .round_state()
            .locked
            .as_ref()
            .map(|locked| (locked.round, locked.value.clone()))
    }
    pub fn durable(&self) -> &DurableBftState<C> {
        &self.durable
    }
    pub fn committee_size(&self) -> usize {
        self.members.count()
    }

    pub fn scheduled(&self) -> &[(C::Height, Timeout)] {
        &self.scheduled
    }

    pub fn proposer(&self, round: Round) -> C::Address {
        self.context
            .select_proposer(&self.members, self.driver.height(), round)
            .address()
            .clone()
    }

    fn admit_round(&self, round: Round) -> Result<(), BftError> {
        let current_round = self.driver.round().as_u32().unwrap_or(0);
        let maximum_round = current_round.saturating_add(FUTURE_ROUND_WINDOW);
        if round.as_u32().is_some_and(|round| round > maximum_round) {
            return Err(BftError::Deferred {
                height: self.driver.height().as_u64(),
                current_round,
                maximum_round,
            });
        }
        Ok(())
    }

    /// Apply one input. `replay` marks an input read back from this replica's own journal:
    /// its value verdict is the recorded one. Returns the outputs and the journal record.
    fn transition(
        &mut self,
        event: BftEvent<C>,
        known: &Known,
        verification: &impl BftVerification<C>,
        replay: bool,
    ) -> Result<(Vec<Output<C>>, BftEvent<C>), BftError> {
        let mut record = event.clone();
        let recorded = match &event {
            BftEvent::ReceivedProposal(_, validity) if replay => Some(*validity),
            BftEvent::Proposal(_) if replay => {
                return Err(BftError::Invalid(
                    "recorded proposal without its verdict".into(),
                ));
            }
            BftEvent::ReceivedProposal(..) => {
                return Err(BftError::Invalid(
                    "recorded proposal verdicts are journal-only".into(),
                ));
            }
            _ => None,
        };
        let mut place = None;
        let input = match event {
            BftEvent::Start => {
                if self.driver.round().is_defined() {
                    return Err(BftError::Invalid("height already started".into()));
                }
                Some(Input::NewRound(
                    self.driver.height(),
                    Round::ZERO,
                    self.proposer(Round::ZERO),
                ))
            }
            BftEvent::Propose(round, value) => {
                if round != self.driver.round() || &self.proposer(round) != self.driver.address() {
                    return Err(BftError::Invalid("not current proposer".into()));
                }
                if !replay
                    && verification.validate_value(self.driver.height(), &value)? != Validity::Valid
                {
                    return Err(BftError::Invalid(
                        "invalid locally proposed interpretation".into(),
                    ));
                }
                Some(Input::ProposeValue(round, value))
            }
            BftEvent::Proposal(proposal) | BftEvent::ReceivedProposal(proposal, _) => {
                if proposal.height() != self.driver.height()
                    || proposal.round().is_nil()
                    || proposal.pol_round() >= proposal.round()
                    || proposal.validator_address() != &self.proposer(proposal.round())
                {
                    return Err(BftError::Invalid("proposal context".into()));
                }
                self.authenticate_proposal(&proposal, verification)?;
                self.admit_round(proposal.round())?;
                let validity = match recorded {
                    Some(validity) => validity,
                    None => verification.validate_value(proposal.height(), proposal.value())?,
                };
                record = BftEvent::ReceivedProposal(proposal.clone(), validity);
                Some(Input::Proposal(proposal, validity))
            }
            BftEvent::Vote(vote) => {
                if vote.height() != self.driver.height() || vote.round().is_nil() {
                    return Err(BftError::Invalid("vote context".into()));
                }
                self.authenticate_vote(&vote, verification)?;
                self.admit_round(vote.round())?;
                if let NilOrVal::Val(value) = vote.value() {
                    place = Some((vote.round(), vote.vote_type(), value.clone()));
                }
                match (known, &place) {
                    (Known::SecondWord, Some(place)) => {
                        self.transition_started = true;
                        self.second_words
                            .entry(place.clone())
                            .or_default()
                            .push(vote);
                        None
                    }
                    _ => Some(Input::Vote(vote)),
                }
            }
            BftEvent::Timeout(height, timeout) => {
                if height != self.driver.height() {
                    return Err(BftError::Invalid("stale timeout height".into()));
                }
                let index = self
                    .scheduled
                    .iter()
                    .position(|scheduled| scheduled == &(height, timeout))
                    .ok_or_else(|| BftError::Invalid("unscheduled or stale timeout".into()))?;
                self.transition_started = true;
                self.scheduled.remove(index);
                Some(Input::TimeoutElapsed(timeout))
            }
            BftEvent::Advance(expected) => {
                let (_, decided) = self
                    .driver
                    .decided_value()
                    .ok_or_else(|| BftError::Invalid("no committed value".into()))?;
                if decided.id() != expected {
                    return Err(BftError::Invalid("wrong committed value".into()));
                }
                self.transition_started = true;
                self.scheduled.clear();
                self.second_words.clear();
                self.driver
                    .move_to_height(self.driver.height().increment(), self.members.clone());
                Some(Input::NewRound(
                    self.driver.height(),
                    Round::ZERO,
                    self.proposer(Round::ZERO),
                ))
            }
        };
        self.transition_started = true;
        let mut outputs = Vec::new();
        if let Some(input) = input {
            self.drive(input, &mut outputs)?;
        }
        if let Some(proof) = place.and_then(|place| self.certificate(&place)) {
            self.drive(proof, &mut outputs)?;
        }
        for output in &outputs {
            if let Output::ScheduleTimeout(timeout) = output {
                let timer = (self.driver.height(), *timeout);
                if !self.scheduled.contains(&timer) {
                    self.scheduled.push(timer);
                }
            }
        }
        Ok((outputs, record))
    }

    /// The production driver is the only transition implementation. Effects are returned only
    /// after the safety transcript and their exact intents have been atomically persisted.
    pub fn step(
        &mut self,
        event: BftEvent<C>,
        verification: &impl BftVerification<C>,
        persistence: &mut impl BftPersistence<C>,
    ) -> Result<Vec<Output<C>>, BftError> {
        if self.poisoned {
            return Err(BftError::Storage("recovery required".into()));
        }
        if matches!(event, BftEvent::ReceivedProposal(..)) {
            return Err(BftError::Invalid(
                "recorded proposal verdicts are journal-only".into(),
            ));
        }
        let known = self.known(&event, verification)?;
        if matches!(known, Known::Same) {
            return Ok(Vec::new());
        }
        let anchor = match &event {
            BftEvent::Advance(expected) => Some(self.decision_anchor(expected)?),
            _ => None,
        };
        self.transition_started = false;
        let (output, record) = match self.transition(event, &known, verification, false) {
            Ok(applied) => applied,
            Err(error) => {
                // Input authentication/availability errors leave the driver untouched. If an
                // upstream transition failed after mutation, rebuild only from committed events.
                if self.transition_started {
                    let recovered = Self::recover(
                        self.context.clone(),
                        self.initial_height,
                        self.members.clone(),
                        self.driver.address().clone(),
                        self.durable.clone(),
                        verification,
                    );
                    match recovered {
                        Ok(recovered) => *self = recovered,
                        Err(_) => {
                            self.poisoned = true;
                            return Err(BftError::Storage(
                                "transition recovery unavailable".into(),
                            ));
                        }
                    }
                }
                return Err(error);
            }
        };
        let mut next = self.durable.clone();
        next.revision = next
            .revision
            .checked_add(1)
            .ok_or_else(|| BftError::Storage("journal exhausted".into()))?;
        if let Some(anchor) = anchor {
            next.base_revision = self.durable.revision;
            next.effect_offset = self
                .durable
                .effect_offset
                .checked_add(self.durable.effects.len() as u64)
                .ok_or_else(|| BftError::Storage("effect sequence exhausted".into()))?;
            next.anchor = Some(anchor);
            next.events = vec![BftEvent::Start];
            next.effects = output.clone();
        } else {
            next.events.push(record);
            next.effects.extend(output.clone());
        }
        if let Err(error) = persistence.commit(self.durable.revision, &next) {
            self.poisoned = true;
            return Err(BftError::Storage(error));
        }
        self.durable = next;
        self.transition_started = false;
        Ok(output)
    }
}

/// Simulation only. A deployment supplies a fenced physical persistence adapter.
#[derive(Clone, Debug)]
pub struct MemoryBftJournal<C: Context + Debug>(pub DurableBftState<C>);
impl<C: Context + Debug> Default for MemoryBftJournal<C> {
    fn default() -> Self {
        Self(DurableBftState::default())
    }
}
impl<C: Context + Debug> BftPersistence<C> for MemoryBftJournal<C> {
    fn commit(&mut self, expected_revision: u64, next: &DurableBftState<C>) -> Result<(), String> {
        if self.0.revision != expected_revision {
            return Err("fenced journal revision".into());
        }
        self.0 = next.clone();
        Ok(())
    }
}

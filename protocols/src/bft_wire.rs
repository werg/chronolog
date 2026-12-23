//! Exact, bounded JSON records for the native Malachite adapter.
//!
//! The signature object is an opaque original ML-DSA envelope, not a validity flag.
//! Its receiver-owned verifier is called again when the safety transcript is replayed.
//! Value IDs are computed by Chronolog's canonical protocol-value implementation in
//! that same host; this module deliberately introduces no Rust-specific hash identity.
use crate::bft::{BftDecisionAnchor, BftError, BftEvent, BftHost, DurableBftState};
use malachite_core_types::*;
use malachite_driver::Output;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
use serde_json::Value as Json;
use std::fmt;

pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
pub const MAX_WIRE_BYTES: usize = 16 * 1024 * 1024;
/// Floor of the per-height safety transcript byte budget; see [`max_durable_bytes`].
pub const MAX_DURABLE_BYTES: usize = 12 * 1024 * 1024;
pub const MAX_AUTHENTICATION_BYTES: usize = 64 * 1024;
/// Floor of the per-height transcript event budget; see [`max_events`].
pub const MAX_EVENTS: usize = 4096;
pub const MAX_EFFECTS: usize = 65_536;
pub const MAX_MEMBERS: usize = 1024;
/// The most a committee may weigh together, as a policy may state it (`MAX_SETTLEMENT_WEIGHT` in
/// `log-anchors.ts`). Thresholds are taken in `u64`, where three times it fits.
pub const MAX_TOTAL_WEIGHT: u64 = 1 << 52;
/// Full rounds of one height the safety transcript can hold before it must stop accepting
/// input. A height's transcript is compacted only when the height completes, so the budget
/// grows with the committee: each round journals a vote of each phase from every member.
pub const TRANSCRIPT_ROUNDS: usize = 64;
/// Budget for one journaled event: its body plus one original ML-DSA-65 envelope.
pub const EVENT_BYTES: usize = 8 * 1024;

/// Events one replica journals in one round of a committee of `members`: one prevote and
/// one precommit per member, a proposal, its own proposal and its timers.
pub const fn round_events(members: usize) -> usize {
    2 * members + 8
}
/// Transcript event budget for a committee of `members`.
pub const fn max_events(members: usize) -> usize {
    let scaled = TRANSCRIPT_ROUNDS * round_events(members);
    if scaled > MAX_EVENTS {
        scaled
    } else {
        MAX_EVENTS
    }
}
/// Transcript byte budget for a committee of `members`.
pub const fn max_durable_bytes(members: usize) -> usize {
    let scaled = max_events(members) * EVENT_BYTES;
    if scaled > MAX_DURABLE_BYTES {
        scaled
    } else {
        MAX_DURABLE_BYTES
    }
}
// Keep well below upstream Round::increment's u32 overflow boundary. Reaching this
// explicit operational limit requires identity-preserving recovery, never a wrap.
pub const MAX_ROUND: u32 = 1_000_000;

fn required_option<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(d)
}
fn natural<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let n = u64::deserialize(d)?;
    if n > MAX_SAFE_INTEGER {
        return Err(D::Error::custom("unsafe integer"));
    }
    Ok(n)
}
fn positive<'de, D: Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let n = natural(d)?;
    if n == 0 {
        return Err(D::Error::custom("positive integer required"));
    }
    Ok(n)
}
fn round_number<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    let n = u32::deserialize(d)?;
    if n > MAX_ROUND {
        return Err(D::Error::custom("round budget exceeded"));
    }
    Ok(n)
}
fn optional_round<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u32>, D::Error> {
    let value = Option::<u32>::deserialize(d)?;
    if value.is_some_and(|n| n > MAX_ROUND) {
        return Err(D::Error::custom("round budget exceeded"));
    }
    Ok(value)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Peer(#[serde(deserialize_with = "positive")] pub u64);
impl fmt::Display for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl Address for Peer {}

#[derive(
    Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct BlockHeight(#[serde(deserialize_with = "positive")] pub u64);
impl fmt::Display for BlockHeight {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl Height for BlockHeight {
    const ZERO: Self = Self(0);
    const INITIAL: Self = Self(1);
    fn increment_by(&self, n: u64) -> Self {
        Self(self.0.checked_add(n).expect("bounded native height"))
    }
    fn decrement_by(&self, n: u64) -> Option<Self> {
        self.0.checked_sub(n).map(Self)
    }
    fn as_u64(&self) -> u64 {
        self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct Digest(String);
impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}
impl<'de> Deserialize<'de> for Digest {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = String::deserialize(d)?;
        if value.len() != 64
            || !value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(D::Error::custom("lowercase 64-hex digest required"));
        }
        Ok(Self(value))
    }
}
/// Agreement values are opaque to the engine. A session-owned validator binds the digest
/// to its exact public-input/opaque-envelope settlement descriptor before a non-nil vote.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProtocolValue {
    pub id: Digest,
    descriptor: String,
}
impl Serialize for ProtocolValue {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value: Json =
            serde_json::from_str(&self.descriptor).map_err(serde::ser::Error::custom)?;
        value.serialize(serializer)
    }
}
impl<'de> Deserialize<'de> for ProtocolValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Json::deserialize(deserializer)?;
        let object = value
            .as_object()
            .ok_or_else(|| D::Error::custom("opaque value object required"))?;
        let id: Digest = serde_json::from_value(
            object
                .get("id")
                .cloned()
                .ok_or_else(|| D::Error::custom("value id required"))?,
        )
        .map_err(D::Error::custom)?;
        let descriptor = serde_json::to_string(&value).map_err(D::Error::custom)?;
        if descriptor.len() > 1024 * 1024 {
            return Err(D::Error::custom("opaque value capacity"));
        }
        Ok(Self { id, descriptor })
    }
}
impl Value for ProtocolValue {
    type Id = Digest;
    fn id(&self) -> Digest {
        self.id.clone()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProposalRecord {
    pub height: BlockHeight,
    #[serde(deserialize_with = "round_number")]
    pub round: u32,
    #[serde(deserialize_with = "optional_round")]
    pub pol_round: Option<u32>,
    pub value: ProtocolValue,
    pub sender: Peer,
}
impl Proposal<WireContext> for ProposalRecord {
    fn height(&self) -> BlockHeight {
        self.height
    }
    fn round(&self) -> Round {
        self.round.into()
    }
    fn value(&self) -> &ProtocolValue {
        &self.value
    }
    fn take_value(self) -> ProtocolValue {
        self.value
    }
    fn pol_round(&self) -> Round {
        self.pol_round.into()
    }
    fn validator_address(&self) -> &Peer {
        &self.sender
    }
}
mod vote_id {
    use super::*;
    pub fn serialize<S: Serializer>(v: &NilOrVal<Digest>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            NilOrVal::Nil => s.serialize_none(),
            NilOrVal::Val(v) => s.serialize_some(v),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<NilOrVal<Digest>, D::Error> {
        Ok(match Option::<Digest>::deserialize(d)? {
            None => NilOrVal::Nil,
            Some(v) => NilOrVal::Val(v),
        })
    }
}
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum VotePhase {
    Prevote,
    Precommit,
}
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct VoteRecord {
    pub height: BlockHeight,
    #[serde(deserialize_with = "round_number")]
    pub round: u32,
    pub vote_type: VotePhase,
    #[serde(with = "vote_id")]
    pub id: NilOrVal<Digest>,
    pub sender: Peer,
}
impl Vote<WireContext> for VoteRecord {
    fn height(&self) -> BlockHeight {
        self.height
    }
    fn round(&self) -> Round {
        self.round.into()
    }
    fn value(&self) -> &NilOrVal<Digest> {
        &self.id
    }
    fn take_value(self) -> NilOrVal<Digest> {
        self.id
    }
    fn vote_type(&self) -> VoteType {
        match self.vote_type {
            VotePhase::Prevote => VoteType::Prevote,
            VotePhase::Precommit => VoteType::Precommit,
        }
    }
    fn validator_address(&self) -> &Peer {
        &self.sender
    }
    fn extension(&self) -> Option<&SignedExtension<WireContext>> {
        None
    }
    fn take_extension(&mut self) -> Option<SignedExtension<WireContext>> {
        None
    }
    fn extend(self, _: SignedExtension<WireContext>) -> Self {
        self
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum Message {
    Proposal(ProposalRecord),
    Vote(VoteRecord),
}
impl Message {
    pub fn sender(&self) -> &Peer {
        match self {
            Self::Proposal(p) => &p.sender,
            Self::Vote(v) => &v.sender,
        }
    }
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Proposal(_) => "proposal",
            Self::Vote(_) => "vote",
        }
    }
}

/// Canonicalized JSON storage gives upstream signatures a total ordering without
/// interpreting authentication. Only the receiver callback can authenticate it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Authentication(String);
impl Authentication {
    pub fn value(&self) -> Json {
        serde_json::from_str(&self.0).expect("validated authentication JSON")
    }
}
impl Serialize for Authentication {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.value().serialize(s)
    }
}
impl<'de> Deserialize<'de> for Authentication {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = Json::deserialize(d)?;
        if !value.is_object() {
            return Err(D::Error::custom(
                "original authentication envelope required",
            ));
        }
        let bytes = serde_json::to_string(&value).map_err(D::Error::custom)?;
        if bytes.len() > MAX_AUTHENTICATION_BYTES {
            return Err(D::Error::custom("authentication budget exceeded"));
        }
        Ok(Self(bytes))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeScheme;
impl SigningScheme for EnvelopeScheme {
    type DecodingError = String;
    type Signature = Authentication;
    type PublicKey = Peer;
    type PrivateKey = ();
    fn decode_signature(bytes: &[u8]) -> Result<Authentication, String> {
        if bytes.len() > MAX_AUTHENTICATION_BYTES {
            return Err("authentication budget exceeded".into());
        }
        serde_json::from_slice(bytes).map_err(|e| e.to_string())
    }
    fn encode_signature(signature: &Authentication) -> Vec<u8> {
        signature.0.as_bytes().to_vec()
    }
    fn decode_public_key(bytes: &[u8]) -> Result<Peer, String> {
        serde_json::from_slice(bytes).map_err(|e| e.to_string())
    }
    fn encode_public_key(public_key: &Peer) -> Vec<u8> {
        serde_json::to_vec(public_key).expect("a member's number is JSON")
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub address: Peer,
    pub weight: u64,
}
impl Validator<WireContext> for Member {
    fn address(&self) -> &Peer {
        &self.address
    }
    fn public_key(&self) -> &Peer {
        &self.address
    }
    fn voting_power(&self) -> u64 {
        self.weight
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Members(pub Vec<Member>);
impl ValidatorSet<WireContext> for Members {
    fn count(&self) -> usize {
        self.0.len()
    }
    fn total_voting_power(&self) -> u64 {
        self.0.iter().map(|m| m.weight).sum()
    }
    fn get_by_address(&self, peer: &Peer) -> Option<&Member> {
        self.0.iter().find(|m| &m.address == peer)
    }
    fn get_by_index(&self, index: usize) -> Option<&Member> {
        self.0.get(index)
    }
}
impl Members {
    pub fn from_peers(peers: Vec<Peer>) -> Result<Self, String> {
        let weights = vec![1; peers.len()];
        Self::weighted(peers, weights)
    }
    /// A committee whose votes count `weights[i]` for `peers[i]`.
    pub fn weighted(peers: Vec<Peer>, weights: Vec<u64>) -> Result<Self, String> {
        let total = weights.iter().try_fold(0u64, |t, w| t.checked_add(*w));
        if weights.len() != peers.len()
            || weights.contains(&0)
            || total.is_none_or(|t| t > MAX_TOTAL_WEIGHT)
        {
            return Err("one positive weight a member, within the total bound".into());
        }
        if peers.is_empty() || peers.len() > MAX_MEMBERS || peers.windows(2).any(|p| p[0] >= p[1]) {
            return Err("bounded ascending unique committee required".into());
        }
        Ok(Self(
            peers
                .into_iter()
                .zip(weights)
                .map(|(address, weight)| Member { address, weight })
                .collect(),
        ))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part;
impl ProposalPart<WireContext> for Part {
    fn is_first(&self) -> bool {
        true
    }
    fn is_last(&self) -> bool {
        true
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireContext;
impl Context for WireContext {
    type Address = Peer;
    type Height = BlockHeight;
    type ProposalPart = Part;
    type Proposal = ProposalRecord;
    type Validator = Member;
    type ValidatorSet = Members;
    type Value = ProtocolValue;
    type Vote = VoteRecord;
    type Extension = ();
    type SigningScheme = EnvelopeScheme;
    // Never asked: the host keeps the time
    type Timeouts = LinearTimeouts;
    fn select_proposer<'a>(
        &self,
        members: &'a Members,
        height: BlockHeight,
        round: Round,
    ) -> &'a Member {
        &members.0[((height.0 - 1 + u64::from(round.as_u32().unwrap_or(0)))
            % members.count() as u64) as usize]
    }
    fn new_proposal(
        &self,
        height: BlockHeight,
        round: Round,
        value: ProtocolValue,
        pol: Round,
        sender: Peer,
    ) -> ProposalRecord {
        ProposalRecord {
            height,
            round: round.as_u32().expect("defined proposal round"),
            pol_round: pol.as_u32(),
            value,
            sender,
        }
    }
    fn new_prevote(
        &self,
        height: BlockHeight,
        round: Round,
        id: NilOrVal<Digest>,
        sender: Peer,
    ) -> VoteRecord {
        VoteRecord {
            height,
            round: round.as_u32().expect("defined vote round"),
            id,
            vote_type: VotePhase::Prevote,
            sender,
        }
    }
    fn new_precommit(
        &self,
        height: BlockHeight,
        round: Round,
        id: NilOrVal<Digest>,
        sender: Peer,
    ) -> VoteRecord {
        VoteRecord {
            height,
            round: round.as_u32().expect("defined vote round"),
            id,
            vote_type: VotePhase::Precommit,
            sender,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TimerKind {
    Propose,
    Prevote,
    Precommit,
    Rebroadcast,
}
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireTimeout {
    #[serde(deserialize_with = "round_number")]
    pub round: u32,
    pub kind: TimerKind,
}
impl From<Timeout> for WireTimeout {
    fn from(t: Timeout) -> Self {
        Self {
            round: t.round.as_u32().expect("defined timer round"),
            kind: match t.kind {
                TimeoutKind::Propose => TimerKind::Propose,
                TimeoutKind::Prevote => TimerKind::Prevote,
                TimeoutKind::Precommit => TimerKind::Precommit,
                TimeoutKind::Rebroadcast => TimerKind::Rebroadcast,
                TimeoutKind::FinalizeHeight(_) => unreachable!("the driver never schedules it"),
            },
        }
    }
}
impl From<WireTimeout> for Timeout {
    fn from(t: WireTimeout) -> Self {
        Self::new(
            t.round.into(),
            match t.kind {
                TimerKind::Propose => TimeoutKind::Propose,
                TimerKind::Prevote => TimeoutKind::Prevote,
                TimerKind::Precommit => TimeoutKind::Precommit,
                TimerKind::Rebroadcast => TimeoutKind::Rebroadcast,
            },
        )
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum WireEvent {
    Start,
    Propose {
        #[serde(deserialize_with = "round_number")]
        round: u32,
        value: ProtocolValue,
    },
    Receive {
        body: Message,
        authentication: Authentication,
        /// This replica's own verdict on a received proposal, journaled with it so replay
        /// need not re-validate against a frontier that has since moved. Absent on input and
        /// on votes; absent on a journaled proposal only in transcripts written before it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        validity: Option<ProposalValidity>,
    },
    Timeout {
        height: BlockHeight,
        timeout: WireTimeout,
    },
    Advance {
        id: Digest,
    },
}
#[derive(Copy, Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ProposalValidity {
    Valid,
    Invalid,
}
impl WireEvent {
    pub fn into_event(self) -> Result<BftEvent<WireContext>, String> {
        Ok(match self {
            Self::Start => BftEvent::Start,
            Self::Propose { round, value } => BftEvent::Propose(round.into(), value),
            Self::Receive {
                body: Message::Proposal(p),
                authentication,
                validity,
            } => {
                let proposal = SignedMessage::new(p, authentication);
                match validity {
                    None => BftEvent::Proposal(proposal),
                    Some(ProposalValidity::Valid) => {
                        BftEvent::ReceivedProposal(proposal, Validity::Valid)
                    }
                    Some(ProposalValidity::Invalid) => {
                        BftEvent::ReceivedProposal(proposal, Validity::Invalid)
                    }
                }
            }
            Self::Receive {
                body: Message::Vote(v),
                authentication,
                validity: None,
            } => BftEvent::Vote(SignedMessage::new(v, authentication)),
            Self::Receive { .. } => return Err("vote carries a proposal verdict".into()),
            Self::Timeout { height, timeout } => BftEvent::Timeout(height, timeout.into()),
            Self::Advance { id } => BftEvent::Advance(id),
        })
    }
}
impl From<&BftEvent<WireContext>> for WireEvent {
    fn from(e: &BftEvent<WireContext>) -> Self {
        match e {
            BftEvent::Start => Self::Start,
            BftEvent::Propose(round, value) => Self::Propose {
                round: round.as_u32().expect("defined proposal round"),
                value: value.clone(),
            },
            BftEvent::Proposal(p) => Self::Receive {
                body: Message::Proposal(p.message.clone()),
                authentication: p.signature.clone(),
                validity: None,
            },
            BftEvent::ReceivedProposal(p, validity) => Self::Receive {
                body: Message::Proposal(p.message.clone()),
                authentication: p.signature.clone(),
                validity: Some(match validity {
                    Validity::Valid => ProposalValidity::Valid,
                    Validity::Invalid => ProposalValidity::Invalid,
                }),
            },
            BftEvent::Vote(v) => Self::Receive {
                body: Message::Vote(v.message.clone()),
                authentication: v.signature.clone(),
                validity: None,
            },
            BftEvent::Timeout(height, timeout) => Self::Timeout {
                height: *height,
                timeout: (*timeout).into(),
            },
            BftEvent::Advance(id) => Self::Advance { id: id.clone() },
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum EffectBody {
    NewRound {
        height: BlockHeight,
        #[serde(deserialize_with = "round_number")]
        round: u32,
    },
    Proposal {
        body: Message,
    },
    Vote {
        body: Message,
    },
    Decide {
        #[serde(deserialize_with = "round_number")]
        round: u32,
        body: Message,
    },
    ScheduleTimeout {
        timeout: WireTimeout,
    },
    GetValue {
        height: BlockHeight,
        #[serde(deserialize_with = "round_number")]
        round: u32,
        timeout: WireTimeout,
    },
}
impl From<&Output<WireContext>> for EffectBody {
    fn from(output: &Output<WireContext>) -> Self {
        match output {
            Output::NewRound(height, round) => Self::NewRound {
                height: *height,
                round: round.as_u32().expect("defined output round"),
            },
            Output::Propose(p) => Self::Proposal {
                body: Message::Proposal(p.clone()),
            },
            Output::Vote(v) => Self::Vote {
                body: Message::Vote(v.clone()),
            },
            Output::Decide(round, p) => Self::Decide {
                round: round.as_u32().expect("defined decision round"),
                body: Message::Proposal(p.clone()),
            },
            Output::ScheduleTimeout(t) => Self::ScheduleTimeout {
                timeout: (*t).into(),
            },
            Output::GetValue(height, round, t) => Self::GetValue {
                height: *height,
                round: round.as_u32().expect("defined value round"),
                timeout: (*t).into(),
            },
        }
    }
}
impl EffectBody {
    fn into_output(self) -> Result<Output<WireContext>, String> {
        Ok(match self {
            Self::NewRound { height, round } => Output::NewRound(height, round.into()),
            Self::Proposal {
                body: Message::Proposal(p),
            } => Output::Propose(p),
            Self::Vote {
                body: Message::Vote(v),
            } => Output::Vote(v),
            Self::Decide {
                round,
                body: Message::Proposal(p),
            } => Output::Decide(round.into(), p),
            Self::ScheduleTimeout { timeout } => Output::ScheduleTimeout(timeout.into()),
            Self::GetValue {
                height,
                round,
                timeout,
            } => Output::GetValue(height, round.into(), timeout.into()),
            _ => return Err("effect body kind mismatch".into()),
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireEffect {
    #[serde(deserialize_with = "positive")]
    pub sequence: u64,
    #[serde(flatten)]
    pub body: EffectBody,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthenticatedMessage {
    pub body: Message,
    pub authentication: Authentication,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireAnchor {
    pub height: BlockHeight,
    #[serde(deserialize_with = "round_number")]
    pub round: u32,
    pub proposal: AuthenticatedMessage,
    pub precommits: Vec<AuthenticatedMessage>,
    #[serde(deserialize_with = "required_option")]
    pub checkpoint: Option<Vec<u8>>,
}
impl WireAnchor {
    pub fn into_anchor(self) -> Result<BftDecisionAnchor<WireContext>, String> {
        if self
            .checkpoint
            .as_ref()
            .is_some_and(|bytes| bytes.is_empty() || bytes.len() > 1024 * 1024)
        {
            return Err("checkpoint byte bounds".into());
        }
        if self.height.0 >= MAX_SAFE_INTEGER {
            return Err("anchor height budget exceeded".into());
        }
        let Message::Proposal(proposal) = self.proposal.body else {
            return Err("anchor proposal kind".into());
        };
        if self.precommits.len() > MAX_MEMBERS {
            return Err("anchor quorum bounds".into());
        }
        let precommits = self
            .precommits
            .into_iter()
            .map(|message| match message.body {
                Message::Vote(vote) => Ok(SignedMessage::new(vote, message.authentication)),
                _ => Err("anchor precommit kind".into()),
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(BftDecisionAnchor {
            height: self.height,
            round: self.round.into(),
            proposal: SignedMessage::new(proposal, self.proposal.authentication),
            precommits,
            checkpoint: self.checkpoint,
        })
    }
}
impl From<&BftDecisionAnchor<WireContext>> for WireAnchor {
    fn from(anchor: &BftDecisionAnchor<WireContext>) -> Self {
        Self {
            height: anchor.height,
            round: anchor.round.as_u32().expect("defined anchor round"),
            proposal: AuthenticatedMessage {
                body: Message::Proposal(anchor.proposal.message.clone()),
                authentication: anchor.proposal.signature.clone(),
            },
            checkpoint: anchor.checkpoint.clone(),
            precommits: anchor
                .precommits
                .iter()
                .map(|vote| AuthenticatedMessage {
                    body: Message::Vote(vote.message.clone()),
                    authentication: vote.signature.clone(),
                })
                .collect(),
        }
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WireDurable {
    #[serde(deserialize_with = "natural")]
    pub revision: u64,
    #[serde(deserialize_with = "natural")]
    pub base_revision: u64,
    #[serde(deserialize_with = "natural")]
    pub effect_offset: u64,
    #[serde(deserialize_with = "required_option")]
    pub anchor: Option<WireAnchor>,
    pub events: Vec<WireEvent>,
    pub effects: Vec<WireEffect>,
}
/// Counts serialized bytes without buffering them, failing as soon as `limit` is passed.
struct ByteBudget {
    used: usize,
    limit: usize,
}
impl std::io::Write for ByteBudget {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.used = self.used.saturating_add(bytes.len());
        if self.used > self.limit {
            return Err(std::io::Error::other("byte budget exceeded"));
        }
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl WireDurable {
    /// Bounds for the transcript of a committee of `members`.
    pub fn check(&self, members: usize) -> Result<(), String> {
        if self.events.len() > max_events(members)
            || self.effects.len() > MAX_EFFECTS
            || self.base_revision.checked_add(self.events.len() as u64) != Some(self.revision)
            || self
                .effects
                .iter()
                .enumerate()
                .any(|(i, e)| Some(e.sequence) != self.effect_offset.checked_add(i as u64 + 1))
        {
            return Err("safety transcript bounds/sequence mismatch".into());
        }
        let mut budget = ByteBudget {
            used: 0,
            limit: max_durable_bytes(members),
        };
        if serde_json::to_writer(&mut budget, self).is_err() {
            return Err("safety transcript byte budget exceeded".into());
        }
        Ok(())
    }
    pub fn into_durable(self, members: usize) -> Result<DurableBftState<WireContext>, String> {
        self.check(members)?;
        Ok(DurableBftState {
            revision: self.revision,
            base_revision: self.base_revision,
            effect_offset: self.effect_offset,
            anchor: self.anchor.map(WireAnchor::into_anchor).transpose()?,
            events: self
                .events
                .into_iter()
                .map(WireEvent::into_event)
                .collect::<Result<_, _>>()?,
            effects: self
                .effects
                .into_iter()
                .map(|e| e.body.into_output())
                .collect::<Result<_, _>>()?,
        })
    }
    pub fn from_durable(state: &DurableBftState<WireContext>) -> Self {
        Self {
            revision: state.revision,
            base_revision: state.base_revision,
            effect_offset: state.effect_offset,
            anchor: state.anchor.as_ref().map(WireAnchor::from),
            events: state.events.iter().map(WireEvent::from).collect(),
            effects: state
                .effects
                .iter()
                .enumerate()
                .map(|(i, output)| WireEffect {
                    sequence: state.effect_offset + i as u64 + 1,
                    body: output.into(),
                })
                .collect(),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Decided {
    pub round: u32,
    pub value: ProtocolValue,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Scheduled {
    pub height: BlockHeight,
    pub round: u32,
    pub kind: TimerKind,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct WireState {
    pub durable: WireDurable,
    pub height: BlockHeight,
    pub round: Option<u32>,
    pub proposer: Option<Peer>,
    pub decision: Option<Decided>,
    pub locked: Option<Decided>,
    pub timers: Vec<Scheduled>,
}
impl WireState {
    pub fn capture(host: &BftHost<WireContext>) -> Self {
        let round = host.round().as_u32();
        let decision = |value: Option<(Round, ProtocolValue)>| {
            value.map(|(round, value)| Decided {
                round: round.as_u32().expect("defined decision round"),
                value,
            })
        };
        Self {
            durable: WireDurable::from_durable(host.durable()),
            height: host.height(),
            round,
            proposer: round.map(|_| host.proposer(host.round())),
            decision: decision(host.decided()),
            locked: decision(host.locked()),
            timers: host
                .scheduled()
                .iter()
                .map(|(height, timeout)| {
                    let t = WireTimeout::from(*timeout);
                    Scheduled {
                        height: *height,
                        round: t.round,
                        kind: t.kind,
                    }
                })
                .collect(),
        }
    }
    pub fn ensure_operational(&self, members: usize) -> Result<(), BftError> {
        if self.height.0 >= MAX_SAFE_INTEGER
            || self.round.is_some_and(|round| round >= MAX_ROUND)
            || self.durable.revision >= MAX_SAFE_INTEGER
            || self
                .durable
                .effect_offset
                .saturating_add(self.durable.effects.len() as u64)
                >= MAX_SAFE_INTEGER
        {
            return Err(BftError::Unsupported(
                "native height/round budget reached".into(),
            ));
        }
        if self.durable.events.len() >= max_events(members)
            || self.durable.effects.len() >= MAX_EFFECTS
        {
            return Err(BftError::Unsupported(
                "native safety transcript budget reached".into(),
            ));
        }
        Ok(())
    }
}

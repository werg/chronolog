//! Synchronous Malachite command adapter; host effects are explicit.
use super::{Channel, Exchange};
use crate::bft::*;
use crate::bft_wire::*;
use malachite_core_types::{Height, SignedProposal, SignedVote, Validity};
use serde::Deserialize;
use serde_json::{Value as Json, json};
use std::cell::RefCell;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub id: u64,
    pub method: String,
    pub params: Json,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recover {
    node: Peer,
    members: Vec<Peer>,
    /// What each member's vote counts, in the order of `members`; absent, 1 each.
    #[serde(default)]
    weights: Option<Vec<u64>>,
    durable: WireDurable,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Propose {
    round: u32,
    value: ProtocolValue,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Receive {
    authenticated_sender: Peer,
    body: Message,
    authentication: Authentication,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Advance {
    id: Digest,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Install {
    anchor: WireAnchor,
    checkpoint: Vec<u8>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TimeoutParams {
    height: BlockHeight,
    round: u32,
    kind: TimerKind,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthenticationReply {
    id: u64,
    authenticated: AuthenticationResult,
}
#[derive(Deserialize)]
#[serde(untagged)]
enum AuthenticationResult {
    Valid(AuthenticatedSender),
    Invalid(AuthenticationInvalid),
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthenticatedSender {
    sender: Peer,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthenticationInvalid {
    kind: InvalidKind,
    reason: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
enum InvalidKind {
    Invalid,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidationReply {
    id: u64,
    validated: ValidationResult,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum ValidationResult {
    Valid,
    Invalid { reason: Option<String> },
    Missing { requirements: Vec<String> },
    Unsupported { reason: String },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistenceReply {
    id: u64,
    persisted: Persisted,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Persisted {
    revision: u64,
    ok: bool,
}

struct Verification<'a, E> {
    id: u64,
    io: &'a RefCell<Channel<E>>,
}
impl<E: Exchange> Verification<'_, E> {
    fn authenticate(
        &self,
        body: Message,
        authentication: &Authentication,
        member: &Member,
        scope: &str,
    ) -> bool {
        let sender = body.sender().clone();
        if sender != member.address {
            return false;
        }
        let mut channel = self.io.borrow_mut();
        let reply = channel.exchange(&json!({ "id": self.id, "authenticate": {
            "kind": body.kind(), "scope": scope, "body": body, "sender": sender, "authentication": authentication,
        }})).and_then(|r| serde_json::from_value::<AuthenticationReply>(r).map_err(|e| e.to_string()));
        match reply {
            Ok(reply) if reply.id == self.id => match reply.authenticated {
                AuthenticationResult::Valid(valid) => valid.sender == sender,
                AuthenticationResult::Invalid(invalid) => {
                    let _ = (invalid.kind, invalid.reason);
                    false
                }
            },
            Ok(_) => {
                channel.fail("authentication callback request mismatch");
                false
            }
            Err(error) => {
                channel.fail(error);
                false
            }
        }
    }
}
impl<E: Exchange> Verification<'_, E> {
    fn checkpoint_callback(
        &self,
        method: &str,
        anchor: &BftDecisionAnchor<WireContext>,
    ) -> Result<(), BftError> {
        let Some(bytes) = &anchor.checkpoint else {
            return Ok(());
        };
        let reply_key = match method {
            "validateCheckpoint" => "validatedCheckpoint",
            "acceptCheckpoint" => "acceptedCheckpoint",
            _ => return Err(BftError::Storage("checkpoint callback method".into())),
        };
        let mut channel = self.io.borrow_mut();
        let result = channel
            .exchange(&json!({"id":self.id, (method): {
                "height":anchor.height, "round":anchor.round.as_u32().expect("anchor round"),
                "value":anchor.proposal.message.value, "anchor":bytes,
            }}))
            .and_then(|response| {
                if response["id"] != self.id
                    || !response
                        .as_object()
                        .is_some_and(|object| object.len() == 2 && object.contains_key(reply_key))
                {
                    return Err("checkpoint callback request/fields mismatch".into());
                }
                serde_json::from_value::<ValidationResult>(response[reply_key].clone())
                    .map_err(|error| error.to_string())
            });
        match result {
            Ok(ValidationResult::Valid) => Ok(()),
            Ok(ValidationResult::Invalid { reason }) => Err(BftError::Invalid(
                reason.unwrap_or_else(|| "invalid portable checkpoint".into()),
            )),
            Ok(ValidationResult::Missing { requirements })
                if !requirements.is_empty()
                    && requirements.len() <= 4096
                    && requirements
                        .iter()
                        .all(|s| !s.is_empty() && s.len() <= 4096) =>
            {
                Err(BftError::Missing(requirements))
            }
            Ok(ValidationResult::Unsupported { reason })
                if !reason.is_empty() && reason.len() <= 4096 =>
            {
                Err(BftError::Unsupported(reason))
            }
            Ok(_) => {
                channel.fail("invalid checkpoint verdict");
                Err(BftError::Storage("invalid checkpoint verdict".into()))
            }
            Err(error) => {
                channel.fail(error.clone());
                Err(BftError::Storage(error))
            }
        }
    }
}
impl<E: Exchange> BftVerification<WireContext> for Verification<'_, E> {
    fn authenticate_proposal(
        &self,
        proposal: &SignedProposal<WireContext>,
        validator: &Member,
    ) -> bool {
        self.authenticate(
            Message::Proposal(proposal.message.clone()),
            &proposal.signature,
            validator,
            "receive",
        )
    }
    fn authenticate_vote(&self, vote: &SignedVote<WireContext>, validator: &Member) -> bool {
        self.authenticate(
            Message::Vote(vote.message.clone()),
            &vote.signature,
            validator,
            "receive",
        )
    }
    fn authenticate_checkpoint_proposal(
        &self,
        proposal: &SignedProposal<WireContext>,
        validator: &Member,
    ) -> bool {
        self.authenticate(
            Message::Proposal(proposal.message.clone()),
            &proposal.signature,
            validator,
            "checkpoint",
        )
    }
    fn authenticate_checkpoint_vote(
        &self,
        vote: &SignedVote<WireContext>,
        validator: &Member,
    ) -> bool {
        self.authenticate(
            Message::Vote(vote.message.clone()),
            &vote.signature,
            validator,
            "checkpoint",
        )
    }
    fn validate_checkpoint(&self, anchor: &BftDecisionAnchor<WireContext>) -> Result<(), BftError> {
        self.checkpoint_callback("validateCheckpoint", anchor)
    }
    fn validate_value(
        &self,
        height: BlockHeight,
        value: &ProtocolValue,
    ) -> Result<Validity, BftError> {
        let mut channel = self.io.borrow_mut();
        let reply = channel
            .exchange(&json!({ "id": self.id, "validate": { "height": height, "value": value } }))
            .and_then(|r| serde_json::from_value::<ValidationReply>(r).map_err(|e| e.to_string()));
        match reply {
            Ok(reply) if reply.id == self.id => match reply.validated {
                ValidationResult::Valid => Ok(Validity::Valid),
                ValidationResult::Invalid { reason } => {
                    let _ = reason;
                    Ok(Validity::Invalid)
                }
                ValidationResult::Missing { requirements }
                    if !requirements.is_empty()
                        && requirements.len() <= 4096
                        && requirements
                            .iter()
                            .all(|s| !s.is_empty() && s.len() <= 4096) =>
                {
                    Err(BftError::Missing(requirements))
                }
                ValidationResult::Unsupported { reason }
                    if !reason.is_empty() && reason.len() <= 4096 =>
                {
                    Err(BftError::Unsupported(reason))
                }
                _ => {
                    channel.fail("invalid validation outcome");
                    Err(BftError::Storage("invalid validation outcome".into()))
                }
            },
            Ok(_) => {
                channel.fail("validation callback request mismatch");
                Err(BftError::Storage(
                    "validation callback request mismatch".into(),
                ))
            }
            Err(error) => {
                channel.fail(error.clone());
                Err(BftError::Storage(error))
            }
        }
    }
}
struct Persistence<'a, E> {
    id: u64,
    members: usize,
    io: &'a RefCell<Channel<E>>,
}
impl<E: Exchange> BftPersistence<WireContext> for Persistence<'_, E> {
    fn commit(
        &mut self,
        expected_revision: u64,
        next: &DurableBftState<WireContext>,
    ) -> Result<(), String> {
        let wire = WireDurable::from_durable(next);
        wire.check(self.members)?;
        if wire.revision != expected_revision + 1 {
            return Err("persistence revision mismatch".into());
        }
        let mut channel = self.io.borrow_mut();
        let reply = channel.exchange(&json!({ "id": self.id, "persist": {
            "format": "chronolog-bft-persistence/v1", "expectedRevision": expected_revision, "next": wire,
        }})).and_then(|r| serde_json::from_value::<PersistenceReply>(r).map_err(|e| e.to_string()))?;
        if reply.id != self.id || !reply.persisted.ok || reply.persisted.revision != next.revision {
            return Err("persistence acknowledgement mismatch".into());
        }
        Ok(())
    }
}

fn params<T: serde::de::DeserializeOwned>(value: Json) -> Result<T, BftError> {
    serde_json::from_value(value).map_err(|e| BftError::Invalid(e.to_string()))
}
pub fn execute<E: Exchange>(
    request: Request,
    host: &mut Option<BftHost<WireContext>>,
    checkpoint_pending: &mut bool,
    io: &RefCell<Channel<E>>,
) -> Result<Json, BftError> {
    let verification = Verification { id: request.id, io };
    if request.method == "recover" {
        if host.is_some() {
            return Err(BftError::Invalid("already recovered".into()));
        }
        let p: Recover = params(request.params)?;
        let members = match p.weights {
            None => Members::from_peers(p.members),
            Some(weights) => Members::weighted(p.members, weights),
        }
        .map_err(BftError::Invalid)?;
        let durable = p
            .durable
            .into_durable(members.0.len())
            .map_err(BftError::Invalid)?;
        let recovered = BftHost::recover(
            WireContext,
            BlockHeight::INITIAL,
            members,
            p.node,
            durable,
            &verification,
        )?;
        if let Some(anchor) = &recovered.durable().anchor {
            verification.checkpoint_callback("acceptCheckpoint", anchor)?;
        }
        let state = WireState::capture(&recovered);
        *host = Some(recovered);
        *checkpoint_pending = false;
        return Ok(json!({ "kind": "ready", "state": state }));
    }
    let host = host
        .as_mut()
        .ok_or_else(|| BftError::Invalid("recover required".into()))?;
    if request.method == "resumeCheckpoint" {
        let _: Empty = params(request.params)?;
        let anchor = host
            .durable()
            .anchor
            .as_ref()
            .ok_or_else(|| BftError::Invalid("no checkpoint to resume".into()))?;
        if anchor.checkpoint.is_none() {
            return Err(BftError::Invalid("no imported checkpoint".into()));
        }
        verification.checkpoint_callback("acceptCheckpoint", anchor)?;
        *checkpoint_pending = false;
        let state = WireState::capture(host);
        return Ok(json!({"kind":"ready","state":state}));
    }
    if *checkpoint_pending {
        return Err(BftError::Missing(vec![
            "protocol/checkpoint-acceptance".into(),
        ]));
    }
    if request.method == "checkpoint" {
        let _: Empty = params(request.params)?;
        return Ok(
            json!({"kind":"checkpoint","anchor":WireAnchor::from(&host.checkpoint_anchor()?)}),
        );
    }
    if request.method == "install" {
        let mut p: Install = params(request.params)?;
        if p.checkpoint.len() > 1024 * 1024 {
            return Err(BftError::Unsupported("checkpoint wire capacity".into()));
        }
        if p.checkpoint.is_empty() {
            return Err(BftError::Invalid("checkpoint bytes required".into()));
        }
        p.anchor.checkpoint = Some(p.checkpoint);
        let anchor = p.anchor.into_anchor().map_err(BftError::Invalid)?;
        let previous_revision = host.durable().revision;
        let previous_sequence = host.durable().effect_offset + host.durable().effects.len() as u64;
        host.install_checkpoint(
            anchor.clone(),
            &verification,
            &mut Persistence {
                id: request.id,
                members: host.committee_size(),
                io,
            },
        )?;
        if host.durable().revision != previous_revision {
            *checkpoint_pending = true;
        }
        verification.checkpoint_callback("acceptCheckpoint", &anchor)?;
        *checkpoint_pending = false;
        let state = WireState::capture(host);
        let effects: Vec<_> = state
            .durable
            .effects
            .iter()
            .filter(|effect| effect.sequence > previous_sequence)
            .collect();
        return Ok(json!({"kind":"applied","state":state,"effects":effects}));
    }
    if request.method == "state" {
        let _: Empty = params(request.params)?;
        return Ok(json!({ "kind": "ready", "state": WireState::capture(host) }));
    }
    if request.method != "advance" {
        WireState::capture(host).ensure_operational(host.committee_size())?;
    }
    let event = match request.method.as_str() {
        "start" => {
            let _: Empty = params(request.params)?;
            BftEvent::Start
        }
        "propose" => {
            let p: Propose = params(request.params)?;
            if p.round > MAX_ROUND {
                return Err(BftError::Invalid("round budget exceeded".into()));
            }
            BftEvent::Propose(p.round.into(), p.value)
        }
        "receive" => {
            let p: Receive = params(request.params)?;
            if &p.authenticated_sender != p.body.sender() {
                return Err(BftError::Invalid("authenticated sender mismatch".into()));
            }
            WireEvent::Receive {
                body: p.body,
                authentication: p.authentication,
                validity: None,
            }
            .into_event()
            .map_err(BftError::Invalid)?
        }
        "timeout" => {
            let p: TimeoutParams = params(request.params)?;
            if p.round > MAX_ROUND {
                return Err(BftError::Invalid("round budget exceeded".into()));
            }
            BftEvent::Timeout(
                p.height,
                WireTimeout {
                    round: p.round,
                    kind: p.kind,
                }
                .into(),
            )
        }
        "advance" => {
            let p: Advance = params(request.params)?;
            BftEvent::Advance(p.id)
        }
        _ => return Err(BftError::Invalid("unknown method".into())),
    };
    let previous_sequence = host.durable().effect_offset + host.durable().effects.len() as u64;
    let mut persistence = Persistence {
        id: request.id,
        members: host.committee_size(),
        io,
    };
    host.step(event, &verification, &mut persistence)?;
    let state = WireState::capture(host);
    let effects: Vec<_> = state
        .durable
        .effects
        .iter()
        .filter(|effect| effect.sequence > previous_sequence)
        .collect();
    Ok(json!({ "kind": "applied", "effects": effects, "state": state }))
}

/// Recover original evidence in linear passes: fetch/authenticate each immutable envelope
/// once, then replay the actual driver with command-local answers. Every signature is
/// authenticated again. Values are validated only for the completed-height anchor and for
/// proposals journaled without their verdict; this replica's own recorded verdicts replay.
pub fn recovery_verifications(id: u64, params: Json) -> Result<Vec<Json>, String> {
    let p: Recover = serde_json::from_value(params).map_err(|e| e.to_string())?;
    p.durable.check(p.members.len())?;
    let mut auth = Vec::new();
    let mut values = Vec::new();
    let mut add_message = |body: &Message,
                           authentication: &Authentication,
                           scope: &str,
                           validate: bool| {
        auth.push(json!({"id":id,"authenticate":{"kind":body.kind(),"scope":scope,"body":body,"sender":body.sender(),"authentication":authentication}}));
        if let (Message::Proposal(proposal), true) = (body, validate) {
            values.push(
                json!({"id":id,"validate":{"height":proposal.height,"value":proposal.value}}),
            );
        }
    };
    if let Some(anchor) = &p.durable.anchor {
        add_message(
            &anchor.proposal.body,
            &anchor.proposal.authentication,
            "checkpoint",
            true,
        );
        for vote in &anchor.precommits {
            add_message(&vote.body, &vote.authentication, "checkpoint", false);
        }
    }
    for event in &p.durable.events {
        if let WireEvent::Receive {
            body,
            authentication,
            validity,
        } = event
        {
            add_message(body, authentication, "receive", validity.is_none());
        }
    }
    if let Some(anchor) = &p.durable.anchor
        && let Some(bytes) = &anchor.checkpoint
        && let Message::Proposal(proposal) = &anchor.proposal.body
    {
        auth.push(json!({"id":id,"validateCheckpoint":{"height":anchor.height,"round":anchor.round,"value":proposal.value,"anchor":bytes}}));
    }
    auth.extend(values);
    let mut seen = std::collections::BTreeSet::new();
    auth.retain(|value| {
        seen.insert(serde_json::to_string(value).expect("JSON verification request"))
    });
    Ok(auth)
}

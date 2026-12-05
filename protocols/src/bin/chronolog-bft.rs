//! Native Malachite JSONL process. No network, keys, filesystem or application executor.
//!
//! The parent supplies receiver-owned authentication and interpretation replay. Every
//! replay repeats those callbacks over original evidence. Dependent effects leave this
//! process only after an exact revision-fenced durable acknowledgement.
use chronolog_consensus_cores::bft::*;
use chronolog_consensus_cores::bft_wire::*;
use malachite_core_types::{Height, SignedProposal, SignedVote, Validity};
use serde::Deserialize;
use serde_json::{Value as Json, json};
use std::cell::RefCell;
use std::io::{self, BufRead, Read, Write};

struct Channel<R, W> {
    reader: R,
    writer: W,
    failed: Option<String>,
}
impl<R: BufRead, W: Write> Channel<R, W> {
    fn read(&mut self) -> Result<Option<Json>, String> {
        let mut bytes = Vec::new();
        (&mut self.reader)
            .take(MAX_WIRE_BYTES as u64 + 1)
            .read_until(b'\n', &mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.is_empty() {
            return Ok(None);
        }
        if bytes.len() > MAX_WIRE_BYTES || bytes.last() != Some(&b'\n') {
            return Err("wire line bounds/framing".into());
        }
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| e.to_string())
    }
    fn send(&mut self, value: &Json) -> Result<(), String> {
        let bytes = serde_json::to_vec(value).map_err(|e| e.to_string())?;
        if bytes.len() + 1 > MAX_WIRE_BYTES {
            return Err("wire response budget exceeded".into());
        }
        self.writer
            .write_all(&bytes)
            .and_then(|_| self.writer.write_all(b"\n"))
            .and_then(|_| self.writer.flush())
            .map_err(|e| e.to_string())
    }
    fn exchange(&mut self, value: &Json) -> Result<Json, String> {
        let result = self
            .send(value)
            .and_then(|_| self.read()?.ok_or_else(|| "host callback EOF".into()));
        if let Err(error) = &result {
            self.failed = Some(error.clone());
        }
        result
    }
    fn fail(&mut self, reason: impl Into<String>) {
        self.failed = Some(reason.into());
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    id: u64,
    method: String,
    params: Json,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Recover {
    node: Peer,
    members: Vec<Peer>,
    faults: usize,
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

struct Verification<'a, R, W> {
    id: u64,
    io: &'a RefCell<Channel<R, W>>,
}
impl<R: BufRead, W: Write> Verification<'_, R, W> {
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
impl<R: BufRead, W: Write> Verification<'_, R, W> {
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
impl<R: BufRead, W: Write> BftVerification<WireContext> for Verification<'_, R, W> {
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
struct Persistence<'a, R, W> {
    id: u64,
    io: &'a RefCell<Channel<R, W>>,
}
impl<R: BufRead, W: Write> BftPersistence<WireContext> for Persistence<'_, R, W> {
    fn commit(
        &mut self,
        expected_revision: u64,
        next: &DurableBftState<WireContext>,
    ) -> Result<(), String> {
        let wire = WireDurable::from_durable(next);
        wire.check()?;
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
fn execute<R: BufRead, W: Write>(
    request: Request,
    host: &mut Option<BftHost<WireContext>>,
    checkpoint_pending: &mut bool,
    io: &RefCell<Channel<R, W>>,
) -> Result<Json, BftError> {
    let verification = Verification { id: request.id, io };
    if request.method == "recover" {
        if host.is_some() {
            return Err(BftError::Invalid("already recovered".into()));
        }
        let p: Recover = params(request.params)?;
        let members = Members::from_peers(p.members).map_err(BftError::Invalid)?;
        let durable = p.durable.into_durable().map_err(BftError::Invalid)?;
        let recovered = BftHost::recover(
            WireContext,
            BlockHeight::INITIAL,
            members,
            p.node,
            p.faults,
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
        let previous_sequence = host.durable().effect_offset + host.durable().effects.len() as u64;
        host.install_checkpoint(
            anchor.clone(),
            &verification,
            &mut Persistence { id: request.id, io },
        )?;
        *checkpoint_pending = true;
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
        WireState::capture(host).ensure_operational()?;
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
            }
            .into_event()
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
    let mut persistence = Persistence { id: request.id, io };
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

fn run<R: BufRead, W: Write>(reader: R, writer: W) -> Result<(), String> {
    let io = RefCell::new(Channel {
        reader,
        writer,
        failed: None,
    });
    let mut host = None;
    let mut checkpoint_pending = false;
    let mut previous_id = 0;
    loop {
        let Some(value) = io.borrow_mut().read()? else {
            return Ok(());
        };
        let request: Request = serde_json::from_value(value).map_err(|e| e.to_string())?;
        if request.id <= previous_id || request.id > MAX_SAFE_INTEGER || request.method.len() > 64 {
            return Err("request identity/bounds".into());
        }
        previous_id = request.id;
        let id = request.id;
        let result = execute(request, &mut host, &mut checkpoint_pending, &io);
        if let Some(reason) = io.borrow_mut().failed.take() {
            return Err(reason);
        }
        let (response, fatal) = match result {
            Ok(result) => (json!({ "id": id, "result": result }), false),
            Err(BftError::Missing(requirements)) => (
                json!({ "id": id, "result": { "kind": "missing", "requirements": requirements } }),
                false,
            ),
            Err(BftError::Unsupported(reason)) => (
                json!({ "id": id, "result": { "kind": "unsupported", "reason": reason } }),
                false,
            ),
            Err(BftError::Invalid(reason)) => (
                json!({ "id": id, "result": { "kind": "invalid", "reason": reason } }),
                false,
            ),
            Err(BftError::Deferred {
                height,
                current_round,
                maximum_round,
            }) => (
                json!({ "id": id, "result": {
                "kind": "deferred", "reason": "future-round-window", "height": height, "currentRound": current_round, "maximumRound": maximum_round,
            } }),
                false,
            ),
            Err(BftError::Storage(reason)) => (json!({ "id": id, "error": reason }), true),
        };
        io.borrow_mut().send(&response)?;
        if fatal {
            return Err("durability failure; recovery required".into());
        }
    }
}
fn main() {
    if let Err(error) = run(io::stdin().lock(), io::stdout().lock()) {
        eprintln!("chronolog-bft: {error}");
        std::process::exit(1);
    }
}

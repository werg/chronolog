//! Synchronous step/effect boundary shared by native and WebAssembly hosts.
//!
//! The upstream core may prepare volatile state, but no dependent output or next input is
//! exposed before the exact pending persistence effect is acknowledged. Verification answers
//! are command-local capabilities and are never included in durable state or checkpoints.
use crate::bft::{BftError, BftHost};
use crate::bft_wire::WireContext;
use crate::raft::RaftHost;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;

mod bft;
pub mod delta;
mod raft;

/// One step frame. `recover` carries the whole durable transcript, so the frame admits the
/// largest committee's transcript budget plus room for its envelope.
pub const MAX_STEP_BYTES: usize =
    crate::bft_wire::max_durable_bytes(crate::bft_wire::MAX_MEMBERS) + 16 * 1024 * 1024;
const MAX_INTEGER: u64 = 9_007_199_254_740_991;
const REPLIES: &[(&str, &str)] = &[
    ("authenticate", "authenticated"),
    ("validate", "validated"),
    ("validateCheckpoint", "validatedCheckpoint"),
    ("acceptCheckpoint", "acceptedCheckpoint"),
];

pub(crate) trait Exchange {
    fn exchange(&mut self, value: &Value) -> Result<Value, String>;
}
pub(crate) struct Channel<E> {
    pub exchange: E,
    pub failed: Option<String>,
}
impl<E: Exchange> Channel<E> {
    fn exchange(&mut self, value: &Value) -> Result<Value, String> {
        let result = self.exchange.exchange(value);
        if let Err(reason) = &result {
            self.failed = Some(reason.clone());
        }
        result
    }
    fn fail(&mut self, reason: impl Into<String>) {
        self.failed = Some(reason.into());
    }
}
#[derive(Default)]
struct Answers {
    replies: BTreeMap<String, Value>,
    needed: Option<Value>,
    writes: Vec<Value>,
}
#[derive(Clone)]
struct BufferedExchange(Rc<RefCell<Answers>>);
impl Exchange for BufferedExchange {
    fn exchange(&mut self, value: &Value) -> Result<Value, String> {
        let mut state = self.0.borrow_mut();
        if value.get("persist").is_some() {
            // This ACK is exclusively to the speculative in-memory core. The outer machine
            // holds ALL output and input until the actual host commits the resulting delta.
            state.writes.push(value["persist"].clone());
            return Ok(
                json!({"id":value["id"],"persisted":{"revision":value["persist"]["next"]["revision"],"ok":true}}),
            );
        }
        let key = serde_json::to_string(value).map_err(|e| e.to_string())?;
        if let Some(reply) = state.replies.get(&key) {
            return Ok(reply.clone());
        }
        state.needed = Some(value.clone());
        Err("step verification completion required".into())
    }
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    RaftCft,
    TendermintBft,
}
enum Core {
    Raft(Box<Option<RaftHost>>),
    Bft {
        host: Box<Option<BftHost<WireContext>>>,
        checkpoint_pending: bool,
    },
}
struct Active {
    command: Value,
    answers: Rc<RefCell<Answers>>,
    result: Option<Value>,
    after_persist: Option<Value>,
    persisted_next: Option<Value>,
    preflight: VecDeque<Value>,
}
struct Outstanding {
    id: u64,
    sequence: u64,
    request: Value,
    reply: &'static str,
}

/// One object per local protocol identity/lease. Drop it after a failed durability ACK;
/// construct a fresh object and recover from the last actually committed journal.
pub struct StepMachine {
    core: Core,
    active: Option<Active>,
    outstanding: Option<Outstanding>,
    durable: Option<Value>,
    previous_id: u64,
    effect: u64,
    failed: bool,
    queued: VecDeque<(Value, &'static str)>,
}
impl StepMachine {
    pub fn new(profile: Profile) -> Self {
        Self {
            core: match profile {
                Profile::RaftCft => Core::Raft(Box::new(None)),
                Profile::TendermintBft => Core::Bft {
                    host: Box::new(None),
                    checkpoint_pending: false,
                },
            },
            active: None,
            outstanding: None,
            durable: None,
            previous_id: 0,
            effect: 0,
            failed: false,
            queued: VecDeque::new(),
        }
    }
    pub fn step(&mut self, input: Value) -> Value {
        let id = input["id"].as_u64().unwrap_or(0);
        match self.accept(input) {
            Ok(value) => value,
            Err(error) => {
                self.failed = true;
                json!({"id":id,"error":error})
            }
        }
    }
    fn accept(&mut self, input: Value) -> Result<Value, String> {
        if self.failed {
            return Err("step machine requires recovery".into());
        }
        if serde_json::to_vec(&input).map_err(|e| e.to_string())?.len() > MAX_STEP_BYTES {
            return Err("step input capacity".into());
        }
        if let Some(outstanding) = self.outstanding.take() {
            let object = input.as_object().ok_or("completion object required")?;
            if object.len() != 3
                || input["id"] != outstanding.id
                || input["effect"] != outstanding.sequence
                || !object.contains_key(outstanding.reply)
            {
                return Err("stale or mismatched effect completion".into());
            }
            let active = self.active.as_mut().ok_or("active command missing")?;
            if outstanding.reply == "persisted" {
                let expected = &outstanding.request["persist"];
                if input["persisted"].as_object().is_none_or(|o| o.len() != 2)
                    || input["persisted"]["ok"] != true
                    || input["persisted"]["revision"] != expected["revision"]
                {
                    return Err("strict persistence acknowledgment required".into());
                }
                self.durable = active.persisted_next.take();
                if let Some(next) = active.after_persist.take() {
                    self.queued.push_back((next.clone(), reply_for(&next)?));
                }
            } else {
                let mut reply = input.as_object().unwrap().clone();
                reply.remove("effect");
                if input[outstanding.reply]["kind"] == "missing"
                    || input[outstanding.reply]["kind"] == "unsupported"
                    || (outstanding.reply == "authenticated"
                        || outstanding.reply == "validatedCheckpoint")
                        && input[outstanding.reply]["kind"] == "invalid"
                {
                    active.preflight.clear();
                }
                active.answers.borrow_mut().replies.insert(
                    serde_json::to_string(&outstanding.request).map_err(|e| e.to_string())?,
                    Value::Object(reply),
                );
            }
        } else {
            let object = input.as_object().ok_or("command object required")?;
            let id = input["id"]
                .as_u64()
                .filter(|n| *n > self.previous_id && *n <= MAX_INTEGER)
                .ok_or("monotonic request identifier required")?;
            if self.active.is_some()
                || object.len() != 3
                || !input["method"].is_string()
                || !object.contains_key("params")
            {
                return Err("unexpected command while effects pending".into());
            }
            self.previous_id = id;
            if input["method"] == "recover" {
                self.durable = Some(input["params"]["durable"].clone());
            }
            let preflight = if matches!(self.core, Core::Bft { .. }) && input["method"] == "recover"
            {
                bft::recovery_verifications(id, input["params"].clone())
                    .unwrap_or_default()
                    .into()
            } else {
                VecDeque::new()
            };
            self.active = Some(Active {
                command: input,
                answers: Rc::new(RefCell::new(Answers::default())),
                result: None,
                after_persist: None,
                persisted_next: None,
                preflight,
            });
        }
        self.resume()
    }
    fn emit(&mut self, mut request: Value, reply: &'static str) -> Result<Value, String> {
        self.effect = self
            .effect
            .checked_add(1)
            .filter(|n| *n <= MAX_INTEGER)
            .ok_or("effect sequence exhausted")?;
        let id = request["id"].as_u64().ok_or("effect request identity")?;
        self.outstanding = Some(Outstanding {
            id,
            sequence: self.effect,
            request: request.clone(),
            reply,
        });
        request
            .as_object_mut()
            .ok_or("effect object")?
            .insert("effect".into(), json!(self.effect));
        Ok(request)
    }
    fn resume(&mut self) -> Result<Value, String> {
        if let Some((request, reply)) = self.queued.pop_front() {
            return self.emit(request, reply);
        }
        if self
            .active
            .as_ref()
            .and_then(|a| a.result.as_ref())
            .is_some()
        {
            let response = self.active.take().unwrap().result.unwrap();
            if response.get("error").is_some() {
                self.failed = true;
            }
            return Ok(response);
        }
        let active = self.active.as_mut().ok_or("active command missing")?;
        if let Some(request) = active.preflight.pop_front() {
            let reply = reply_for(&request)?;
            return self.emit(request, reply);
        }
        let request = active.command.clone();
        let id = request["id"].as_u64().ok_or("request identity")?;
        let io = RefCell::new(Channel {
            exchange: BufferedExchange(active.answers.clone()),
            failed: None,
        });
        let mut response = match &mut self.core {
            Core::Raft(host) => {
                let request =
                    serde_json::from_value(request).map_err(|e| format!("request:{e}"))?;
                match raft::execute(request, host, &io) {
                    Ok(result) => json!({"id":id,"result":result}),
                    Err(error) => json!({"id":id,"error":error}),
                }
            }
            Core::Bft {
                host,
                checkpoint_pending,
            } => {
                let request =
                    serde_json::from_value(request).map_err(|e| format!("request:{e}"))?;
                match bft::execute(request, host, checkpoint_pending, &io) {
                    Ok(result) => json!({"id":id,"result":result}),
                    Err(BftError::Missing(requirements)) => {
                        json!({"id":id,"result":{"kind":"missing","requirements":requirements}})
                    }
                    Err(BftError::Unsupported(reason)) => {
                        json!({"id":id,"result":{"kind":"unsupported","reason":reason}})
                    }
                    Err(BftError::Invalid(reason)) => {
                        json!({"id":id,"result":{"kind":"invalid","reason":reason}})
                    }
                    Err(BftError::Deferred {
                        height,
                        current_round,
                        maximum_round,
                    }) => {
                        json!({"id":id,"result":{"kind":"deferred","reason":"future-round-window","height":height,"currentRound":current_round,"maximumRound":maximum_round}})
                    }
                    Err(BftError::Storage(error)) => json!({"id":id,"error":error}),
                }
            }
        };
        // Durability already crossed the effect boundary as a structural delta. Ordinary
        // status/results must not copy the full transcript back through every transport.
        if let Some(result) = response.get_mut("result").and_then(Value::as_object_mut) {
            result.remove("durable");
            if let Some(state) = result.get_mut("state").and_then(Value::as_object_mut) {
                state.remove("durable");
            }
        }
        let (writes, needed) = {
            let mut answers = active.answers.borrow_mut();
            (std::mem::take(&mut answers.writes), answers.needed.take())
        };
        if needed.is_none() {
            if let Some(error) = io.borrow_mut().failed.take() {
                return Err(error);
            }
            active.result = Some(response);
        }
        if !writes.is_empty() {
            let old = self.durable.as_ref().ok_or("durable state missing")?;
            let mut revision = old["revision"].as_u64().ok_or("durable revision")?;
            for write in &writes {
                if write["expectedRevision"] != revision
                    || write["next"]["revision"].as_u64() != revision.checked_add(1)
                {
                    return Err("noncontiguous staged persistence".into());
                }
                revision += 1;
            }
            let next = writes.last().unwrap()["next"].clone();
            let delta = delta::between(old, &next)?;
            let request = json!({"id":id,"persist":{"format":"chronolog-consensus-persistence/v2","expectedRevision":old["revision"],"revision":revision,"delta":delta}});
            active.persisted_next = Some(next);
            if let Some(needed) = needed {
                if needed.get("acceptCheckpoint").is_none() {
                    return Err("verification after speculative persistence".into());
                }
                active.command = json!({"id":id,"method":"resumeCheckpoint","params":{}});
                active.after_persist = Some(needed);
            }
            return self.emit(request, "persisted");
        }
        if let Some(needed) = needed {
            return self.emit(needed.clone(), reply_for(&needed)?);
        }
        let response = self.active.take().unwrap().result.unwrap();
        if response.get("error").is_some() {
            self.failed = true;
        }
        Ok(response)
    }
    pub fn durable(&self) -> Option<Value> {
        self.durable.clone()
    }
}
fn reply_for(request: &Value) -> Result<&'static str, String> {
    REPLIES
        .iter()
        .find_map(|(name, reply)| request.get(*name).map(|_| *reply))
        .ok_or_else(|| "unknown verification effect".into())
}

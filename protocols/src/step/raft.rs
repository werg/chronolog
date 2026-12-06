//! Synchronous Raft command adapter; host effects are explicit.
use super::{Channel, Exchange};
use crate::raft::{
    CheckpointInput, DurableRaftState, MAX_CHECKPOINT_BYTES, RaftHost, RaftPersistence,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::cell::RefCell;

const MAX_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub id: u64,
    pub method: String,
    pub params: Value,
}

fn fields(value: &Value, expected: &[&str]) -> Result<(), String> {
    let object = value.as_object().ok_or("object required")?;
    if object.len() != expected.len() || expected.iter().any(|key| !object.contains_key(*key)) {
        return Err("unexpected or missing fields".into());
    }
    Ok(())
}
fn number(params: &Value, name: &str) -> Result<u64, String> {
    params[name]
        .as_u64()
        .filter(|n| *n <= MAX_INTEGER)
        .ok_or_else(|| format!("invalid {name}"))
}
fn bytes(params: &Value, name: &str) -> Result<Vec<u8>, String> {
    serde_json::from_value(params[name].clone()).map_err(|error| format!("{name}: {error}"))
}

struct HostPersistence<'a, E> {
    request: u64,
    io: &'a RefCell<Channel<E>>,
}
impl<E: Exchange> RaftPersistence for HostPersistence<'_, E> {
    fn commit(&mut self, expected_revision: u64, next: &DurableRaftState) -> Result<(), String> {
        if next.revision > MAX_INTEGER {
            return Err("journal revision exceeds wire bound".into());
        }
        let acknowledgment = self.io.borrow_mut().exchange(&json!({"id":self.request,"persist":{
            "format":"chronolog-raft-persistence/v1","expectedRevision":expected_revision,"next":next
        }}))?;
        fields(&acknowledgment, &["id", "persisted"])?;
        fields(&acknowledgment["persisted"], &["revision", "ok"])?;
        if acknowledgment["id"] != self.request
            || acknowledgment["persisted"]["revision"] != next.revision
            || acknowledgment["persisted"]["ok"] != true
        {
            return Err("missing or mismatched strict-persistence acknowledgment".into());
        }
        Ok(())
    }
}

/// A non-valid result suspends the original event; no serialized validity flag is retained.
fn checkpoint_callback<E: Exchange>(
    request: u64,
    method: &str,
    checkpoint: &CheckpointInput,
    io: &RefCell<Channel<E>>,
) -> Result<Option<Value>, String> {
    let reply = match method {
        "validateCheckpoint" => "validatedCheckpoint",
        "acceptCheckpoint" => "acceptedCheckpoint",
        _ => return Err("unsupported checkpoint callback".into()),
    };
    let response = io
        .borrow_mut()
        .exchange(&json!({ "id": request, (method): checkpoint }))?;
    fields(&response, &["id", reply])?;
    if response["id"] != request {
        return Err("checkpoint callback request mismatch".into());
    }
    let verdict = &response[reply];
    let object = verdict.as_object().ok_or("checkpoint verdict required")?;
    if object
        .keys()
        .any(|key| !["kind", "reason", "requirements"].contains(&key.as_str()))
    {
        return Err("unexpected checkpoint verdict fields".into());
    }
    if object
        .get("reason")
        .is_some_and(|reason| !reason.is_string())
        || object.get("requirements").is_some_and(|requirements| {
            !requirements
                .as_array()
                .is_some_and(|items| items.iter().all(Value::is_string))
        })
    {
        return Err("invalid checkpoint verdict details".into());
    }
    match verdict["kind"].as_str() {
        Some("valid") if object.len() == 1 => Ok(None),
        Some("invalid" | "missing" | "unsupported") => Ok(Some(verdict.clone())),
        _ => Err("invalid checkpoint verification result".into()),
    }
}

pub fn execute<E: Exchange>(
    request: Request,
    engine: &mut Option<RaftHost>,
    io: &RefCell<Channel<E>>,
) -> Result<Value, String> {
    if request.id > MAX_INTEGER {
        return Err("request identifier exceeds wire bound".into());
    }
    if request.method == "recover" {
        fields(&request.params, &["node", "members", "durable"])?;
        if engine.is_some() {
            return Err("instance already initialized; replace process for recovery".into());
        }
        let id = number(&request.params, "node")?;
        let members: Vec<u64> = serde_json::from_value(request.params["members"].clone())
            .map_err(|error| error.to_string())?;
        if members.len() > 256 || members.iter().any(|member| *member > MAX_INTEGER) {
            return Ok(json!({"kind":"unsupported","reason":"committee wire capacity"}));
        }
        let mut durable: DurableRaftState =
            serde_json::from_value(request.params["durable"].clone())
                .map_err(|error| error.to_string())?;
        if durable.revision > MAX_INTEGER
            || durable.outbound_sequence > MAX_INTEGER
            || durable.applied > MAX_INTEGER
        {
            return Err("durable counters exceed wire bound".into());
        }
        if let Some(checkpoint) = RaftHost::validate_recovery(id, &members, &durable)? {
            if let Some(verdict) =
                checkpoint_callback(request.id, "validateCheckpoint", &checkpoint, io)?
            {
                return Ok(verdict);
            }
            // Replay and acceptance precede native construction: raft-rs starts with
            // the compacted base applied and cannot represent a lower applied index.
            if let Some(verdict) =
                checkpoint_callback(request.id, "acceptCheckpoint", &checkpoint, io)?
            {
                return Ok(verdict);
            }
            if durable.applied < checkpoint.index {
                let expected = durable.revision;
                durable.revision = expected.checked_add(1).ok_or("journal exhausted")?;
                durable.applied = checkpoint.index;
                HostPersistence {
                    request: request.id,
                    io,
                }
                .commit(expected, &durable)?;
            }
        }
        *engine = Some(RaftHost::recover(id, &members, durable)?);
        return Ok(json!({ "initialized": true }));
    }
    let host = engine.as_mut().ok_or("recover is required")?;
    match request.method.as_str() {
        "campaign" => {
            fields(&request.params, &[])?;
            host.campaign()?;
        }
        "tick" => {
            fields(&request.params, &["electionTimeoutTicks"])?;
            host.tick(
                usize::try_from(number(&request.params, "electionTimeoutTicks")?)
                    .map_err(|_| "election timeout exceeds platform bound")?,
            )?;
        }
        "receive" => {
            fields(&request.params, &["bytes", "authenticatedSender"])?;
            let bytes = bytes(&request.params, "bytes")?;
            if let Some(checkpoint) =
                host.received_checkpoint(&bytes, number(&request.params, "authenticatedSender")?)?
                && let Some(verdict) =
                    checkpoint_callback(request.id, "validateCheckpoint", &checkpoint, io)?
            {
                return Ok(verdict);
            }
            host.receive(&bytes, number(&request.params, "authenticatedSender")?)?;
        }
        "readIndex" => {
            fields(&request.params, &["context"])?;
            host.read_index(bytes(&request.params, "context")?)?;
        }
        "propose" => {
            fields(&request.params, &["value"])?;
            host.propose(bytes(&request.params, "value")?)?;
        }
        "checkpoint" => {
            fields(&request.params, &["index", "anchor"])?;
            let anchor = bytes(&request.params, "anchor")?;
            if anchor.len() > MAX_CHECKPOINT_BYTES {
                return Ok(json!({"kind":"unsupported","reason":"checkpoint wire capacity"}));
            }
            let checkpoint =
                host.checkpoint_candidate(number(&request.params, "index")?, anchor)?;
            if let Some(verdict) =
                checkpoint_callback(request.id, "validateCheckpoint", &checkpoint, io)?
            {
                return Ok(verdict);
            }
            host.checkpoint(
                checkpoint,
                &mut HostPersistence {
                    request: request.id,
                    io,
                },
            )?;
        }
        "snapshotExecuted" => {
            fields(&request.params, &["index"])?;
            let index = number(&request.params, "index")?;
            if let Some(checkpoint) = host.pending_snapshot()? {
                if checkpoint.index != index {
                    return Err("checkpoint execution position mismatch".into());
                }
                if let Some(verdict) =
                    checkpoint_callback(request.id, "acceptCheckpoint", &checkpoint, io)?
                {
                    return Ok(verdict);
                }
            }
            host.snapshot_executed(
                index,
                &mut HostPersistence {
                    request: request.id,
                    io,
                },
            )?;
        }
        "persist" => {
            fields(&request.params, &[])?;
            let effects = host.persist_ready(&mut HostPersistence {
                request: request.id,
                io,
            })?;
            return Ok(json!({
                "outbound":effects.outbound, "execute":effects.execute, "executeSnapshot":effects.execute_snapshot, "reads":effects.reads,
                "ready":host.has_ready(), "term":host.term(), "committed":host.committed()
            }));
        }
        "acknowledge" => {
            fields(&request.params, &["sequence"])?;
            host.acknowledge(
                number(&request.params, "sequence")?,
                &mut HostPersistence {
                    request: request.id,
                    io,
                },
            )?;
        }
        "executed" => {
            fields(&request.params, &["index"])?;
            host.executed(
                number(&request.params, "index")?,
                &mut HostPersistence {
                    request: request.id,
                    io,
                },
            )?;
        }
        "state" => {
            fields(&request.params, &[])?;
            return Ok(
                json!({ "durable":host.durable(), "ready":host.has_ready(), "leader":host.is_leader(),
                        "term":host.term(), "committed":host.committed(), "applied":host.durable().applied }),
            );
        }
        _ => return Err("unsupported method".into()),
    }
    Ok(json!({ "ready":host.has_ready(), "leader":host.is_leader(), "term":host.term() }))
}

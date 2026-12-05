//! Native wire bridge. It owns no keys, network or filesystem. Every durability transition
//! is acknowledged before dependent effects leave this process. Checkpoint evidence is
//! verified by the same portable executor used for ordinary committed interpretations.
use chronolog_consensus_cores::raft::{
    CheckpointInput, DurableRaftState, MAX_CHECKPOINT_BYTES, RaftHost, RaftPersistence,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{self, BufRead, Read, Write};

const MAX_LINE: u64 = 16 * 1024 * 1024;
const MAX_INTEGER: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    id: u64,
    method: String,
    params: Value,
}

fn read(reader: &mut impl BufRead) -> Result<Value, String> {
    let mut line = String::new();
    let count = reader
        .take(MAX_LINE + 1)
        .read_line(&mut line)
        .map_err(|error| error.to_string())?;
    if count == 0 {
        return Err("end of host input".into());
    }
    if count as u64 > MAX_LINE || !line.ends_with('\n') {
        return Err("wire record exceeds bound".into());
    }
    serde_json::from_str(&line).map_err(|error| error.to_string())
}
fn send(writer: &mut impl Write, value: &Value) -> Result<(), String> {
    let bytes = serde_json::to_vec(value).map_err(|error| error.to_string())?;
    if bytes.len() as u64 >= MAX_LINE {
        return Err("wire output exceeds bound".into());
    }
    writer
        .write_all(&bytes)
        .and_then(|_| writer.write_all(b"\n"))
        .and_then(|_| writer.flush())
        .map_err(|error| error.to_string())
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

struct HostPersistence<'a, R, W> {
    request: u64,
    reader: &'a mut R,
    writer: &'a mut W,
}
impl<R: BufRead, W: Write> RaftPersistence for HostPersistence<'_, R, W> {
    fn commit(&mut self, expected_revision: u64, next: &DurableRaftState) -> Result<(), String> {
        if next.revision > MAX_INTEGER {
            return Err("journal revision exceeds wire bound".into());
        }
        send(
            self.writer,
            &json!({ "id": self.request, "persist": {
                "format": "chronolog-raft-persistence/v1", "expectedRevision": expected_revision, "next": next
            }}),
        )?;
        let acknowledgment = read(self.reader)?;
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
fn checkpoint_callback(
    request: u64,
    method: &str,
    checkpoint: &CheckpointInput,
    reader: &mut impl BufRead,
    writer: &mut impl Write,
) -> Result<Option<Value>, String> {
    let reply = match method {
        "validateCheckpoint" => "validatedCheckpoint",
        "acceptCheckpoint" => "acceptedCheckpoint",
        _ => return Err("unsupported checkpoint callback".into()),
    };
    send(writer, &json!({ "id": request, (method): checkpoint }))?;
    let response = read(reader)?;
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

fn run() -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    let mut engine: Option<RaftHost> = None;
    loop {
        let request: Request = match read(&mut reader) {
            Ok(value) => serde_json::from_value(value).map_err(|error| error.to_string())?,
            Err(error) if error == "end of host input" => return Ok(()),
            Err(error) => return Err(error),
        };
        if request.id > MAX_INTEGER {
            return Err("request identifier exceeds wire bound".into());
        }
        let response = (|| -> Result<Value, String> {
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
                    if let Some(verdict) = checkpoint_callback(
                        request.id,
                        "validateCheckpoint",
                        &checkpoint,
                        &mut reader,
                        &mut writer,
                    )? {
                        return Ok(verdict);
                    }
                    // Replay and acceptance precede native construction: raft-rs starts with
                    // the compacted base applied and cannot represent a lower applied index.
                    if let Some(verdict) = checkpoint_callback(
                        request.id,
                        "acceptCheckpoint",
                        &checkpoint,
                        &mut reader,
                        &mut writer,
                    )? {
                        return Ok(verdict);
                    }
                    if durable.applied < checkpoint.index {
                        let expected = durable.revision;
                        durable.revision = expected.checked_add(1).ok_or("journal exhausted")?;
                        durable.applied = checkpoint.index;
                        HostPersistence {
                            request: request.id,
                            reader: &mut reader,
                            writer: &mut writer,
                        }
                        .commit(expected, &durable)?;
                    }
                }
                engine = Some(RaftHost::recover(id, &members, durable)?);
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
                    if let Some(checkpoint) = host.received_checkpoint(
                        &bytes,
                        number(&request.params, "authenticatedSender")?,
                    )? && let Some(verdict) = checkpoint_callback(
                        request.id,
                        "validateCheckpoint",
                        &checkpoint,
                        &mut reader,
                        &mut writer,
                    )? {
                        return Ok(verdict);
                    }
                    host.receive(&bytes, number(&request.params, "authenticatedSender")?)?;
                }
                "propose" => {
                    fields(&request.params, &["value"])?;
                    host.propose(bytes(&request.params, "value")?)?;
                }
                "checkpoint" => {
                    fields(&request.params, &["index", "anchor"])?;
                    let anchor = bytes(&request.params, "anchor")?;
                    if anchor.len() > MAX_CHECKPOINT_BYTES {
                        return Ok(
                            json!({"kind":"unsupported","reason":"checkpoint wire capacity"}),
                        );
                    }
                    let checkpoint =
                        host.checkpoint_candidate(number(&request.params, "index")?, anchor)?;
                    if let Some(verdict) = checkpoint_callback(
                        request.id,
                        "validateCheckpoint",
                        &checkpoint,
                        &mut reader,
                        &mut writer,
                    )? {
                        return Ok(verdict);
                    }
                    host.checkpoint(
                        checkpoint,
                        &mut HostPersistence {
                            request: request.id,
                            reader: &mut reader,
                            writer: &mut writer,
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
                        if let Some(verdict) = checkpoint_callback(
                            request.id,
                            "acceptCheckpoint",
                            &checkpoint,
                            &mut reader,
                            &mut writer,
                        )? {
                            return Ok(verdict);
                        }
                    }
                    host.snapshot_executed(
                        index,
                        &mut HostPersistence {
                            request: request.id,
                            reader: &mut reader,
                            writer: &mut writer,
                        },
                    )?;
                }
                "persist" => {
                    fields(&request.params, &[])?;
                    let effects = host.persist_ready(&mut HostPersistence {
                        request: request.id,
                        reader: &mut reader,
                        writer: &mut writer,
                    })?;
                    return Ok(json!({
                        "outbound":effects.outbound, "execute":effects.execute, "executeSnapshot":effects.execute_snapshot,
                        "ready":host.has_ready(), "term":host.term(), "committed":host.committed()
                    }));
                }
                "acknowledge" => {
                    fields(&request.params, &["sequence"])?;
                    host.acknowledge(
                        number(&request.params, "sequence")?,
                        &mut HostPersistence {
                            request: request.id,
                            reader: &mut reader,
                            writer: &mut writer,
                        },
                    )?;
                }
                "executed" => {
                    fields(&request.params, &["index"])?;
                    host.executed(
                        number(&request.params, "index")?,
                        &mut HostPersistence {
                            request: request.id,
                            reader: &mut reader,
                            writer: &mut writer,
                        },
                    )?;
                }
                "state" => {
                    fields(&request.params, &[])?;
                    return Ok(
                        json!({ "durable":host.durable(), "ready":host.has_ready(), "leader":host.is_leader(),
                        "term":host.term(), "committed":host.committed() }),
                    );
                }
                _ => return Err("unsupported method".into()),
            }
            Ok(json!({ "ready":host.has_ready(), "leader":host.is_leader(), "term":host.term() }))
        })();
        send(
            &mut writer,
            &match response {
                Ok(result) => json!({ "id":request.id, "result":result }),
                Err(error) => json!({ "id":request.id, "error":error }),
            },
        )?;
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("chronolog-raft: {error}");
        std::process::exit(1);
    }
}

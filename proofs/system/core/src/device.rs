//! `/dev/chronolog` (`wasi-chronolog-device.ts`): calls of `chronolog_proc` that a program makes with plain writes and reads. A one-shot run has
//! no `http` and no `link` there. What it is told stands among the answers that the run read, as for the calls themselves.

use crate::host::{js_string, parse_json, sql_topic_query, topic_ok, write_entry, Instance, Shared, Stop};
use crate::json::{decode_utf8, Json};
use alloc::string::String;
use alloc::vec::Vec;

/// `CHRONOLOG_DEVICE_MAX_REQUEST`.
const MAX_REQUEST: usize = 64 * 1024;
const INVALID: &str = "chronolog:invalid_request";
const UNAUTHORIZED: &str = "chronolog:unauthorized";
const CALLS: [&str; 8] = ["sql_query", "sql_exec", "log_query", "topic_write", "source_query", "source_push", "http", "link"];

/// The value of a call, or the name of its error.
type Answer = Result<Json, String>;

fn is_space(b: &u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

/// `f`'s answer, where the runtime catches what refuses a call.
fn or_invalid(f: impl FnOnce() -> Result<Answer, Stop>) -> Result<Answer, Stop> {
    match f() {
        Err(Stop::Refused { .. }) => Ok(Err(String::from(INVALID))),
        other => other,
    }
}

/// The JSON object that `bytes` hold, if they hold one.
fn object(bytes: &[u8]) -> Result<Option<Json>, Stop> {
    let Some(text) = decode_utf8(bytes) else { return Ok(None) };
    match parse_json(text) {
        Ok(value @ Json::Object(_)) => Ok(Some(value)),
        Ok(_) | Err(Stop::Refused { .. }) => Ok(None),
        Err(stop) => Err(stop),
    }
}

/// `chronologDeviceWrite`: `chunk` is written to the description `desc`.
pub(crate) fn write(sh: &mut Shared, inst: &mut dyn Instance, desc: usize, chunk: &[u8]) -> Result<(), Stop> {
    let mut bytes = core::mem::take(sh.device_request(desc));
    let blank = if bytes.is_empty() { chunk.iter().take_while(|b| is_space(b)).count() } else { 0 };
    if blank == chunk.len() {
        *sh.device_request(desc) = bytes;
        return Ok(());
    }
    bytes.extend_from_slice(&chunk[blank..]);
    // What is left of the last answer is gone
    sh.device_answers(desc, Vec::new());
    let result = if let Some(end) = bytes.iter().position(|b| *b == b'\n') {
        // One request at a time: a second one in the same bytes runs neither
        if bytes[end..].iter().all(is_space) && end <= MAX_REQUEST {
            answer(sh, inst, &bytes[..end])?
        } else {
            Err(String::from(INVALID))
        }
    } else if bytes.len() > MAX_REQUEST {
        Err(String::from(INVALID))
    } else if bytes.iter().rev().find(|b| !is_space(b)) == Some(&b'}') && object(&bytes)?.is_some() {
        answer(sh, inst, &bytes)?
    } else {
        *sh.device_request(desc) = bytes;
        return Ok(());
    };
    let (name, value) = match result {
        Ok(value) => ("value", value),
        Err(error) => ("error", Json::Str(error)),
    };
    let mut text = String::new();
    Json::Object(alloc::vec![(String::from(name), value)]).stringify(&mut text);
    text.push('\n');
    sh.device_answers(desc, text.into_bytes());
    Ok(())
}

/// `requestAnswer`: `parseRequest`, then the call at the price of its import.
fn answer(sh: &mut Shared, inst: &mut dyn Instance, line: &[u8]) -> Result<Answer, Stop> {
    let invalid = || Ok(Err(String::from(INVALID)));
    let Some(raw) = object(line)? else { return invalid() };
    let Json::Object(fields) = &raw else { return invalid() };
    if fields.iter().any(|(name, _)| !matches!(name.as_str(), "call" | "topic" | "request")) {
        return invalid();
    }
    let Some(call) = raw.get("call").and_then(Json::as_str).filter(|call| CALLS.contains(call)) else {
        return Ok(Err(String::from("chronolog:unknown_call")));
    };
    let topic = match raw.get("topic") {
        None | Some(Json::Null) => match call {
            "log_query" | "topic_write" => "",
            "source_query" | "source_push" => "source",
            "http" => "http",
            "link" => "drive",
            _ => "db",
        },
        Some(topic) => topic.as_str().unwrap_or(""),
    };
    if topic.is_empty() {
        return invalid();
    }
    let request = raw.get("request").cloned().unwrap_or(Json::Null);
    let is_object = matches!(request, Json::Object(_));
    if !matches!(call, "log_query" | "source_query") && !is_object {
        return invalid();
    }
    sh.charge_host(inst, line.len() as u64)?;
    or_invalid(|| {
        // `guestString(request.sql ?? '')`, whatever the call
        match request.get("sql") {
            Some(Json::Object(_) | Json::Array(_)) if is_object => return invalid(),
            Some(sql) if is_object => drop(js_string(sql)?),
            _ => {}
        }
        dispatch(sh, call, topic, request)
    })
}

/// `dispatchChronologDevice` of a one-shot run.
fn dispatch(sh: &mut Shared, call: &str, topic: &str, request: Json) -> Result<Answer, Stop> {
    let refuse = |code: &str| Ok(Err(String::from(code)));
    // `rawArgs`: what is no object stands for none
    let arguments = |value: Json| if matches!(value, Json::Object(_)) { value } else { Json::Object(Vec::new()) };
    match call {
        "http" | "link" => return refuse("chronolog:unavailable"),
        "sql_query" | "sql_exec" if !topic_ok(topic, "db") => return refuse("db:invalid_topic"),
        "source_query" | "source_push" if !topic_ok(topic, "source") => return refuse("source:invalid_topic"),
        "topic_write" | "sql_exec" | "source_push" => {
            if !sh.writes_allowed.iter().any(|allowed| allowed == topic) {
                return refuse(UNAUTHORIZED);
            }
            let named = |field: &str| request.get(field).and_then(Json::as_str).filter(|name| !name.is_empty()).map(String::from);
            let entry = match call {
                "sql_exec" => write_entry("exec", request),
                "topic_write" => {
                    let Some(command) = named("command") else { return refuse(INVALID) };
                    write_entry(&command, arguments(request.get("arguments").cloned().unwrap_or(Json::Null)))
                }
                _ => {
                    let action = named("action").unwrap_or_else(|| String::from("push"));
                    let whole = request.get("arguments").cloned().unwrap_or(request);
                    write_entry(&action, arguments(whole))
                }
            };
            sh.stage(topic, entry);
            return Ok(Ok(Json::Null));
        }
        _ => {}
    }
    let query = if call == "sql_query" { sql_topic_query(&request)? } else { request };
    let told = sh.ask_topic(topic, query)?;
    Ok(match told.get("error").and_then(Json::as_str) {
        Some("PROC_LOG_QUERY_DISABLED") => Err(String::from(UNAUTHORIZED)),
        Some(error) => Err(String::from(error)),
        None => Ok(told.get("value").cloned().unwrap_or(Json::Null)),
    })
}

//! What a run asks of the log: by its calls, through `/dev/chronolog`, and by the files that show the log (`log_files`). Each question
//! stands in the statement with the digest of its answer, and content that an answer names by its hash is as sure as the answer.

use crate::cas::hex;
use crate::content::{Content, Hash, Nodes};
use crate::host::Stop;
use crate::json::Json;
use crate::vfs::{digest_str, parse_cas_ref, parse_hex32};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;

/// The questions a run may ask before the runtime counts what they repeat (`FREE_QUERIES` of `RepeatedQueries`).
const FREE_QUERIES: usize = 255;
/// The longest question. The runtime takes 16 MiB and a million parts: one of this many bytes has no more parts.
const PROVEN_QUESTION: usize = 1_000_000;

#[derive(Default)]
pub struct Log {
    /// Whether the run may ask at all (`queriesLog`).
    pub asks: bool,
    pub writes_allowed: Vec<String>,
    /// What the run sends to topics, in the order in which it first wrote to each.
    pub staged: Vec<(String, Vec<Json>)>,
    /// The answers that the prover gives, by `canonicalJson([topic, query])`.
    pub answers: BTreeMap<String, Json>,
    pub reads: Vec<Json>,
    seen: BTreeSet<String>,
    /// How many of them `repeated` has, and the fuel that was used, at the most, when each was asked.
    counted: usize,
    repeated: u128,
    /// The content that the run has heard of (`admittedCas`): what its question names, then what answers and the content it reads name, and what it makes.
    pub heard: BTreeSet<Hash>,
    pub(crate) files: crate::log_files::Known,
}

impl Log {
    pub fn may_write(&self, topic: &str) -> bool {
        self.writes_allowed.iter().any(|allowed| allowed == topic)
    }

    /// `used`: the fuel used at the end of a call. Whoever asked in it had used no more.
    pub(crate) fn count(&mut self, used: u64) {
        self.repeated += u128::from(used) * (self.seen.len() - self.counted) as u128;
        self.counted = self.seen.len();
    }
    pub(crate) fn uncounted(&self) -> bool {
        self.seen.len() > self.counted
    }

    /// Whether the runtime may have ended the run with `wasi:too_many_queries`. It counts for each question the fuel used before it and more
    /// for those that came first, and in a private domain so for some of the content that was read: here for all that the run heard of.
    pub(crate) fn asks_much(&mut self, max_fuel: u64, used: u64) -> bool {
        self.count(used);
        let more = self.heard.len() as u128;
        let all = self.seen.len() as u128 + more;
        self.seen.len() > FREE_QUERIES && self.repeated + more * u128::from(used) + all * 5_000_000 + all * all * 10_000 > u128::from(max_fuel) * 4 + 100_000_000_000
    }

    /// `askTopic(topic, query)`.
    pub fn ask(&mut self, topic: &str, query: Json) -> Result<Json, Stop> {
        let error = |e: &str| Json::Object(alloc::vec![(String::from("error"), Json::Str(String::from(e)))]);
        if !self.asks {
            return Ok(error("PROC_LOG_QUERY_DISABLED"));
        }
        if self.staged.iter().any(|(written, _)| written == topic) {
            return Ok(error("vm:read_after_write"));
        }
        // A run in a private domain is told that this isn't there, and the statement doesn't say where a run is
        if topic == "$content" {
            return Err(Stop::Unsupported(String::from("a question for sealed content")));
        }
        let key = Json::Array(alloc::vec![Json::Str(String::from(topic)), query.clone()]).canonical_string();
        if key.len() > PROVEN_QUESTION {
            return Err(Stop::Unsupported(String::from("a question of more than 1,000,000 bytes")));
        }
        let ans = self.answers.get(&key).cloned().ok_or_else(|| Stop::Fault(alloc::format!("WITNESS_MISSING: answer {key}")))?;
        if self.seen.insert(key) {
            // The statement names the answer whatever the order of its fields, and the program sees the order: the one the runtime gives them
            let said = ans.canonical_string();
            if !ans.is_settled() {
                return Err(Stop::Fault(alloc::format!("WITNESS_FORGED: an answer of {topic} in another order")));
            }
            self.reads.push(Json::Object(alloc::vec![
                (String::from("topic"), Json::Str(String::from(topic))),
                (String::from("query"), query),
                (String::from("answer"), Json::Str(digest_str(&said))),
            ]));
            // The same answer names nothing new another time
            if let Some(value) = ans.get("value") {
                content_named(value, &mut self.heard);
            }
        }
        Ok(ans)
    }

    /// Content by the reference that something sure names.
    pub(crate) fn blob(&self, nodes: &Rc<Nodes>, hash: &Hash) -> Result<Content, Stop> {
        crate::content::Stored::blob(nodes, *hash).map(Content::from)
    }
}

/// `contentResourceHashes`: the content that a value names, in references and in descriptors.
pub(crate) fn content_named(value: &Json, names: &mut BTreeSet<Hash>) {
    names.extend(content_hash(value));
    match value {
        Json::Array(items) => items.iter().for_each(|item| content_named(item, names)),
        Json::Object(fields) => fields.iter().for_each(|(_, field)| content_named(field, names)),
        _ => {}
    }
}
/// `contentHash`: the content that `value` itself is the reference of, as a text or as a small object with one of three profiles.
pub(crate) fn content_hash(value: &Json) -> Option<Hash> {
    let Json::Object(fields) = value else { return parse_cas_ref(value.as_str()?) };
    let hash = |name| value.get(name).and_then(Json::as_str).and_then(parse_hex32);
    let named = match value.get("profile")?.as_str()? {
        "authored-content-v1" => hash("applicationId").and(hash("id")),
        "chronolog-blob-v2" | "chronolog-content-map/v1" => hash("hash"),
        _ => None,
    }?;
    let len16 = |text: &str| text.encode_utf16().count();
    let characters: usize = fields.iter().map(|(name, field)| len16(name) + field.as_str().map_or(0, len16)).sum();
    let plain = fields.iter().all(|(_, field)| !matches!(field, Json::Array(_) | Json::Object(_)));
    (plain && fields.len() <= 16 && characters <= 1024).then_some(named)
}

/// Content that contradicts itself or is written in another way than today's: a call that reads it answers EIO or not, and none is proved.
pub(crate) fn unusual(what: &str, hash: &Hash) -> Stop {
    Stop::Unsupported(alloc::format!("the log as files ({what} {} in another form than today's)", hex(hash)))
}

saved_in_place!(Log { staged, reads, seen, counted, repeated, heard } inner { files } kept { asks, writes_allowed, answers });

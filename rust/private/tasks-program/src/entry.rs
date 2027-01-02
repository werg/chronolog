//! What an entry brings: canonical CBOR of `[name, …]`, as in the table in lib.rs.
use crate::cbor::{decode, encode, Val};
use crate::Id;
use sha2::{Digest, Sha256};
use standing::{leaf_text, Leaf};

/// What a leaf says beside its task, its slot and its act.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening { pub salt: Id, pub fresh: Id, pub result: Id, pub units: u64, pub output: Id }
impl Opening {
    fn to_val(&self) -> Val {
        Val::Array(vec![(&self.salt).into(), (&self.fresh).into(), (&self.result).into(), self.units.into(), (&self.output).into()])
    }
    fn from_val(value: Val) -> Option<Self> {
        let [salt, fresh, result, units, output] = value.of()?;
        Some(Opening { salt: salt.id()?, fresh: fresh.id()?, result: result.id()?, units: units.uint()?, output: output.id()? })
    }
    pub fn leaf(&self, task: &Id, n: u64, act: &Id) -> Id {
        let Opening { salt, fresh, result, units, output } = self;
        Sha256::digest(leaf_text(&Leaf { salt: *salt, task: *task, n, fresh: *fresh, result: *result, units: *units, output: *output, act: *act })).into()
    }
}
/// `actHash` of packages/derivations/src/standing. `what` is canonical JSON; the field before it has its own form, so nothing in it can pass for another task or slot.
pub fn act_hash(task: &Id, n: u64, what: &str) -> Id {
    let id: String = task.iter().map(|b| format!("{b:02x}")).collect();
    Sha256::digest(format!("chronolog-task-act/v1\0{{\"n\":{n},\"task\":\"{id}\",\"what\":{what}}}")).into()
}
/// What names a task, from its canonical JSON without `format`.
pub fn task_id(json: &[u8]) -> Id {
    Sha256::new().chain_update(b"chronolog-task/v1\0").chain_update(json).finalize().into()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    Begin { json: Vec<u8> },
    End { task: Id },
    Clear { task: Id },
    Change { task: Id },
    Beat { period: u64, count: u64, root: Id, file: Id },
    Question { task: Id, n: u64, seat: u64 },
    Answer { task: Id, n: u64, opening: Opening, act: Id, index: u64, proof: Vec<u8> },
    Announce { task: Id, n: u64, what: String, opening: Opening },
    Act { task: Id, n: u64, what: String, opening: Opening },
    Stop { task: Id, n: u64 },
}
impl Entry {
    pub fn encode(&self) -> Vec<u8> {
        let list: Vec<Val> = match self {
            Entry::Begin { json } => vec!["begin".into(), json[..].into()],
            Entry::End { task } => vec!["end".into(), task.into()],
            Entry::Clear { task } => vec!["clear".into(), task.into()],
            Entry::Change { task } => vec!["change".into(), task.into()],
            Entry::Beat { period, count, root, file } => vec!["beat".into(), (*period).into(), (*count).into(), root.into(), file.into()],
            Entry::Question { task, n, seat } => vec!["question".into(), task.into(), (*n).into(), (*seat).into()],
            Entry::Answer { task, n, opening, act, index, proof } => vec!["answer".into(), task.into(), (*n).into(), opening.to_val(), act.into(), (*index).into(), proof[..].into()],
            Entry::Announce { task, n, what, opening } => vec!["announce".into(), task.into(), (*n).into(), what[..].into(), opening.to_val()],
            Entry::Act { task, n, what, opening } => vec!["act".into(), task.into(), (*n).into(), what[..].into(), opening.to_val()],
            Entry::Stop { task, n } => vec!["stop".into(), task.into(), (*n).into()],
        };
        encode(&list.into())
    }
    pub fn decode(payload: &[u8]) -> Option<Self> {
        let mut list = decode(payload)?.array()?;
        if list.is_empty() {
            return None;
        }
        let name = list.remove(0).text()?;
        let rest = Val::Array(list);
        Some(match &name[..] {
            "begin" => {
                let [json] = rest.of()?;
                Entry::Begin { json: json.bytes()? }
            }
            "end" | "clear" | "change" => {
                let [task] = rest.of()?;
                let task = task.id()?;
                match &name[..] {
                    "end" => Entry::End { task },
                    "clear" => Entry::Clear { task },
                    _ => Entry::Change { task },
                }
            }
            "beat" => {
                let [period, count, root, file] = rest.of()?;
                Entry::Beat { period: period.uint()?, count: count.uint()?, root: root.id()?, file: file.id()? }
            }
            "question" => {
                let [task, n, seat] = rest.of()?;
                Entry::Question { task: task.id()?, n: n.uint()?, seat: seat.uint()? }
            }
            "answer" => {
                let [task, n, opening, act, index, proof] = rest.of()?;
                Entry::Answer { task: task.id()?, n: n.uint()?, opening: Opening::from_val(opening)?, act: act.id()?, index: index.uint()?, proof: proof.bytes()? }
            }
            "announce" | "act" => {
                let [task, n, what, opening] = rest.of()?;
                let (task, n, what, opening) = (task.id()?, n.uint()?, what.text()?, Opening::from_val(opening)?);
                if name == "act" { Entry::Act { task, n, what, opening } } else { Entry::Announce { task, n, what, opening } }
            }
            "stop" => {
                let [task, n] = rest.of()?;
                Entry::Stop { task: task.id()?, n: n.uint()? }
            }
            _ => return None,
        })
    }
}

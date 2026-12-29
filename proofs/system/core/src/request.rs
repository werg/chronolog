//! Reads a `chronolog-wasi-proof-input/v4` request, the witness of a run as `runWasiProcessForProof` writes it: the normalized
//! invocation, the programs that children may run, the committed drive entries, listings and page-file nodes that the run opened,
//! and the recorded log and SQL answers and account lookups. Every prover and its tests read it here. Native only: a guest gets
//! [`Invocation::encode`].

use crate::cas::cas_node_hash;
use crate::host::{base64_decode, Executable, Limits, UserAnswer};
use crate::json::{parse, Json};
use crate::statement::Invocation;
use crate::content::CasNode;
use crate::vfs::{DriveWitness, VfsEntry};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use std::path::Path;

pub const REQUEST_FORMAT: &str = "chronolog-wasi-proof-input/v4";

type Read<T> = Result<T, String>;

/// The invocation, and the bytes of the module it runs. A module is named by a path below `base`, or is there as `base64:<bytes>`.
pub fn read(text: &str, base: &Path) -> Read<(Invocation, Vec<u8>)> {
    let v = parse(text).map_err(|e| format!("request: {e:?}"))?;
    if v.get("format").and_then(Json::as_str) != Some(REQUEST_FORMAT) {
        return Err(format!("request.format must be {REQUEST_FORMAT}"));
    }
    let module = module(&string(&v, "module")?, base)?;
    let mut inv = Invocation {
        args: strings(&v, "args")?,
        env: pairs(&v, "env")?,
        stdin: maybe(&v, "stdinBase64", string)?.map_or(Ok(Vec::new()), |s| base64(&s))?,
        time_ms: int(&v, "timeMs")?,
        intent_id: string(&v, "intentId")?,
        max_fuel: count(&v, "maxFuel")?,
        max_memory_bytes: count(&v, "maxMemoryBytes")?,
        program_limits: limits(&v, "programLimits")?,
        salt: digest(&string(&v, "saltHex")?)?,
        place: unhex(&string(&v, "placeHex")?)?,
        package_inodes: flag(&v, "packageInodes")?,
        queries_log: flag(&v, "queriesLog")?,
        processes: maybe(&v, "processes", string)?,
        packages: pairs(&v, "packages")?,
        writes: maybe(&v, "writes", strings)?.unwrap_or_default(),
        ..Default::default()
    };
    // A hidden run says an image even though it takes no proofs. What it says is nowhere in its name
    if inv.salt != [0; 32] {
        inv.by = [1; 32];
    }
    for e in list(&v, "executables")? {
        inv.executables.push(Executable {
            package: string(e, "package")?,
            bin: string(e, "bin")?,
            module: self::module(&string(e, "module")?, base)?,
            env: pairs(e, "env")?,
            limits: limits(e, "limits")?,
        });
    }
    if let Some(given) = given(&v, "drive") {
        inv.drive = drive(given)?;
    }
    for a in list(&v, "answers")? {
        let answer = parse(&string(a, "answerJson")?).map_err(|e| format!("request.answers: {e:?}"))?;
        inv.answers.push((string(a, "key")?, answer));
    }
    for u in list(&v, "users")? {
        let one = |u: &Json| Ok::<_, String>((string(u, "user")?, int(u, "uid")?));
        let answer = match given(u, "value") {
            None => UserAnswer::None,
            Some(Json::Array(all)) => UserAnswer::All(all.iter().map(one).collect::<Read<_>>()?),
            Some(u) => {
                let (name, uid) = one(u)?;
                UserAnswer::One(name, uid)
            }
        };
        inv.users.push((string(u, "key")?, answer));
    }
    if !inv.names_once() {
        return Err(String::from("request: a name given twice"));
    }
    Ok((inv, module))
}

/// What a run has of the drive: the `drive` of a request.
pub fn drive(drive: &Json) -> Read<DriveWitness> {
    let mut out = DriveWitness::default();
    out.mounted = flag(drive, "mounted")?;
    for (path, e) in members(drive, "entries")? {
        let entry = match e {
            Json::Null => None,
            e => Some(VfsEntry {
                kind: string(e, "kind")?,
                ino: maybe(e, "ino", int)?,
                version: maybe(e, "version", int)?,
                mode: maybe(e, "mode", int)?,
                size: maybe(e, "size", int)?,
                page_root: maybe(e, "pageRoot", string)?,
                page_size: maybe(e, "pageSize", int)?,
                blob: maybe(e, "ref", string)?,
                target: maybe(e, "target", string)?,
                updated_at_ms: maybe(e, "updatedAtMs", int)?,
                mtime_ns: maybe(e, "mtimeNs", string)?,
            }),
        };
        out.entries.insert(path.clone(), entry);
    }
    for (dir, _) in members(drive, "dirs")? {
        out.dirs.insert(dir.clone(), strings(given(drive, "dirs").unwrap_or(&Json::Null), dir)?);
    }
    for n in list(drive, "nodes")? {
        let bytes = base64(&string(n, "bytesBase64")?)?;
        let links = strings(n, "links")?.iter().map(|l| digest(l)).collect::<Read<Vec<_>>>()?;
        out.nodes.insert(cas_node_hash(&bytes, &links), CasNode { bytes, links });
    }
    Ok(out)
}

/// What is there under a key, `null` being nothing.
fn given<'a>(v: &'a Json, key: &str) -> Option<&'a Json> {
    v.get(key).filter(|v| **v != Json::Null)
}
fn maybe<T>(v: &Json, key: &str, read: fn(&Json, &str) -> Read<T>) -> Read<Option<T>> {
    given(v, key).map(|_| read(v, key)).transpose()
}
fn wrong(key: &str) -> String {
    format!("request: {key}")
}
fn string(v: &Json, key: &str) -> Read<String> {
    given(v, key).and_then(Json::as_str).map(String::from).ok_or_else(|| wrong(key))
}
fn int(v: &Json, key: &str) -> Read<i64> {
    given(v, key).and_then(Json::as_int).ok_or_else(|| wrong(key))
}
fn count(v: &Json, key: &str) -> Read<u64> {
    int(v, key)?.try_into().map_err(|_| wrong(key))
}
fn flag(v: &Json, key: &str) -> Read<bool> {
    match given(v, key) {
        None => Ok(false),
        Some(Json::Bool(b)) => Ok(*b),
        _ => Err(wrong(key)),
    }
}
fn list<'a>(v: &'a Json, key: &str) -> Read<&'a [Json]> {
    match given(v, key) {
        None => Ok(&[]),
        Some(Json::Array(items)) => Ok(items),
        _ => Err(wrong(key)),
    }
}
fn members<'a>(v: &'a Json, key: &str) -> Read<&'a [(String, Json)]> {
    match given(v, key) {
        None => Ok(&[]),
        Some(Json::Object(members)) => Ok(members),
        _ => Err(wrong(key)),
    }
}
fn strings(v: &Json, key: &str) -> Read<Vec<String>> {
    given(v, key).ok_or_else(|| wrong(key))?;
    list(v, key)?.iter().map(|s| s.as_str().map(String::from).ok_or_else(|| wrong(key))).collect()
}
/// Names with their values, in the order of the names.
fn pairs(v: &Json, key: &str) -> Read<Vec<(String, String)>> {
    let mut out = members(v, key)?.iter().map(|(k, s)| Ok((k.clone(), s.as_str().map(String::from).ok_or_else(|| wrong(key))?))).collect::<Read<Vec<_>>>()?;
    out.sort();
    Ok(out)
}
fn limits(v: &Json, key: &str) -> Read<Limits> {
    let Some(l) = given(v, key) else { return Ok(Limits::default()) };
    Ok(Limits { max_memory_bytes: maybe(l, "maxMemoryBytes", count)?, max_fuel: maybe(l, "maxFuel", count)? })
}
fn module(name: &str, base: &Path) -> Read<Vec<u8>> {
    match name.strip_prefix("base64:") {
        Some(bytes) => base64(bytes),
        None => std::fs::read(base.join(name)).map_err(|e| format!("{name}: {e}")),
    }
}
fn base64(s: &str) -> Read<Vec<u8>> {
    base64_decode(s).ok_or_else(|| wrong("base64"))
}
pub fn unhex(s: &str) -> Read<Vec<u8>> {
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let bytes: Option<Vec<u8>> = s.as_bytes().chunks(2).map(|c| Some(digit(c[0])? << 4 | digit(*c.get(1)?)?)).collect();
    bytes.ok_or_else(|| wrong("hex"))
}
fn digest(s: &str) -> Read<[u8; 32]> {
    unhex(s)?.try_into().map_err(|_| wrong("32 bytes in hex"))
}

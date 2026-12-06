//! Tests the actual native process, including its mandatory physical-persistence handshake.
use chronolog_consensus_cores::{raft::DurableRaftState, step::delta};
use serde_json::{Value, json};
use std::cell::Cell;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

struct Bridge {
    child: Child,
    input: Option<ChildStdin>,
    output: Receiver<Value>,
    effect: Cell<u64>,
}
impl Bridge {
    fn start() -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_chronolog-consensus-step"))
            .arg("raft-cft")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let input = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let (send, output) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let value = serde_json::from_str(&line.unwrap()).unwrap();
                if send.send(value).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            input,
            output,
            effect: Cell::new(0),
        }
    }
    fn send(&mut self, mut value: Value) {
        if value.get("method").is_none() && value.get("effect").is_none() {
            value["effect"] = json!(self.effect.get());
        }
        let writer = self.input.as_mut().unwrap();
        serde_json::to_writer(&mut *writer, &value).unwrap();
        writer.write_all(b"\n").unwrap();
        writer.flush().unwrap();
    }
    fn read(&self) -> Value {
        let value = self.output.recv_timeout(Duration::from_secs(5)).unwrap();
        if let Some(effect) = value["effect"].as_u64() {
            self.effect.set(effect);
        }
        value
    }
    fn request(&mut self, id: u64, method: &str, params: Value) -> Value {
        self.send(json!({ "id": id, "method": method, "params": params }));
        self.read()
    }
    fn finish_persistence(
        &mut self,
        id: u64,
        first: Value,
        durable: &mut DurableRaftState,
    ) -> Value {
        let mut response = first;
        while !response["persist"].is_null() {
            assert_eq!(response["id"], id);
            let request = &response["persist"];
            assert_eq!(request["format"], "chronolog-consensus-persistence/v2");
            assert_eq!(request["expectedRevision"], durable.revision);
            let next: DurableRaftState = serde_json::from_value(
                delta::apply(
                    &json!(durable),
                    &serde_json::from_value(request["delta"].clone()).unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
            assert!(next.revision > durable.revision);
            *durable = next;
            self.send(
                json!({ "id": id, "persisted": { "revision": durable.revision, "ok": true } }),
            );
            response = self.read();
        }
        assert!(response["error"].is_null(), "{response}");
        response["result"].clone()
    }
}
impl Drop for Bridge {
    fn drop(&mut self) {
        self.input.take();
        let _ = self.child.wait();
    }
}

#[test]
fn native_bridge_waits_for_durability_before_execution_or_publication() {
    let mut bridge = Bridge::start();
    let mut durable = DurableRaftState::default();
    assert_eq!(
        bridge.request(
            1,
            "recover",
            json!({ "node": 1, "members": [1], "durable": durable })
        )["result"]["initialized"],
        true
    );
    bridge.request(2, "campaign", json!({}));
    let first = bridge.request(3, "persist", json!({}));
    assert!(!first["persist"].is_null());
    assert!(matches!(
        bridge.output.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    bridge.finish_persistence(3, first, &mut durable);
    let value = b"canonical-exact-interpretation-input".to_vec();
    bridge.request(4, "propose", json!({ "value": value }));
    let first = bridge.request(5, "persist", json!({}));
    assert!(!first["persist"].is_null());
    assert!(matches!(
        bridge.output.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    let result = bridge.finish_persistence(5, first, &mut durable);
    assert_eq!(result["execute"][0]["value"], json!(value));
    let index = result["execute"][0]["index"].as_u64().unwrap();
    let first = bridge.request(6, "executed", json!({ "index": index }));
    bridge.finish_persistence(6, first, &mut durable);
    assert_eq!(durable.applied, index);
    assert_eq!(
        bridge.request(7, "state", json!({}))["result"]["applied"],
        json!(durable.applied)
    );

    let mut voting = Bridge::start();
    voting.request(
        1,
        "recover",
        json!({ "node": 1, "members": [1, 2, 3], "durable": DurableRaftState::default() }),
    );
    voting.request(2, "campaign", json!({}));
    let first = voting.request(3, "persist", json!({}));
    let mut journal = DurableRaftState::default();
    let result = voting.finish_persistence(3, first, &mut journal);
    let outbound = result["outbound"].as_array().unwrap();
    assert!(!outbound.is_empty());
    for intent in outbound {
        assert!(journal.outbox.iter().any(|entry| json!(entry) == *intent));
    }
    voting.request(4, "tick", json!({ "electionTimeoutTicks": 10 }));
}

#[test]
fn native_bridge_rejects_mismatched_persistence_acknowledgment() {
    let mut bridge = Bridge::start();
    bridge.request(
        1,
        "recover",
        json!({ "node": 1, "members": [1, 2, 3], "durable": DurableRaftState::default() }),
    );
    bridge.request(2, "campaign", json!({}));
    let first = bridge.request(3, "persist", json!({}));
    assert!(!first["persist"].is_null());
    bridge.send(json!({ "id": 3, "persisted": { "revision": 0, "ok": true } }));
    assert!(
        bridge.read()["error"]
            .as_str()
            .unwrap()
            .contains("acknowledgment")
    );
    assert!(
        bridge.request(4, "campaign", json!({}))["error"]
            .as_str()
            .unwrap()
            .contains("recovery")
    );
}

#[test]
fn checkpoint_wire_replays_before_receipt_and_accepts_only_after_durable_installation() {
    use protobuf::Message as _;
    use raft::eraftpb::{Message, MessageType, Snapshot};
    let anchor = vec![1_u8, 2, 3];
    let mut snapshot = Snapshot::default();
    snapshot.mut_metadata().index = 7;
    snapshot.mut_metadata().term = 2;
    snapshot.mut_metadata().mut_conf_state().voters = vec![1, 2, 3];
    snapshot.data = anchor.clone().into();
    let mut message = Message::default();
    message.set_msg_type(MessageType::MsgSnapshot);
    message.from = 1;
    message.to = 3;
    message.term = 3;
    message.set_snapshot(snapshot);
    let bytes = message.write_to_bytes().unwrap();
    let mut bridge = Bridge::start();
    let mut durable = DurableRaftState::default();
    bridge.request(
        1,
        "recover",
        json!({"node":3,"members":[1,2,3],"durable":durable}),
    );
    let callback = bridge.request(2, "receive", json!({"authenticatedSender":1,"bytes":bytes}));
    assert_eq!(
        callback["validateCheckpoint"],
        json!({"index":7,"term":2,"anchor":anchor})
    );
    bridge.send(
        json!({"id":2,"validatedCheckpoint":{"kind":"missing","requirements":["private/pages"]}}),
    );
    assert_eq!(bridge.read()["result"]["kind"], "missing");
    assert_eq!(
        bridge.request(3, "state", json!({}))["result"]["applied"],
        json!(durable.applied)
    );

    let callback = bridge.request(4, "receive", json!({"authenticatedSender":1,"bytes":bytes}));
    assert!(!callback["validateCheckpoint"].is_null());
    bridge.send(json!({"id":4,"validatedCheckpoint":{"kind":"valid"}}));
    assert_eq!(bridge.read()["result"]["ready"], true);
    let first = bridge.request(5, "persist", json!({}));
    let effects = bridge.finish_persistence(5, first, &mut durable);
    assert_eq!(
        effects["executeSnapshot"],
        json!({"index":7,"term":2,"anchor":anchor})
    );
    assert_eq!(durable.applied, 0);
    assert!(!durable.snapshot.is_empty());
    assert_eq!(
        bridge.request(6, "state", json!({}))["result"]["applied"],
        0
    );
    let callback = bridge.request(7, "snapshotExecuted", json!({"index":7}));
    assert_eq!(callback["acceptCheckpoint"], effects["executeSnapshot"]);
    bridge.send(
        json!({"id":7,"acceptedCheckpoint":{"kind":"unsupported","reason":"runtime-profile"}}),
    );
    assert_eq!(bridge.read()["result"]["kind"], "unsupported");
    assert_eq!(
        bridge.request(8, "state", json!({}))["result"]["applied"],
        0
    );
    drop(bridge);

    // Interrupted acceptance is revalidated from its exact original portable bytes.
    let mut reopened = Bridge::start();
    let first = reopened.request(
        1,
        "recover",
        json!({"node":3,"members":[1,2,3],"durable":durable}),
    );
    assert_eq!(first["validateCheckpoint"], effects["executeSnapshot"]);
    reopened.send(
        json!({"id":1,"validatedCheckpoint":{"kind":"invalid","reason":"forged certificate"}}),
    );
    assert_eq!(reopened.read()["result"]["kind"], "invalid");
    let first = reopened.request(
        2,
        "recover",
        json!({"node":3,"members":[1,2,3],"durable":durable}),
    );
    assert!(!first["validateCheckpoint"].is_null());
    reopened.send(json!({"id":2,"validatedCheckpoint":{"kind":"valid"}}));
    assert_eq!(
        reopened.read()["acceptCheckpoint"],
        effects["executeSnapshot"]
    );
    reopened.send(
        json!({"id":2,"acceptedCheckpoint":{"kind":"missing","requirements":["frontier/state"]}}),
    );
    assert_eq!(reopened.read()["result"]["kind"], "missing");

    let first = reopened.request(
        3,
        "recover",
        json!({"node":3,"members":[1,2,3],"durable":durable}),
    );
    assert!(!first["validateCheckpoint"].is_null());
    reopened.send(json!({"id":3,"validatedCheckpoint":{"kind":"valid"}}));
    assert!(!reopened.read()["acceptCheckpoint"].is_null());
    reopened.send(json!({"id":3,"acceptedCheckpoint":{"kind":"valid"}}));
    let persist = reopened.read();
    assert_eq!(persist["persist"]["expectedRevision"], durable.revision);
    let accepted: DurableRaftState = serde_json::from_value(
        delta::apply(
            &json!(durable),
            &serde_json::from_value(persist["persist"]["delta"].clone()).unwrap(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(accepted.applied, 7);
    assert!(matches!(
        reopened.output.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    // Physical commit happened but its ACK was lost. No initialized instance or effects
    // escaped; restart rechecks the anchor and idempotently accepts the same frontier.
    drop(reopened);
    let mut reopened = Bridge::start();
    let first = reopened.request(
        1,
        "recover",
        json!({"node":3,"members":[1,2,3],"durable":accepted}),
    );
    assert!(!first["validateCheckpoint"].is_null());
    reopened.send(json!({"id":1,"validatedCheckpoint":{"kind":"valid"}}));
    assert!(!reopened.read()["acceptCheckpoint"].is_null());
    reopened.send(json!({"id":1,"acceptedCheckpoint":{"kind":"valid"}}));
    assert_eq!(reopened.read()["result"]["initialized"], true);
    assert_eq!(
        reopened.request(2, "state", json!({}))["result"]["applied"],
        json!(accepted.applied)
    );
}

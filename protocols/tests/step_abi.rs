use chronolog_consensus_cores::raft::DurableRaftState;
use chronolog_consensus_cores::step::{Profile, StepMachine, delta};
use protobuf::Message as _;
use raft::eraftpb::{Message, MessageType};
use serde_json::{Value, json};
fn answer(machine: &mut StepMachine, input: Value, durable: &mut Value) -> Value {
    let mut response = machine.step(input);
    for _ in 0..8192 {
        if response.get("result").is_some() || response.get("error").is_some() {
            return response;
        }
        let id = response["id"].clone();
        let effect = response["effect"].clone();
        if response.get("persist").is_some() {
            assert_eq!(response["persist"]["expectedRevision"], durable["revision"]);
            let patch: delta::Delta =
                serde_json::from_value(response["persist"]["delta"].clone()).unwrap();
            *durable = delta::apply(durable, &patch).unwrap();
            assert_eq!(durable["revision"], response["persist"]["revision"]);
            response=machine.step(json!({"id":id,"effect":effect,"persisted":{"revision":durable["revision"],"ok":true}}));
        } else if response.get("authenticate").is_some() {
            response=machine.step(json!({"id":id,"effect":effect,"authenticated":{"sender":response["authenticate"]["sender"]}}));
        } else if response.get("validate").is_some() {
            response = machine.step(json!({"id":id,"effect":effect,"validated":{"kind":"valid"}}));
        } else {
            panic!("unexpected {response}");
        }
    }
    panic!("effect loop");
}
#[test]
fn raft_prepared_effect_is_invisible_before_actual_ack_and_stale_ack_fences() {
    let mut machine = StepMachine::new(Profile::RaftCft);
    let mut durable = serde_json::to_value(DurableRaftState::default()).unwrap();
    assert!(
        answer(
            &mut machine,
            json!({"id":1,"method":"recover","params":{"node":1,"members":[1],"durable":durable}}),
            &mut durable
        )
        .get("result")
        .is_some()
    );
    assert!(
        answer(
            &mut machine,
            json!({"id":2,"method":"campaign","params":{}}),
            &mut durable
        )
        .get("result")
        .is_some()
    );
    let pending = machine.step(json!({"id":3,"method":"persist","params":{}}));
    assert!(pending.get("persist").is_some());
    assert!(pending.get("result").is_none());
    assert_eq!(machine.durable().unwrap()["revision"], 0);
    let bad=machine.step(json!({"id":3,"effect":pending["effect"].as_u64().unwrap()+1,"persisted":{"revision":pending["persist"]["revision"],"ok":true}}));
    assert!(bad.get("error").is_some());
    assert!(
        machine
            .step(json!({"id":4,"method":"state","params":{}}))
            .get("error")
            .is_some()
    );
    let mut recovered = StepMachine::new(Profile::RaftCft);
    assert!(
        answer(
            &mut recovered,
            json!({"id":1,"method":"recover","params":{"node":1,"members":[1],"durable":durable}}),
            &mut durable
        )
        .get("result")
        .is_some()
    );
}
#[test]
fn actual_raft_commits_through_synchronous_effects() {
    let mut machine = StepMachine::new(Profile::RaftCft);
    let mut durable = serde_json::to_value(DurableRaftState::default()).unwrap();
    for (id, method, params) in [
        (
            1,
            "recover",
            json!({"node":1,"members":[1],"durable":durable}),
        ),
        (2, "campaign", json!({})),
        (3, "persist", json!({})),
        (4, "propose", json!({"value":[7,8,9]})),
        (5, "persist", json!({})),
        (6, "executed", json!({"index":2})),
    ] {
        let result = answer(
            &mut machine,
            json!({"id":id,"method":method,"params":params}),
            &mut durable,
        );
        assert!(result.get("error").is_none(), "{result}");
    }
    let result = answer(
        &mut machine,
        json!({"id":7,"method":"persist","params":{}}),
        &mut durable,
    );
    assert!(result["result"].get("reads").is_none(), "{result}");
    assert_eq!(durable["applied"], 2);
}
#[test]
fn raft_serves_no_read_index_because_reads_come_from_the_log() {
    let durable = serde_json::to_value(DurableRaftState::default()).unwrap();
    let recover =
        json!({"id":1,"method":"recover","params":{"node":1,"members":[1,2,3],"durable":durable}});
    // The step ABI has no readIndex command.
    let mut machine = StepMachine::new(Profile::RaftCft);
    let mut journal = durable.clone();
    assert!(
        answer(&mut machine, recover.clone(), &mut journal)
            .get("result")
            .is_some()
    );
    let refused = answer(
        &mut machine,
        json!({"id":2,"method":"readIndex","params":{"context":vec![3;32]}}),
        &mut journal,
    );
    assert_eq!(refused["error"], "unsupported method");
    // A member's read-index request or response is refused before it reaches the core.
    for kind in [MessageType::MsgReadIndex, MessageType::MsgReadIndexResp] {
        let mut machine = StepMachine::new(Profile::RaftCft);
        let mut journal = durable.clone();
        assert!(
            answer(&mut machine, recover.clone(), &mut journal)
                .get("result")
                .is_some()
        );
        let mut message = Message::default();
        message.set_msg_type(kind);
        message.from = 2;
        message.to = 1;
        message.term = 1;
        let refused = answer(
            &mut machine,
            json!({"id":2,"method":"receive","params":{"bytes":message.write_to_bytes().unwrap(),"authenticatedSender":2}}),
            &mut journal,
        );
        assert_eq!(refused["error"], "reads come from the log; no ReadIndex");
    }
}
#[test]
fn delta_roundtrip_keeps_unchanged_large_transcript_out_of_entry() {
    let old = json!({"revision":17,"events":["x".repeat(1_000_000)],"effects":[]});
    let next =
        json!({"revision":18,"events":["x".repeat(1_000_000),"next"],"effects":[{"sequence":1}]});
    let patch = delta::between(&old, &next).unwrap();
    assert!(serde_json::to_vec(&patch).unwrap().len() < 256);
    assert_eq!(delta::apply(&old, &patch).unwrap(), next);
}
#[test]
fn actual_malachite_reaches_an_opaque_decision_and_recovers_original_evidence() {
    let mut machine = StepMachine::new(Profile::TendermintBft);
    let mut durable = json!({"revision":0,"baseRevision":0,"effectOffset":0,"anchor":null,"events":[],"effects":[]});
    let mut id = 1;
    let result = answer(
        &mut machine,
        json!({"id":id,"method":"recover","params":{"node":1,"members":[1],"durable":durable}}),
        &mut durable,
    );
    assert!(result.get("error").is_none());
    id += 1;
    let start = answer(
        &mut machine,
        json!({"id":id,"method":"start","params":{}}),
        &mut durable,
    );
    assert_eq!(start["result"]["state"]["round"], 0);
    id += 1;
    let result = answer(
        &mut machine,
        json!({"id":id,"method":"propose","params":{"round":0,"value":{"id":"a".repeat(64),"opaqueEnvelopes":["b".repeat(64)],"interval":{"from":0,"through":4}}}}),
        &mut durable,
    );
    assert!(result.get("error").is_none(), "{result}");
    let mut delivered = std::collections::BTreeSet::new();
    for _ in 0..16 {
        let effects = durable["effects"].as_array().unwrap().clone();
        let mut progress = false;
        for effect in effects {
            if !matches!(effect["kind"].as_str(), Some("proposal" | "vote")) {
                continue;
            }
            if !delivered.insert(effect["sequence"].as_u64().unwrap()) {
                continue;
            }
            id += 1;
            let result = answer(
                &mut machine,
                json!({"id":id,"method":"receive","params":{"authenticatedSender":1,"body":effect["body"],"authentication":{"fixture":"original-envelope"}}}),
                &mut durable,
            );
            assert!(result.get("error").is_none(), "{result}");
            progress = true;
        }
        if !progress {
            break;
        }
    }
    id += 1;
    let state = answer(
        &mut machine,
        json!({"id":id,"method":"state","params":{}}),
        &mut durable,
    );
    assert_eq!(
        state["result"]["state"]["decision"]["value"]["opaqueEnvelopes"][0],
        "b".repeat(64)
    );
    let mut recovered = StepMachine::new(Profile::TendermintBft);
    let first = recovered.step(
        json!({"id":1,"method":"recover","params":{"node":1,"members":[1],"durable":durable}}),
    );
    assert!(first.get("authenticate").is_some());
    assert!(first.get("result").is_none());
    let mut recovered = StepMachine::new(Profile::TendermintBft);
    let result = answer(
        &mut recovered,
        json!({"id":1,"method":"recover","params":{"node":1,"members":[1],"durable":durable}}),
        &mut durable,
    );
    assert_eq!(
        result["result"]["state"]["decision"],
        state["result"]["state"]["decision"]
    );
}

#[test]
fn acknowledging_head_of_large_outbox_journals_only_the_removed_range() {
    let tail: Vec<_> = (0..128)
        .map(|i| json!({"sequence":i+1,"body":"x".repeat(4096)}))
        .collect();
    let old = json!({"revision":1,"outbox":tail});
    let new = json!({"revision":2,"outbox":&tail[1..]});
    let patch = delta::between(&old, &new).unwrap();
    assert!(serde_json::to_vec(&patch).unwrap().len() < 256);
    assert_eq!(delta::apply(&old, &patch).unwrap(), new);
}

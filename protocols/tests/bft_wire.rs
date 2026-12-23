//! Step ABI boundary tests for the Malachite profile, driven through the same synchronous
//! `StepMachine` the WASI reactor exports. Authentication below is deliberately a fixture;
//! @chronolog/verify exercises actual ML-DSA envelopes and production interpretation replay.
use chronolog_consensus_cores::{
    bft_wire::{Message, ProtocolValue, WireDurable},
    step::{Profile, StepMachine, delta},
};
use serde_json::{Value, json};
use std::cell::Cell;
use std::collections::VecDeque;

/// One local protocol identity. Dropping it and constructing another models a restart.
struct Engine {
    machine: StepMachine,
    /// Responses not yet read by the host: each step answers exactly one input.
    output: VecDeque<Value>,
    next_id: u64,
    effect: Cell<u64>,
    durable: Value,
    validations: Vec<Value>,
    authentications: Vec<Value>,
    validation: Value,
    authenticate: bool,
    checkpoint_validation: Value,
    checkpoint_acceptance: Value,
    checkpoint_calls: Vec<(String, Value)>,
}
impl Engine {
    fn new() -> Self {
        Self {
            machine: StepMachine::new(Profile::TendermintBft),
            output: VecDeque::new(),
            next_id: 0,
            effect: Cell::new(0),
            durable: empty(),
            validations: vec![],
            authentications: vec![],
            validation: json!({"kind":"valid"}),
            authenticate: true,
            checkpoint_validation: json!({"kind":"valid"}),
            checkpoint_acceptance: json!({"kind":"valid"}),
            checkpoint_calls: vec![],
        }
    }
    fn send(&mut self, mut value: Value) {
        if value.get("method").is_none() && value.get("effect").is_none() {
            value["effect"] = json!(self.effect.get());
        }
        let response = self.machine.step(value);
        self.output.push_back(response);
    }
    fn read(&mut self) -> Value {
        let value = self.output.pop_front().expect("step response");
        if let Some(effect) = value["effect"].as_u64() {
            self.effect.set(effect);
        }
        value
    }
    fn begin(&mut self, method: &str, params: Value) -> u64 {
        self.next_id += 1;
        self.send(json!({"id":self.next_id,"method":method,"params":params}));
        self.next_id
    }
    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.begin(method, params);
        loop {
            let response = self.read();
            assert_eq!(response["id"], id);
            if let Some(persist) = response.get("persist") {
                assert_eq!(persist["format"], "chronolog-consensus-persistence/v2");
                assert_eq!(persist["expectedRevision"], self.durable["revision"]);
                self.durable = delta::apply(
                    &self.durable,
                    &serde_json::from_value(persist["delta"].clone()).unwrap(),
                )
                .unwrap();
                self.send(
                    json!({"id":id,"persisted":{"revision":self.durable["revision"],"ok":true}}),
                );
            } else if let Some(checkpoint) = response.get("validateCheckpoint") {
                self.checkpoint_calls
                    .push(("validate".into(), checkpoint.clone()));
                self.send(json!({"id":id,"validatedCheckpoint":self.checkpoint_validation}));
            } else if let Some(checkpoint) = response.get("acceptCheckpoint") {
                self.checkpoint_calls
                    .push(("accept".into(), checkpoint.clone()));
                self.send(json!({"id":id,"acceptedCheckpoint":self.checkpoint_acceptance}));
            } else if let Some(validate) = response.get("validate") {
                self.validations.push(validate.clone());
                self.send(json!({"id":id,"validated":self.validation}));
            } else if let Some(authenticate) = response.get("authenticate") {
                self.authentications.push(authenticate.clone());
                let valid = self.authenticate
                    && authenticate["body"] == authenticate["authentication"]["body"]
                    && authenticate["sender"] == authenticate["authentication"]["sender"];
                self.send(if valid {
                    json!({"id":id,"authenticated":{"sender":authenticate["sender"]}})
                } else {
                    json!({"id":id,"authenticated":{"kind":"invalid","reason":"fixture mismatch"}})
                });
            } else {
                assert!(response.get("error").is_none(), "{response}");
                return response["result"].clone();
            }
        }
    }
    fn recover(&mut self, node: u64, durable: Value) -> Value {
        self.durable = durable.clone();
        self.request(
            "recover",
            json!({"node":node,"members":[1,2,3,4],"durable":durable}),
        )
    }
    fn receive(&mut self, body: Value) -> Value {
        self.request("receive", receive_params(body))
    }
}
fn empty() -> Value {
    json!({"revision":0,"baseRevision":0,"effectOffset":0,"anchor":null,"events":[],"effects":[]})
}
fn value() -> Value {
    json!({"id":"11".repeat(32),"proposal":"22".repeat(32),"revision":"33".repeat(32),"predecessor":null,"purpose":{"kind":"application"}})
}
fn receive_params(body: Value) -> Value {
    json!({"authenticatedSender":body["sender"],"authentication":{"body":body,"sender":body["sender"]},"body":body})
}
fn proposal() -> Value {
    json!({"kind":"proposal","height":1,"round":0,"polRound":null,"value":value(),"sender":1})
}
fn effects(result: &Value) -> Vec<Value> {
    result["effects"].as_array().cloned().unwrap_or_default()
}
fn messages(result: &Value) -> Vec<Value> {
    effects(result)
        .into_iter()
        .filter_map(|e| {
            if e["kind"] == "proposal" || e["kind"] == "vote" {
                Some(e["body"].clone())
            } else {
                None
            }
        })
        .collect()
}
fn started() -> Engine {
    let mut engine = Engine::new();
    assert_eq!(engine.recover(1, empty())["kind"], "ready");
    assert_eq!(engine.request("start", json!({}))["kind"], "applied");
    engine
}

#[test]
fn votes_count_what_their_members_weigh() {
    let prevote = |sender: u64| json!({"kind":"vote","height":1,"round":0,"voteType":"prevote","id":"11".repeat(32),"sender":sender});
    let precommits = |weights: Value, voters: &[u64]| {
        let mut engine = Engine::new();
        let ready = engine.request(
            "recover",
            json!({"node":1,"members":[1,2,3,4],"weights":weights,"durable":empty()}),
        );
        assert_eq!(ready["kind"], "ready");
        engine.request("start", json!({}));
        engine.receive(proposal());
        voters.iter().any(|sender| {
            messages(&engine.receive(prevote(*sender)))
                .iter()
                .any(|m| m["voteType"] == "precommit" && !m["id"].is_null())
        })
    };
    // More than two thirds of 6 is 5: the three light members weigh 3, the heavy one and two 5.
    assert!(!precommits(json!([3, 1, 1, 1]), &[2, 3, 4]));
    assert!(!precommits(json!([3, 1, 1, 1]), &[1, 2]));
    assert!(precommits(json!([3, 1, 1, 1]), &[1, 2, 3]));
    assert!(precommits(json!([1, 1, 1, 1]), &[2, 3, 4]));
    for weights in [
        json!([1, 1, 1]),
        json!([0, 1, 1, 1]),
        json!([9_007_199_254_740_991_u64, 1, 1, 1]),
    ] {
        let mut engine = Engine::new();
        let refused = engine.request(
            "recover",
            json!({"node":1,"members":[1,2,3,4],"weights":weights,"durable":empty()}),
        );
        assert_eq!(refused["kind"], "invalid");
    }
}

#[test]
fn exact_wire_rejects_ambiguous_values_and_unknown_fields() {
    let mut v = value();
    assert!(serde_json::from_value::<ProtocolValue>(v.clone()).is_ok());
    v.as_object_mut().unwrap().remove("predecessor");
    assert!(serde_json::from_value::<ProtocolValue>(v).is_ok()); // payload fields belong to the on-log application contract
    let mut v = value();
    v["id"] = json!("AA".repeat(32));
    assert!(serde_json::from_value::<ProtocolValue>(v).is_err());
    let mut v = proposal();
    v["verified"] = json!(true);
    assert!(serde_json::from_value::<Message>(v).is_err());
    let mut v = proposal();
    v["height"] = json!(9_007_199_254_740_992_u64);
    assert!(serde_json::from_value::<Message>(v).is_err());

    let mut engine = started();
    engine.request("propose", json!({"round":0,"value":value()}));
    let wire: WireDurable = serde_json::from_value(engine.durable.clone()).unwrap();
    assert!(wire.clone().into_durable(1).is_ok());
    assert_eq!(serde_json::to_value(wire).unwrap(), engine.durable);
    let mut extra = engine.durable.clone();
    extra["effects"][0]["verified"] = json!(true);
    assert!(serde_json::from_value::<WireDurable>(extra).is_err());
    let mut reordered = engine.durable.clone();
    reordered["effects"][0]["sequence"] = json!(2);
    assert!(
        serde_json::from_value::<WireDurable>(reordered)
            .unwrap()
            .into_durable(1)
            .is_err()
    );
}

#[test]
fn missing_and_unsupported_suspend_exact_event_before_durability() {
    let mut engine = started();
    let before = engine.durable.clone();
    engine.validation = json!({"kind":"missing","requirements":["private:candidate-root"]});
    assert_eq!(
        engine.request("propose", json!({"round":0,"value":value()})),
        json!({"kind":"missing","requirements":["private:candidate-root"]})
    );
    assert_eq!(engine.durable, before);
    engine.validation = json!({"kind":"unsupported","reason":"runtime-profile"});
    assert_eq!(
        engine.request("propose", json!({"round":0,"value":value()}))["kind"],
        "unsupported"
    );
    assert_eq!(engine.durable, before);
    engine.validation = json!({"kind":"valid"});
    let accepted = engine.request("propose", json!({"round":0,"value":value()}));
    assert_eq!(accepted["kind"], "applied");
    assert!(messages(&accepted).iter().any(|m| m["kind"] == "proposal"));
    assert_eq!(engine.validations.len(), 3);
    assert!(
        engine
            .validations
            .iter()
            .all(|v| v["height"] == 1 && v["value"] == value())
    );
}

#[test]
fn authentication_is_not_a_persisted_boolean_and_recovery_rechecks_original_envelopes() {
    let mut engine = started();
    engine.request("propose", json!({"round":0,"value":value()}));
    let before = engine.durable.clone();
    let mut wrong_sender = receive_params(proposal());
    wrong_sender["authenticatedSender"] = json!(2);
    assert_eq!(engine.request("receive", wrong_sender)["kind"], "invalid");
    assert!(engine.authentications.is_empty());
    assert_eq!(engine.durable, before);
    engine.authenticate = false;
    assert_eq!(engine.receive(proposal())["kind"], "invalid");
    assert_eq!(engine.durable, before);
    engine.authenticate = true;
    assert_eq!(engine.receive(proposal())["kind"], "applied");
    let durable = engine.durable.clone();
    assert_eq!(durable["events"][2]["authentication"]["body"], proposal());
    assert!(durable["events"][2].get("authenticatedSender").is_none());
    drop(engine);

    let mut recovered = Engine::new();
    recovered.authenticate = false;
    assert_eq!(recovered.recover(1, durable.clone())["kind"], "invalid");
    assert_eq!(recovered.authentications.len(), 1);
    recovered.authenticate = true;
    // The journal records this replica's verdict with the proposal. Replay authenticates
    // every signature again but never re-validates journaled values.
    assert_eq!(durable["events"][2]["validity"], "valid");
    recovered.validation = json!({"kind":"missing","requirements":["replay-pages"]});
    let ready = recovered.recover(1, durable.clone());
    assert_eq!(ready["kind"], "ready");
    assert_eq!(recovered.durable, durable);
    assert!(recovered.validations.is_empty());
    assert_eq!(recovered.authentications.len(), 2);

    let mut forged = durable.clone();
    forged["events"][2]["authentication"]["body"]["sender"] = json!(3);
    let mut corrupt = Engine::new();
    assert_eq!(corrupt.recover(1, forged)["kind"], "invalid");
    let mut forged = durable.clone();
    forged["events"][2]["validity"] = json!("invalid");
    assert_eq!(Engine::new().recover(1, forged)["kind"], "invalid");
    let mut forged = durable;
    forged["events"][1]["validity"] = json!("valid");
    assert_eq!(Engine::new().recover(1, forged)["kind"], "invalid");
}

#[test]
fn restart_after_the_frontier_moves_past_a_journaled_proposal_recovers() {
    // Node 2 receives and prevotes the round-0 proposal, then restarts after the settlement
    // frontier moved past it: validating that value now fails. The node must not be lost.
    let mut engine = Engine::new();
    assert_eq!(engine.recover(2, empty())["kind"], "ready");
    assert_eq!(engine.request("start", json!({}))["kind"], "applied");
    let applied = engine.receive(proposal());
    assert!(
        messages(&applied)
            .iter()
            .any(|m| m["kind"] == "vote" && m["id"] == value()["id"])
    );
    for sender in [1, 2, 3] {
        let vote = json!({"kind":"vote","height":1,"round":0,"voteType":"prevote","id":value()["id"],"sender":sender});
        assert_eq!(engine.receive(vote)["kind"], "applied");
    }
    let locked = engine.request("state", json!({}))["state"]["locked"].clone();
    assert_eq!(locked["value"], value());
    let durable = engine.durable.clone();
    drop(engine);

    for moved in [
        json!({"kind":"invalid","reason":"SETTLEMENT_FRONTIER_MISMATCH"}),
        json!({"kind":"missing","requirements":["cas/superseded-delta"]}),
    ] {
        let mut restarted = Engine::new();
        restarted.validation = moved;
        let ready = restarted.recover(2, durable.clone());
        assert_eq!(ready["kind"], "ready", "{ready}");
        assert_eq!(ready["state"]["locked"], locked);
        assert_eq!(restarted.durable, durable);
        assert!(restarted.validations.is_empty());
        assert!(!restarted.authentications.is_empty());
    }

    // A transcript journaled before verdicts were recorded still re-validates on replay.
    let mut legacy = durable.clone();
    let event = legacy["events"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|event| event["body"]["kind"] == "proposal")
        .unwrap();
    event.as_object_mut().unwrap().remove("validity");
    let mut restarted = Engine::new();
    assert_eq!(restarted.recover(2, legacy)["kind"], "ready");
    assert_eq!(restarted.validations.len(), 1);
}

#[test]
fn publication_waits_for_exact_persistence_acknowledgement_and_lost_ack_recovers_intents() {
    let mut engine = Engine::new();
    assert_eq!(engine.recover(1, empty())["kind"], "ready");
    let id = engine.begin("start", json!({}));
    let pending = engine.read();
    assert_eq!(pending["id"], id);
    assert_eq!(pending["persist"]["expectedRevision"], 0);
    assert!(
        engine.output.is_empty(),
        "dependent effects published before ACK"
    );
    let durable = delta::apply(
        &engine.durable,
        &serde_json::from_value(pending["persist"]["delta"].clone()).unwrap(),
    )
    .unwrap();
    assert!(!durable["effects"].as_array().unwrap().is_empty());
    // Simulate durable success followed by a restart before the acknowledgement.
    drop(engine);
    let mut reopened = Engine::new();
    let recovered = reopened.recover(1, durable.clone());
    assert_eq!(recovered["kind"], "ready");
    assert_eq!(reopened.durable, durable);

    let id = reopened.begin("propose", json!({"round":0,"value":value()}));
    let validate = reopened.read();
    assert_eq!(validate["id"], id);
    reopened.send(json!({"id":id,"validated":{"kind":"valid"}}));
    let pending = reopened.read();
    assert!(pending.get("persist").is_some());
    reopened.send(json!({"id":id,"persisted":{"revision":999,"ok":true}}));
    let failure = reopened.read();
    assert!(failure.get("error").is_some());
    assert!(reopened.output.is_empty());
    assert_ne!(id, 0);
}

#[test]
fn unknown_timer_invalid_candidate_and_transcript_substitution_cannot_publish_valid_votes() {
    let mut engine = started();
    let before = engine.durable.clone();
    assert_eq!(
        engine.request("timeout", json!({"height":1,"round":0,"kind":"precommit"}))["kind"],
        "invalid"
    );
    assert_eq!(engine.durable, before);
    engine.validation = json!({"kind":"invalid","reason":"revision mismatch"});
    let invalid = engine.receive(proposal());
    assert_eq!(invalid["kind"], "applied");
    assert!(
        messages(&invalid)
            .iter()
            .all(|m| m["kind"] != "vote" || m["id"].is_null())
    );
    let mut corrupt = engine.durable.clone();
    corrupt["effects"].as_array_mut().unwrap().pop();
    let mut receiver = Engine::new();
    receiver.validation = json!({"kind":"invalid"});
    assert_eq!(receiver.recover(1, corrupt)["kind"], "invalid");
}

fn four_decided() -> Vec<Engine> {
    let mut nodes: Vec<Engine> = (1..=4)
        .map(|id| {
            let mut node = Engine::new();
            assert_eq!(node.recover(id, empty())["kind"], "ready");
            assert_eq!(node.request("start", json!({}))["kind"], "applied");
            node
        })
        .collect();
    let proposed = nodes[0].request("propose", json!({"round":0,"value":value()}));
    let mut queue: VecDeque<(usize, Value)> = messages(&proposed)
        .into_iter()
        .flat_map(|m| (0..4).map(move |target| (target, m.clone())))
        .collect();
    let mut steps = 0;
    while let Some((target, message)) = queue.pop_front() {
        steps += 1;
        assert!(steps < 256, "engine agreement made no bounded progress");
        let applied = nodes[target].receive(message.clone());
        assert_eq!(applied["kind"], "applied", "{applied}");
        for outbound in messages(&applied) {
            for destination in 0..4 {
                queue.push_back((destination, outbound.clone()));
            }
        }
        if steps == 2 {
            let durable = nodes[2].durable.clone();
            nodes[2] = Engine::new();
            assert_eq!(nodes[2].recover(3, durable)["kind"], "ready");
            queue.push_back((target, message));
        }
    }
    nodes
}

#[test]
fn four_actual_malachite_cores_agree_across_duplicate_delivery_and_cold_replay() {
    let mut nodes = four_decided();
    for node in &mut nodes {
        let state = node.request("state", json!({}));
        assert_eq!(state["state"]["decision"]["value"], value());
        let durable = node.durable.clone();
        assert_eq!(
            node.request("advance", json!({"id":"44".repeat(32)}))["kind"],
            "invalid"
        );
        assert_eq!(node.durable, durable);
        let advanced = node.request("advance", json!({"id":value()["id"]}));
        assert_eq!(advanced["state"]["height"], 2);
        assert!(advanced["state"]["decision"].is_null());
    }
}

#[test]
fn completed_height_anchor_is_independently_authenticated_after_lost_ack() {
    let mut nodes = four_decided();
    let before = nodes[0].durable.clone();
    let previous_sequence = before["effects"].as_array().unwrap().last().unwrap()["sequence"]
        .as_u64()
        .unwrap();
    let id = nodes[0].begin("advance", json!({"id":value()["id"]}));
    let pending = nodes[0].read();
    assert_eq!(pending["id"], id);
    let durable = delta::apply(
        &before,
        &serde_json::from_value(pending["persist"]["delta"].clone()).unwrap(),
    )
    .unwrap();
    assert_eq!(durable["events"], json!([{"kind":"start"}]));
    assert_eq!(durable["baseRevision"], before["revision"]);
    assert_eq!(durable["effectOffset"], previous_sequence);
    assert_eq!(durable["anchor"]["height"], 1);
    assert_eq!(durable["anchor"]["precommits"].as_array().unwrap().len(), 3);
    assert!(
        durable["effects"]
            .as_array()
            .unwrap()
            .iter()
            .all(|effect| effect["sequence"].as_u64().unwrap() > previous_sequence)
    );
    assert!(nodes[0].output.is_empty());
    drop(nodes);
    // The host committed the anchor but the engine never received the ACK.
    let mut reopened = Engine::new();
    reopened.validation = json!({"kind":"missing","requirements":["anchor/private-pages"]});
    assert_eq!(reopened.recover(1, durable.clone())["kind"], "missing");
    reopened.validation = json!({"kind":"valid"});
    let ready = reopened.recover(1, durable.clone());
    assert_eq!(ready["kind"], "ready");
    assert_eq!(ready["state"]["height"], 2);
    assert!(ready["state"]["decision"].is_null());
    assert_eq!(reopened.durable, durable);
    assert_eq!(reopened.authentications.len(), 8); // complete original proof authenticated before each replay
    assert!(
        reopened
            .validations
            .iter()
            .all(|call| call["height"] == 1 && call["value"] == value())
    );

    type Mutation = Box<dyn Fn(&mut Value)>;
    let mutations: Vec<Mutation> = vec![
        Box::new(|d| {
            d["anchor"]["precommits"].as_array_mut().unwrap().pop();
        }),
        Box::new(|d| {
            d["anchor"]["precommits"][1] = d["anchor"]["precommits"][0].clone();
        }),
        Box::new(|d| {
            d["anchor"]["height"] = json!(2);
        }),
        Box::new(|d| {
            d["anchor"]["precommits"][0]["authentication"]["sender"] = json!(99);
        }),
        Box::new(|d| {
            d["anchor"]["proposal"]["body"]["value"]["id"] = json!("ff".repeat(32));
        }),
        Box::new(|d| {
            d["effects"][0]["sequence"] = json!(1);
        }),
    ];
    for mutate in mutations {
        let mut corrupt = durable.clone();
        mutate(&mut corrupt);
        assert_eq!(Engine::new().recover(1, corrupt)["kind"], "invalid");
    }
}

fn recover_single(engine: &mut Engine, durable: Value) -> Value {
    engine.durable = durable.clone();
    engine.request("recover", json!({"node":1,"members":[1],"durable":durable}))
}

#[test]
fn completed_heights_and_duplicate_flood_do_not_exhaust_the_active_transcript() {
    let mut engine = Engine::new();
    assert_eq!(recover_single(&mut engine, empty())["kind"], "ready");
    assert_eq!(engine.request("start", json!({}))["kind"], "applied");
    let mut height = 1u64;
    let mut predecessor = Value::Null;
    while engine.durable["revision"].as_u64().unwrap() <= 4100 {
        let mut input = value();
        input["id"] = json!(format!("{height:064x}"));
        input["revision"] = input["id"].clone();
        input["predecessor"] = predecessor.clone();
        let proposed = engine.request("propose", json!({"round":0,"value":input}));
        let mut queue: VecDeque<_> = messages(&proposed).into();
        while let Some(body) = queue.pop_front() {
            let applied = engine.receive(body.clone());
            assert_eq!(applied["kind"], "applied");
            queue.extend(messages(&applied));
            if height == 1 && body["kind"] == "proposal" {
                let before = engine.durable.clone();
                // More duplicate inputs than the entire active-journal event budget.
                for _ in 0..4100 {
                    let retry = engine.receive(body.clone());
                    assert_eq!(retry["kind"], "applied");
                    assert!(messages(&retry).is_empty());
                }
                assert_eq!(engine.durable, before);
            }
        }
        let advanced = engine.request("advance", json!({"id":input["id"]}));
        assert_eq!(advanced["kind"], "applied");
        assert_eq!(advanced["state"]["height"], height + 1);
        assert_eq!(engine.durable["events"].as_array().unwrap().len(), 1);
        assert!(serde_json::to_vec(&engine.durable).unwrap().len() < 16_384);
        if height == 400 {
            let durable = engine.durable.clone();
            engine = Engine::new();
            let recovered = recover_single(&mut engine, durable);
            assert_eq!(recovered["state"]["height"], height + 1);
        }
        predecessor = input["revision"].clone();
        height += 1;
    }
    assert!(height > 800);
}

#[test]
fn distinct_byzantine_future_round_flood_is_backpressured_without_consuming_capacity() {
    let mut engine = Engine::new();
    assert_eq!(engine.recover(2, empty())["kind"], "ready");
    engine.request("start", json!({}));
    let before = engine.durable.clone();
    for round in 100..4300 {
        let vote = json!({"kind":"vote","height":1,"round":round,"voteType":"prevote","id":format!("{round:064x}"),"sender":4});
        let deferred = engine.receive(vote);
        assert_eq!(
            deferred,
            json!({"kind":"deferred","reason":"future-round-window","height":1,"currentRound":0,"maximumRound":16})
        );
    }
    assert_eq!(engine.durable, before);
    assert!(engine.validations.is_empty());
    assert_eq!(engine.receive(proposal())["kind"], "applied");
    for phase in ["prevote", "precommit"] {
        for sender in 1..=3 {
            let vote = json!({"kind":"vote","height":1,"round":0,"voteType":phase,"id":value()["id"],"sender":sender});
            assert_eq!(engine.receive(vote)["kind"], "applied");
        }
    }
    assert_eq!(
        engine.request("state", json!({}))["state"]["decision"]["value"],
        value()
    );

    // A quorum-supported near-future round remains usable for actual catch-up.
    let mut catchup = Engine::new();
    catchup.recover(2, empty());
    catchup.request("start", json!({}));
    let held =
        json!({"kind":"vote","height":1,"round":17,"voteType":"prevote","id":null,"sender":4});
    assert_eq!(catchup.receive(held.clone())["kind"], "deferred");
    for sender in 1..=2 {
        assert_eq!(catchup.receive(json!({"kind":"vote","height":1,"round":16,"voteType":"prevote","id":null,"sender":sender}))["kind"], "applied");
    }
    assert_eq!(catchup.request("state", json!({}))["state"]["round"], 16);
    assert_eq!(catchup.receive(held)["kind"], "applied");
}

#[test]
fn imported_checkpoint_suspends_without_losing_safety_and_replays_original_proofs() {
    let mut decided = four_decided();
    let mut anchor = decided[0].request("checkpoint", json!({}))["anchor"].clone();
    assert!(anchor["checkpoint"].is_null());
    // These signed originals were addressed to a different replica. Only the explicit
    // checkpoint authentication callback may permit a committee recipient other than self.
    anchor["proposal"]["authentication"]["recipient"] = json!(1);
    for precommit in anchor["precommits"].as_array_mut().unwrap() {
        precommit["authentication"]["recipient"] = json!(1);
    }
    let checkpoint = vec![10_u8, 20, 30];
    let input = json!({"anchor":anchor,"checkpoint":checkpoint});
    let mut receiver = Engine::new();
    receiver.recover(4, empty());
    receiver.request("start", json!({}));
    let before = receiver.durable.clone();
    receiver.checkpoint_validation =
        json!({"kind":"missing","requirements":["checkpoint/private-pages"]});
    assert_eq!(
        receiver.request("install", input.clone())["kind"],
        "missing"
    );
    assert_eq!(receiver.durable, before);
    assert!(receiver.validations.is_empty()); // portable replay precedes ordinary value validation
    assert!(
        receiver
            .authentications
            .iter()
            .all(|call| call["scope"] == "checkpoint")
    );
    receiver.checkpoint_validation = json!({"kind":"unsupported","reason":"runtime-profile"});
    assert_eq!(
        receiver.request("install", input.clone())["kind"],
        "unsupported"
    );
    assert_eq!(receiver.durable, before);
    receiver.checkpoint_validation = json!({"kind":"valid"});
    let mut forged = input.clone();
    forged["anchor"]["precommits"][0]["authentication"]["sender"] = json!(99);
    assert_eq!(receiver.request("install", forged)["kind"], "invalid");
    assert_eq!(receiver.durable, before);

    receiver.checkpoint_acceptance =
        json!({"kind":"missing","requirements":["frontier/accepted-state"]});
    assert_eq!(
        receiver.request("install", input.clone())["kind"],
        "missing"
    );
    assert_eq!(
        receiver.durable["revision"],
        before["revision"].as_u64().unwrap() + 1
    );
    assert_eq!(receiver.durable["baseRevision"], before["revision"]);
    assert_eq!(
        receiver.durable["effectOffset"],
        before["effects"].as_array().unwrap().last().unwrap()["sequence"]
    );
    assert_eq!(receiver.durable["anchor"]["checkpoint"], json!(checkpoint));
    let pending = receiver.durable.clone();
    assert_eq!(receiver.request("state", json!({}))["kind"], "missing");
    assert_eq!(receiver.request("start", json!({}))["kind"], "missing");
    assert_eq!(receiver.durable, pending);
    receiver.checkpoint_acceptance = json!({"kind":"valid"});
    let ready = receiver.request("resumeCheckpoint", json!({}));
    assert_eq!(ready["state"]["height"], 2);
    assert_eq!(receiver.durable, pending);
    drop(receiver);

    let mut recovered = Engine::new();
    recovered.checkpoint_validation =
        json!({"kind":"invalid","reason":"forged portable certificate"});
    assert_eq!(recovered.recover(4, pending.clone())["kind"], "invalid");
    assert!(recovered.validations.is_empty());
    recovered.checkpoint_validation = json!({"kind":"valid"});
    recovered.checkpoint_acceptance =
        json!({"kind":"missing","requirements":["frontier/accepted-state"]});
    assert_eq!(recovered.recover(4, pending.clone())["kind"], "missing");
    recovered.checkpoint_acceptance = json!({"kind":"valid"});
    let ready = recovered.recover(4, pending.clone());
    assert_eq!(ready["kind"], "ready");
    assert_eq!(ready["state"]["height"], 2);
    assert_eq!(recovered.durable, pending);
    assert_eq!(recovered.authentications.len(), 12);
    assert!(
        recovered
            .checkpoint_calls
            .iter()
            .all(|(_, call)| call["height"] == 1 && call["anchor"] == json!(checkpoint))
    );
    // Exact repeat is idempotent and preserves local counters.
    assert_eq!(recovered.request("install", input)["kind"], "applied");
    assert_eq!(recovered.durable, pending);
    // A replay without its original portable evidence cannot impersonate an imported root.
    let mut corrupt = pending;
    corrupt["anchor"]
        .as_object_mut()
        .unwrap()
        .remove("checkpoint");
    assert_eq!(Engine::new().recover(4, corrupt)["kind"], "invalid");
}

#[test]
fn checkpoint_installation_lost_persistence_ack_exposes_no_next_height_effects() {
    let mut decided = four_decided();
    let anchor = decided[0].request("checkpoint", json!({}))["anchor"].clone();
    let mut receiver = started();
    let old = receiver.durable.clone();
    let id = receiver.begin("install", json!({"anchor":anchor,"checkpoint":[3,2,1]}));
    let pending = loop {
        let response = receiver.read();
        if let Some(auth) = response.get("authenticate") {
            assert_eq!(auth["scope"], "checkpoint");
            receiver.send(json!({"id":id,"authenticated":{"sender":auth["sender"]}}));
        } else if response.get("validateCheckpoint").is_some() {
            receiver.send(json!({"id":id,"validatedCheckpoint":{"kind":"valid"}}));
        } else if response.get("validate").is_some() {
            receiver.send(json!({"id":id,"validated":{"kind":"valid"}}));
        } else {
            assert_eq!(response["persist"]["expectedRevision"], old["revision"]);
            break delta::apply(
                &old,
                &serde_json::from_value(response["persist"]["delta"].clone()).unwrap(),
            )
            .unwrap();
        }
    };
    assert!(receiver.output.is_empty());
    drop(receiver);
    let mut reopened = Engine::new();
    let ready = reopened.recover(1, pending.clone());
    assert_eq!(ready["kind"], "ready");
    assert_eq!(ready["state"]["height"], 2);
    assert_eq!(reopened.durable, pending);
    assert_eq!(
        reopened
            .checkpoint_calls
            .iter()
            .map(|(kind, _)| kind.as_str())
            .collect::<Vec<_>>(),
        vec!["validate", "accept"]
    );
    assert!(
        reopened
            .authentications
            .iter()
            .all(|call| call["scope"] == "checkpoint")
    );
}

fn vote(round: u32, phase: &str, id: Option<&str>, sender: u64) -> Value {
    json!({"kind":"vote","height":1,"round":round,"voteType":phase,"id":id,"sender":sender})
}
fn proposal_of(id: &str, round: u32, backed: Option<u32>, sender: u64) -> Value {
    let mut value = value();
    value["id"] = json!(id);
    json!({"kind":"proposal","height":1,"round":round,"polRound":backed,"value":value,"sender":sender})
}
/// Member 3 of four in round 1: it precommitted `id` in round 0.
fn locked_on(id: &str) -> Engine {
    let mut engine = Engine::new();
    assert_eq!(engine.recover(3, empty())["kind"], "ready");
    engine.request("start", json!({}));
    engine.receive(proposal_of(id, 0, None, 1));
    let mut said = Vec::new();
    for sender in 1..=3 {
        said.extend(messages(&engine.receive(vote(
            0,
            "prevote",
            Some(id),
            sender,
        ))));
    }
    assert!(said.contains(&vote(0, "precommit", Some(id), 3)));
    engine.receive(vote(0, "precommit", Some(id), 3));
    engine.receive(vote(0, "precommit", Some(id), 4));
    engine.receive(vote(0, "precommit", None, 2));
    engine.request("timeout", json!({"height":1,"round":0,"kind":"precommit"}));
    assert_eq!(engine.request("state", json!({}))["state"]["round"], 1);
    engine
}

#[test]
fn a_proposal_waits_for_the_prevotes_of_its_own_value() {
    let (first, other) = ("11".repeat(32), "44".repeat(32));
    let mut engine = locked_on(&first);
    let answered = engine.receive(proposal_of(&other, 1, Some(0), 2));
    assert!(messages(&answered).is_empty(), "{answered}");
    let timed_out = engine.request("timeout", json!({"height":1,"round":1,"kind":"propose"}));
    assert_eq!(messages(&timed_out), [vote(1, "prevote", None, 3)]);
    // The same proposal with the answer those prevotes were for is followed
    let mut engine = locked_on(&first);
    let followed = engine.receive(proposal_of(&first, 1, Some(0), 2));
    assert_eq!(messages(&followed), [vote(1, "prevote", Some(&first), 3)]);
}

#[test]
fn an_early_proposal_waits_for_them_as_well() {
    let (first, other) = ("11".repeat(32), "44".repeat(32));
    let mut engine = Engine::new();
    engine.recover(3, empty());
    engine.request("start", json!({}));
    engine.receive(proposal_of(&other, 1, Some(0), 2));
    for sender in [1, 2, 4] {
        engine.receive(vote(0, "prevote", Some(&first), sender));
        engine.receive(vote(0, "precommit", None, sender));
    }
    engine.request("timeout", json!({"height":1,"round":0,"kind":"precommit"}));
    let state = engine.request("state", json!({}));
    assert_eq!(state["state"]["round"], 1);
    let timed_out = engine.request("timeout", json!({"height":1,"round":1,"kind":"propose"}));
    assert_eq!(messages(&timed_out), [vote(1, "prevote", None, 3)]);
}

#[test]
fn prevotes_count_for_the_value_they_name() {
    let (first, other) = ("11".repeat(32), "44".repeat(32));
    let mut engine = Engine::new();
    engine.recover(3, empty());
    engine.request("start", json!({}));
    engine.request("timeout", json!({"height":1,"round":0,"kind":"propose"}));
    for sender in [1, 2, 4] {
        engine.receive(vote(0, "prevote", Some(&first), sender));
    }
    let answered = engine.receive(proposal_of(&other, 0, None, 1));
    assert!(
        messages(&answered).iter().all(|m| m["id"].is_null()),
        "{answered}"
    );
}

/// Another word of the same member counts for the value it names, and for nothing else.
#[test]
fn another_word_completes_what_a_proposal_waits_for() {
    let (first, other) = ("11".repeat(32), "44".repeat(32));
    let start = || {
        let mut engine = Engine::new();
        engine.recover(3, empty());
        engine.request("start", json!({}));
        engine.receive(vote(0, "prevote", Some(&other), 2));
        engine.receive(vote(0, "prevote", Some(&first), 1));
        engine.receive(vote(0, "prevote", Some(&first), 4));
        for sender in [1, 2, 4] {
            engine.receive(vote(0, "precommit", None, sender));
        }
        engine.request("timeout", json!({"height":1,"round":0,"kind":"precommit"}));
        engine
    };
    let mut engine = start();
    assert!(messages(&engine.receive(proposal_of(&first, 1, Some(0), 2))).is_empty());
    let followed = engine.receive(vote(0, "prevote", Some(&first), 2));
    assert_eq!(messages(&followed), [vote(1, "prevote", Some(&first), 3)]);
    let durable = engine.durable.clone();
    let mut again = Engine::new();
    assert_eq!(again.recover(3, durable)["kind"], "ready");
    // If it comes first it has to be offered again
    let mut engine = Engine::new();
    engine.recover(3, empty());
    engine.request("start", json!({}));
    engine.receive(vote(0, "prevote", Some(&other), 2));
    let word = || vote(0, "prevote", Some(&first), 2);
    assert_eq!(engine.receive(word())["kind"], "missing");
    engine.receive(vote(0, "prevote", Some(&first), 1));
    assert_eq!(engine.receive(word())["kind"], "missing");
    engine.receive(vote(0, "prevote", Some(&first), 4));
    assert_eq!(engine.receive(word())["kind"], "applied");
    assert_eq!(
        engine.receive(proposal_of(&first, 1, Some(0), 2))["kind"],
        "applied"
    );
}

#[test]
fn another_word_completes_a_decision() {
    let (first, other) = ("11".repeat(32), "44".repeat(32));
    let mut engine = started();
    engine.receive(proposal_of(&first, 0, None, 1));
    engine.receive(vote(0, "precommit", Some(&other), 2));
    engine.receive(vote(0, "precommit", Some(&first), 3));
    engine.receive(vote(0, "precommit", Some(&first), 4));
    assert!(engine.request("state", json!({}))["state"]["decision"].is_null());
    // Saying the same twice, or a third thing, adds nothing
    engine.receive(vote(0, "precommit", Some(&other), 2));
    engine.receive(vote(0, "precommit", Some(&"55".repeat(32)), 2));
    assert!(engine.request("state", json!({}))["state"]["decision"].is_null());
    engine.receive(vote(0, "precommit", Some(&first), 2));
    assert_eq!(
        engine.request("state", json!({}))["state"]["decision"]["value"]["id"],
        json!(first)
    );
    assert_eq!(
        engine.request("advance", json!({"id":first}))["kind"],
        "applied"
    );
}

#[test]
fn another_word_counts_once_more_than_a_third_of_the_weight_said_it_first() {
    let (first, other) = ("11".repeat(32), "44".repeat(32));
    // Of 10 more than a third is 4, and 7 decide
    let start = || {
        let mut engine = Engine::new();
        let ready = engine.request(
            "recover",
            json!({"node":1,"members":[1,2,3,4],"weights":[2,3,3,2],"durable":empty()}),
        );
        assert_eq!(ready["kind"], "ready");
        engine.request("start", json!({}));
        engine.receive(proposal_of(&first, 0, None, 1));
        engine.receive(vote(0, "precommit", Some(&other), 2));
        engine
    };
    let word = || vote(0, "precommit", Some(&first), 2);
    let decided =
        |engine: &mut Engine| !engine.request("state", json!({}))["state"]["decision"].is_null();
    let mut engine = start();
    engine.receive(vote(0, "precommit", Some(&first), 3));
    assert_eq!(engine.receive(word())["kind"], "missing");
    let mut engine = start();
    engine.receive(vote(0, "precommit", Some(&first), 1));
    engine.receive(vote(0, "precommit", Some(&first), 4));
    assert!(!decided(&mut engine));
    assert_eq!(engine.receive(word())["kind"], "applied");
    assert!(decided(&mut engine));
    // What others said besides doesn't help another one's: only first words make it count
    let mut engine = start();
    engine.receive(vote(0, "precommit", Some(&other), 3));
    engine.receive(vote(0, "precommit", Some(&first), 1));
    assert_eq!(engine.receive(word())["kind"], "missing");
    assert_eq!(
        engine.receive(vote(0, "precommit", Some(&first), 3))["kind"],
        "missing"
    );
}

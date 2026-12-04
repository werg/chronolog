//! Closed authority subsequence. Mirrors protocol/native-authority.ts; never starts
//! from a prover-supplied state and never executes ordinary application reducers.
use super::*;
fn device_string<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> { String::deserialize(d).map(Some) }

const MAX_DELEGATION_DEPTH: u8 = 4;
fn some_string<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}
fn some_u8<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<u8>, D::Error> {
    u8::deserialize(d).map(Some)
}

fn nullable_key<'de, D:serde::Deserializer<'de>>(value:D)->std::result::Result<Option<String>,D::Error> {
    Option::<String>::deserialize(value)
}
#[derive(Clone,Debug,Deserialize,Serialize,PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Controllers { controllers:Vec<String>, threshold:usize }
#[derive(Clone,Debug,Deserialize,Serialize,PartialEq)]
#[serde(deny_unknown_fields)]
struct Policy { format:String, controllers:Vec<String>, threshold:usize }
#[derive(Clone,Debug,Deserialize,Serialize,PartialEq)]
#[serde(untagged)]
enum Audience { Named(String), Logs(Vec<String>) }
#[derive(Clone,Debug,Deserialize,Serialize,PartialEq)]
#[serde(deny_unknown_fields)]
struct Right { channel:String,sources:Audience,destinations:Audience }
#[derive(Clone,Debug,Deserialize,Serialize,PartialEq)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct Grant { nonce:String,public_key:String,wrap_key:String,capabilities:Vec<String>,audiences:Audience,outbox:Vec<Right>, #[serde(default,deserialize_with="device_string",skip_serializing_if="Option::is_none")]device:Option<String> }
#[derive(Clone,Debug,Deserialize,Serialize,PartialEq)]
#[serde(deny_unknown_fields,rename_all="camelCase")]
struct DelegateGrant {
    nonce:String,delegate_log_id:String,delegate_capability:String,capabilities:Vec<String>,audiences:Audience,
    #[serde(default,deserialize_with="some_u8",skip_serializing_if="Option::is_none")]max_depth:Option<u8>,
}
#[derive(Clone,Debug,Deserialize,Serialize,PartialEq)]
#[serde(tag="action",deny_unknown_fields)]
enum Command {
    #[serde(rename="setRecovery")] SetRecovery {epoch:String,nonce:String,#[serde(deserialize_with="nullable_key")]key:Option<String>},
    #[serde(rename="recoverController",rename_all="camelCase")] RecoverController {epoch:String,enrollment:String,public_key:String,wrap_key:String},
    #[serde(rename="linkDevice",rename_all="camelCase")] LinkDevice {epoch:String,parent:String,target:String,public_key:String,wrap_key:String},
    #[serde(rename="retireController")] RetireController {epoch:String,device:String},
    #[serde(rename="retireDevice")] RetireDevice {epoch:String,device:String},
    #[serde(rename="issue")] Issue {epoch:String,grant:Grant},
    #[serde(rename="delegate")] Delegate {epoch:String,delegation:DelegateGrant},
    #[serde(rename="revoke")] Revoke {epoch:String,generation:String},
    #[serde(rename="rotate")] Rotate {epoch:String,nonce:String,policy:Controllers,carry:Vec<String>},
}
#[derive(Clone,Debug,Deserialize,Serialize,PartialEq)]
#[serde(deny_unknown_fields)]
struct Endorsement {action:String,command:Command}
#[derive(Clone,Debug,Deserialize,Serialize,PartialEq)]
#[serde(tag="kind",deny_unknown_fields,rename_all="camelCase")]
pub enum Query {
    #[serde(rename="grant")] Grant {generation:String},
    #[serde(rename="delegation")] Delegation {generation:String},
    #[serde(rename="devices")] Devices {#[serde(rename="publicKey")]public_key:String,target:String},
    #[serde(rename="authorized")] Authorized {generation:String,#[serde(rename="publicKey")]public_key:String,#[serde(rename="wrapKey")]wrap_key:String,target:String,capability:String},
    #[serde(rename="delegated")] Delegated {
        generation:String,#[serde(rename="delegateLogId")]delegate_log_id:String,target:String,capability:String,
        #[serde(rename="delegateCapability",default,deserialize_with="some_string",skip_serializing_if="Option::is_none")]delegate_capability:Option<String>,
        #[serde(rename="minMaxDepth",default,deserialize_with="some_u8",skip_serializing_if="Option::is_none")]min_max_depth:Option<u8>,
    },
    #[serde(rename="controllers")] Controllers,
}
#[derive(Clone,Serialize)]
struct Epoch {controllers:Vec<String>,threshold:usize,parent:Option<String>,carry:Vec<String>}
#[derive(Clone,Serialize)]
struct Issued {epoch:String,grant:Grant,#[serde(skip_serializing_if="Option::is_none")]parent:Option<String>}
#[derive(Clone,Serialize)]
struct IssuedDelegation {epoch:String,delegation:DelegateGrant}
#[derive(Serialize)]
struct State {
    #[serde(skip_serializing_if="Option::is_none")]
    recovery:Option<Value>,
    format:String,available:bool,coverage:Vec<String>,
    epochs:BTreeMap<String,Epoch>,successors:BTreeMap<String,Vec<String>>,votes:BTreeMap<String,Vec<String>>,
    grants:BTreeMap<String,Issued>,
    #[serde(skip_serializing_if="BTreeMap::is_empty")]
    delegations:BTreeMap<String,IssuedDelegation>,
    #[serde(rename="retiredDevices",skip_serializing_if="BTreeMap::is_empty")]
    retired_devices:BTreeMap<String,bool>,
    revoked:BTreeMap<String,Vec<String>>,
}
fn sorted(values:&[String],max:usize,min:usize,predicate:impl Fn(&str)->bool)->bool {
    values.len()>=min && values.len()<=max && values.iter().all(|v|predicate(v)) && values.windows(2).all(|p|p[0]<p[1])
}
fn label(s:&str,capability:bool)->bool {
    !s.is_empty() && s.len()<=64 && s.as_bytes()[0].is_ascii_lowercase() && s.bytes().all(|b|b.is_ascii_lowercase() || b.is_ascii_digit() || b==b'_' || b==b'-' || (capability && b==b':'))
}
impl Controllers {
    fn valid(&self)->bool {sorted(&self.controllers,16,1,|s|key(s,1952)) && self.threshold>0 && self.threshold<=self.controllers.len()}
}
impl Audience {
    fn valid(&self)->bool {match self {Self::Named(s)=>s=="any" || s=="self",Self::Logs(v)=>sorted(v,64,1,|s|key(s,32))}}
    fn matches(&self,source:&str,target:&str)->bool {match self {Self::Named(s)=>s=="any" || (s=="self" && source==target),Self::Logs(v)=>v.iter().any(|s|s==target)}}
}
impl Grant {
    fn valid(&self)->bool {
        self.device.as_ref().map_or(true,|d|key(d,1952)) && key(&self.nonce,16) && key(&self.public_key,1952) && key(&self.wrap_key,1184) && sorted(&self.capabilities,32,1,|s|label(s,true)) && self.audiences.valid() && self.outbox.len()<=32 &&
        self.outbox.iter().all(|r|label(&r.channel,false) && r.sources.valid() && r.destinations.valid()) && self.outbox.windows(2).all(|r|r[0].channel<r[1].channel)
    }
}
impl DelegateGrant {
    fn valid(&self)->bool {
        key(&self.nonce,16) && key(&self.delegate_log_id,32) && label(&self.delegate_capability,true) && sorted(&self.capabilities,32,1,|s|label(s,true)) && self.audiences.valid() && self.max_depth.map_or(true,|d|d>=1 && d<=MAX_DELEGATION_DEPTH)
    }
}
impl Command {
    fn epoch(&self)->&str {match self {Self::SetRecovery{epoch,..}|Self::RecoverController{epoch,..}|Self::LinkDevice{epoch,..}|Self::RetireController{epoch,..}|Self::RetireDevice{epoch,..}|Self::Issue{epoch,..}|Self::Delegate{epoch,..}|Self::Revoke{epoch,..}|Self::Rotate{epoch,..}=>epoch}}
    fn valid(&self)->bool {
        (self.epoch()=="root" || key(self.epoch(),32)) && match self {
            Self::SetRecovery{nonce,key:owner,..}=>key(nonce,16) && owner.as_ref().map_or(true,|v|key(v,1952)),
            Self::RecoverController{enrollment,public_key,wrap_key,..}=>key(enrollment,32) && key(public_key,1952) && key(wrap_key,1184),
            Self::LinkDevice{parent,target,public_key,wrap_key,..}=>key(parent,32) && key(target,32) && key(public_key,1952) && key(wrap_key,1184),
            Self::RetireController{device,..}|Self::RetireDevice{device,..}=>key(device,1952),Self::Issue{grant,..}=>grant.valid(),Self::Delegate{delegation,..}=>delegation.valid(),Self::Revoke{generation,..}=>key(generation,32),
            Self::Rotate{nonce,policy,carry,..}=>key(nonce,16) && policy.valid() && sorted(carry,512,0,|s|key(s,32)),
        }
    }
}
impl State {
    fn chain(&self)->Option<Vec<String>> {
        let mut chain=vec!["root".to_string()];let mut seen=BTreeSet::from(["root".to_string()]);
        loop {
            let next=self.successors.get(chain.last()?).map(Vec::as_slice).unwrap_or(&[]);
            if next.is_empty(){return Some(chain)}
            if next.len()!=1 || !self.epochs.contains_key(&next[0]) || !seen.insert(next[0].clone()){return None}
            chain.push(next[0].clone());
        }
    }
    fn at_epoch(&self,generation:&str,mut epoch:String)->Option<&Grant> {
        let row=self.grants.get(generation)?;
        if let Some(parent)=&row.parent { self.at_epoch(parent,epoch.clone())?; }
        if self.retired_devices.contains_key(row.grant.device.as_ref().unwrap_or(&row.grant.public_key)){return None}
        let revocations=self.revoked.get(generation).map(Vec::as_slice).unwrap_or(&[]);
        let mut seen=BTreeSet::new();
        while epoch!=row.epoch {
            if revocations.contains(&epoch) || !seen.insert(epoch.clone()){return None}
            let node=self.epochs.get(&epoch)?;
            if !node.carry.iter().any(|g|g==generation){return None}
            epoch=node.parent.clone()?;
        }
        if revocations.contains(&row.epoch){None}else{Some(&row.grant)}
    }
    fn grant(&self,generation:&str)->Option<&Grant> {self.at_epoch(generation,self.chain()?.last()?.clone())}
    fn delegation_at_epoch(&self,generation:&str,mut epoch:String)->Option<&DelegateGrant> {
        let row=self.delegations.get(generation)?;
        let revocations=self.revoked.get(generation).map(Vec::as_slice).unwrap_or(&[]);
        let mut seen=BTreeSet::new();
        while epoch!=row.epoch {
            if revocations.contains(&epoch) || !seen.insert(epoch.clone()){return None}
            let node=self.epochs.get(&epoch)?;
            if !node.carry.iter().any(|g|g==generation){return None}
            epoch=node.parent.clone()?;
        }
        if revocations.contains(&row.epoch){None}else{Some(&row.delegation)}
    }
    fn delegation(&self,generation:&str)->Option<&DelegateGrant> {self.delegation_at_epoch(generation,self.chain()?.last()?.clone())}
    fn endorse(&mut self,source:&str,author:&str,command:&Command)->Result<()> {
        // Contributor eligibility is separate from command effect. Historical
        // controllers remain authenticated evidence even when their command is inert.
        let epoch=self.epochs.get(command.epoch()).ok_or("authority_unknown_epoch")?;
        let device = match command {
            Command::RecoverController{enrollment,public_key,wrap_key,..} => {
                let active=self.recovery.as_ref()==Some(&json!({"key":author,"enrollment":enrollment,"epoch":command.epoch()}));
                need(active || epoch.controllers.iter().any(|k|k==author),"authority_controller_required")?;
                if !active || epoch.threshold!=1 {return Ok(())}
                Some((public_key,wrap_key,public_key.as_str(),vec!["link-device".into(),"member".into()],Audience::Named("self".into()),None))
            },
            Command::LinkDevice{parent,target,public_key,wrap_key,..} => {
                let known=self.grants.get(parent).is_some_and(|p|p.grant.public_key==author);
                need(known || epoch.controllers.iter().any(|k|k==author),"authority_controller_required")?;
                let Some(p)=self.grant(parent) else{return Ok(())};
                if p.public_key!=author || !p.capabilities.iter().any(|c|c=="link-device") || !p.audiences.matches(source,source) {return Ok(())}
                Some((public_key,wrap_key,author,vec!["member".into()],Audience::Logs(vec![target.clone()]),Some(parent.clone())))
            },
            _=>None,
        };
        if let Some((pk,wrap,device,capabilities,audiences,parent))=device {
            if self.retired_devices.contains_key(pk) || self.chain().and_then(|c|c.last().cloned()).as_deref()!=Some(command.epoch()) {return Ok(())}
            let id=hash("chronolog/authority/command/v1",&serde_json::to_vec(&json!([source,command])).map_err(|_|"authority_command_encoding")?);
            let mut grant=Grant{nonce:id[..32].into(),public_key:pk.clone(),wrap_key:wrap.clone(),device:Some(device.into()),capabilities,audiences,outbox:vec![]};
            if matches!(command,Command::RecoverController{..}) {
                if epoch.controllers.len()>=16 || epoch.controllers.contains(pk) {return Ok(())}
                let mut controllers=epoch.controllers.clone();controllers.push(pk.clone());controllers.sort();
                let mut carry:Vec<String>=self.grants.keys().filter(|g|self.grant(g).is_some()).cloned().chain(
                    self.delegations.keys().filter(|g|self.delegation(g).is_some()).cloned()).collect();carry.sort();
                let mut recovery=self.recovery.clone().ok_or("authority_recovery_invalid")?;
                recovery.as_object_mut().ok_or("authority_recovery_invalid")?.insert("epoch".into(),json!(id));
                self.epochs.insert(id.clone(),Epoch{controllers,threshold:1,parent:Some(command.epoch().into()),carry});
                self.successors.insert(command.epoch().into(),vec![id.clone()]);self.recovery=Some(recovery);
                grant.capabilities=vec!["home:owner".into(),"link-device".into(),"member".into()];
                self.grants.entry(id.clone()).or_insert(Issued{epoch:id,grant,parent:None});
            }else{
                self.grants.entry(id).or_insert(Issued{epoch:command.epoch().into(),grant,parent});
            }
            return Ok(())
        }
        need(epoch.controllers.iter().any(|key|key==author),"authority_controller_required")?;
        if matches!(command,Command::SetRecovery{..}) && epoch.threshold!=1 {return Ok(())}
        if let Command::RetireController{device,..}=command {
            if !epoch.controllers.contains(device) || epoch.controllers.len()<=epoch.threshold {return Ok(())}
        }
        let threshold=epoch.threshold;
        if !matches!(command,Command::Rotate{..}) && self.chain().and_then(|c|c.last().cloned()).as_deref()!=Some(command.epoch()){return Ok(())}
        let id=hash("chronolog/authority/command/v1",&serde_json::to_vec(&json!([source,command])).map_err(|_|"authority_command_encoding")?);
        let previous=self.votes.entry(id.clone()).or_default();
        if previous.len()>=threshold || previous.iter().any(|key|key==author){return Ok(())}
        previous.push(author.into());previous.sort();
        if previous.len()!=threshold{return Ok(())}
        match command {
            Command::SetRecovery{key,epoch,..}=>{self.recovery=Some(key.as_ref().map_or(Value::Null,|owner|json!({"key":owner,"enrollment":id,"epoch":epoch})));},
            Command::RecoverController{..}|Command::LinkDevice{..}=>return Err("authority_recovery_invalid".into()),
            Command::RetireController{device,epoch:parent}=>{
                let controllers=epoch.controllers.iter().filter(|key|*key!=device).cloned().collect();
                let mut carry:Vec<_>=self.grants.keys().filter(|g|self.grant(g).is_some()).cloned()
                    .chain(self.delegations.keys().filter(|g|self.delegation(g).is_some()).cloned()).collect();
                carry.sort();
                self.epochs.insert(id.clone(),Epoch{controllers,threshold,parent:Some(parent.clone()),carry});
                self.successors.insert(parent.clone(),vec![id.clone()]);
                if let Some(recovery)=self.recovery.as_mut().and_then(Value::as_object_mut) {
                    if recovery.get("epoch").and_then(Value::as_str)==Some(parent.as_str()) {recovery.insert("epoch".into(),json!(id));}
                }
                self.retired_devices.insert(device.clone(),true);
            },
            Command::RetireDevice{device,..}=>{self.retired_devices.insert(device.clone(),true);},
            Command::Issue{epoch,grant}=>{self.grants.insert(id,Issued{epoch:epoch.clone(),grant:grant.clone(),parent:None});},
            Command::Delegate{epoch,delegation}=>{self.delegations.insert(id,IssuedDelegation{epoch:epoch.clone(),delegation:delegation.clone()});},
            Command::Revoke{generation,epoch}=>{let revoked=self.revoked.entry(generation.clone()).or_default();if !revoked.contains(epoch){revoked.push(epoch.clone());revoked.sort();}},
            Command::Rotate{epoch,policy,carry,..}=>{
                self.epochs.insert(id.clone(),Epoch{controllers:policy.controllers.clone(),threshold:policy.threshold,parent:Some(epoch.clone()),carry:carry.clone()});
                let next=self.successors.entry(epoch.clone()).or_default();next.push(id);next.sort();
            },
        }
        Ok(())
    }
}
pub fn query_valid(query:&Query)->bool {match query {
    Query::Grant{generation}|Query::Delegation{generation}=>key(generation,32),Query::Devices{public_key,target}=>key(public_key,1952) && key(target,32),
    Query::Authorized{generation,public_key,wrap_key,target,capability}=>key(generation,32) && key(public_key,1952) && key(wrap_key,1184) && key(target,32) && label(capability,true),
    Query::Delegated{generation,delegate_log_id,target,capability,delegate_capability,min_max_depth}=>key(generation,32) && key(delegate_log_id,32) && key(target,32) && label(capability,true) && delegate_capability.as_deref().map_or(true,|c|label(c,true)) && min_max_depth.map_or(true,|d|d>=1 && d<=MAX_DELEGATION_DEPTH),
    Query::Controllers=>true,
}}
fn grant_value(generation:&str,grant:&Grant)->Value {let mut value=serde_json::to_value(grant).unwrap();value.as_object_mut().unwrap().insert("generation".into(),json!(generation));value}
fn delegation_value(generation:&str,delegation:&DelegateGrant)->Value {let mut value=serde_json::to_value(delegation).unwrap();value.as_object_mut().unwrap().insert("generation".into(),json!(generation));value}
/// Returns a complete materialized state and the requested query result.
pub(super) fn project(genesis:&[u8],source:&str,ops:&[Op],query:&Query)->Result<(Value,Value)> {
    need(query_valid(query),"authority_query_invalid")?;
    let g=decode(genesis)?;
    let policy:Policy=serde_json::from_value(json_value(field(at(&g,2)?,"$authority")?,0,&mut 4096)?).map_err(|_|"authority_policy_invalid")?;
    need(policy.format=="chronolog-authority/v1" && (Controllers{controllers:policy.controllers.clone(),threshold:policy.threshold}).valid(),"authority_policy_invalid")?;
    let mut state=State{recovery:None,format:"chronolog-authority-state/v1".into(),available:true,coverage:vec![],epochs:BTreeMap::from([("root".into(),Epoch{controllers:policy.controllers,threshold:policy.threshold,parent:None,carry:vec![]})]),successors:BTreeMap::new(),votes:BTreeMap::new(),grants:BTreeMap::new(),delegations:BTreeMap::new(),retired_devices:BTreeMap::new(),revoked:BTreeMap::new()};
    for op in ops {
        need(op.updates.len()==1 && op.updates[0].0=="$authority","authority_isolated_operation")?;
        let endorsement:Endorsement=serde_json::from_value(op.updates[0].1.clone()).map_err(|_|"authority_command_invalid")?;
        need(endorsement.action=="endorse" && endorsement.command.valid() && serde_json::to_vec(&op.updates[0].1).map_err(|_|"authority_command_encoding")?.len()<=48*1024,"authority_command_invalid")?;
        state.endorse(source,&op.author,&endorsement.command)?;
        state.coverage.push(op.id.clone());
    }
    state.coverage.sort();
    let value=match query {
        Query::Grant{generation}=>state.grant(generation).map(|g|grant_value(generation,g)).unwrap_or(Value::Null),
        Query::Delegation{generation}=>state.delegation(generation).map(|d|delegation_value(generation,d)).unwrap_or(Value::Null),
        Query::Devices{public_key,target}=>Value::Array(state.grants.keys().filter_map(|id|state.grant(id).filter(|g|&g.public_key==public_key && g.audiences.matches(source,target)).map(|g|grant_value(id,g))).collect()),
        Query::Authorized{generation,public_key,wrap_key,target,capability}=>json!(state.grant(generation).is_some_and(|g|&g.public_key==public_key && &g.wrap_key==wrap_key && g.capabilities.contains(capability) && g.audiences.matches(source,target))),
        Query::Delegated{generation,delegate_log_id,target,capability,delegate_capability,min_max_depth}=>json!(state.delegation(generation).is_some_and(|d|&d.delegate_log_id==delegate_log_id && d.capabilities.contains(capability) && delegate_capability.as_deref().map_or(true,|c|d.delegate_capability==c) && d.max_depth.unwrap_or(0)>=min_max_depth.unwrap_or(0) && d.audiences.matches(source,target))),
        Query::Controllers=>state.chain().and_then(|c|c.last().cloned()).map(|id|{let mut value=serde_json::to_value(&state.epochs[&id]).unwrap();value.as_object_mut().unwrap().insert("epoch".into(),json!(id));value}).unwrap_or(Value::Null),
    };
    Ok((serde_json::to_value(state).map_err(|_|"authority_state_encoding")?,value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delegate_grant_max_depth_and_query_attenuation() {
        let log = "11".repeat(32);
        let target = "22".repeat(32);
        let gen = "33".repeat(32);
        let nonce = "44".repeat(16);

        let leaf: DelegateGrant = serde_json::from_value(json!({
            "nonce": nonce, "delegateLogId": log, "delegateCapability": "member",
            "capabilities": ["team:writer"], "audiences": "any"
        })).unwrap();
        assert!(leaf.valid());
        assert_eq!(leaf.max_depth, None);
        assert!(!serde_json::to_value(&leaf).unwrap().as_object().unwrap().contains_key("maxDepth"));

        let hop2: DelegateGrant = serde_json::from_value(json!({
            "nonce": nonce, "delegateLogId": log, "delegateCapability": "team:writer",
            "capabilities": ["org:eng"], "audiences": "any", "maxDepth": 2
        })).unwrap();
        assert!(hop2.valid());
        assert_eq!(hop2.max_depth, Some(2));

        let bad_zero: DelegateGrant = serde_json::from_value(json!({
            "nonce": nonce, "delegateLogId": log, "delegateCapability": "member",
            "capabilities": ["org:eng"], "audiences": "any", "maxDepth": 0
        })).unwrap();
        assert!(!bad_zero.valid());

        let bad_five: DelegateGrant = serde_json::from_value(json!({
            "nonce": nonce, "delegateLogId": log, "delegateCapability": "member",
            "capabilities": ["org:eng"], "audiences": "any", "maxDepth": 5
        })).unwrap();
        assert!(!bad_five.valid());

        // Null maxDepth and null minMaxDepth must be rejected (matching TS canonical normalization)
        assert!(serde_json::from_value::<DelegateGrant>(json!({
            "nonce": nonce, "delegateLogId": log, "delegateCapability": "member",
            "capabilities": ["org:eng"], "audiences": "any", "maxDepth": null
        })).is_err());
        assert!(serde_json::from_value::<Query>(json!({
            "kind": "delegated", "generation": gen, "delegateLogId": log, "target": target,
            "capability": "org:eng", "minMaxDepth": null
        })).is_err());

        let q_ok: Query = serde_json::from_value(json!({
            "kind": "delegated", "generation": gen, "delegateLogId": log, "target": target,
            "capability": "org:eng", "delegateCapability": "team:writer", "minMaxDepth": 2
        })).unwrap();
        assert!(query_valid(&q_ok));

        let q_bad: Query = serde_json::from_value(json!({
            "kind": "delegated", "generation": gen, "delegateLogId": log, "target": target,
            "capability": "org:eng", "minMaxDepth": 0
        })).unwrap();
        assert!(!query_valid(&q_bad));
    }
}

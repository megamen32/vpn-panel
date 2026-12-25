//! Pure port of the effective Smart Edge capability projection. No protected
//! file, network, process, or credential effects occur in this module.
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

type Result<T> = std::result::Result<T,()>;

fn js_whitespace(ch:char)->bool {
    matches!(ch,'\u{0009}'..='\u{000d}'|' '|'\u{00a0}'|'\u{1680}'|
        '\u{2000}'..='\u{200a}'|'\u{2028}'|'\u{2029}'|'\u{202f}'|'\u{205f}'|'\u{3000}'|'\u{feff}')
}
fn normalize(input:&str)->String {
    input.trim_matches(js_whitespace).to_lowercase().replace('_',"-")
}
fn known_id(id:&str)->bool {
    // All supported canonical IDs are lowercase ASCII. Refuse an ID whose
    // locale ordering cannot be matched without the legacy ICU collator.
    !id.is_empty() && id.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'-')
}
fn string<'a>(value:&'a Value,key:&str)->Result<&'a str>{
    value.get(key).and_then(Value::as_str).ok_or(())
}

fn registry(input:&Value)->Result<Vec<(&str,Vec<String>)>> {
    let rows=input.as_array().ok_or(())?;
    let mut ids=BTreeSet::new();
    rows.iter().map(|row|{
        let id=string(row,"id")?;
        if !known_id(id)||!ids.insert(id){return Err(())}
        let mut candidates=Vec::new();
        for field in ["id","domain","publicIp","label","sshHost"] {
            candidates.push(normalize(string(row,field)?));
        }
        for alias in row["aliases"].as_array().ok_or(())? {
            candidates.push(normalize(alias.as_str().ok_or(())?));
        }
        Ok((id,candidates))
    }).collect()
}
fn canonical<'a>(registry:&[(&'a str,Vec<String>)],raw:&str)->Option<&'a str>{
    let needle=normalize(raw);
    if needle.is_empty(){return None}
    registry.iter().find(|(_,candidates)|candidates.iter().any(|candidate|
        candidate==&needle||candidate.contains(&needle)||needle.contains(candidate)))
        .map(|(id,_)|*id)
}

fn capabilities(id:&str,caps:Option<&Value>,strict:bool)->Result<Value>{
    if !known_id(id){return Err(())}
    let mut row=json!({"id":id,"publicDnsEdge":false,"lanEgress":false});
    if let Some(caps)=caps {
        if strict && !caps.is_object(){return Err(())}
        for field in ["publicDnsEdge","lanEgress"] {
            if strict && !caps[field].is_boolean(){return Err(())}
            row[field]=json!(caps[field].as_bool()==Some(true));
        }
        if let Some(tag)=caps.get("lanBalancerTag") {
            match tag {
                Value::String(value) if !value.is_empty()=>{
                    if value.trim_matches(js_whitespace).is_empty(){return Err(())}
                    row["lanBalancerTag"]=json!(value);
                }
                Value::String(_)=>{}
                Value::Null|Value::Bool(false) if !strict=>{}
                _=>return Err(()),
            }
        }
        if let Some(profile)=caps.get("dedicatedPublicDnsProfile") {
            if profile=="vusa"{row["dedicatedPublicDnsProfile"]=json!("vusa")}
            else if strict{return Err(())}
        }
    }
    Ok(row)
}

fn field_or_empty<'a>(row:&'a Value,field:&str)->Result<&'a str>{
    match row.get(field) {
        None|Some(Value::Null)|Some(Value::Bool(false))=>Ok(""),
        Some(Value::String(value))=>Ok(value.trim_matches(js_whitespace)),
        _=>Err(()), // refuse unsupported JS String coercion rather than infer
    }
}

fn base_targets(infra:&Value,secure:&Value)->Result<BTreeMap<String,Value>>{
    if infra["version"]!=1 || !secure.is_object() || !secure["nodes"].is_array(){return Err(())}
    let registry=registry(&infra["vpsRegistry"])?;
    let presets=infra["smartEdgePresets"].as_object().ok_or(())?;
    let mut defaults=BTreeMap::new();
    for (key,preset) in presets {
        if canonical(&registry,key).is_none(){return Err(())}
        let id=string(preset,"id")?;
        if defaults.insert(id.to_owned(),capabilities(id,preset.get("capabilities"),true)?).is_some(){
            // JS insertion ordering cannot be inferred from a parsed duplicate
            // preset identity; the trusted authority must resolve it explicitly.
            return Err(())
        }
    }

    let empty=Vec::new();
    let vps_list=match secure.get("vps_list"){
        None=>&empty,
        Some(value)=>value.as_array().ok_or(())?,
    };
    let legacy;
    let effective=if vps_list.is_empty() {
        let vps=secure.get("vps");
        match vps {
            None=>vps_list,
            Some(vps)=>{
                let host=vps.get("host").map(|v|v.as_str().ok_or(())).transpose()?.unwrap_or("");
                if host.is_empty(){vps_list}
                else{
                    let label=vps.get("label").map(|v|v.as_str().ok_or(())).transpose()?.unwrap_or("VPS");
                    if !host.is_ascii(){return Err(())}
                    let id=host.chars().map(|ch|if ch.is_ascii_alphanumeric()||ch=='-' {ch}else{'-'}).collect::<String>().to_ascii_lowercase();
                    // Node startup migrates the legacy singleton before loading
                    // Smart Edge. Do the same observation without editing secrets.
                    legacy=vec![json!({"id":id,"host":host,"label":if label.is_empty(){"VPS"}else{label}})];
                    &legacy
                }
            }
        }
    } else {vps_list};
    if effective.is_empty(){return Ok(defaults)}
    let mut targets=BTreeMap::new();
    for vps in effective {
        let source_id=string(vps,"id")?;
        let host=string(vps,"host")?;
        let label=string(vps,"label")?;
        let preset=canonical(&registry,&format!("{source_id} {host} {label}"))
            .and_then(|id|presets.get(id));
        let id=match preset {Some(value)=>string(value,"id")?,None=>source_id};
        let caps=preset.and_then(|preset|preset.get("capabilities"));
        targets.insert(id.to_owned(),capabilities(id,caps,true)?);
    }
    Ok(targets)
}

fn merge_targets(infra:&Value,secure:&Value,overrides:Option<&Value>)->Result<Vec<Value>>{
    let mut rows=base_targets(infra,secure)?;
    let custom=match overrides {
        None=>None,
        Some(Value::Null)=>return Err(()),
        Some(Value::Array(rows))=>Some(rows),
        Some(value)=>value.get("targets").and_then(Value::as_array),
    };
    if let Some(custom)=custom {
        for row in custom {
            if row.is_null(){return Err(())}
            let id=field_or_empty(row,"id")?;
            let ssh=field_or_empty(row,"sshHost")?;
            let ip=field_or_empty(row,"publicIp")?;
            if id.is_empty()||ssh.is_empty()||ip.is_empty(){continue}
            // Overrides replace the whole capability object; a missing field
            // never inherits the old preset's available capability.
            rows.insert(id.to_owned(),capabilities(id,row.get("capabilities"),false)?);
        }
    }
    // With supported lowercase ASCII IDs this matches the Node authority's
    // localeCompare (including leading/interior hyphen and numeric strings).
    Ok(rows.into_values().collect())
}

fn selected_edge(targets:&[Value], state:Option<&Value>)->String{
    let requested=match state.and_then(|value|value.get("activeEdgeId")){
        None=>Some("vusa"),
        Some(value)=>value.as_str(),
    };
    targets.iter().filter_map(|row|row["id"].as_str())
        .find(|id|Some(*id)==requested)
        .or_else(||targets.first().and_then(|row|row["id"].as_str()))
        .unwrap_or("vusa").to_owned()
}

fn restricted_projection(value:&Value)->Result<Value>{
    if value["schemaVersion"]!=1{return Err(())}
    let services=value["services"].as_array().ok_or(())?;
    let projected:Result<Vec<Value>>=services.iter().map(|row|{
        let mut fields=Map::new();
        for field in ["id","label","probeUrl","route","restriction","domains"]{
            fields.insert(field.to_owned(),row.get(field).ok_or(())?.clone());
        }
        Ok(Value::Object(fields))
    }).collect();
    Ok(json!({"schemaVersion":1,"updatedAt":value.get("updatedAt").ok_or(())?,
        "description":value.get("description").ok_or(())?,"services":projected?}))
}

pub(super) fn compose(
    infra:&Value,secure:&Value,overrides:Option<&Value>,edge:Option<&Value>,
    restricted:&Value,draft:Option<&Value>,
)->Result<Value>{
    let targets=merge_targets(infra,secure,overrides)?;
    let active=selected_edge(&targets,edge);
    Ok(json!({"schemaVersion":1,"draft":draft.unwrap_or(&Value::Null),
        "edgeState":{"activeEdgeId":active},
        "restrictedCatalog":restricted_projection(restricted)?,
        "targetCapabilities":targets}))
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn overrides_replace_capability_rows_and_preserve_explicit_order(){
        let infra=json!({"version":1,"vpsRegistry":[{"id":"vpn2","domain":"vpn2.test","publicIp":"203.0.113.1",
            "label":"VPN2","sshHost":"vpn2.test","aliases":[]}],
            "smartEdgePresets":{"vpn2":{"id":"vpn2","capabilities":{"publicDnsEdge":true,"lanEgress":true,"lanBalancerTag":"edge"}}}});
        let secure=json!({"nodes":[]});
        let overrides=json!([{"id":"vpn2","sshHost":"fixture","publicIp":"203.0.113.2"},
            {"id":"a-2","sshHost":"fixture","publicIp":"203.0.113.2","capabilities":{"publicDnsEdge":true}},
            {"id":"a-10","sshHost":"fixture","publicIp":"203.0.113.2"}]);
        let rows=merge_targets(&infra,&secure,Some(&overrides)).unwrap();
        assert_eq!(rows,json!([
            {"id":"a-10","publicDnsEdge":false,"lanEgress":false},
            {"id":"a-2","publicDnsEdge":true,"lanEgress":false},
            {"id":"vpn2","publicDnsEdge":false,"lanEgress":false}]).as_array().unwrap().clone());
        assert_eq!(selected_edge(&rows,None),"a-10");
        assert_eq!(selected_edge(&rows,Some(&json!({"activeEdgeId":"vpn2"}))),"vpn2");
    }
}

mod admin_display;
pub use admin_display::project_admin_display;
pub(crate) use admin_display::{project_restricted_display,validate_page_display,project_control_cidrs};

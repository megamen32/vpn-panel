use super::*;
const MARK: &str = "vpn-panel:telegram-transparent-lane";
pub(super) fn validate(c: &V) -> Result<V> {
    let t = &c["target"];
    let p = &c["tproxy"];
    let r = &c["rollback"];
    let d = &c["deployment"];
    let set = &c["ipSet"];
    let entries = array(&set["ipv4"])?
        .iter()
        .chain(array(&set["ipv6"])?)
        .map(string)
        .collect::<Result<Vec<_>>>()?;
    let kernel = array(&p["kernelRequirements"])?;
    let backup = string(&r["backupPattern"])?;
    require(
        c["schemaVersion"] == 1
            && c["lane"] == "telegram-transparent"
            && c["status"] == "validation-only"
            && [
                &t["host"],
                &t["interface"],
                &t["candidate"]["inboundTag"],
                &t["candidate"]["outboundTag"],
            ]
            .into_iter()
            .all(|v| string(v).is_ok())
            && set["source"] == "https://core.telegram.org/resources/cidr.txt"
            && !entries.is_empty()
            && entries
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len()
                == entries.len()
            && p["required"] == true
            && p["enabled"] == false
            && ["CAP_NET_ADMIN", "IP_TRANSPARENT", "policy-routing"]
                .iter()
                .all(|k| kernel.contains(&json!(k)))
            && r["required"] == true
            && backup.contains("<UTC>")
            && !array(&r["steps"])?.is_empty()
            && d["liveApply"] == false
            && d["liveTargets"] == json!([]),
    )?;
    let mut requirements = vec!["TPROXY listener candidate is disabled".to_owned()];
    for v in array(&t["requiredChanges"])?.iter().chain(kernel) {
        requirements.push(format!("requires {}", string(v)?))
    }
    let mut rollback = vec![json!(format!("backup: {backup}"))];
    rollback.extend_from_slice(array(&r["steps"])?);
    Ok(
        json!({"kind":"telegram-transparent-lane-validation","lane":c["lane"],"status":c["status"],"liveApply":false,"ipSet":{"name":set["name"],"source":set["source"],"entries":entries.len()},"requirements":requirements,"rollback":rollback,"command":d["dryRunCommand"]}),
    )
}
pub(super) fn candidate(mut doc: V, c: &V) -> Result<V> {
    validate(c)?;
    let tags = &c["target"]["candidate"];
    let p = &c["tproxy"];
    let input = &tags["inboundTag"];
    let output = &tags["outboundTag"];
    require(
        [&doc["outbounds"], &doc["routing"]["balancers"]]
            .into_iter()
            .flat_map(|v| v.as_array().into_iter().flatten())
            .any(|v| v["tag"] == *output),
    )?;
    let inbounds = doc["inbounds"].as_array_mut().ok_or_else(invalid)?;
    inbounds.retain(|v| v["tag"] != *input);
    inbounds.push(json!({"tag":input,"listen":p["listenAddress"],"port":p["listenPort"],"protocol":"dokodemo-door","settings":{"network":string(&p["mode"])?.replace('+',","),"followRedirect":true},"streamSettings":{"sockopt":{"tproxy":"tproxy"}},"sniffing":{"enabled":true,"destOverride":["http","tls"],"routeOnly":false}}));
    let rules = doc["routing"]["rules"].as_array_mut().ok_or_else(invalid)?;
    rules.retain(|v| v["comment"] != MARK && v["comment"] != "vpn-panel:github-transparent-route");
    rules.insert(0,json!({"type":"field","inboundTag":[input],"network":"tcp,udp","balancerTag":output,"comment":MARK}));
    doc["metadata"] = json!({"lane":"telegram-transparent","liveApply":false,"routerMode":"ipset+policy-routing","rollbackRequired":true});
    Ok(doc)
}

// OpenSSL consumes PKCS#8 on stdin, keeping key material out of argv.
fn public_key(raw: &str) -> Result<String> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
    use std::process::{Command, Stdio};
    let key = B64
        .decode(raw.trim_end_matches('='))
        .map_err(|_| invalid())?;
    require(key.len() == 32)?;
    let mut child = Command::new("openssl")
        .args(["pkey", "-inform", "DER", "-pubout", "-outform", "DER"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut stdin = child.stdin.take().ok_or_else(invalid)?;
    let sent = stdin
        .write_all(&[
            0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x6e, 4, 0x22, 4, 0x20,
        ])
        .and_then(|_| stdin.write_all(&key));
    drop(stdin);
    let output = child.wait_with_output()?;
    sent?;
    require(output.status.success() && output.stdout.len() == 44)?;
    Ok(B64.encode(&output.stdout[12..]))
}
pub(super) fn standby(mut doc: V, c: &V, infra: &V) -> Result<V> {
    let rules = doc["routing"]["rules"].as_array_mut().ok_or_else(invalid)?;
    if c["proxy5_us_auto_enabled"] != true || !rules.iter().any(|r| r["comment"] == MARK) {
        return Ok(doc);
    }
    let tag = "to-us-proxy5-via-panel";
    let index = rules
        .iter()
        .position(|v| v["comment"] == MARK && v["network"] == "tcp,udp")
        .ok_or_else(invalid)?;
    let mut udp = rules.remove(index);
    udp["network"] = json!("udp");
    let tcp = json!({"type":"field","inboundTag":udp["inboundTag"],"network":"tcp","outboundTag":tag,"comment":MARK});
    rules.splice(0..0, [tcp, udp]);
    let id = string(&c["telegram_proxy5_client"]["id"])?;
    let key = public_key(string(&c["private_key"])?)?;
    let short = string(&c["short_ids"][0])?;
    let panel = operator::required(infra, "/networkMap/serverAddress")?;
    let name = operator::required(infra, "/regionalRelays/names/smart-us-relay")?;
    let out = doc["outbounds"].as_array_mut().ok_or_else(invalid)?;
    out.retain(|v| v["tag"] != tag);
    out.push(json!({"tag":tag,"protocol":"vless","settings":{"vnext":[{"address":panel,"port":23447,"users":[{"id":id,"encryption":"none","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":name,"fingerprint":"chrome","publicKey":key,"shortId":short}}}));
    Ok(doc)
}

#[test]
fn candidate_is_repeatable_and_never_approved() {
    let mut c: V = serde_json::from_str(include_str!(
        "../../../deploy/server-88/telegram-transparent-lane.json"
    ))
    .unwrap();
    let v = candidate(
        json!({"inbounds":[],"routing":{"rules":[],"balancers":[{"tag":"proxy"}]}}),
        &c,
    )
    .unwrap();
    assert_eq!(candidate(v.clone(), &c).unwrap(), v);
    c["deployment"]["liveApply"] = json!(true);
    assert!(candidate(v, &c).is_err());
}

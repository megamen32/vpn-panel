// Run with tsx from this checkout to refresh the legacy renderer oracle.
import { vpsPage } from "../../../../../src/pages.js";
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";

const nodes = ["first", "second"].map((id, i) => ({
  id, host: id + ".invalid", port: 22+i, username: "test", label: i ? "Test & <two>" : ""
}));
const system = {
  hostname:"test", os:"OS & Co", uptime_seconds:90000, cpu_count:2, cpu_model:"model",
  cpu_load_1m:2.25, cpu_load_5m:1.25, cpu_load_15m:0, mem_used_mb:75, mem_total_mb:100,
  disk_use_percent:91, disk_used_gb:91, disk_total_gb:100
};
const xray = {running:true,pid:123,memory_mb:12,cpu_time:"",uptime:"1h",version:"v<1>"};
const fleet = {vpsList:nodes, allVpsFull:nodes, activeVpsId:"second"};
const cases = [
  {connected:false,error:"VPS not configured. Add a VPS server below."},
  {...fleet,connected:false,error:"Error: <offline>"},
  {...fleet,connected:true,system,xray,vpsLabel:nodes[1].label,singBox:{...xray,running:false},
    inboundTraffic:["api","<test>"].map(tag=>({tag,uplink_bytes:1280,downlink_bytes:100})),
    userTraffic:["client","Relay A"," ROOT ",""].map((email,i)=>({email,uplink_bytes:10,downlink_bytes:1024**i}))},
  {connected:true,system,xray:{...xray,running:false}},
];
writeFileSync(new URL("fixtures.json",import.meta.url), JSON.stringify(cases.map(input=>({
  input,sha256:createHash("sha256").update(vpsPage(input)).digest("hex")
})),null,2)+"\n");

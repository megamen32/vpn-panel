import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
const read=name=>readFileSync(new URL("../"+name,import.meta.url),"utf8");
test("recovery serve is isolated from normal desktop actions and background tasks",()=>{
  const main=read("rust/bez-autoheal/crates/bez-agent/src/main.rs");
  const source=read("rust/bez-autoheal/crates/bez-agent/src/web/passive_expiry.rs");
  assert.match(main,/authorize_passive_expiry/);
  assert.match(source,/HttpMethod::Get/);
  assert.match(source,/"\/api\/v1\/state"/);
  assert.doesNotMatch(source,/scheduler::|support::|handle_http_request\(|recover_browser_transaction/);
});

test("macOS desktop startup explicitly narrows the boxed send-sync error at the CLI boundary",()=>{
  const main=read("rust/bez-autoheal/crates/bez-agent/src/main.rs");
  for (const call of ["authorize_passive_expiry(&lease,&stop_sha)","require_desktop_start_without_stop()"]) {
    assert.ok(main.includes(call+'.map_err(|error| -> Box<dyn std::error::Error> { error })?'),call);
  }
});

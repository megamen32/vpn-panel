import test from "node:test";
import assert from "node:assert/strict";
import { redactSecretsInUrl } from "../src/log-redaction.js";

test("the subscription token in the path is masked", () => {
  const masked = redactSecretsInUrl("/sub/3f9c1d2e4b5a60718293a4b5c6d7e8f9/plain");
  assert.ok(!masked.includes("3f9c1d2e4b5a60718293a4b5c6d7e8f9"));
  assert.match(masked, /^\/sub\/<redacted>\/plain$/);
});

test("the token in the query string is masked", () => {
  const masked = redactSecretsInUrl("/install/macos.sh?token=secret-value&x=1");
  assert.ok(!masked.includes("secret-value"));
  assert.match(masked, /token=<redacted>/);
  assert.match(masked, /x=1/, "the other parameters stay readable");
});

test("a URL without a secret is left alone", () => {
  assert.equal(redactSecretsInUrl("/api/admin/users"), "/api/admin/users");
});

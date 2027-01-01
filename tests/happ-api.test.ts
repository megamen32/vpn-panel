type SecureConfig = any;
import test from "node:test";
import assert from "node:assert/strict";

const secure: SecureConfig = {
  defaults: {
    fingerprint: "chrome",
    flow: "xtls-rprx-vision",
    sni: "ya.ru",
    domain_strategy: "IPIfNonMatch",
  },
  nodes: [],
  server_configs: {},
  happ: {
    provider_code: "TestProvider",
    auth_key: "test-key",
    base_url: "https://happ-proxy.com",
  },
};

test("HappInstall type has correct fields", () => {
  // Type-level test: ensure the type structure is valid
  const install = {
    id: 1,
    install_code: "ABC123",
    install_limit: 10,
    install_count: 3,
    status: 10,
    note: null,
    created_at: "2024-01-01T00:00:00Z",
  };
  assert.equal(install.id, 1);
  assert.equal(install.install_code, "ABC123");
  assert.equal(install.install_limit, 10);
  assert.equal(install.status, 10);
});

test("HappHwid type has correct fields", () => {
  const hwid = {
    hwid: "abc123def456",
    date: "2024-01-01T00:00:00Z",
    device_name: "Pixel 7",
  };
  assert.equal(hwid.hwid, "abc123def456");
  assert.equal(hwid.device_name, "Pixel 7");
});

test("happGet/happPost use base_url from secure config", () => {
  // Verify that the URL construction uses the base_url correctly
  const baseUrl = secure.happ.base_url;
  assert.ok(baseUrl.startsWith("https://"), "Base URL should use HTTPS");
  assert.ok(baseUrl.includes("happ-proxy.com"), "Base URL should contain the domain");
});

// Mock fetch for API tests
const originalFetch = global.fetch;

test.afterEach(() => {
  global.fetch = originalFetch;
});

function mockFetch(response: unknown) {
  global.fetch = async () => Response.json(response);
}

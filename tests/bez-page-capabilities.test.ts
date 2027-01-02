import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const page = readFileSync(new URL("../rust/bez-autoheal/crates/bez-page/src/assets/advanced.html", import.meta.url), "utf8");
const capabilitySource = page.split("/* shared-page-capabilities:start */")[1]
  .split("/* shared-page-capabilities:end */")[0];

async function loadCapabilities(page: unknown, ok = true) {
  const section = element("paths"), control = element("path-pin"), link = element("#path");
  function element(value: string) {
    return {
      flags: new Set<string>(),
      hash: value,
      getAttribute: () => value,
      toggleAttribute(name: string, allowed: boolean) {
        if (allowed) this.flags.add(name); else this.flags.delete(name);
      },
    };
  }
  const doc = {
    querySelectorAll: (selector: string) => ({
      "[data-bez-section]": [section], "[data-bez-control]": [control], 'a[href^="#"]': [link],
    }[selector] ?? []),
    getElementById: () => ({
      closest: () => section.flags.has("data-bez-enabled") ? null : section,
    }),
  };
  await new Function("document", "fetch", capabilitySource + "\nreturn loadPageCapabilities();")(
    doc, async (path: string) => {
      assert.equal(path, "/api/v1/contract");
      return { ok, json: async () => ({ page }) };
    },
  );
  return [section.flags.has("data-bez-enabled"), control.flags.has("data-bez-enabled"),
    !link.flags.has("data-bez-unavailable")];
}

test("the contract can offer Path without allowing the user to pin a route", async () => {
  assert.deepEqual(await loadCapabilities({ sections: ["paths"], controls: [] }), [true, false, true]);
  assert.deepEqual(await loadCapabilities({ sections: ["paths"], controls: ["path-pin"] }), [true, true, true]);
});

test("optional sections and their links stay hidden without an explicit capability", async () => {
  assert.deepEqual(await loadCapabilities(undefined), [false, false, false]);
  assert.deepEqual(await loadCapabilities({ sections: "paths", controls: ["unknown"] }), [false, false, false]);
  assert.deepEqual(await loadCapabilities({ sections: ["paths"], controls: ["path-pin"] }, false), [false, false, false]);
});

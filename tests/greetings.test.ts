import test from "node:test";
import assert from "node:assert/strict";
import {
  ALL_GREETINGS,
  GREETING_POOLS,
  pickGreeting,
  renderGreeting,
  timeOfDay,
} from "../src/greetings.js";
import { useInfrastructureFixture } from "./infrastructure-fixture.js";

useInfrastructureFixture((config) => {
  config.announceNameOverrides = { "fixture-member": "Configured Name" };
});
const { personalizedAnnounce } = await import("../src/subscriptions.js");

/**
 * Run a piece of code with a fixed random source.
 *
 * The greeting picker is random by design, so a test that samples it would
 * be flaky: the same draw can hit the themed pool, the weekday pool or the
 * time-of-day pool. Pinning the random value makes the expectation exact.
 */
function withRandom<T>(value: number, run: () => T): T {
  const original = Math.random;
  Math.random = () => value;
  try {
    return run();
  } finally {
    Math.random = original;
  }
}

test("the panel knows more than a thousand greetings", () => {
  assert.ok(ALL_GREETINGS.length >= 1000, `expected >= 1000 greetings, got ${ALL_GREETINGS.length}`);
});

test("every greeting is unique", () => {
  const unique = new Set(ALL_GREETINGS.map((greeting) => greeting.text));
  assert.equal(unique.size, ALL_GREETINGS.length, "greetings contain duplicates");
});

test("greetings are non-empty single-line Russian lines", () => {
  for (const greeting of ALL_GREETINGS) {
    assert.ok(greeting.text.trim().length > 0, "empty greeting");
    assert.ok(!greeting.text.includes("\n"), `greeting with a newline: ${greeting.text}`);
    assert.ok(greeting.text.length <= 200, `greeting too long: ${greeting.text}`);
    assert.ok(/[а-яА-ЯёЁ]/.test(greeting.text), `no Russian letters: ${greeting.text}`);
  }
});

test("most greetings address the account owner by name", () => {
  const addressed = ALL_GREETINGS.filter((greeting) => greeting.text.includes("{name}"));
  assert.ok(
    addressed.length / ALL_GREETINGS.length > 0.6,
    `only ${addressed.length} of ${ALL_GREETINGS.length} greetings carry {name}`,
  );
});

test("every pool is filled", () => {
  for (const [kind, pool] of Object.entries(GREETING_POOLS)) {
    assert.ok(pool.length > 0, `pool ${kind} is empty`);
  }
});

test("the owner time-of-day boundaries are respected", () => {
  assert.equal(timeOfDay(0), "night");
  assert.equal(timeOfDay(6), "night");
  assert.equal(timeOfDay(7), "morning");
  assert.equal(timeOfDay(11), "morning");
  assert.equal(timeOfDay(12), "day");
  assert.equal(timeOfDay(16), "day");
  assert.equal(timeOfDay(17), "evening");
  assert.equal(timeOfDay(21), "evening");
  assert.equal(timeOfDay(22), "night");
  assert.equal(timeOfDay(23), "night");
});

test("the time of day picks the matching pool", () => {
  // A mid-week day, so the Monday and Friday pools do not win the draw.
  const cases: Array<[number, keyof typeof GREETING_POOLS]> = [
    [8, "morning"],
    [14, "day"],
    [19, "evening"],
    [23, "night"],
  ];
  for (const [hour, pool] of cases) {
    const line = withRandom(0.5, () => pickGreeting("ivan", new Date(2024, 5, 12, hour, 0)));
    assert.ok(GREETING_POOLS[pool].includes(line), `unexpected ${pool} line at ${hour}:00: ${line}`);
  }
});

test("Monday and Friday have their own lines", () => {
  const monday = withRandom(0.2, () => pickGreeting("ivan", new Date(2024, 5, 10, 14, 0)));
  assert.ok(GREETING_POOLS.monday.includes(monday), `unexpected Monday line: ${monday}`);

  const friday = withRandom(0.2, () => pickGreeting("ivan", new Date(2024, 5, 14, 14, 0)));
  assert.ok(GREETING_POOLS.friday.includes(friday), `unexpected Friday line: ${friday}`);

  const tuesday = withRandom(0.2, () => pickGreeting("ivan", new Date(2024, 5, 11, 14, 0)));
  assert.ok(GREETING_POOLS.tuesday === undefined);
  assert.ok(!GREETING_POOLS.monday.includes(tuesday), `Tuesday produced a Monday line: ${tuesday}`);
  assert.ok(!GREETING_POOLS.friday.includes(tuesday), `Tuesday produced a Friday line: ${tuesday}`);
});

test("the weekend wins on Saturday and Sunday", () => {
  const saturday = withRandom(0.3, () => pickGreeting("ivan", new Date(2024, 5, 15, 14, 0)));
  assert.ok(GREETING_POOLS.weekend.includes(saturday), `unexpected Saturday line: ${saturday}`);

  const sunday = withRandom(0.3, () => pickGreeting("ivan", new Date(2024, 5, 16, 14, 0)));
  assert.ok(GREETING_POOLS.weekend.includes(sunday), `unexpected Sunday line: ${sunday}`);
});

test("Oleg gets the prison-humour pool bound to his account", () => {
  const line = withRandom(0.1, () => pickGreeting("Oleg", new Date(2024, 5, 10, 14, 0)));
  assert.ok(GREETING_POOLS.oleg.includes(line), `unexpected line for Oleg: ${line}`);

  // The binding is case-insensitive: the account is created as "Oleg".
  const lower = withRandom(0.1, () => pickGreeting("oleg", new Date(2024, 5, 10, 14, 0)));
  assert.ok(GREETING_POOLS.oleg.includes(lower), `unexpected line for oleg: ${lower}`);
});

test("the themed pool is not secret: every account can run into it", () => {
  const line = withRandom(0.05, () => pickGreeting("ivan", new Date(2024, 5, 12, 14, 0)));
  assert.ok(GREETING_POOLS.oleg.includes(line), `unexpected shared line: ${line}`);

  // A draw that misses the shared pool stays in the ordinary rotation.
  const ordinary = withRandom(0.5, () => pickGreeting("ivan", new Date(2024, 5, 12, 14, 0)));
  assert.ok(!GREETING_POOLS.oleg.includes(ordinary), `ordinary draw hit the themed pool: ${ordinary}`);
});

test("the themed pool is personal: it speaks to Oleg and jokes about blocks", () => {
  const olegPool = GREETING_POOLS.oleg;
  assert.ok(olegPool.some((line) => line.includes("{name}")), "the themed pool never names the person");
  assert.ok(
    olegPool.some((line) => /блокир|запрет|санкц/i.test(line)),
    "the themed pool has no 'block' jokes",
  );
});

test("placeholders are filled in completely", () => {
  const rendered = renderGreeting("{name}, с {weekday} и {name}!", "Олег", "понедельник");
  assert.equal(rendered, "Олег, с понедельник и Олег!");
  assert.ok(!rendered.includes("{name}"), "the name placeholder survived");
  assert.ok(!rendered.includes("{weekday}"), "the weekday placeholder survived");
});

test("personalizedAnnounce keeps the name and leaves no placeholder", () => {
  for (const hour of [3, 8, 13, 19, 23]) {
    const result = withRandom(0.5, () => personalizedAnnounce("Иван", "ivan", new Date(2024, 5, 12, hour, 0)));
    assert.ok(result.includes("Иван"), `no name in the ${hour}:00 greeting: ${result}`);
    assert.ok(!result.includes("{"), `unfilled placeholder: ${result}`);
  }
});

test("personalizedAnnounce still applies the name override", () => {
  const result = withRandom(0.5, () => personalizedAnnounce("Display Name", "fixture-member", new Date(2024, 5, 12, 10, 0)));
  assert.ok(result.includes("Configured Name"), `Should use the override, got: ${result}`);
  assert.ok(!result.includes("Display Name"));
});

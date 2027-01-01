// Protects: the page «Путь» lists every server in the client's own order, the
// silent ones last, and never hides the one that is used or pinned.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const asset = (name: string) => readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/" + name, import.meta.url), "utf8");
const script = asset("paths.js"), page = asset("advanced.html");
const cut = (source: string, from: string, to: string) => source.slice(source.indexOf(from), source.indexOf(to));
const {pathRows, pathVisible, pathRating, pathGroup} = new Function("groupsView",
  cut(page, "function historyValid(", "function historyAt(") + cut(page, "function historyBalancedCost(", "function checkLabel")
  + cut(script, "var PATH_MAIN_TAGS", "function speedUnit(") + "return {pathRows,pathVisible,pathRating,pathGroup};")(
  {data: {groups: [{id: "video"}, {id: "ai", routingTag: "bez-ai-us"}]}});

const row = (endpoint: string, ping: number, speed: number, reachable = true) => ({endpoint, ping: {median: ping}, speed: {median: speed}, lastCheck: {reachable}});

test("measured servers come first in the client's order, then unmeasured, then silent", () => {
  const rows = pathRows(["new", "dead", "slow", "fast", "bez-system"], {dead: row("dead", 1, 900, false), slow: row("slow", 900, 2), fast: row("fast", 50, 40)}, "balanced");
  assert.deepEqual(rows.map((r: {endpoint: string}) => r.endpoint), ["fast", "slow", "new", "dead"]);
});
test("three are shown, and always the used and the pinned one", () => {
  const rows = ["a", "b", "c", "d", "e", "f"].map(endpoint => ({endpoint}));
  assert.deepEqual(pathVisible(rows, ["e", null], false).map((r: {endpoint: string}) => r.endpoint), ["a", "b", "c", "e"]);
  assert.equal(pathVisible(rows, [], true).length, 6);
});
test("a time is told in words, and no time is not called fast", () => {
  assert.equal(pathRating(null).dots, 0);
  assert.equal(pathRating(900).dots, 5);
  assert.equal(pathRating(30000).text, "Хватит только на переписку");
});
test("the measurements of a tag belong to the main route or to its group", () => {
  assert.equal(pathGroup({}, "bez-de").id, "main");
  assert.equal(pathGroup({}, "bez-ai-us").id, "ai");
  assert.equal(pathGroup({}, "bez-user-video").id, "video");
});
test("a block that moved to another section is still kept fresh there", () => {
  assert.match(page, /\["settings","advanced"\]\.includes\(activePage\)[^\n]*renewDesktopState\(\)/);
  assert.match(page, /activePage === "path"[^\n]*refreshGroupExits\(\)/);
});

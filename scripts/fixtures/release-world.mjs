// Stands in for GitHub (`gh`) and for the network (`curl`) while a release is
// tried: scripts/test-bez-release.sh links this file under both names.
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import path from "node:path";

const world = process.env.RELEASE_WORLD, site = path.join(world, "site"), github = path.join(world, "github.json");
const words = process.argv.slice(2), after = name => words[words.indexOf(name) + 1];
const state = () => JSON.parse(readFileSync(github, "utf8"));
const save = value => writeFileSync(github, JSON.stringify(value));
const fail = text => { console.error(text); process.exit(1); };
const out = value => process.stdout.write(typeof value === "string" || Buffer.isBuffer(value) ? value : JSON.stringify(value));

const kept = name => readFileSync(path.join(world, "artifacts", name));
const zips = () => readdirSync(path.join(world, "artifacts")).filter(name => name.endsWith(".zip"));

// The same public answers for `gh api` and for a visitor with `curl`.
function api(address) {
  const now = state();
  if (address.includes("/releases/latest")) return now.latest ? out({ tag_name: now.latest }) : fail("no releases");
  if (address.includes("/artifacts?")) return out({ artifacts: zips().map((name, id) => ({ id, name: name.slice(0, -4), expired: false, digest: "sha256:" + createHash("sha256").update(kept(name)).digest("hex") })) });
  if (address.endsWith("/zip")) return out(kept(zips()[address.split("/").at(-2)]));
  if (address.includes("/commits/")) return out({ sha: now.commit });
  if (address.includes("/compare/")) return out({ status: "identical" });
  if (address.includes("/contents/")) return out(readFileSync(path.join(world, "source", address.split("/contents/")[1].split("?")[0]), "utf8"));
  if (address.includes("/actions/runs")) return out({ workflow_runs: now.runs });
  fail("unknown: " + address);
}
function gh() {
  const now = state(), command = words.slice(0, 2).join(" ");
  if (words[0] === "api") return api(words.at(-1));
  if (command === "release view") return now.release ? out(now.release) : fail("release not found");
  if (command === "release create") return save({ ...now, release: { isDraft: words.includes("--draft"), targetCommitish: after("--target"), notes: readFileSync(after("--notes-file"), "utf8"), assets: [] } });
  if (command === "release upload") {
    if (now.uploads === 0) return fail("the connection broke");
    now.release.assets.push({ name: path.basename(words[3]), state: "uploaded" });
    return save({ ...now, uploads: now.uploads && now.uploads - 1 });
  }
  if (command === "release edit") return save({ ...now, release: { ...now.release, isDraft: !words.includes("--draft=false") } });
  fail("unknown: " + words.join(" "));
}
function curl() {
  const address = new URL(words.at(-1)), answer = (status, text = "") => out(text + "\n" + status);
  if (address.hostname === "api.github.com") return api(address.href);
  // A restart of the panel is what makes it read the version again.
  const running = path.join(world, "running.env");
  const version = existsSync(running) ? readFileSync(running, "utf8").trim().split("=")[1] : "none";
  const file = name => { try { return answer(200, readFileSync(path.join(site, name), "utf8")); } catch { return answer(404); } };
  if (address.hostname === "github.com") {
    const release = state().release, published = release && !release.isDraft;
    if (address.pathname.endsWith("/releases/latest")) return published ? answer(302, "location: https://github.com/a/b/releases/tag/" + state().tag + "\n") : answer(404);
    return answer(published && release.assets.some(asset => asset.name === path.basename(address.pathname)) ? 302 : 404);
  }
  const [, , place, ...rest] = address.pathname.split("/");
  if (place === "bez-package") {
    const folder = path.join(site, "installers", version), name = existsSync(folder) && readdirSync(folder).find(name => name.includes(rest[0]) && !name.endsWith(".json"));
    return name ? answer(200, 'content-disposition: attachment; filename="' + name + '"\n') : answer(404);
  }
  if (place === "bezvpn") return file(path.join("releases", ...rest));
  if (rest[0] === "version") return answer(200, JSON.stringify({ version }));
  const step = rest[1].startsWith("macos-") && !address.searchParams.has("from");
  return file(path.join("channels", rest[1], step ? "bridge.json" : "current.json"));
}
mkdirSync(world, { recursive: true });
path.basename(process.argv[1]) === "gh" ? gh() : curl();

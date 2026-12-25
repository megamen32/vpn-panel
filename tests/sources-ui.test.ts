// Protects: a person sees every added subscription with what works, what does
// not and why, and text from a provider is shown as text and never as markup.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { runInNewContext } from "node:vm";

const page = readFileSync(new URL("../rust/bez-autoheal/crates/bez-agent/src/web/assets/advanced.html", import.meta.url), "utf8");
class Node {
  children: Node[] = []; dataset: Record<string, string> = {}; hidden = false; value = ""; className = "";
  constructor(readonly tag: string, private own = "") {}
  set textContent(value: string) { this.own = value; this.children = []; }
  get textContent(): string { return this.own + this.children.map(child => child.textContent).join("\n"); }
  append(...items: Node[]) { this.children.push(...items); }
  replaceChildren(...items: Node[]) { this.own = ""; this.children = items; }
  all(tag: string): Node[] { return this.children.flatMap(child => [...(child.tag === tag ? [child] : []), ...child.all(tag)]); }
}
const start = page.indexOf("function sourceButton(");
const source = page.slice(start, page.indexOf("async function loadSources()", start));
const show = (data: unknown) => {
  const nodes = new Map<string, Node>();
  const byId = (id: string) => nodes.get(id) ?? nodes.set(id, new Node(id)).get(id)!;
  runInNewContext(source + "\nrenderSources(data);", {
    data, Option: class extends Node { constructor(label: string, value: string) { super("option", label); this.value = value; } },
    document: { getElementById: byId, createElement: (tag: string) => new Node(tag) },
  });
  return byId;
};
const one = {
  id: "source-1", name: "Друг <b>", host: "sub.example", encrypted: true, updatedAtMs: 1_798_100_000_000, failure: null, inUse: 1,
  servers: [{ tag: "import-1", name: "Берлин <img src=x>", protocol: "Trojan", note: null }],
  skipped: [{ name: "Токио", reason: "протокол TUIC пока не поддерживается" }],
};

test("a subscription shows its servers, the skipped ones and the reasons", () => {
  const byId = show({ account: true, choice: "source-1", sources: [one] });
  const text = byId("source-list").textContent;
  for (const part of ["Друг <b>", "sub.example", "используется 1 из 1", "Берлин <img src=x> · Trojan", "Токио: протокол TUIC"]) assert.ok(text.includes(part), part);
  assert.deepEqual(byId("source-list").all("button").map(button => button.dataset.sourceAction), ["refresh", "rename", "remove"]);
  assert.equal(byId("source-choice").value, "source-1");
  assert.equal(byId("source-choice").children.length, 3);
  assert.doesNotMatch(source, /innerHTML|insertAdjacentHTML/);
});
test("a failed refresh, a plain address and pasted servers are told apart", () => {
  const broken = show({ account: false, choice: "all", sources: [{ ...one, encrypted: false, failure: "нет связи" }] });
  assert.match(broken("source-list").textContent, /Обновить не получилось: нет связи\. Работают прежние серверы/);
  assert.match(broken("source-list").textContent, /без шифрования/);
  assert.equal(broken("source-choice").children.length, 2);
  const pasted = show({ account: true, choice: "all", sources: [{ ...one, host: null, skipped: [] }] });
  assert.match(pasted("source-list").textContent, /добавлена текстом/);
  assert.deepEqual(pasted("source-list").all("button").map(button => button.dataset.sourceAction), ["rename", "remove"]);
  assert.equal(show({ account: true, choice: "all", sources: [] })("source-choice-row").hidden, true);
});

test("a program for a bad day is told apart from a subscription, and a system without it says why", () => {
  const program = { ...one, id: "source-reserve-socks-1080", name: "WhiteTransport", host: null, program: true, servers: [{ tag: "reserve-socks-1080", name: "порт 1080", protocol: "SOCKS", note: null }], skipped: [] };
  const byId = show({ account: true, choice: "all", sources: [program], reserveRefusal: null });
  assert.match(byId("source-list").textContent, /SOCKS, порт 1080 · ждёт, пока не откажут все серверы/);
  assert.deepEqual(byId("source-list").all("button").map(button => button.dataset.sourceAction), ["rename", "remove"]);
  assert.equal(byId("reserve-form").hidden, false);
  const refused = show({ account: true, choice: "all", sources: [], reserveRefusal: "На Windows пока недоступен" });
  assert.equal(refused("reserve-form").hidden, true);
  assert.equal(refused("reserve-refusal").textContent, "На Windows пока недоступен");
});

const tab = (kept: Record<string, string>) => ({
  getItem: (name: string) => kept[name] ?? null, setItem: (name: string, value: string) => { kept[name] = value; }, removeItem: (name: string) => { delete kept[name]; },
});
const asked = async (hash: string, now: { site: string | null }, answer: boolean, kept: Record<string, string> = {}) => {
  const nodes = new Map<string, Node>(), questions: string[] = [], sent: unknown[] = [];
  const byId = (id: string) => nodes.get(id) ?? nodes.set(id, new Node(id)).get(id)!;
  const location = { hash };
  runInNewContext(page.slice(page.indexOf("function invitationSite("), page.indexOf("// The password is typed on the site")) + "\ninvitedHere();", {
    location, history: { replaceState: (_: null, __: string, next: string) => { location.hash = next; } }, showPage: () => undefined,
    window: { confirm: (text: string) => { questions.push(text); return answer; } }, sessionStorage: tab(kept),
    request: async () => now, changeSources: async (body: unknown) => { sent.push({ ...body as object }); return true; },
    document: { getElementById: byId },
  });
  await new Promise(resolve => setImmediate(resolve));
  return { questions, sent, hash: location.hash, notice: byId("source-notice").textContent };
};

test("a link from another page signs in only after the answer to a question that names the site", async () => {
  const link = "https://vpn.example/join/0ABC-DEFG-HJKM-NPQR", hash = "#join=" + encodeURIComponent(link);
  const yes = await asked(hash, { site: null }, true);
  assert.match(yes.questions[0], /к сайту vpn\.example\?/);
  assert.deepEqual(yes.sent, [{ action: "join", input: link, replace: false }]);
  assert.equal(yes.hash, "#sources");
  assert.equal((await asked("#join=" + encodeURIComponent(link + "?from=chat#x"), { site: null }, true)).questions.length, 1);
  const replaced = await asked(hash, { site: "old.example" }, true);
  assert.match(replaced.questions[0], /подписка с сайта old\.example, новая её заменит/);
  assert.deepEqual(replaced.sent, [{ action: "join", input: link, replace: true }]);
  assert.deepEqual((await asked(hash, { site: null }, false)).sent, []);
  for (const bad of ["https://a@evil.example/join/0ABC-DEFG-HJKM-NPQR", "https://vpn.example/sub/token", "%E0%A4%A"]) {
    const refused = await asked("#join=" + bad, { site: null }, true);
    assert.deepEqual([refused.questions, refused.sent], [[], []], bad);
    assert.match(refused.notice, /неполная/);
  }
  assert.equal((await asked("#sources", { site: null }, true)).hash, "#sources");
});

// Protects: the client never asks for a password, and only the tab that went to
// the site comes back without a second question.
test("signing in happens on the site and comes back by itself", async () => {
  assert.doesNotMatch(page, /type="password"/);
  const leave = async (typed: string, now: { site: string | null }, answer = true) => {
    const nodes = new Map<string, Node>(), kept: Record<string, string> = {}, questions: string[] = [], location = { href: "" };
    const byId = (id: string) => nodes.get(id) ?? nodes.set(id, new Node(id)).get(id)!;
    let submit = async (_: { preventDefault(): void }): Promise<void> => undefined;
    byId("site-login-site").value = typed;
    Object.assign(byId("site-login-form"), { addEventListener: (_: string, listener: typeof submit) => { submit = listener; } });
    const from = page.indexOf("// The password is typed on the site");
    runInNewContext(page.slice(from, page.indexOf('document.getElementById("source-choice").addEventListener', from)), {
      location, sessionStorage: tab(kept), request: async () => now, document: { getElementById: byId },
      window: { confirm: (text: string) => { questions.push(text); return answer; } },
    });
    await submit({ preventDefault: () => undefined });
    return { href: location.href, kept, questions, notice: byId("source-notice").textContent };
  };
  const gone = await leave(" https://VPN.example/account ", { site: null });
  assert.equal(gone.href, "https://vpn.example/connect");
  assert.deepEqual(gone.questions, []);
  assert.match((await leave("vpn.example", { site: "old.example" })).questions[0], /old\.example\. Заменить/);
  assert.equal((await leave("vpn.example", { site: "old.example" }, false)).href, "");
  for (const bad of ["", "сайт", "a@evil.example", "http://vpn.example"]) assert.deepEqual([(await leave(bad, { site: null })).href], [""], bad);
  const link = "https://vpn.example/join/0ABC-DEFG-HJKM-NPQR", hash = "#join=" + encodeURIComponent(link);
  const back = await asked(hash, { site: null }, false, gone.kept);
  assert.deepEqual([back.questions, back.sent], [[], [{ action: "join", input: link, replace: false }]]);
  assert.deepEqual(gone.kept, {});
  assert.equal((await asked(hash, { site: null }, false, { "signing-in-on": "other.example" })).questions.length, 1);
});

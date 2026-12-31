
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

class Element {
  constructor(tag, attrs = {}) {
    this.tag = tag;
    this.attrs = new Map(Object.entries(attrs));
    this.children = [];
    this.style = {};
    this.parentElement = null;
  }
  setAttribute(name, value) { this.attrs.set(name, String(value)); }
  getAttribute(name) { return this.attrs.get(name) ?? null; }
  append(...children) {
    for (const child of children) {
      this.children.push(child);
      if (child instanceof Element) child.parentElement = this;
    }
  }
  after(child) {
    const parent = this.parentElement;
    parent.children.splice(parent.children.indexOf(this) + 1, 0, child);
    child.parentElement = parent;
  }
  querySelector(selector) {
    const key = selector.match(/^\[(data-[a-z-]+)\]$/)?.[1];
    if (!key) throw Error("unexpected selector");
    return this.children.find(child => child instanceof Element && child.attrs.has(key)) ?? null;
  }
  closest(selector) {
    assert.equal(selector, 'div[class~="h-[36px]"]');
    return this.parentElement;
  }
}
const parent = new Element("div");
let login = new Element("img", {src: "/sipeed.ico"});
parent.append(login);
const icon = new Element("link", {href: "/sipeed.ico"});
const bar = new Element("div");
const grip = new Element("svg");
bar.append(grip);
const community = new Element("div");
const upstream = new Element("a");
community.append(upstream);
const fixture = {
  title:"Login - NanoKVM",
  documentElement:new Element("html"),
  getElementById(id) { assert.equal(id, "logo"); return login; },
  createElement(tag) { return new Element(tag); },
  querySelector(selector) {
    if (selector === 'link[rel="icon"]') return icon;
    if (selector === "#root .lucide-grip-vertical") return grip;
    if (selector === '.ant-modal a[href="https://github.com/sipeed/NanoKVM"]') return upstream;
    throw Error("unexpected selector: " + selector);
  },
};
let onChange;
let observed;
const vmContext = {
  document: fixture,
  MutationObserver: class {
    constructor(callback) { onChange = callback; }
    observe(element, options) { assert.equal(element, fixture.documentElement); observed = options; }
  },
  requestAnimationFrame(callback) { callback(); }
};
vm.runInNewContext(fs.readFileSync(path.join(__dirname, "overlay.js"), "utf8"), vmContext);
assert.equal(fixture.title, "Login - BezVPN");
assert.equal(icon.getAttribute("href"), "/bezvpn/logo.svg");
assert.equal(login.getAttribute("src"), "/bezvpn/logo.svg");
assert.equal(login.getAttribute("alt"), "BezVPN");
assert.equal(parent.querySelector("[data-bezvpn-login]").textContent, "BezVPN");
assert.equal(bar.querySelector("[data-bezvpn-page]").href, "/bezvpn/index.html");
const about = community.querySelector("[data-bezvpn-about]");
assert.equal(about.children[0], "на основе Sipeed NanoKVM · ");
assert.equal(about.children[1].href, "/bezvpn/LICENSE-Sipeed.txt");
assert.equal(about.children[3].href, "https://github.com/sipeed/NanoKVM/tree/3b2ba7c0c1214f44da9d328f90bbdd025fac0413");
assert.equal(community.children[0], upstream);
assert.equal(observed.characterData, true);
assert.equal(observed.attributes, true);

// React's route/title/image restoration must not multiply brand elements.
fixture.title = "Desktop - NanoKVM";
login.setAttribute("src", "/sipeed.ico");
icon.setAttribute("href", "/sipeed.ico");
onChange();
onChange();
assert.equal(fixture.title, "Desktop - BezVPN");
assert.equal(login.getAttribute("src"), "/bezvpn/logo.svg");
assert.equal(icon.getAttribute("href"), "/bezvpn/logo.svg");
assert.equal(parent.children.length, 2);
assert.equal(bar.children.length, 2);
assert.equal(community.children.length, 2);

// A custom unknown image is not overwritten.
login.setAttribute("src", "/unreviewed-custom-logo");
onChange();
assert.equal(login.getAttribute("src"), "/unreviewed-custom-logo");
console.log("PASS: login/title/favicon/menu/About attribution and repeated stock rerender");

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const jsSource = fs.readFileSync(path.join(root, "static", "dashboard.js"), "utf8");

function loadPureHelpers() {
  const noop = () => {};
  const stubEl = () => ({
    textContent: "",
    value: "",
    dataset: {},
    style: {},
    classList: { toggle: noop, add: noop, remove: noop },
    addEventListener: noop,
    querySelector: () => stubEl(),
    querySelectorAll: () => [],
    append: noop,
  });

  const sandbox = {
    console,
    URL,
    Uint32Array,
    crypto: {
      getRandomValues(arr) {
        for (let i = 0; i < arr.length; i++) arr[i] = i * 7 + 13;
        return arr;
      },
    },
    localStorage: { getItem: () => "light", setItem: noop },
    document: {
      documentElement: { setAttribute: noop, removeAttribute: noop, getAttribute: () => null },
      querySelector: () => stubEl(),
      querySelectorAll: () => [],
      createElement: () => stubEl(),
    },
    window: { addEventListener: noop, print: noop },
    requestAnimationFrame: noop,
    setTimeout: noop,
    navigator: { clipboard: { writeText: async () => {} } },
  };
  vm.createContext(sandbox);
  vm.runInContext(jsSource, sandbox, { filename: "dashboard.js" });
  return sandbox;
}

const helpers = loadPureHelpers();

test("dashboard.js parses cleanly and evaluates password strength rules accurately", () => {
  assert.match(helpers.evaluatePassword("").text, /Enter a password/);
  assert.match(helpers.evaluatePassword("Bluebird1234567!").text, /^Weak\./);
  assert.match(helpers.evaluatePassword("Cedar-Ibis7").text, /^Moderate\./);
  const strong = helpers.evaluatePassword("Maple!Cedar?Orbit7");
  assert.match(strong.text, /^Strong estimate/);
  assert.equal(strong.pct, 100);
  assert.equal(strong.rules.len, true);
  assert.equal(strong.rules.case, true);
  assert.equal(strong.rules.num, true);
  assert.equal(strong.rules.sym, true);
  assert.equal(strong.rules.pat, true);
});

test("CSPRNG passphrase generator produces strong passphrases", () => {
  const phrase = helpers.generatePassphrase();
  assert.match(phrase, /^[A-Z][a-z]+-[a-z]+-[a-z]+-[a-z]+-\d{2}!$/);
  const evalRes = helpers.evaluatePassword(phrase);
  assert.equal(evalRes.pct, 100);
});

test("assessLink detects phishing heuristics without network calls", () => {
  assert.equal(helpers.assessLink("https://example.com").risk, "good");
  const flagged = helpers.assessLink("http://shop.example@192.0.2.10/%6Cogin");
  assert.equal(flagged.risk, "high");
  assert.equal(flagged.signals.length, 4);
  const shortener = helpers.assessLink("https://bit.ly/deal?redirect=https://evil.click");
  assert.ok(shortener.signals.some((s) => s.includes("URL shortener")));
  assert.ok(shortener.signals.some((s) => s.includes("open-redirect")));
  assert.ok(helpers.assessLink("https://xn--bcher-kva.example").signals.some((s) => s.includes("lookalike")));
});

test("assessMessage flags social-engineering lures offline", () => {
  assert.equal(helpers.assessMessage("Thanks for your order, see you Tuesday!").risk, "good");
  const lure = helpers.assessMessage("URGENT: Dear customer, verify your OTP immediately at https://fake.click");
  assert.equal(lure.risk, "high");
  assert.ok(lure.signals.length >= 4);
});

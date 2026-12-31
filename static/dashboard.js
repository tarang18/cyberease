"use strict";

// --- Theme toggle (persisted locally, zero external calls) ---
const themeBtn = document.querySelector("#theme-toggle");
function applyTheme(mode) {
  if (mode === "dark") {
    document.documentElement.setAttribute("data-theme", "dark");
    if (themeBtn) themeBtn.textContent = "Light";
  } else {
    document.documentElement.removeAttribute("data-theme");
    if (themeBtn) themeBtn.textContent = "Dark";
  }
}
try {
  applyTheme(localStorage.getItem("cyberease-theme") || "light");
} catch {
  applyTheme("light");
}
if (themeBtn) {
  themeBtn.addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    applyTheme(next);
    try { localStorage.setItem("cyberease-theme", next); } catch { /* noop */ }
  });
}

// --- Animate radial gauge & comparison bars ---
const gaugeFill = document.querySelector("#gauge-fill");
if (gaugeFill) {
  const score = Math.max(0, Math.min(100, Number(gaugeFill.dataset.score) || 0));
  const circumference = 2 * Math.PI * 50;
  requestAnimationFrame(() => {
    gaugeFill.style.strokeDashoffset = String(circumference * (1 - score / 100));
  });
}
document.querySelectorAll(".bar-fill[data-width]").forEach(bar => {
  const w = Math.max(0, Math.min(100, Number(bar.dataset.width) || 0));
  bar.style.width = `${w}%`;
});

// --- Print button ---
const printBtn = document.querySelector("#print-report");
if (printBtn) {
  printBtn.addEventListener("click", () => window.print());
}

// --- Fix-it code snippet tabs & copy ---
document.querySelectorAll("[data-snippets]").forEach(box => {
  const tabs = box.querySelectorAll(".snippet-tab");
  const blocks = box.querySelectorAll(".snippet-code");
  tabs.forEach(tab => {
    tab.addEventListener("click", () => {
      const stack = tab.dataset.stack;
      tabs.forEach(t => t.classList.toggle("active", t === tab));
      blocks.forEach(b => b.classList.toggle("is-hidden", b.dataset.stack !== stack));
    });
  });
  const copyBtn = box.querySelector(".snippet-copy");
  if (copyBtn) {
    copyBtn.addEventListener("click", async () => {
      const active = box.querySelector(".snippet-code:not(.is-hidden) code");
      if (!active) return;
      try {
        await navigator.clipboard.writeText(active.textContent || "");
        copyBtn.textContent = "Copied";
        setTimeout(() => { copyBtn.textContent = "Copy fix"; }, 1400);
      } catch {
        copyBtn.textContent = "Select text";
      }
    });
  }
});

// --- Password assessment (100% browser-local) ---
function evaluatePassword(password) {
  if (!password) {
    return {
      text: "Enter a password to see a strength estimate.",
      pct: 0,
      color: "#94a3b8",
      rules: { len: false, case: false, num: false, sym: false, pat: false },
    };
  }
  const value = password.toLowerCase();
  const length = Array.from(password).length;
  const common = /password|passw0rd|qwerty|letmein|welcome|admin|iloveyou|bluebird/;
  const sequences = ["012345678901", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm"];
  const sequence = Array.from(value).some((_, index) => {
    const part = value.slice(index, index + 4);
    const reverse = part.split("").reverse().join("");
    return part.length === 4 && sequences.some(row => row.includes(part) || row.includes(reverse));
  });
  const repeated = /(.{1,3})\1{2,}/u.test(value);
  const badPattern = common.test(value) || sequence || repeated;

  const rules = {
    len: length >= 15,
    case: /[a-z]/.test(password) && /[A-Z]/.test(password),
    num: /\d/.test(password),
    sym: /[^A-Za-z0-9]/.test(password),
    pat: !badPattern,
  };

  let pool = 0;
  if (/[a-z]/.test(password)) pool += 26;
  if (/[A-Z]/.test(password)) pool += 26;
  if (/\d/.test(password)) pool += 10;
  if (/[^A-Za-z0-9]/.test(password)) pool += 32;
  const entropy = pool > 0 ? Math.round(length * Math.log2(pool)) : 0;

  if (badPattern) {
    return {
      text: "Weak. Avoid common words, repeated patterns and predictable sequences.",
      pct: 20,
      color: "#dc2626",
      rules,
    };
  }
  if (length < 10) {
    return {
      text: `Weak. Use a longer password or passphrase (~${entropy} bits).`,
      pct: 32,
      color: "#dc2626",
      rules,
    };
  }
  if (length < 15) {
    return {
      text: `Moderate. Aim for at least 15 characters (~${entropy} bits).`,
      pct: 64,
      color: "#d97706",
      rules,
    };
  }
  return {
    text: `Strong estimate (~${entropy} bits). Keep it unique to one account.`,
    pct: 100,
    color: "#16a34a",
    rules,
  };
}

// CSPRNG local passphrase generator
const WORDS = [
  "amber", "anchor", "bamboo", "beacon", "cedar", "cipher", "cloud", "cobalt",
  "compass", "copper", "coral", "delta", "ember", "falcon", "fjord", "forest",
  "granite", "harbor", "hazel", "horizon", "ibis", "indigo", "island", "jasper",
  "lantern", "maple", "meadow", "marble", "nebula", "orchid", "orbit", "pebble",
  "quartz", "raven", "river", "saffron", "shield", "silver", "spruce", "summit",
];
function generatePassphrase() {
  const picks = [];
  const buf = new Uint32Array(4);
  crypto.getRandomValues(buf);
  for (let i = 0; i < 4; i++) {
    const w = WORDS[buf[i] % WORDS.length];
    picks.push(i === 0 ? w.charAt(0).toUpperCase() + w.slice(1) : w);
  }
  const num = new Uint32Array(1);
  crypto.getRandomValues(num);
  return `${picks.join("-")}-${10 + (num[0] % 89)}!`;
}

// --- Suspicious Link Checker (never fetches URLs) ---
const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "goo.gl", "cutt.ly", "ow.ly"]);
const RISKY_TLDS = /\.(zip|mov|tk|ml|ga|cf|gq|click|top|rest)$/i;

function assessLink(input) {
  const raw = input.trim();
  if (!raw) return { summary: "Enter a URL to check.", signals: [], risk: "none" };

  const explicitScheme = /^[a-z][a-z\d+.-]*:\/\//i.test(raw);
  const candidate = explicitScheme ? raw : "https://" + raw.replace(/^\/\//, "");
  let url;
  try {
    url = new URL(candidate);
  } catch {
    return { summary: "Enter a valid HTTP or HTTPS URL.", signals: [], risk: "none" };
  }
  if (!["http:", "https:"].includes(url.protocol)) {
    return { summary: "Enter a valid HTTP or HTTPS URL.", signals: [], risk: "none" };
  }

  const authority = candidate.split("://")[1].split(/[/?#]/)[0];
  const host = url.hostname.toLowerCase();
  const labels = host.replace(/\.$/, "").split(".");
  const signals = [];
  if (!explicitScheme || url.protocol !== "https:") {
    signals.push("The supplied link does not explicitly use HTTPS.");
  }
  if (authority.includes("@") || url.username || url.password) {
    signals.push("Text before @ can disguise the real destination.");
  }
  if (host.length > 55 || labels.length > 4) {
    signals.push("A long hostname or many subdomains can obscure the destination.");
  }
  if (host.startsWith("[") || /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)) {
    signals.push("The destination uses a numeric IP address.");
  }
  if (/%[\da-f]{2}|[\\\u200B-\u200F\u202A-\u202E\u2066-\u2069]/i.test(raw)) {
    signals.push("The link contains escapes, backslashes or hidden formatting characters.");
  }
  if (/[^\x00-\x7F]/.test(authority) || labels.some(label => label.startsWith("xn--"))) {
    signals.push("An internationalized hostname may contain lookalike characters.");
  }
  if (SHORTENERS.has(host)) {
    signals.push("Uses a URL shortener that hides the true destination domain.");
  }
  if (RISKY_TLDS.test(host)) {
    signals.push("Uses a top-level domain frequently abused in phishing lures.");
  }
  if (/[?&](redirect|next|url|return|goto)=/i.test(url.search)) {
    signals.push("Contains an open-redirect style query parameter.");
  }

  const risk = signals.length >= 3 ? "high" : signals.length >= 1 ? "moderate" : "good";
  return {
    summary: signals.length ? `${signals.length} risk signal(s) found.` : "No signals matched this basic check.",
    signals,
    risk,
  };
}

// --- Phishing Message Helper (100% offline regex heuristics) ---
function assessMessage(text) {
  const raw = text.trim();
  if (!raw) return { summary: "Paste a message to check for urgency, credential, or payment lures.", signals: [], risk: "none" };
  const signals = [];
  if (/\b(urgent|immediately|act now|within \d+ hours|suspended|locked|final notice|expire[sd]?)\b/i.test(raw)) {
    signals.push("Uses urgency or fear language to rush a decision.");
  }
  if (/\b(otp|one[- ]time|verification code|password|pin|ssn|cvv|passcode)\b/i.test(raw)) {
    signals.push("Asks for a password, OTP, or sensitive verification secret.");
  }
  if (/\b(gift card|wire transfer|crypto|bitcoin|zelle|venmo|overdue invoice|bank account)\b/i.test(raw)) {
    signals.push("Mentions high-risk payment or invoice requests.");
  }
  if (/\b(dear customer|dear user|valued member|kindly verify)\b/i.test(raw)) {
    signals.push("Uses a generic greeting common in mass phishing templates.");
  }
  if (/https?:\/\/\S+/i.test(raw) && /\b(click|verify|login|sign in|reset)\b/i.test(raw)) {
    signals.push("Pairs a clickable link with a login or verification call-to-action.");
  }
  const risk = signals.length >= 3 ? "high" : signals.length >= 1 ? "moderate" : "good";
  return {
    summary: signals.length ? `${signals.length} social-engineering signal(s) spotted.` : "No common phishing triggers matched this quick scan.",
    signals,
    risk,
  };
}

// --- Wire DOM handlers ---
const scanField = document.querySelector("#target");
document.querySelectorAll(".sample-button").forEach(button => {
  button.addEventListener("click", () => {
    scanField.value = button.dataset.target;
    scanField.focus();
  });
});

const password = document.querySelector("#password");
const passwordResult = document.querySelector("#password-result");
const passwordMeter = document.querySelector("#password-meter");
function updatePasswordUI() {
  const res = evaluatePassword(password.value);
  passwordResult.textContent = res.text;
  if (passwordMeter) {
    passwordMeter.style.width = `${res.pct}%`;
    passwordMeter.style.background = res.color;
  }
  document.querySelectorAll("#pw-checklist li").forEach(li => {
    li.classList.toggle("pass", Boolean(res.rules[li.dataset.rule]));
  });
}
if (password) {
  password.addEventListener("input", updatePasswordUI);
  window.addEventListener("pagehide", () => {
    password.value = "";
    updatePasswordUI();
  });
}
const genBtn = document.querySelector("#gen-passphrase");
const genOut = document.querySelector("#generated-phrase");
if (genBtn && genOut && password) {
  genBtn.addEventListener("click", () => {
    const phrase = generatePassphrase();
    genOut.textContent = phrase;
    password.value = phrase;
    updatePasswordUI();
  });
}

function renderSignals(container, badgeEl, result, emptyLabel) {
  container.textContent = result.summary;
  if (badgeEl) {
    badgeEl.className = "pill" + (result.risk === "high" ? " high-risk" : result.risk === "moderate" ? " moderate" : result.risk === "good" ? " good" : "");
    badgeEl.textContent = result.risk === "high" ? "High risk" : result.risk === "moderate" ? "Caution" : result.risk === "good" ? "Low signal" : emptyLabel;
  }
  if (result.signals.length) {
    const list = document.createElement("ul");
    result.signals.forEach(signal => {
      const item = document.createElement("li");
      item.textContent = signal;
      list.append(item);
    });
    container.append(list);
  }
}

const link = document.querySelector("#link-url");
const linkBadge = document.querySelector("#link-risk-badge");
function showLinkAssessment() {
  renderSignals(document.querySelector("#link-result"), linkBadge, assessLink(link.value), "Browser-only");
}
document.querySelector("#check-link").addEventListener("click", showLinkAssessment);
link.addEventListener("keydown", event => {
  if (event.key === "Enter") showLinkAssessment();
});

const phishInput = document.querySelector("#phish-text");
const phishBadge = document.querySelector("#phish-risk-badge");
const checkPhish = document.querySelector("#check-phish");
if (phishInput && checkPhish) {
  checkPhish.addEventListener("click", () => {
    renderSignals(document.querySelector("#phish-result"), phishBadge, assessMessage(phishInput.value), "Browser-only");
  });
}

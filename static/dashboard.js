"use strict";

function assessPassword(password) {
  if (!password) return "Enter a password to see a strength estimate.";
  const value = password.toLowerCase();
  const length = Array.from(password).length;
  const common = /password|passw0rd|qwerty|letmein|welcome|admin|iloveyou/;
  const sequences = ["012345678901", "abcdefghijklmnopqrstuvwxyz", "qwertyuiop", "asdfghjkl", "zxcvbnm"];
  const sequence = Array.from(value).some((_, index) => {
    const part = value.slice(index, index + 4);
    const reverse = part.split("").reverse().join("");
    return part.length === 4 && sequences.some(row => row.includes(part) || row.includes(reverse));
  });

  if (common.test(value) || sequence || /(.{1,3})\1{2,}/u.test(value)) {
    return "Weak. Avoid common words, repeated patterns and predictable sequences.";
  }
  if (length < 10) return "Weak. Use a longer password or passphrase.";
  if (length < 15) return "Moderate. Aim for at least 15 characters.";
  return "Strong estimate. Keep it unique to one account.";
}

function assessLink(input) {
  const raw = input.trim();
  if (!raw) return { summary: "Enter a URL to check.", signals: [] };

  const explicitScheme = /^[a-z][a-z\d+.-]*:\/\//i.test(raw);
  const candidate = explicitScheme ? raw : "https://" + raw.replace(/^\/\//, "");
  let url;
  try {
    url = new URL(candidate);
  } catch {
    return { summary: "Enter a valid HTTP or HTTPS URL.", signals: [] };
  }
  if (!["http:", "https:"].includes(url.protocol)) {
    return { summary: "Enter a valid HTTP or HTTPS URL.", signals: [] };
  }

  const authority = candidate.split("://")[1].split(/[/?#]/)[0];
  const host = url.hostname;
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
  return {
    summary: signals.length ? `${signals.length} risk signal(s) found.` : "No signals matched this basic check.",
    signals,
  };
}

const scanField = document.querySelector("#target");
document.querySelectorAll(".sample-button").forEach(button => {
  button.addEventListener("click", () => {
    scanField.value = button.dataset.target;
    scanField.focus();
  });
});

const password = document.querySelector("#password");
const passwordResult = document.querySelector("#password-result");
password.addEventListener("input", () => {
  passwordResult.textContent = assessPassword(password.value);
});
window.addEventListener("pagehide", () => {
  password.value = "";
  passwordResult.textContent = assessPassword("");
});

const link = document.querySelector("#link-url");
function showLinkAssessment() {
  const result = assessLink(link.value);
  const output = document.querySelector("#link-result");
  output.textContent = result.summary;
  if (result.signals.length) {
    const list = document.createElement("ul");
    result.signals.forEach(signal => {
      const item = document.createElement("li");
      item.textContent = signal;
      list.append(item);
    });
    output.append(list);
  }
}
document.querySelector("#check-link").addEventListener("click", showLinkAssessment);
link.addEventListener("keydown", event => {
  if (event.key === "Enter") showLinkAssessment();
});

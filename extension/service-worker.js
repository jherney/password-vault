// Holds the connection to the native host. An open native port keeps this worker alive,
// and the host locks the vault and exits after 5 idle minutes, which closes the port.
const HOST = "com.pwvault.host";
let port = null;
let nextId = 1;
const pending = new Map();

function connect() {
  if (port) return port;
  port = chrome.runtime.connectNative(HOST);
  port.onMessage.addListener((msg) => {
    const waiter = pending.get(msg.id);
    if (waiter) {
      pending.delete(msg.id);
      waiter(msg);
    }
  });
  port.onDisconnect.addListener(() => {
    const reason = chrome.runtime.lastError?.message || "The pwvault host stopped.";
    port = null;
    for (const waiter of pending.values()) waiter({ ok: false, error: reason, hostDown: true });
    pending.clear();
  });
  return port;
}

function ask(request) {
  return new Promise((resolve) => {
    const id = nextId++;
    pending.set(id, resolve);
    try {
      connect().postMessage({ ...request, id });
    } catch (e) {
      pending.delete(id);
      resolve({ ok: false, error: String(e.message || e), hostDown: true });
    }
  });
}

// Runs inside the page. mode "fill" types the credentials in; mode "read" returns what the user typed.
function pageLogin(mode, username, password, origin) {
  // The tab may have navigated since the credentials were fetched; never fill a different origin.
  if (mode === "fill" && location.origin !== origin) return { user: false, password: false, moved: true };
  const visible = (el) => {
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.visibility !== "hidden" && !el.disabled && !el.readOnly;
  };
  const set = (el, value) => {
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    setter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const inputs = [...document.querySelectorAll("input")].filter(visible);
  const pw = inputs.find((i) => i.type === "password");
  const userTypes = ["text", "email", "tel", ""];
  const candidates = inputs.filter((i) => userTypes.includes(i.type));
  let user = null;
  if (pw) {
    const before = candidates.filter((i) => i.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING);
    user = before[before.length - 1] || null;
  } else {
    user = candidates[0] || null;  // first step of a two-step login
  }
  if (mode === "read") return { href: location.href, username: user?.value || "", password: pw?.value || "" };
  if (username && user) set(user, username);
  if (password && pw) set(pw, password);
  return { user: Boolean(username && user), password: Boolean(password && pw) };
}

function fillCode(code, origin) {
  if (location.origin !== origin) return false;
  const inputs = [...document.querySelectorAll("input")].filter((i) => {
    const r = i.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && !i.disabled && !i.readOnly && ["text", "tel", "number", "password", ""].includes(i.type);
  });
  const target = inputs.find((i) => /otp|code|token|2fa|totp|verif/i.test(`${i.name} ${i.id} ${i.autocomplete} ${i.placeholder}`)) ||
    (document.activeElement instanceof HTMLInputElement ? document.activeElement : null);
  if (!target) return false;
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(target, code);
  target.dispatchEvent(new Event("input", { bubbles: true }));
  target.dispatchEvent(new Event("change", { bubbles: true }));
  return true;
}

// Only fill a page the user can see is the entry's own site, over HTTPS (or localhost).
function fillable(tab) {
  try {
    const u = new URL(tab.url);
    return u.protocol === "https:" || (u.protocol === "http:" && ["localhost", "127.0.0.1"].includes(u.hostname));
  } catch {
    return false;
  }
}

async function activeTab() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

async function handle(msg) {
  switch (msg.type) {
    case "status":
      return ask({ type: "status" });
    case "unlock":
      return ask({ type: "unlock", password: msg.password, keyfile: msg.keyfile || null });
    case "lock": {
      const r = await ask({ type: "lock" });
      port?.disconnect();
      port = null;
      return r;
    }
    case "matches": {
      const tab = await activeTab();
      if (!tab?.url) return { ok: true, entries: [], site: "" };
      return { ...(await ask({ type: "matches", url: tab.url })), site: new URL(tab.url).hostname };
    }
    case "fill": {
      const tab = await activeTab();
      if (!tab || !fillable(tab)) return { ok: false, error: "Fill only works on https pages." };
      // The host re-checks that the entry belongs to this page's site before it answers.
      const cred = await ask({ type: "credentials", entry: msg.entry, url: tab.url });
      if (!cred.ok) return cred;
      const [{ result }] = await chrome.scripting.executeScript({
        target: { tabId: tab.id }, func: pageLogin, args: ["fill", cred.username, cred.password, new URL(tab.url).origin],
      });
      return { ok: true, filled: result };
    }
    case "save": {
      const tab = await activeTab();
      if (!tab || !fillable(tab)) return { ok: false, error: "Saving only works on https pages." };
      const [{ result }] = await chrome.scripting.executeScript({
        target: { tabId: tab.id }, func: pageLogin, args: ["read"],
      });
      if (!result.password) return { ok: false, error: "Type the login into the page first; no password was found." };
      const r = await ask({ type: "save", url: result.href, username: result.username, password: result.password });
      return r.ok ? { ...r, username: result.username } : r;
    }
    case "fillTotp": {
      const tab = await activeTab();
      if (!tab || !fillable(tab)) return { ok: false, error: "Fill only works on https pages." };
      const t = await ask({ type: "totp", entry: msg.entry, url: tab.url });
      if (!t.ok) return t;
      const [{ result }] = await chrome.scripting.executeScript({
        target: { tabId: tab.id }, func: fillCode, args: [t.code, new URL(tab.url).origin],
      });
      return { ok: true, filled: result, code: t.code, seconds: t.seconds };
    }
    default:
      return { ok: false, error: "Unknown request." };
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || sender.tab) return false;  // popup only, never a web page
  handle(msg).then(sendResponse, (e) => sendResponse({ ok: false, error: String(e.message || e) }));
  return true;
});

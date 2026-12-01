const $ = (id) => document.getElementById(id);
const send = (message) => chrome.runtime.sendMessage(message);

function say(text, error = false) {
  $("msg").textContent = text;
  $("msg").classList.toggle("error", error);
}

function show(state) {
  $("unlock").hidden = state !== "locked";
  $("entries").hidden = state !== "unlocked";
  $("lock").hidden = state !== "unlocked";
  if (state === "locked") $("password").focus();
}

function button(label, onClick, primary = false) {
  const b = document.createElement("button");
  b.type = "button";
  b.textContent = label;
  if (primary) b.className = "primary";
  b.addEventListener("click", onClick);
  return b;
}

function row(entry) {
  const li = document.createElement("li");
  const title = document.createElement("div");
  title.className = "title";
  title.textContent = entry.title || "(untitled)";
  const user = document.createElement("div");
  user.className = "user";
  user.textContent = entry.username || "";
  const actions = document.createElement("div");
  actions.className = "actions";
  actions.append(button("Fill", () => fill(entry.id), true));
  if (entry.totp) actions.append(button("Fill 2FA code", () => fillTotp(entry.id)));
  li.append(title, user, actions);
  return li;
}

async function fill(id) {
  const r = await send({ type: "fill", entry: id });
  if (!r.ok) return say(r.error, true);
  if (r.filled.moved) return say("The page changed; nothing was filled.", true);
  say(r.filled.password || r.filled.user ? "Filled." : "No login fields found on this page.", !(r.filled.password || r.filled.user));
}

async function fillTotp(id) {
  const r = await send({ type: "fillTotp", entry: id });
  if (!r.ok) return say(r.error, true);
  say(r.filled ? "Code filled." : `No code field found. Code: ${r.code} (${r.seconds}s left)`, !r.filled);
}

async function refresh() {
  const s = await send({ type: "status" });
  if (!s.ok) {
    show("none");
    return say(s.hostDown ? `Can't reach the pwvault host. Run extension/install-host.sh. (${s.error})` : s.error, true);
  }
  if (!s.unlocked) {
    show("locked");
    return say("Vault is locked.");
  }
  const m = await send({ type: "matches" });
  if (!m.ok) return say(m.error, true);
  show("unlocked");
  $("site").textContent = m.site;
  const list = $("list");
  list.replaceChildren(...m.entries.map(row));
  say(m.entries.length ? "" : "No entries for this site.");
}

$("unlock").addEventListener("submit", async (e) => {
  e.preventDefault();
  say("Unlocking…");
  const r = await send({ type: "unlock", password: $("password").value, keyfile: $("keyfile").value.trim() });
  $("password").value = "";
  if (!r.ok) return say(r.error, true);
  await refresh();
});

$("save").addEventListener("click", async () => {
  const r = await send({ type: "save" });
  if (!r.ok) return say(r.error, true);
  const who = r.username || "this login";
  say({ added: `Saved ${who}.`, updated: `Updated the password for ${who}.`, unchanged: "Already saved." }[r.saved]);
  await refresh();
});

$("lock").addEventListener("click", async () => {
  await send({ type: "lock" });
  await refresh();
});

refresh();

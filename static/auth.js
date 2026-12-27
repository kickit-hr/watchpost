// Login, user menu, Settings > Users and hiding of controls by role.
// Loaded last in index.html; uses the helpers of the main script ($, t, esc, th, note, post, show, loaders, closeMenus).
// The server decides every permission; hiding here only keeps the console tidy.
(() => {
Object.assign(HR, {
  "Users": "Korisnici",
  "User": "Korisnik",
  "New user": "Novi korisnik",
  "User name": "Korisničko ime",
  "Display name": "Ime i prezime",
  "E-mail": "E-mail",
  "Type": "Vrsta",
  "Own staff (internal)": "Vlastiti djelatnik (interni)",
  "Client staff (external)": "Djelatnik klijenta (vanjski)",
  "Internal": "Interni",
  "External": "Vanjski",
  "Admin (all clients and global settings)": "Admin (svi klijenti i globalne postavke)",
  "Active": "Aktivan",
  "Password": "Lozinka",
  "New password": "Nova lozinka",
  "Current password": "Trenutna lozinka",
  "Repeat the new password": "Ponovite novu lozinku",
  "at least {n} characters; the user must change it at the first login": "najmanje {n} znakova; korisnik je mora promijeniti pri prvoj prijavi",
  "empty = unchanged; a new password ends the user's sessions": "prazno = bez promjene; nova lozinka prekida korisnikove sesije",
  "Access per client": "Prava po klijentu",
  "no access": "bez pristupa",
  "read": "čitanje",
  "full": "puna prava",
  "pseudonymised": "pseudonimizirano",
  "Read: views data and reports. Full: also tenants, credentials, schedules, retention, privacy, deletion and users of the client. Pseudonymised: addresses, user names and subjects are masked.":
    "Čitanje: pregled podataka i izvještaja. Puna prava: i tenanti, vjerodajnice, rasporedi, retencija, privatnost, brisanje i korisnici klijenta. Pseudonimizirano: adrese, korisnička imena i predmeti su maskirani.",
  "Save": "Spremi",
  "Delete user": "Obriši korisnika",
  "End sessions": "Prekini sesije",
  "Unlock": "Otključaj",
  "Saved.": "Spremljeno.",
  "Delete user “{u}”?": "Obrisati korisnika „{u}”?",
  "Sessions ended.": "Sesije su prekinute.",
  "Access": "Prava",
  "Last login": "Zadnja prijava",
  "admin": "admin",
  "inactive": "neaktivan",
  "locked": "zaključan",
  "must change password": "mora promijeniti lozinku",
  "{n} sessions": "{n} sesija",
  "Edit: {n}": "Uredi: {n}",
  "Change password": "Promijeni lozinku",
  "Sign out": "Odjava",
  "Signed in as {u}": "Prijavljeni ste kao {u}",
  "The passwords do not match.": "Lozinke se ne podudaraju.",
  "Password changed.": "Lozinka je promijenjena.",
  "The login is switched off (WATCHPOST_AUTH=off): anyone who can reach the console can see and change everything.":
    "Prijava je isključena (WATCHPOST_AUTH=off): svatko tko može doći do konzole vidi i mijenja sve.",
  "You can only change users of clients where you have full access.": "Možete mijenjati samo korisnike klijenata na kojima imate puna prava.",
  "Cancel": "Odustani",
  "You": "Vi",
  "Access denied.": "Pristup odbijen.",
  "Login required.": "Potrebna je prijava.",
  "Search by text is not available with pseudonymised access.": "Pretraga po tekstu nije dostupna uz pseudonimizirani pristup.",
  "Pseudonymised access: addresses, user names and subjects are masked.": "Pseudonimizirani pristup: adrese, korisnička imena i predmeti su maskirani.",
  "Read-only access to this client.": "Pristup ovom klijentu samo za čitanje."
});

// ---- session: an expired session sends the browser to the login page ----
const _fetch = window.fetch.bind(window);
window.fetch = async (...a) => {
  const r = await _fetch(...a);
  if (r.status === 401 || r.status === 403) {
    try {
      const d = await r.clone().json();
      if (d && d.login) { location.href = "/login.html?next=" + encodeURIComponent(location.pathname + location.search); }
      else if (d && d.change_password) { location.href = "/login.html?change=1"; }
    } catch { /* not JSON */ }
  }
  return r;
};

window.ME = null;
window.AUTH_ON = true;
window.ME_READY = _fetch("/api/session/me", { headers: { "X-ESC-Lang": LANG } }).then(r => r.json()).then(d => {
  window.AUTH_ON = !!d.auth; window.ME = d.user;
  if (d.auth && !d.user) { location.href = "/login.html"; return new Promise(() => {}); }
  applyRole(); buildUserMenu(); return d;
}).catch(() => null);

const isAdmin = () => !!(ME && ME.is_admin);
const role = c => isAdmin() ? "full" : (ME && ME.grants && ME.grants[c] ? ME.grants[c].role : null);
const pseudo = c => !isAdmin() && !!(ME && ME.grants && ME.grants[c] && ME.grants[c].pseudo);
const anyFull = () => isAdmin() || Object.values((ME && ME.grants) || {}).some(g => g.role === "full");

// ---- hiding by role ----
const css = document.createElement("style");
css.textContent = `
  body.not-admin [data-admin], body.not-admin #setupBar, body.not-admin #cNew { display: none !important; }
  body.no-full [data-full] { display: none !important; }
  body.not-admin #navPf button[data-v="organization"], body.not-admin #navPf button[data-v="mail"],
  body.not-admin #navPf button[data-v="retention"], body.not-admin #navPf button[data-v="setup"],
  body.no-full #navPf button[data-v="privacy"], body.no-full #navPf button[data-v="users"] { display: none !important; }
  body.ro #rSave, body.ro #rCancel, body.ro #rJobs button, body.ro #v-tenants .btn, body.ro #v-ses-settings .btn,
  body.ro #v-clients .btn, body.ro #clTen .linkbtn[id] { display: none !important; }
  .rolebar { background: #fff7e0; border: 1px solid #f2d48a; color: #6b4e00; border-radius: 8px; padding: 8px 12px; margin-bottom: 12px; font-size: 13px; }
  .rolebar.off { background: #fdecec; border-color: #f2b8b8; color: #8a1c1c; }
  .umenu .ddb { display: flex; align-items: center; gap: 6px; }
  .umenu .ava { width: 26px; height: 26px; border-radius: 50%; background: var(--accent); color: #fff; display: inline-flex;
                align-items: center; justify-content: center; font-size: 12px; font-weight: 600; }
  .umenu .who { padding: 6px 10px; font-size: 12px; color: var(--muted); white-space: nowrap; }
  #uGrants td, #uGrants th { padding: 4px 8px; }
  #uGrants select { min-width: 130px; }
`;
document.head.appendChild(css);

function markMenus() {
  // global settings: admins only; privacy and users: full on at least one client
  const m = { organization: "admin", mail: "admin", retention: "admin", setup: "admin", privacy: "full" };
  document.querySelectorAll(".ctrl .ddm button[data-v]").forEach(b => {
    const k = m[b.dataset.v]; if (k === "admin") b.setAttribute("data-admin", ""); else if (k === "full") b.setAttribute("data-full", "");
  });
}
function applyRole() {
  const b = document.body;
  b.classList.toggle("not-admin", !isAdmin());
  b.classList.toggle("no-full", !anyFull());
  const c = window.CUR_CLIENT;
  b.classList.toggle("ro", !!c && role(c) === "read");
  let bar = document.getElementById("roleBar");
  const msg = !AUTH_ON ? t("The login is switched off (WATCHPOST_AUTH=off): anyone who can reach the console can see and change everything.")
    : c && pseudo(c) ? t("Pseudonymised access: addresses, user names and subjects are masked.")
    : c && role(c) === "read" ? t("Read-only access to this client.") : "";
  if (!bar) { bar = document.createElement("div"); bar.id = "roleBar"; bar.className = "rolebar hidden"; $("main").prepend(bar); }
  bar.textContent = msg; bar.classList.toggle("hidden", !msg); bar.classList.toggle("off", !AUTH_ON);
}
markMenus();
let lastClient = null;
setInterval(() => { if (window.CUR_CLIENT !== lastClient) { lastClient = window.CUR_CLIENT; applyRole(); } }, 400);

// ---- user menu (top right) ----
function buildUserMenu() {
  if (!AUTH_ON || !ME || $("#uMenu")) return;
  const name = ME.display_name || ME.username;
  const ini = name.split(/[\s.@_-]+/).filter(Boolean).slice(0, 2).map(x => x[0].toUpperCase()).join("") || "?";
  const d = document.createElement("div");
  d.className = "dd umenu"; d.id = "uMenu"; d.setAttribute("data-dyn", "");
  d.innerHTML = `<button type="button" class="ddb" title="${esc(name)}"><span class="ava">${esc(ini)}</span><span class="car">▾</span></button>
    <div class="ddm"><div class="who" id="uWho"></div>
      ${anyFull() ? `<button type="button" id="uUsers"></button>` : ""}
      <button type="button" id="uPw"></button><div class="ddsep"></div><button type="button" id="uOut"></button></div>`;
  $(".ctrl").appendChild(d);
  const label = () => { $("#uWho").textContent = t("Signed in as {u}", {u: ME.username}); if ($("#uUsers")) $("#uUsers").textContent = t("Users");
    $("#uPw").textContent = t("Change password"); $("#uOut").textContent = t("Sign out"); };
  label(); d._label = label;
  d.querySelector(".ddb").onclick = () => { closeMenus(d); d.classList.toggle("open"); };
  if ($("#uUsers")) $("#uUsers").onclick = () => { closeMenus(); (window.goto || (v => { show(v); loaders[v](); }))("users"); };
  $("#uPw").onclick = () => { closeMenus(); location.href = "/login.html?change=1&self=1"; };
  $("#uOut").onclick = async () => { await post("/api/session/logout", {}); location.href = "/login.html"; };
}
const _lc = $("#lang").onchange;
$("#lang").onchange = () => { _lc(); const u = $("#uMenu"); if (u && u._label) u._label(); applyRole(); };

// ---- Settings > Users ----
const sec = document.createElement("section");
sec.id = "v-users"; sec.className = "hidden"; sec.setAttribute("data-dyn", "");
$("main").appendChild(sec);
let USERS = null, U_EDIT = null;
const ROLE_T = {"": "no access", read: "read", full: "full"};
function usersHtml() {
  return `<div class="grid two"><div class="card"><h2>${esc(t("Users"))}</h2><p><button class="btn" id="uNew">${esc(t("New user"))}</button></p>
      <div class="scroll"><table id="uTable"></table></div></div>
    <div class="card"><h2 id="uTitle"></h2>
      <form id="uForm" class="form" onsubmit="return false" autocomplete="off">
        <label>${esc(t("User name"))}</label><input name="username" autocomplete="off">
        <label>${esc(t("Display name"))}</label><input name="display_name">
        <label>${esc(t("E-mail"))}</label><input name="email" type="email">
        <label>${esc(t("Type"))}</label><select name="kind"><option value="internal">${esc(t("Own staff (internal)"))}</option><option value="external">${esc(t("Client staff (external)"))}</option></select>
        <label></label><label style="color:inherit;padding-top:0" data-admin><input type="checkbox" name="is_admin"> ${esc(t("Admin (all clients and global settings)"))}</label>
        <label></label><label style="color:inherit;padding-top:0"><input type="checkbox" name="active" checked> ${esc(t("Active"))}</label>
        <label>${esc(t("Password"))}</label><div><input name="password" type="password" autocomplete="new-password" style="width:100%"><div class="muted" style="font-size:12px" id="uPwHint"></div></div>
        <label>${esc(t("Access per client"))}</label><div><table id="uGrants"></table>
          <div class="muted" style="font-size:12px">${esc(t("Read: views data and reports. Full: also tenants, credentials, schedules, retention, privacy, deletion and users of the client. Pseudonymised: addresses, user names and subjects are masked."))}</div></div>
        <label></label><div class="row"><button type="button" class="btn" id="uSave">${esc(t("Save"))}</button>
          <button type="button" class="btn sec hidden" id="uUnlock">${esc(t("Unlock"))}</button>
          <button type="button" class="btn sec hidden" id="uRevoke">${esc(t("End sessions"))}</button>
          <button type="button" class="btn danger hidden" id="uDel">${esc(t("Delete user"))}</button></div>
      </form><div id="uMsg"></div></div></div>`;
}
function grantsTable(u) {
  const g = Object.fromEntries(((u && u.grants) || []).map(x => [x.client_id, x]));
  $("#uGrants").innerHTML = th(["Client", "Access", ""]) + USERS.clients.map(c => {
    const x = g[c.id] || {};
    return `<tr><td>${esc(c.name)} <span class="muted">${esc(c.id)}</span></td>
      <td><select data-g="${esc(c.id)}">${["", "read", "full"].map(r => `<option value="${r}"${(x.role || "") === r ? " selected" : ""}>${esc(t(ROLE_T[r]))}</option>`).join("")}</select></td>
      <td><label style="white-space:nowrap"><input type="checkbox" data-p="${esc(c.id)}"${x.pseudo ? " checked" : ""}${x.role === "read" ? "" : " disabled"}> ${esc(t("pseudonymised"))}</label></td></tr>`;
  }).join("");
  $("#uGrants").querySelectorAll("select[data-g]").forEach(s => s.onchange = () => {
    const p = $("#uGrants").querySelector(`input[data-p="${CSS.escape(s.dataset.g)}"]`); p.disabled = s.value !== "read"; if (p.disabled) p.checked = false; });
}
function editUser(u) {
  U_EDIT = u ? u.id : null;
  const e = $("#uForm").elements; $("#uForm").reset();
  e.username.value = u ? u.username : ""; e.username.readOnly = !!u;
  e.display_name.value = u ? u.display_name : ""; e.email.value = u ? u.email : "";
  e.kind.value = u ? u.kind : "internal"; e.is_admin.checked = !!(u && u.is_admin); e.active.checked = !u || u.active;
  $("#uPwHint").textContent = u ? t("empty = unchanged; a new password ends the user's sessions") : t("at least {n} characters; the user must change it at the first login", {n: USERS.min_password});
  $("#uTitle").textContent = u ? t("Edit: {n}", {n: u.display_name || u.username}) : t("New user");
  grantsTable(u);
  const can = !u || u.manageable;
  [...e].forEach(x => { if (x.name !== "username") x.disabled = !can; });
  $("#uSave").classList.toggle("hidden", !can);
  $("#uDel").classList.toggle("hidden", !u || !can || u.id === USERS.me);
  $("#uRevoke").classList.toggle("hidden", !u || !can || !u.sessions);
  $("#uUnlock").classList.toggle("hidden", !u || !can || !u.locked);
  note("#uMsg", u && !can ? t("You can only change users of clients where you have full access.") : "", false);
}
function formData() {
  const e = $("#uForm").elements;
  const grants = [...$("#uGrants").querySelectorAll("select[data-g]")].filter(s => s.value).map(s => ({
    client_id: s.dataset.g, role: s.value, pseudo: $("#uGrants").querySelector(`input[data-p="${CSS.escape(s.dataset.g)}"]`).checked }));
  return { id: U_EDIT, username: e.username.value.trim().toLowerCase(), display_name: e.display_name.value, email: e.email.value,
           kind: e.kind.value, is_admin: e.is_admin.checked, active: e.active.checked, password: e.password.value, grants };
}
function grantText(u) {
  if (u.is_admin) return `<b>${esc(t("admin"))}</b>`;
  return u.grants.map(g => `${esc((window.CLIENT_NAME && CLIENT_NAME[g.client_id]) || g.client_id)}: ${esc(t(g.role))}${g.pseudo ? " (" + esc(t("pseudonymised")) + ")" : ""}`).join("<br>") || "–";
}
async function loadUsers() {
  sec.innerHTML = usersHtml();
  const r = await fetch("/api/users", { headers: { "X-ESC-Lang": LANG } });
  USERS = await r.json();
  if (USERS.error) { sec.innerHTML = `<div class="card"><p class="muted">${esc(USERS.error)}</p></div>`; return; }
  const flags = u => [!u.active && t("inactive"), u.locked && t("locked"), u.must_change_pw && t("must change password"), u.kind === "external" && t("External")].filter(Boolean);
  $("#uTable").innerHTML = th(["User", "Access", "Last login"]) + USERS.users.map(u => `<tr class="click" data-u="${u.id}"${u.id === U_EDIT ? ' style="background:#f1f5fb"' : ""}>
      <td><b>${esc(u.display_name || u.username)}</b>${u.id === USERS.me ? ` <span class="muted">(${esc(t("You"))})</span>` : ""}<br><span class="muted">${esc(u.username)}</span>
        ${flags(u).length ? `<br><span class="muted" style="font-size:12px">${esc(flags(u).join(" · "))}</span>` : ""}</td>
      <td>${grantText(u)}</td><td>${u.last_login_at ? esc(dt(u.last_login_at)) : "–"}${u.sessions ? `<br><span class="muted" style="font-size:12px">${esc(t("{n} sessions", {n: u.sessions}))}</span>` : ""}</td></tr>`).join("");
  $("#uTable").querySelectorAll("[data-u]").forEach(tr => tr.onclick = () => { editUser(USERS.users.find(x => x.id === +tr.dataset.u)); loadUsersKeep(); });
  $("#uNew").onclick = () => editUser(null);
  $("#uSave").onclick = async () => { const r = await post("/api/users/save", formData()); if (r.error) return note("#uMsg", r.error, false);
    U_EDIT = r.user.id; await loadUsers(); note("#uMsg", t("Saved."), true); };
  $("#uDel").onclick = async () => { const u = USERS.users.find(x => x.id === U_EDIT); if (!u || !confirm(t("Delete user “{u}”?", {u: u.username}))) return;
    const r = await post("/api/users/delete", {id: u.id}); if (r.error) return note("#uMsg", r.error, false); U_EDIT = null; loadUsers(); };
  $("#uRevoke").onclick = async () => { const r = await post("/api/users/revoke", {id: U_EDIT}); if (r.error) return note("#uMsg", r.error, false);
    await loadUsers(); note("#uMsg", t("Sessions ended."), true); };
  $("#uUnlock").onclick = async () => { const r = await post("/api/users/save", {...formData(), password: "", unlock: true}); if (r.error) return note("#uMsg", r.error, false);
    await loadUsers(); note("#uMsg", t("Saved."), true); };
  editUser(USERS.users.find(x => x.id === U_EDIT) || null);
}
function loadUsersKeep() { document.querySelectorAll("#uTable [data-u]").forEach(tr => tr.style.background = +tr.dataset.u === U_EDIT ? "#f1f5fb" : ""); }
loaders.users = loadUsers;

// Settings menu entry
const menu = document.querySelector(".ctrl .ddm");
if (menu) {
  const b = document.createElement("button"); b.dataset.v = "users"; b.setAttribute("data-full", ""); b.textContent = "Users";
  const ref = menu.querySelector('button[data-v="privacy"]'); (ref ? ref.after(b) : menu.prepend(b));
  b.onclick = () => { closeMenus(); (window.goto || (v => { show(v); loaders[v](); }))("users"); };
  applyLang && applyLang();
}
})();

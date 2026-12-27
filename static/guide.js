// Guided setup of a client and its tenants: every step saves its data and opens the next one by itself.
// Used on its own page (Settings > Add client or tenant) and inside the first-run setup wizard.
// A tenant is saved as inactive after a successful connection test and is activated by the server when the first
// collection ends, so the background worker and the first collection never run at the same time.
(() => {
Object.assign(HR, {
  "Client": "Klijent", "Platform": "Platforma", "Access data": "Pristupni podaci", "Connection test": "Test veze", "Collection and retention": "Prikupljanje i retencija",
  "First collection": "Prvo prikupljanje", "Report": "Izvještaj", "Done": "Gotovo",
  "Who is it for?": "Za koga se dodaje?", "New client": "Novi klijent", "Existing client": "Postojeći klijent",
  "Client name": "Naziv klijenta", "Description (optional)": "Opis (nije obavezno)", "Created from the name; cannot be changed later.": "Nastaje iz naziva; kasnije se ne mijenja.",
  "Which platform do you want to connect?": "Koju platformu spajate?", "Email traffic, spam, phishing and malware (Data Feeds API)": "Promet e-pošte, spam, phishing i malware (Data Feeds API)",
  "Devices, events and incidents (ICDm API)": "Uređaji, događaji i incidenti (ICDm API)", "already connected: {n}": "već spojeno: {n}",
  "Tenant name": "Naziv tenanta", "A portal user with the View Statistics permission.": "Korisnik portala s pravom View Statistics.",
  "Used to recognise look-alike domains.": "Za prepoznavanje sličnih domena.", "saved; leave empty to keep it": "spremljeno; prazno = bez promjene",
  "Test and continue": "Testiraj i nastavi", "Save and continue": "Spremi i nastavi", "Back": "Natrag",
  "Checking the connection with {p}…": "Provjera veze: {p}…", "The connection failed": "Veza nije uspjela", "Connection works. Saving…": "Veza radi. Spremanje…",
  "Correct the data": "Ispravi podatke", "Test again": "Ponovi test", "Save as inactive and continue later": "Spremi kao neaktivno i nastavi kasnije",
  "The next step opens when the test succeeds.": "Sljedeći korak otvara se kad test uspije.",
  "How often should Watchpost collect new data?": "Koliko često Watchpost prikuplja nove podatke?", "Keep details for (days)": "Čuvaj detalje (dana)",
  "The last 7 days are being collected. The next step opens by itself when it is done.": "Prikupljaju se podaci za zadnjih 7 dana. Kad završi, sljedeći korak otvara se sam.",
  "Collected.": "Prikupljeno.", "Starting…": "Pokretanje…", "Collecting…": "Prikupljanje…", "Continue without waiting": "Nastavi bez čekanja",
  "The collection failed": "Prikupljanje nije uspjelo", "Try again": "Pokušaj ponovo", "Automatic collection will keep trying.": "Automatsko prikupljanje pokušavat će i dalje.",
  "The collection was interrupted.": "Prikupljanje je prekinuto.",
  "Send this client a regular report?": "Želite li klijentu slati redovni izvještaj?", "Monthly: previous month, on the 1st at 07:00": "Mjesečno: prošli mjesec, 1. u mjesecu u 07:00",
  "Weekly: previous week, on Monday at 07:00": "Tjedno: prošli tjedan, ponedjeljkom u 07:00", "Recipients": "Primatelji", "Report language": "Jezik izvještaja",
  "empty = the report is only saved": "prazno = izvještaj se samo sprema", "Monthly report": "Mjesečni izvještaj", "Weekly report": "Tjedni izvještaj",
  "Reports go to these addresses automatically, without a further question.": "Izvještaji se na ove adrese šalju automatski, bez dodatnog pitanja.",
  "Automatic sending is off or not configured; the report is saved in the console.": "Automatsko slanje je isključeno ili nije podešeno; izvještaj se sprema u konzoli.",
  "Without a report": "Bez izvještaja", "pseudonymise addresses, user names and subjects": "pseudonimiziraj adrese, korisnička imena i predmete poruka",
  "{c} is connected": "{c} je spojen", "Next report: {d}": "Sljedeći izvještaj: {d}", "No report is scheduled.": "Izvještaj nije zakazan.",
  "Add {p} for this client": "Dodaj {p} za ovog klijenta", "Add another client": "Dodaj sljedećeg klijenta", "Open overview": "Otvori pregled", "Continue setup": "Nastavi postavljanje",
  "Cancel": "Odustani", "Continue later": "Nastavi kasnije", "Unfinished: {n}": "Nedovršeno: {n}", "Start over": "Kreni ispočetka",
  "Enter the client name.": "Upišite naziv klijenta.", "Enter all required data.": "Upišite sve obavezne podatke.", "Select a client.": "Odaberite klijenta.",
  "A tenant with ID “{id}” already exists.": "Tenant s oznakom „{id}” već postoji.",
  "ID: 2-31 characters, lowercase letters, digits and hyphen.": "Oznaka: 2-31 znak, mala slova, brojke i crtica."
});
const sec = document.createElement("section");
sec.id = "v-add"; sec.className = "hidden"; sec.setAttribute("data-dyn", "");
sec.innerHTML = `<div class="setup guide" id="gd"><div class="card su-nav"><ol id="gdSteps"></ol></div>
  <div class="card su-body"><form id="gdForm" onsubmit="return false" autocomplete="off"><div id="gdBody"></div><div id="gdMsg" role="status" aria-live="polite"></div><div class="row su-foot" id="gdFoot"></div></form></div></div>`;
$("main").appendChild(sec);

const STEPS = ["client", "platform", "access", "test", "schedule", "collect", "report", "done"];
const TITLE = {client: "Client", platform: "Platform", access: "Access data", test: "Connection test", schedule: "Collection and retention", collect: "First collection", report: "Report", done: "Done"};
const PF = {esc: "Email Security.cloud", ses: "Symantec Endpoint"};
const LS = "wp-guide", ID = /^[a-z0-9][a-z0-9-]{1,30}$/;
const blank = () => ({step: "client", isNew: true, client: {id: "", name: "", description: "", saved: false}, pf: "", t: null, every: null, ret: "", started: 0, prev: 0, collected: "", job: null});
const newT = () => ({id: "", name: "", user: "", domains: "", region: "eu", note: "", saved: false, hasCred: false, feeds: "all", query: ""});
let G = blank(), SECRET = "", RUN = 0;   // SECRET: password / OAuth value, only in memory until it is saved
const embedded = () => view === "setup";
const admin = () => !window.AUTH_ON || !!(window.ME && ME.is_admin);
const keep = () => { try { if (G.step === "done" || !G.client.saved) localStorage.removeItem(LS); else localStorage.setItem(LS, JSON.stringify(G)); } catch {} };
const draft = () => { try { return JSON.parse(localStorage.getItem(LS) || "null"); } catch { return null; } };
const msg = (x, ok) => note("#gdMsg", x, ok);
const list = pf => pf === "ses" ? WP.ses() : WP.esc();
function slug(name, taken) {
  let s = name.toLowerCase().replace(/đ/g, "d").normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/\b(j\.?\s*)?d\.?\s*[od]\.?\s*(o\.?)?\s*$/i, "")
    .replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 26).replace(/-+$/, "");
  if (s.length < 2) return "";
  const base = s; for (let i = 2; taken.includes(s); i++) s = `${base}-${i}`;
  return s;
}
const go = step => { G.step = step; keep(); render(); (embedded() ? $("#gd") : document.documentElement).scrollIntoView({block: "start"}); };

const field = (label, html, hint) => `<label>${esc(t(label))}</label><div>${html}${hint ? `<div class="muted" style="font-size:12px">${esc(t(hint))}</div>` : ""}</div>`;
const inp = (n, v, x = "") => `<input name="${n}" value="${esc(v || "")}" aria-label="${n}" style="width:100%" ${x}>`;
const el = n => $("#gdForm").elements[n];
const val = n => el(n) ? el(n).value.trim() : "";

function steps() {
  const i = STEPS.indexOf(G.step);
  $("#gdSteps").innerHTML = STEPS.map((k, n) => `<li class="${n === i ? "cur" : ""} ${n < i ? "done" : ""}"${n === i ? ' aria-current="step"' : ""}><span class="n">${n < i ? "✓" : n + 1}</span><span>${esc(t(TITLE[k]))}</span></li>`).join("");
}
// foot: back = step or null, next = [label, handler], extra = html
function foot(back, next, extra) {
  $("#gdFoot").innerHTML = `${back ? `<button type="button" class="btn sec" id="gdBack">${esc(t("Back"))}</button>` : ""}<span style="flex:1"></span>${extra || ""}
    ${G.step === "done" || embedded() ? "" : `<button type="button" class="linkbtn" id="gdStop">${esc(t(G.client.saved ? "Continue later" : "Cancel"))}</button>`}
    ${next ? `<button type="submit" class="btn" id="gdNext">${esc(t(next[0]))}</button>` : ""}`;
  if (back) $("#gdBack").onclick = () => { take(); go(back); };
  if ($("#gdStop")) $("#gdStop").onclick = () => { take(); keep(); RUN++; goto("clients"); };
  $("#gdForm").onsubmit = async e => { e.preventDefault(); if (!next) return; const b = $("#gdNext"); if (b.disabled) return; b.disabled = true;
    try { await next[1](); } catch (x) { msg(x.message, false); } finally { b.disabled = false; } };
}
// typed values survive Back and a language change
function take() {
  if (G.step === "client" && el("name") && !G.client.saved) Object.assign(G.client, {id: val("id").toLowerCase(), name: val("name"), description: val("description")});
  if (G.step === "access" && G.t) { Object.assign(G.t, {id: val("id").toLowerCase(), name: val("name")}, G.pf === "esc" ? {user: val("user"), domains: val("domains")} : {region: val("region"), note: val("note")});
    if (el("secret") && el("secret").value) SECRET = el("secret").value; }
  if (G.step === "schedule" && el("every")) { G.every = +val("every"); G.ret = val("ret"); }
}

const R = {
  client() {
    const cs = WP.clients(), can = admin(); if (!can) G.isNew = false; if (!cs.length) G.isNew = true;
    if (G.client.saved) G.isNew = false;
    const d = draft(), old = d && d.client.id !== G.client.id && cs.some(c => c.id === d.client.id) ? d : null;
    $("#gdBody").innerHTML = `<h2>${esc(t("Who is it for?"))}</h2>
      ${old ? `<div class="setup-bar"><span>${esc(t("Unfinished: {n}", {n: old.client.name + (old.pf ? " · " + PF[old.pf] : "")}))}</span><span style="flex:1"></span><button type="button" class="btn sec" id="gdOld">${esc(t("Continue"))}</button></div>` : ""}
      ${can && cs.length ? `<div class="seg2" role="radiogroup"><label><input type="radio" name="kind" value="new"${G.isNew ? " checked" : ""}> ${esc(t("New client"))}</label><label><input type="radio" name="kind" value="old"${G.isNew ? "" : " checked"}> ${esc(t("Existing client"))}</label></div>` : ""}
      <div class="form">${G.isNew ? field("Client name", inp("name", G.client.name, `placeholder="${esc(t("Company Ltd"))}"`)) + field("ID", inp("id", G.client.id), "Created from the name; cannot be changed later.")
        + field("Description (optional)", `<textarea name="description" rows="3" style="width:100%">${esc(G.client.description)}</textarea>`)
        : field("Client", `<select name="cid">${cs.map(c => `<option value="${esc(c.id)}">${esc(c.name)} (${esc(c.id)})</option>`).join("")}</select>`)}</div>`;
    if (old) $("#gdOld").onclick = () => resume(old);
    $("#gdForm").querySelectorAll("[name=kind]").forEach(r => r.onchange = () => { take(); G.isNew = r.value === "new"; if (G.isNew) G.client = blank().client; render(); });
    if (G.isNew) { let own = !!G.client.id; el("id").oninput = () => own = !!val("id");
      el("name").oninput = () => { if (!own) el("id").value = slug(val("name"), [...cs, ...WP.esc(), ...WP.ses()].map(c => c.id)); }; el("name").focus(); }
    else el("cid").value = cs.some(c => c.id === G.client.id) ? G.client.id : window.CUR_CLIENT || (cs[0] || {}).id;
    foot(null, ["Save and continue", async () => {
      if (G.isNew) {
        take(); const c = G.client;
        if (!c.name) return msg(t("Enter the client name."), false);
        if (!ID.test(c.id)) return msg(t("ID: 2-31 characters, lowercase letters, digits and hyphen."), false);
        const r = await post("/api/clients/save", {id: c.id, name: c.name, description: c.description, is_new: true});
        if (r.error) return msg(r.error, false);
        await WP.reload();
      } else { const c = WP.clients().find(x => x.id === val("cid")); if (!c) return msg(t("Select a client."), false);
        if (c.id !== G.client.id) G.t = null; G.client = {id: c.id, name: c.name, description: c.description || ""}; }
      G.client.saved = true; WP.setClient(G.client.id);
      if (G.pf && !G.t) G.t = newT();
      go(G.pf ? "access" : "platform");
    }]);
  },
  platform() {
    const n = pf => list(pf).filter(x => x.client_id === G.client.id).length;
    const card = (pf, ic, x) => `<button type="button" class="pick ${pf}" data-pf="${pf}"><span class="ic">${ic}</span><span><b>${PF[pf]}</b><small>${esc(t(x))}</small>${n(pf) ? `<small>${esc(t("already connected: {n}", {n: n(pf)}))}</small>` : ""}</span></button>`;
    $("#gdBody").innerHTML = `<h2>${esc(t("Which platform do you want to connect?"))}</h2><p class="muted">${esc(G.client.name)}</p>
      <div class="picks">${card("esc", "ES", "Email traffic, spam, phishing and malware (Data Feeds API)")}${card("ses", "EP", "Devices, events and incidents (ICDm API)")}</div>`;
    $("#gdBody").querySelectorAll("[data-pf]").forEach(b => b.onclick = () => { if (G.pf !== b.dataset.pf || !G.t) { G.pf = b.dataset.pf; G.t = newT(); SECRET = ""; } go("access"); });
    foot("client");
  },
  access() {
    const x = G.t, esc_ = G.pf === "esc";
    if (!x.saved && !x.id) x.id = slug(esc_ ? G.client.id : G.client.id.slice(0, 22) + "-ses", list(G.pf).map(y => y.id));
    if (!x.name) x.name = G.client.name;
    const sec = `<input type="password" name="secret" autocomplete="new-password" style="width:100%" placeholder="${esc(SECRET ? "••••••••" : x.hasCred ? t("saved; leave empty to keep it") : "")}">`;
    $("#gdBody").innerHTML = `<h2>${PF[G.pf]}</h2><p class="muted">${esc(G.client.name)}</p><div class="form">
      ${esc_ ? field("Service user", inp("user", x.user, 'placeholder="svc-datafeed-api@client.com"'), "A portal user with the View Statistics permission.")
          + field("Password", sec, "Stored encrypted (AES-256-GCM). Never displayed.")
          + field("Own domains", inp("domains", x.domains, `placeholder="${esc(t("client.com, client.net"))}"`), "Used to recognise look-alike domains.")
        : field("Region", `<select name="region"><option value="eu">EU (api.sep.eu.securitycloud.symantec.com)</option><option value="us">US (api.sep.securitycloud.symantec.com)</option><option value="in">IN (api.sep.in.securitycloud.symantec.com)</option></select>`)
          + field("OAuth Credentials", sec, "From the console: Integration › Client Applications › ⋯ › Client Secret. Stored encrypted.")
          + field("Note", inp("note", x.note, `placeholder="${esc(t("e.g. Customer ID / Environment ID"))}"`))}
      ${field("Tenant name", inp("name", x.name))}${field("ID", inp("id", x.id, x.saved ? "readonly" : ""), "lowercase letters, digits, hyphen; cannot be changed")}</div>`;
    if (!esc_) el("region").value = x.region;
    foot(x.saved ? null : "platform", ["Test and continue", async () => {
      take();
      if (!x.name || (esc_ && !x.user) || (!SECRET && !x.hasCred)) return msg(t("Enter all required data."), false);
      if (!ID.test(x.id)) return msg(t("ID: 2-31 characters, lowercase letters, digits and hyphen."), false);
      if (!x.saved && list(G.pf).some(y => y.id === x.id)) return msg(t("A tenant with ID “{id}” already exists.", {id: x.id}), false);
      go("test");
    }]);
  },
  test() {
    $("#gdBody").innerHTML = `<h2>${esc(t("Connection test"))}</h2><p><span class="spin">⟳</span> ${esc(t("Checking the connection with {p}…", {p: PF[G.pf]}))}</p>
      <p class="muted">${esc(t("The next step opens when the test succeeds."))}</p>`;
    if (!SECRET && !G.t.hasCred) return go("access");   // reopened later: the password was never stored
    foot("access"); runTest();
  },
  schedule() {
    const esc_ = G.pf === "esc", opts = esc_ ? [5, 30, 60, 180, 360, 720, 1440, 0] : [5, 15, 30, 60, 180, 360, 1440, 0], g = window.retGlobal && retGlobal(esc_ ? "esc_detail" : "ses_detail");
    $("#gdBody").innerHTML = `<h2>${esc(t("How often should Watchpost collect new data?"))}</h2><p class="muted">${PF[G.pf]} · ${esc(G.t.name)}</p><div class="form">
      ${field("Collection frequency", `<select name="every">${opts.map(m => `<option value="${m}">${esc(WP.everyLbl(m))}</option>`).join("")}</select>`)}
      ${field("Keep details for (days)", `<input name="ret" type="number" min="7" max="365" style="width:180px" value="${esc(G.ret)}" placeholder="${esc(g ? t("global ({n} days)", {n: g}) : t("global"))}">`)}</div>`;
    el("every").value = String(G.every ?? (esc_ ? 5 : 15));
    foot("access", ["Save and continue", async () => { take(); const r = await saveTenant(false); if (!r) return; G.started = 0; G.collected = ""; go("collect"); }]);
  },
  collect() {
    $("#gdBody").innerHTML = `<h2>${esc(t("First collection"))}</h2><p>${esc(t("The last 7 days are being collected. The next step opens by itself when it is done."))}</p><div id="gdProg" class="prog"><span class="spin">⟳</span> ${esc(t("Starting…"))}</div>`;
    foot(null, null, `<button type="button" class="btn sec" id="gdSkip">${esc(t("Continue without waiting"))}</button>`);
    $("#gdSkip").onclick = () => { RUN++; go("report"); };
    runCollect();
  },
  report() {
    $("#gdBody").innerHTML = `<h2>${esc(t("Send this client a regular report?"))}</h2><p class="muted">${esc(G.client.name)} · ${PF[G.pf]}</p><div class="form">
      ${field("Schedule", `<div><label><input type="radio" name="freq" value="monthly" checked> ${esc(t("Monthly: previous month, on the 1st at 07:00"))}</label></div><div><label><input type="radio" name="freq" value="weekly"> ${esc(t("Weekly: previous week, on Monday at 07:00"))}</label></div>`)}
      ${field("Recipients", inp("rcpt", "", `placeholder="${esc(t("name@client.com, other@client.com"))}"`), "empty = the report is only saved")}
      ${field("Report language", `<select name="lang"><option value="hr">Hrvatski</option><option value="en">English</option></select>`)}
      ${field("Privacy", `<label><input type="checkbox" name="pseudo" checked> ${esc(t("pseudonymise addresses, user names and subjects"))}</label>`)}</div><p class="muted" id="gdMail"></p>`;
    el("lang").value = LANG;
    const run = RUN;
    fetch(`/api/jobs?${new URLSearchParams({t: G.pf === "esc" ? G.t.id : "", c: G.client.id})}`, { headers: { "X-ESC-Lang": LANG } }).then(r => r.json()).then(d => { const m = d.mail || {};
      if (run === RUN && $("#gdMail")) $("#gdMail").textContent = t(m.configured && m.enabled ? "Reports go to these addresses automatically, without a further question." : "Automatic sending is off or not configured; the report is saved in the console."); }).catch(() => {});
    foot(null, ["Save and continue", async () => {
      const f = $("#gdForm").elements.freq.value, m = f === "monthly";
      const r = await post("/api/jobs/save", {kind: G.pf, tenant_id: G.pf === "esc" ? G.t.id : "", client_id: G.client.id, name: t(m ? "Monthly report" : "Weekly report"), period_kind: m ? "prev_month" : "prev_week",
        freq: f, weekday: 0, monthday: 1, hour: 7, fmt: "both", lang: val("lang"), recipients: val("rcpt"), pseudonymize: el("pseudo").checked ? 1 : 0, enabled: true, in_domains: null, out_domains: null});
      if (r.error) return msg(r.error, false);
      G.job = {next: r.job.next_run_at}; go("done");
    }], `<button type="button" class="btn sec" id="gdNoRep">${esc(t("Without a report"))}</button>`);
    $("#gdNoRep").onclick = () => { G.job = null; go("done"); };
  },
  done() {
    const other = G.pf === "esc" ? "ses" : "esc", has = list(other).some(x => x.client_id === G.client.id);
    $("#gdBody").innerHTML = `<h2>✓ ${esc(t("{c} is connected", {c: G.client.name}))}</h2><ul class="steps"><li>${PF[G.pf]} · ${esc(G.t.name)} · ${esc(WP.everyLbl(G.every ?? 5))}</li>
      ${G.collected ? `<li>${esc(t("First collection"))}: ${esc(G.collected)}</li>` : ""}<li>${esc(G.job ? t("Next report: {d}", {d: dt(G.job.next)}) : t("No report is scheduled."))}</li></ul>
      <div class="row" style="display:flex;gap:8px;flex-wrap:wrap;margin-top:16px">${has ? "" : `<button type="button" class="btn sec" id="gdOther">${esc(t("Add {p} for this client", {p: PF[other]}))}</button>`}
      ${admin() ? `<button type="button" class="btn sec" id="gdAgain">${esc(t("Add another client"))}</button>` : ""}</div>`;
    if ($("#gdOther")) $("#gdOther").onclick = () => { const c = G.client; G = blank(); G.isNew = false; G.client = c; G.pf = other; G.t = newT(); SECRET = ""; go("access"); };
    if ($("#gdAgain")) $("#gdAgain").onclick = () => { G = blank(); SECRET = ""; go("client"); };
    const pf = G.pf;
    foot(null, embedded() ? ["Continue setup", async () => { G = blank(); suAdvance("tenants"); }] : ["Open overview", async () => { G = blank(); goto(pf === "esc" ? "overview" : "ses-overview"); }]);
  }
};
function render() { RUN++; msg(""); steps(); R[G.step](); }

async function saveTenant(active) {
  const x = G.t, esc_ = G.pf === "esc", every = G.every ?? (esc_ ? 5 : 15);
  const body = esc_ ? {id: x.id, name: x.name, client_id: G.client.id, esc_user: x.user, esc_password: SECRET, own_domains: x.domains, feeds: x.feeds, collect_every: every, active: active ? 1 : 0, retention_days: G.ret, is_new: !x.saved}
    : {id: x.id, name: x.name, client_id: G.client.id, region: x.region, credentials: SECRET, collect_every: every, query: x.query, customer_note: x.note, enabled: active, retention_days: G.ret, is_new: !x.saved};
  const r = await postConfirm(esc_ ? "/api/tenants/save" : "/api/ses/save", body);
  if (r.cancelled) return false;
  if (r.error) { msg(r.error, false); return false; }
  x.saved = true; if (SECRET) x.hasCred = true; SECRET = ""; keep(); await WP.reload();
  return true;
}
async function runTest() {
  const run = RUN, x = G.t, esc_ = G.pf === "esc";
  const r = await post(esc_ ? "/api/tenants/test" : "/api/ses/test", esc_ ? {id: x.saved ? x.id : "", client_id: G.client.id, esc_user: x.user, esc_password: SECRET} : {id: x.saved ? x.id : "", client_id: G.client.id, region: x.region, credentials: SECRET});
  if (run !== RUN) return;
  if (r.ok) {
    $("#gdBody").innerHTML = `<h2>${esc(t("Connection test"))}</h2><p class="ok">✓ ${esc(t("Connection works. Saving…"))}</p>`;
    const saved = await saveTenant(false);
    if (run !== RUN) return;
    if (saved) return go("schedule");
    return foot("access");
  }
  $("#gdBody").innerHTML = `<h2>${esc(t("The connection failed"))}</h2><p class="bad">${esc([r.status ? `HTTP ${r.status}` : "", r.message || r.error].filter(Boolean).join(": "))}</p>
    <div style="display:flex;gap:8px;flex-wrap:wrap"><button type="button" class="btn" id="gdFix">${esc(t("Correct the data"))}</button><button type="button" class="btn sec" id="gdRe">${esc(t("Test again"))}</button>
    <button type="button" class="btn sec" id="gdLater">${esc(t("Save as inactive and continue later"))}</button></div>`;
  $("#gdFoot").innerHTML = "";
  $("#gdFix").onclick = () => go("access"); $("#gdRe").onclick = () => render();
  $("#gdLater").onclick = async () => { if (!(await saveTenant(false))) return; G.step = "access"; keep(); G = blank(); if (embedded()) go("client"); else goto(esc_ ? "tenants" : "ses-settings"); };
}
async function runCollect() {
  const run = RUN, esc_ = G.pf === "esc", wait = ms => new Promise(r => setTimeout(r, ms));
  const read = async () => { const d = await (await fetch(esc_ ? "/api/tenants" : "/api/ses/tenants", { headers: { "X-ESC-Lang": LANG } })).json();
    const x = (d.tenants || []).find(y => y.id === G.t.id) || {}, k = esc_ ? x : x.config || {};
    return {x, running: esc_ ? x.running : WP.running(x), at: k.last_collect_at || 0, text: k.last_collect_status || "", ok: esc_ ? !collectErr(k.last_collect_status) : k.last_ok_at >= k.last_collect_at}; };
  const fail = text => { $("#gdProg").innerHTML = `<p class="bad">${esc(t("The collection failed"))}: ${esc(text)}</p><p class="muted">${esc(t("Automatic collection will keep trying."))}</p>
      <button type="button" class="btn sec" id="gdRetry">${esc(t("Try again"))}</button>`; $("#gdSkip").textContent = t("Continue");
    $("#gdRetry").onclick = () => { G.started = 0; keep(); render(); }; };
  try {
    if (!G.started) {
      const s = await read(); if (run !== RUN) return; G.prev = s.at;
      const r = await post(esc_ ? "/api/tenants/collect" : "/api/ses/collect", {id: G.t.id, reset_hours: 168, activate: true});
      if (run !== RUN) return; if (r.error) return fail(r.error);
      G.started = Date.now(); keep();
    }
    for (let idle = 0; ;) {
      await wait(1500); if (run !== RUN || !$("#gdProg")) return;
      let s; try { s = await read(); } catch { continue; }
      if (run !== RUN) return;
      if (s.running) { idle = 0; $("#gdProg").innerHTML = esc_ ? `<span class="spin">⟳</span> ${esc(t("Collecting…"))}` : WP.prog(s.x); continue; }
      if (s.at > G.prev) {
        if (!s.ok) return fail(s.text);
        G.collected = s.text; keep(); await WP.reload(); if (run !== RUN) return;
        $("#gdProg").innerHTML = `<p class="ok">✓ ${esc(t("Collected."))} <span class="muted">${esc(s.text)}</span></p>`;
        await wait(1200); if (run === RUN) go("report"); return;
      }
      if (++idle > 6) return fail(t("The collection was interrupted."));
    }
  } catch (e) { if (run === RUN && $("#gdProg")) fail(e.message); }
}

// a saved draft: continue where the saved data ends
function resume(d) {
  G = Object.assign(blank(), d); SECRET = ""; G.isNew = false;
  if (G.t && !list(G.pf).some(x => x.id === G.t.id)) { G.t.saved = false; G.t.hasCred = false; if (STEPS.indexOf(G.step) > 2) G.step = "access"; }
  render();
}
// opts: {pf, client} new tenant · {} new client · {pf, tenant} unfinished tenant
window.openGuide = (o = {}) => {
  G = blank(); SECRET = "";
  if (o.tenant) {
    const x = list(o.pf).find(y => y.id === o.tenant), k = o.pf === "ses" ? x.config || {} : x, c = WP.clients().find(y => y.id === x.client_id) || {id: x.client_id, name: x.client_id};
    G.isNew = false; G.client = {id: c.id, name: c.name, description: "", saved: true}; G.pf = o.pf; G.every = k.collect_every; G.ret = String((o.pf === "ses" ? k.retention_days : x.retention_days) || "");
    G.t = Object.assign(newT(), {id: x.id, name: x.name, saved: true}, o.pf === "esc" ? {user: x.esc_user || "", domains: (x.own_domains || []).join(", "), feeds: (x.feeds || ["all"]).join(","), hasCred: x.has_password}
      : {region: k.region || "eu", note: k.customer_note || "", query: k.query || "", hasCred: !!k.has_credentials});
    G.step = "access";
  } else if (o.pf) {
    G.pf = o.pf; G.isNew = false; const c = WP.clients().find(y => y.id === o.client);
    if (c) { G.client = {id: c.id, name: c.name, description: c.description || "", saved: true}; G.t = newT(); G.step = "access"; }
    else G.client.id = window.CUR_CLIENT || "";
  }
  window._gdOpen = true; goto("add");
};
// tenants that were saved but never collected
const unfinished = (pf, x) => { const k = pf === "ses" ? x.config || {} : x; return !(pf === "ses" ? k.enabled : x.active) && !k.last_collect_at; };
window.guideResumeBtn = (pf, x) => unfinished(pf, x) ? `<button type="button" class="btn sec gdres" data-gpf="${pf}" data-gid="${esc(x.id)}">${esc(t("Continue setup"))}</button> ` : "";
window.bindGuideResume = root => root.querySelectorAll("[data-gid]").forEach(b => b.onclick = e => { e.stopPropagation(); openGuide({pf: b.dataset.gpf, tenant: b.dataset.gid}); });

loaders.add = async () => {
  await loadRetentionInfo();
  if (!window._gdOpen && G.step === "client" && !G.client.name) { const d = draft(); if (d && d.client.saved && WP.clients().some(c => c.id === d.client.id) && d.step === "collect") return resume(d); }
  window._gdOpen = false;
  if (G.step === "done" && !embedded()) G = blank();
  render();
};
const _show = show;
show = v => { if (v !== "add" && v !== "setup") { if (view === "add" || view === "setup") take(); RUN++; } _show(v); };
const _lang = $("#lang").onchange;
$("#lang").onchange = () => { if (view === "add" || view === "setup") take(); _lang(); };
applyLang();   // texts of the page whose translations were registered by the later scripts
})();

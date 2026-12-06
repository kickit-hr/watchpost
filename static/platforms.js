// Lijeva bočna traka s platformama + Symantec Endpoint (SES) stranice + Sve platforme.
// Učitava se nakon glavne skripte u index.html i koristi njezine pomoćne funkcije ($, t, esc, dt, nf, th, bars, show, loaders...).
(() => {
Object.assign(EN, {
  "sigurnosni pregled": "security briefing", "zadnja 24 h": "last 24 h", "svi tenanti klijenta": "all client tenants",
  "Stanje razdoblja": "Period status", "U redu": "All clear", "Traži pažnju": "Needs attention", "Kritično": "Critical",
  "nema stavki za akciju": "nothing to act on", "{n} stavki za akciju": "{n} items to act on",
  "otvorenih Endpoint incidenata": "open Endpoint incidents", "kritičnih": "critical", "Incidenti →": "Incidents →",
  "uređaja offline": "devices offline", "sa zastarjelim agentom": "with an outdated agent", "Uređaji →": "Devices →",
  "Email: {n} prijetnji (malware + phishing), {a} pogođenih primatelja": "Email: {n} threats (malware + phishing), {a} affected recipients",
  "praćenje": "watch", "Nijedna platforma nije spojena za ovog klijenta.": "No platform is connected for this client.", "Postavke →": "Settings →",
  "poruka ukupno": "messages total", "pogođenih primatelja": "affected recipients", "click-time klikova": "click-time clicks",
  "detekcija (major+)": "detections (major+)", "otvorenih incidenata": "open incidents", "uređaja · {n} offline": "devices · {n} offline",
  "Prijetnje po danu": "Threats per day", "email + endpoint · spam prigušen": "email + endpoint · spam muted",
  "Endpoint kritično": "Endpoint critical", "Endpoint visoko": "Endpoint high",
  "Najčešće mete i prijetnje": "Top targets and threats", "po platformi": "per platform", "događaja": "events",
  "Email · najviše ciljani primatelji": "Email · most targeted recipients", "Endpoint · najčešće prijetnje": "Endpoint · top threats",
  "Nema prijetnji u razdoblju.": "No threats in this period.",
  "svi izvori · najnoviji prvi": "all sources · newest first", "Izvor": "Source",
  "{m} min": "{m} min", "{h} h {m} min": "{h} h {m} min", "{d} d": "{d} d",
});
Object.assign(EN, {
  "Klijent": "Client", "Pregled": "Overview", "Platforme": "Platforms", "Zajedničko": "Shared", "Sve platforme": "All platforms",
  "sažetak": "summary", "Izvještaji": "Reports",
  "Postavke": "Settings", "klijenti, API, slanje": "clients, API, sending", "uskoro": "soon", "nije spojeno": "not connected",
  "zadnje: {x}": "last: {x}", "prije {n} min": "{n} min ago", "prije {n} h": "{n} h ago", "prije {n} d": "{n} d ago", "upravo": "just now",
  "Symantec Endpoint": "Symantec Endpoint", "Događaji": "Events", "Incidenti": "Incidents", "Uređaji": "Devices", "Status": "Status",
  "Klijenti": "Clients", "{n} · sigurnosni sažetak": "{n} · security summary",
  "Zadnjih {d} dana · podaci iz svih spojenih platformi": "Last {d} days · data from all connected platforms",
  "Zadnja 24 h · podaci iz svih spojenih platformi": "Last 24 h · data from all connected platforms",
  "Spojeno": "Connected", "Nije spojeno": "Not connected", "poruka": "messages", "malware + phishing": "malware + phishing",
  "spam": "spam", "click-time": "click-time", "otvoreni incidenti": "open incidents", "detekcije": "detections",
  "uređaja / {n} offline": "devices / {n} offline", "zastarjeli agent": "outdated agent", "alerti": "alerts", "uređaji": "devices",
  "Otvori Email Security →": "Open Email Security →", "Otvori Endpoint →": "Open Endpoint →",
  "Dodaj SES API vjerodajnicu →": "Add SES API credentials →", "Dodaj API vjerodajnicu u Postavkama": "Add API credentials in Settings",
  "Najnovije po svim platformama": "Latest across all platforms", "Platforma": "Platform", "Događaj": "Event", "Objekt": "Object",
  "Ozbiljnost": "Severity", "Vrijeme": "Time", "Email": "Email", "Endpoint": "Endpoint", "visoka": "high", "srednja": "medium", "niska": "low",
  "Nema podataka za odabrano razdoblje.": "No data for the selected period.",
  "Ukupno događaja": "Total events", "Detekcije (major+ ili prijetnja)": "Detections (major+ or threat)", "Otvoreni incidenti": "Open incidents",
  "Uređaji": "Devices", "Offline": "Offline", "Rizični uređaji": "At-risk devices", "Zastarjeli agent": "Outdated agent",
  "Događaji po danu i ozbiljnosti": "Events by day and severity", "Najčešće prijetnje": "Top threats",
  "Uređaji s najviše događaja (minor+)": "Devices with most events (minor+)", "Korisnici s najviše događaja (minor+)": "Users with most events (minor+)",
  "Vrste događaja": "Event types", "Vrsta": "Type", "Broj": "Count", "Najnoviji incidenti": "Latest incidents",
  "Kritično": "Critical", "Visoko": "Major", "Srednje": "Minor", "Info": "Info",
  "Zadnje prikupljanje: {d} · {s}": "Last collection: {d} · {s}", "Podaci do: {d}": "Data up to: {d}",
  "Event-search kvota ovaj sat: {u} / {b} (lokalni limit, klijent ukupno ima 500/h)": "Event-search quota this hour: {u} / {b} (local limit, client total is 500/h)",
  "Symantec Endpoint nije spojen za ovog klijenta. Dodajte OAuth Credentials u Symantec Endpoint › Postavke.":
    "Symantec Endpoint is not connected for this client. Add the OAuth Credentials in Symantec Endpoint › Settings.",
  "Nema SES podataka. Kliknite Prikupi sada u Symantec Endpoint › Postavke.": "No SES data. Click Collect now in Symantec Endpoint › Settings.",
  "Pretraga (uređaj, korisnik, prijetnja, datoteka, SHA-256)": "Search (device, user, threat, file, SHA-256)",
  "Sve ozbiljnosti": "All severities", "Minor i više": "Minor and above", "Major i više": "Major and above", "Critical i više": "Critical and above",
  "Traži": "Search", "Uređaj": "Device", "Korisnik": "User", "Prijetnja / datoteka": "Threat / file", "Značajka": "Feature",
  "{n} događaja": "{n} events", ", prikazano 500": ", showing 500",
  "Otvoreni": "Open", "Kreirani u razdoblju": "Created in period", "Svi": "All", "Ref": "Ref", "Stanje": "State", "Prioritet": "Priority",
  "Sažetak": "Summary", "Zaključak": "Conclusion", "Promijenjeno": "Modified", "Kreirano": "Created",
  "Incidenti nisu dostupni: aplikacija nema prava ili klijent nema SES Complete licencu.":
    "Incidents not available: the application has no permission or the client has no SES Complete licence.",
  "Svi uređaji": "All devices", "Samo offline": "Offline only", "Zastarjeli agent": "Outdated agent", "Rizični": "At risk",
  "Naziv": "Name", "OS": "OS", "Grupa": "Group", "Agent": "Agent", "Online": "Online", "Zadnji kontakt": "Last seen",
  "Događaji (minor+)": "Events (minor+)", "Najnovija verzija agenta: {v}": "Newest agent version: {v}", "da": "yes", "ne": "no",
  "Symantec Endpoint (SES) API": "Symantec Endpoint (SES) API", "Regija": "Region", "OAuth Credentials": "OAuth Credentials",
  "Iz konzole: Integration › Client Applications › ⋯ › Client Secret. Sprema se šifrirano.": "From the console: Integration › Client Applications › ⋯ › Client Secret. Stored encrypted.",
  "Dohvaćanje": "Collection", "Lucene filtar": "Lucene filter", "prazno = svi događaji": "empty = all events",
  "Napomena": "Note", "npr. Customer ID / Environment ID": "e.g. Customer ID / Environment ID",
  "Prikupljati SES podatke": "Collect SES data", "Testiraj vezu": "Test connection", "Spremi": "Save", "Prikupi sada": "Collect now",
  "Ukloni vjerodajnicu": "Remove credentials", "bez reseta": "no reset", "reset 24 h": "reset 24 h", "reset 3 dana": "reset 3 days",
  "reset 7 dana": "reset 7 days", "reset 30 dana": "reset 30 days", "Prvo spremite klijenta.": "Save the client first.",
  "Spremljeno.": "Saved.", "Provjeravam vezu…": "Checking connection…", "Status se osvježava.": "Status refreshes.",
  "Ukloniti SES vjerodajnicu za ovog klijenta? Prikupljeni podaci ostaju.": "Remove the SES credentials for this client? Collected data stays.",
  "•••••••• (prazno = bez promjene)": "•••••••• (empty = no change)", "zalijepite vrijednost": "paste the value",
  "svakih {n} min": "every {n} min", "svaki sat": "every hour", "svaka 3 sata": "every 3 hours", "svakih 6 sati": "every 6 hours",
  "svaka 24 sata": "every 24 hours", "ručno": "manual", "spremljena": "saved", "nema": "none",
  "Zadnje SES prikupljanje: {d} · {s}": "Last SES collection: {d} · {s}", "SES: nije podešeno": "SES: not configured",
  "Incidenti: {s}": "Incidents: {s}", "SES Complete nije dostupan": "SES Complete not available",
  "Kvota: event-search najviše {b}/h iz ove aplikacije (klijent dijeli 500/h sa SIEM-om i drugim alatima).":
    "Quota: event-search at most {b}/h from this app (the client shares 500/h with SIEM and other tools).",
  "Slanje maila": "Outgoing mail", "Symantec Endpoint klijenti": "Symantec Endpoint clients", "Vjerodajnica": "Credentials",
  "Zadnje prikupljanje": "Last collection", "U bazi": "In database", "Podesi": "Set up", "Uredi": "Edit", "neaktivan": "inactive",
  "događaja": "events", "inc.": "inc.", "uređ.": "dev.", "Klijenti se dodaju u Postavke › Klijenti.": "Clients are added in Settings › Clients.",
  "U tijeku": "Running", "događaja dohvaćeno": "events fetched", "novih": "new", "zahtjeva": "requests", "prozor": "window",
  "dovršeno do": "completed up to", "ažurirano": "updated", "prekinuto": "interrupted", "još nije prikupljano": "not collected yet",
  "događaja u ovom prolazu": "events in this run", "događaja u bazi": "events in database", "novih u ovom prolazu": "new in this run",
  "novih u zadnja 24 h": "new in the last 24 h", "incidenata": "incidents", "uređaja": "devices", "event-search ovaj sat": "event-search this hour",
  "token": "token", "događaji": "events", "incidenti": "incidents", "gotovo": "done", "Aktivan": "Active", "Uredi: {n}": "Edit: {n}", "Nema klijenata.": "No clients.", "Symantec CBX": "Symantec CBX", "Carbon Black": "Carbon Black", "Sirovi zapis": "Raw record", "Detalji": "Details",
  "Datoteka": "File", "Putanja": "Path", "Poruka sustava": "Message", "Ishod": "Disposition",
  "Izvještaji su zasad samo za Email Security.cloud.": "Reports currently cover Email Security.cloud only.",
  "Novi ESC tenant": "New ESC tenant", "Email Security tenanti": "Email Security tenants", "Symantec Endpoint tenanti": "Symantec Endpoint tenants",
  "Tenant": "Tenant", "Opis": "Description", "Novi klijent": "New client", "Novi SES tenant": "New SES tenant", "Obriši klijenta": "Delete client",
  "Obriši tenant": "Delete tenant", "Oznaka": "ID", "mala slova, brojke, crtica; ne mijenja se": "lowercase letters, digits, hyphen; cannot be changed",
  "Opći opis klijenta: djelatnost, kontakt, ugovor, napomene.": "General description of the client: business, contact, contract, notes.",
  "Klijent nema Email Security tenant.": "This client has no Email Security tenant.",
  "Dodajte ga u Postavke › Email Security tenanti.": "Add one in Settings › Email Security tenants.",
  "Dodaj Email Security tenant": "Add Email Security tenant", "Dodaj SES tenant": "Add SES tenant",
  "{n} tenanta": "{n} tenants", "Klijent „{n}”": "Client “{n}”", "Svi tenanti klijenta": "All tenants of the client",
  "Brisanje SES tenanta „{id}” briše šifriranu vjerodajnicu i prikupljene SES podatke tog tenanta. Ne može se poništiti.":
    "Deleting SES tenant “{id}” removes its encrypted credentials and its collected SES data. This cannot be undone.",
  "Za potvrdu upišite oznaku tenanta:": "To confirm, type the tenant ID:", "Za potvrdu upišite oznaku klijenta:": "To confirm, type the client ID:",
  "Brisanje klijenta „{id}”. Klijent ne smije imati tenante.": "Deleting client “{id}”. The client must have no tenants.",
  "Tenant „{id}” je obrisan.": "Tenant “{id}” has been deleted.", "Klijent „{id}” je obrisan.": "Client “{id}” has been deleted.",
  "Klijent i njegovi tenanti": "Client and its tenants", "Tenanti": "Tenants", "SES tenant": "SES tenant",
  "Klijenti se definiraju u Postavke › Klijenti; tenant se ovdje veže uz jednog klijenta.": "Clients are defined in Settings › Clients; here a tenant is linked to one client.",
  "Nema SES tenanata.": "No SES tenants.", "Izmjene su spremljene.": "Changes saved.",
});
const TYPES = {1: "Application Log", 3: "Update", 4: "Policy Change", 5: "File Reputation", 20: "User Session Audit", 21: "Entity Audit",
  8000: "User Session Activity", 8001: "Process Activity", 8002: "Module Activity", 8003: "File Activity", 8007: "Host Network Activity",
  8020: "Scan", 8021: "Unscannable File", 8025: "Boot Record Detection", 8026: "User Session Detection", 8027: "Process Detection",
  8028: "Module Detection", 8029: "Memory Detection", 8030: "Kernel Detection", 8031: "File Detection", 8032: "Registry Key Detection",
  8033: "Registry Value Detection", 8037: "Host Network Traffic Detection", 8038: "Peripheral Device Detection", 8040: "Host Network Detection",
  8050: "Network Detection", 8061: "Entity Change", 8070: "Compliance Scan", 8071: "Compliance", 8075: "Incident Creation",
  8076: "Incident Update", 8077: "Incident Closure", 8101: "Process Remediation", 8103: "File Remediation", 8119: "Unsuccessful Remediation"};
const typeName = r => r.type_name || TYPES[r.type_id] || (r.type_id != null ? `type ${r.type_id}` : "");
const sevLvl = s => s >= 5 ? "critical" : s === 4 ? "major" : s === 3 ? "minor" : "info";
const SEVTXT = {critical: "Kritično", major: "Visoko", minor: "Srednje", info: "Info"};
const sevTag = s => { const l = sevLvl(s ?? 0); return `<span class="lvl ${l}">${esc(t(SEVTXT[l]))}</span>`; };
const SEVCOL = {critical: "--sev-crit", major: "--sev-major", minor: "--sev-minor", info: "--sev-info"};
const STATE = {1: "New", 2: "In progress", 3: "On hold", 4: "Resolved", 5: "Closed"};
const PRIO = {1: "Low", 2: "Medium", 3: "High"};
const ago = ts => { if (!ts) return ""; const m = Math.max(0, Math.round((Date.now() / 1000 - ts) / 60));
  return m < 1 ? t("upravo") : m < 60 ? t("prije {n} min", {n: m}) : m < 2880 ? t("prije {n} h", {n: Math.round(m / 60)}) : t("prije {n} d", {n: Math.round(m / 1440)}); };
const sesApi = async (p, extra) => { const r = await fetch(`/api/ses/${p}?${params({s: SES_T(), c: CUR || "", ...(extra || {})})}`, { headers: { "X-ESC-Lang": LANG } }); return r.json(); };
const goto = v => { show(v); loaders[v](); };

// ---------------- platforme i pogledi ----------------
const ESC_VIEWS = ["overview", "threats", "clicks", "auth", "search", "quarantine", "top"];
const PF_OF = v => ESC_VIEWS.includes(v) ? "esc" : v.startsWith("ses-") && v !== "ses-settings" ? "ses" : v === "home" ? "all"
  : v === "report" ? "reports" : "settings";
const TITLE = {all: "Sve platforme", esc: "Email Security.cloud", ses: "Symantec Endpoint", reports: "Izvještaji", settings: "Postavke"};
const NAV = {all: [["home", "Pregled"]], ses: [["ses-overview", "Pregled"], ["ses-events", "Događaji"], ["ses-incidents", "Incidenti"], ["ses-devices", "Uređaji"], ["ses-settings", "Postavke"]],
  reports: [["report", "Izvještaji"]],
  settings: [["clients", "Klijenti"], ["tenants", "Email Security tenanti"], ["ses-settings", "Symantec Endpoint tenanti"], ...(loaders.mail ? [["mail", "Slanje maila"]] : []), ["status", "Status"]]};
let PF = "all", SESTEN = [], CLIENTS = [], CUR = null, SES_BUDGET = 200;
try { CUR = localStorage.getItem("esc-client"); } catch {}
const SETTINGS_VIEWS = ["clients", "tenants", "ses-settings", "mail", "status"];
const cl = () => CLIENTS.find(c => c.id === CUR) || null;
const escOfClient = () => (TENANTS || []).filter(x => x.client_id === CUR);
const sesOfClient = () => SESTEN.filter(x => x.client_id === CUR);
const SES_T = () => ($("#sesTen") && $("#sesTen").value) || "";
const hasEsc = () => !!TEN() && escOfClient().some(x => x.id === TEN());
window.fillClientSelect = (sel, val) => { sel.innerHTML = CLIENTS.map(c => `<option value="${esc(c.id)}">${esc(c.name)} (${esc(c.id)})</option>`).join("");
  sel.value = CLIENTS.some(c => c.id === val) ? val : (CUR || (CLIENTS[0] || {}).id || ""); };
Object.defineProperty(window, "CUR_CLIENT", { get: () => CUR });

// postojeći ESC izbornik dobiva oznaku platforme; novi gumbi idu u isti <nav>
[...$("#nav").children].forEach(el => el.dataset.pf = "esc");
const navExtra = document.createElement("span");
navExtra.id = "navPf"; navExtra.style.display = "contents"; navExtra.setAttribute("data-dyn", "");
$("#nav").appendChild(navExtra);

function renderNav() {
  [...$("#nav").children].forEach(el => { if (el.dataset.pf === "esc") el.classList.toggle("hidden", PF !== "esc"); });
  navExtra.innerHTML = (NAV[PF] || []).map(([v, l]) => `<button data-v="${v}" class="${v === view ? "on" : ""}">${esc(t(l))}</button>`).join("");
  navExtra.querySelectorAll("button").forEach(b => b.onclick = () => { closeMenus(); goto(b.dataset.v); });
  $("#pfTitle").textContent = t(TITLE[PF]);
  document.title = t(TITLE[PF]) + " · Watchpost";
}

function sideItem(v, ic, cls, title, sub, dot, off) {
  return `<button class="it${off ? " off" : ""}${!off && PF_OF(view) === PF_OF(v) ? " on" : ""}" ${off ? "disabled" : `data-go="${v}"`}>
    <span class="ic ${cls}">${ic}</span><span class="tx"><b>${esc(t(title))}</b>${sub ? `<small>${esc(sub)}</small>` : ""}</span>${dot || ""}</button>`;
}
const escBad = x => x.last_collect_status && /greška|error|401|403|mrežna/i.test(x.last_collect_status);
function worstDot(items) {
  if (!items.length) return "";
  const lvl = items.map(x => x.bad ? 2 : x.ok ? 0 : 1).reduce((a, b) => Math.max(a, b), 0);
  return `<span class="dot ${["ok", "warn", "bad"][lvl]}"></span>`;
}
function renderSide() {
  const now = Date.now() / 1000, e = escOfClient(), ss = sesOfClient().filter(x => x.config && x.config.configured);
  const escDot = worstDot(e.filter(x => x.esc_user).map(x => ({bad: escBad(x), ok: x.last_collect_at && now - x.last_collect_at < 3 * 3600})));
  const sesDot = worstDot(ss.map(x => ({bad: x.config.last_collect_status && !x.config.last_ok_at, ok: x.config.last_ok_at && now - x.config.last_ok_at < 3 * 3600})));
  const lastE = Math.max(0, ...e.map(x => x.last_collect_at || 0)), lastS = Math.max(0, ...ss.map(x => x.config.last_collect_at || 0));
  const side = $("#side");
  if (!side.dataset.built) {
    side.innerHTML = `<div class="logo"><img src="watchpost-logo.svg" alt=""><span class="brand">Watchpost</span></div>
      <div class="grp" data-l="Klijent"></div><div class="tsel" id="sideTen"><select id="clientSel"></select><div class="one hidden" id="sideTenOne"></div></div>
      <div class="grp" data-l="Pregled"></div><div id="sideA"></div>
      <div class="grp" data-l="Platforme"></div><div id="sideB"></div>
      <div class="grp" data-l="Zajedničko"></div><div id="sideC"></div>
      <div class="spacer"></div><div id="sideD"></div>`;
    side.dataset.built = "1";
    side.addEventListener("click", ev => { const b = ev.target.closest("[data-go]"); if (b) goto(b.dataset.go); });
    $("#clientSel").onchange = () => setClient($("#clientSel").value);
  }
  side.querySelectorAll(".grp").forEach(g => g.textContent = t(g.dataset.l));
  const many = CLIENTS.length > 1, c = cl();
  $("#clientSel").innerHTML = CLIENTS.map(x => `<option value="${esc(x.id)}">${esc(x.name)}</option>`).join(""); if (CUR) $("#clientSel").value = CUR;
  $("#clientSel").classList.toggle("hidden", !many);
  $("#sideTenOne").classList.toggle("hidden", many);
  $("#sideTenOne").textContent = c ? c.name : "";
  const sub = (n, last, on) => !on ? t("nije spojeno") : (n > 1 ? t("{n} tenanta", {n}) + (last ? " · " : "") : "") + (last ? t("zadnje: {x}", {x: ago(last)}) : "");
  $("#sideA").innerHTML = sideItem("home", "⌂", "", "Sve platforme", t("sažetak"));
  $("#sideB").innerHTML =
    sideItem("overview", "ES", "esc", "Email Security.cloud", sub(e.length, lastE, e.some(x => x.esc_user)), escDot) +
    sideItem("ses-overview", "EP", "ses", "Symantec Endpoint", sub(ss.length, lastS, ss.length > 0), sesDot) +
    sideItem("", "CB", "cbx", "Symantec CBX", "Carbon Black", `<span class="soon">${esc(t("uskoro"))}</span>`, true);
  $("#sideC").innerHTML = sideItem("report", "▤", "", "Izvještaji", "");
  $("#sideD").innerHTML = sideItem("clients", "⚙", "", "Postavke", t("klijenti, API, slanje"));
}
async function loadClients() {
  try { const d = await (await fetch("/api/clients", { headers: { "X-ESC-Lang": LANG } })).json(); CLIENTS = d.clients || []; } catch {}
  if (!CLIENTS.some(c => c.id === CUR)) {
    const tn = (TENANTS || []).find(x => x.id === TEN());
    CUR = (tn && tn.client_id) || (CLIENTS[0] || {}).id || null;
  }
  window.CLIENT_NAME = Object.fromEntries(CLIENTS.map(c => [c.id, c.name]));
}
async function refreshSes() {
  try { const d = await (await fetch("/api/ses/tenants", { headers: { "X-ESC-Lang": LANG } })).json(); SESTEN = d.tenants || []; SES_BUDGET = d.budget_es || 200; } catch {}
  fillSesTen(); renderSide();
}
// ESC tenant u zaglavlju: samo tenanti odabranog klijenta
function applyClientFilter() {
  const sel = $("#tenant"), list = escOfClient();
  let cur = sel.value; try { cur = localStorage.getItem("esc-tenant") || cur; } catch {}
  sel.innerHTML = list.map(x => `<option value="${esc(x.id)}">${esc(x.name)}</option>`).join("");
  if (list.some(x => x.id === cur)) sel.value = cur;
  updateCtrl();
}
function fillSesTen() {
  const sel = $("#sesTen"), list = sesOfClient(), cur = sel.value || (() => { try { return localStorage.getItem("esc-ses-tenant"); } catch { return ""; } })();
  sel.innerHTML = list.map(x => `<option value="${esc(x.id)}">${esc(x.name)}</option>`).join("");
  if (list.some(x => x.id === cur)) sel.value = cur;
  updateCtrl();
}
function updateCtrl() {
  const pf = PF_OF(view);
  $("#tenant").classList.toggle("hidden", !(pf === "esc" || view === "report") || escOfClient().length < 2);
  $("#sesTen").classList.toggle("hidden", pf !== "ses" || sesOfClient().length < 2);
}
async function setClient(id) {
  CUR = id; try { localStorage.setItem("esc-client", id); } catch {}
  applyClientFilter(); fillSesTen();
  try { localStorage.setItem("esc-tenant", TEN()); } catch {}
  $("#dom").value = ""; await loadDomFilter().catch(() => {});
  if (view === "report" && hasEsc()) resetReportForm();
  show(view); loaders[view]();
}
const sesTenSel = document.createElement("select");
sesTenSel.id = "sesTen"; sesTenSel.className = "hidden"; sesTenSel.title = "Symantec Endpoint tenant"; sesTenSel.setAttribute("data-not", "");
$("#tenant").after(sesTenSel);
sesTenSel.onchange = () => { try { localStorage.setItem("esc-ses-tenant", SES_T()); } catch {}; loaders[view](); };

// ---------------- sekcije (HTML se gradi u JS-u zbog prijevoda) ----------------
const SECTIONS = {
  home: () => `<div class="hhead"><h2 id="hTitle"></h2><span class="per" id="hSub"></span></div>
    <section class="verdict" id="hVerdict"></section>
    <div class="ledger" id="hLedger"></div>
    <div class="grid home3"><div class="card"><div class="ph"><h2>${t("Prijetnje po danu")}</h2><span>${t("email + endpoint · spam prigušen")}</span></div>
        <div class="pb"><div><canvas id="hTs"></canvas></div></div></div>
      <div class="card"><div class="ph"><h2>${t("Najčešće mete i prijetnje")}</h2><span>${t("po platformi")}</span></div><div id="hTop"></div></div></div>
    <div class="card hEvents"><div class="ph"><h2>${t("Događaji")}</h2><span>${t("svi izvori · najnoviji prvi")}</span></div><div class="scroll" style="max-height:560px"><table id="hLatest"></table></div></div>`,
  "ses-overview": () => `<div class="banner hidden" id="sBanner"></div><div class="grid kpis" id="sKpis"></div>
    <div class="card"><h2>${t("Događaji po danu i ozbiljnosti")}</h2><div style="height:280px"><canvas id="sTs"></canvas></div><div class="statusline" id="sStat"></div><div class="statusline" id="sProg" style="margin-top:4px"></div></div>
    <div class="grid two"><div class="card"><h2>${t("Najčešće prijetnje")}</h2><div id="sThreats"></div></div>
      <div class="card"><h2>${t("Vrste događaja")}</h2><div class="scroll" style="max-height:300px"><table id="sTypes"></table></div></div></div>
    <div class="grid two"><div class="card"><h2>${t("Uređaji s najviše događaja (minor+)")}</h2><div id="sTopDev"></div></div>
      <div class="card"><h2>${t("Korisnici s najviše događaja (minor+)")}</h2><div id="sTopUsr"></div></div></div>
    <div class="card"><h2>${t("Najnoviji incidenti")}</h2><div class="scroll"><table id="sInc"></table></div></div>`,
  "ses-events": () => `<div class="card toolbar"><input id="eQ" placeholder="${esc(t("Pretraga (uređaj, korisnik, prijetnja, datoteka, SHA-256)"))}">
      <select id="eSev"><option value="">${t("Sve ozbiljnosti")}</option><option value="3">${t("Minor i više")}</option><option value="4">${t("Major i više")}</option><option value="5">${t("Critical i više")}</option></select>
      <button class="btn" id="eGo">${t("Traži")}</button><span class="count" id="eCount"></span></div>
    <div class="card"><div class="scroll"><table id="eTable"></table></div></div>`,
  "ses-incidents": () => `<div class="card toolbar"><select id="iState"><option value="open">${t("Otvoreni")}</option><option value="period">${t("Kreirani u razdoblju")}</option><option value="all">${t("Svi")}</option></select>
      <span class="count" id="iCount"></span></div><div id="iNote"></div>
    <div class="card"><div class="scroll"><table id="iTable"></table></div></div>`,
  "ses-devices": () => `<div class="card toolbar"><select id="dF"><option value="all">${t("Svi uređaji")}</option><option value="offline">${t("Samo offline")}</option>
      <option value="outdated">${t("Zastarjeli agent")}</option><option value="risk">${t("Rizični")}</option></select><span class="muted" id="dNewest"></span><span class="count" id="dCount"></span></div>
    <div class="card"><div class="scroll"><table id="dTable"></table></div></div>`,
  "ses-settings": () => sesSettingsHtml(),
  clients: () => clientsHtml(),
  noesc: () => `<div class="card"><h2>${esc(t("Klijent nema Email Security tenant."))}</h2><p class="muted">${esc(t("Dodajte ga u Postavke › Email Security tenanti."))}</p>
    <button class="btn" id="noescAdd">${esc(t("Dodaj Email Security tenant"))}</button></div>`,
};
function buildSections() {
  for (const [v, f] of Object.entries(SECTIONS)) {
    let s = document.getElementById("v-" + v);
    if (!s) { s = document.createElement("section"); s.id = "v-" + v; s.className = "hidden"; s.setAttribute("data-dyn", ""); $("main").appendChild(s); }
    s.innerHTML = f();
  }
  document.querySelectorAll("[data-go2]").forEach(b => b.onclick = () => goto(b.dataset.go2));
  $("#eGo").onclick = loadSesEvents; $("#eQ").onkeydown = e => { if (e.key === "Enter") loadSesEvents(); };
  bindSesForm(); bindClientForm();
  $("#noescAdd").onclick = () => { goto("tenants"); newTenant(); };
  $("#eSev").onchange = loadSesEvents; $("#iState").onchange = loadSesIncidents; $("#dF").onchange = loadSesDevices;
}

const sesMissing = (el, s) => {
  const b = $(el);
  if (!s.config || !s.config.configured) { b.classList.remove("hidden"); b.innerHTML = esc(t("Symantec Endpoint nije spojen za ovog klijenta. Dodajte OAuth Credentials u Symantec Endpoint › Postavke.")) + ` <button class="linkbtn" data-go2="ses-settings">${esc(t("Postavke"))} →</button>`; }
  else if (!s.events && !s.devices) { b.classList.remove("hidden"); b.textContent = t("Nema SES podataka. Kliknite Prikupi sada u Symantec Endpoint › Postavke."); }
  else b.classList.add("hidden");
  b.querySelectorAll("[data-go2]").forEach(x => x.onclick = () => goto("ses-settings"));
};
const evTable = (el, rows) => {
  $(el).innerHTML = th(["Vrijeme", "Ozbiljnost", "Vrsta", "Uređaj", "Korisnik", "Prijetnja / datoteka", "Značajka"]) +
    rows.map(r => `<tr class="click" data-u="${esc(r.uuid)}">${tdt(r.ts)}<td>${sevTag(r.severity_id)}</td>${tdx(typeName(r))}${tdx(r.device_name)}${tdx(r.user_name)}
      ${tdx(r.threat_name || r.file_name || r.message || "", 1)}${tdx(r.feature_name)}</tr>`).join("");
  $(el).querySelectorAll("tr.click").forEach(tr => tr.onclick = () => openSesEvent(tr.dataset.u));
};
const incTable = (el, rows) => {
  $(el).innerHTML = th(["Ref", "Kreirano", "Promijenjeno", "Stanje", "Ozbiljnost", "Prioritet", "Sažetak", "Uređaji"]) +
    rows.map(r => `<tr class="click" data-u="${esc(r.uid)}"><td>${esc(r.ref ?? "")}</td>${tdt(r.created)}${tdt(r.modified)}<td>${esc(STATE[r.state_id] || r.state_id || "")}</td>
      <td>${sevTag(r.severity_id)}</td><td>${esc(PRIO[r.priority_id] || r.priority_id || "")}</td>${tdx(r.summary || r.type || "", 1)}${tdx((r.device_names || []).join(", "))}</tr>`).join("");
  $(el).querySelectorAll("tr.click").forEach(tr => tr.onclick = () => openSesIncident(tr.dataset.u));
};
function drawer(title, dl, raw) {
  const d = $("#drawer");
  d.innerHTML = `<p style="text-align:right;margin:0"><button class="linkbtn" id="drClose">✕</button></p><h2 style="margin-top:0">${esc(title)}</h2>
    <dl>${dl.filter(x => x[1] !== null && x[1] !== undefined && x[1] !== "").map(([k, v]) => `<dt>${esc(t(k))}</dt><dd>${v}</dd>`).join("")}</dl>
    <h3>${esc(t("Sirovi zapis"))}</h3><pre>${esc(JSON.stringify(raw, null, 2))}</pre>`;
  d.classList.add("open"); $("#drClose").onclick = () => d.classList.remove("open");
}
async function openSesEvent(uuid, sid) {
  const r = await sesApi("event", sid ? {uuid, s: sid} : {uuid});
  if (r.error) return;
  drawer(typeName(r), [["Vrijeme", dt(r.ts)], ["Ozbiljnost", sevTag(r.severity_id)], ["Uređaj", esc(r.device_name)], ["IP", esc(r.device_ip)],
    ["Korisnik", esc(r.user_name)], ["Značajka", esc(r.feature_name)], ["Prijetnja / datoteka", esc(r.threat_name)], ["Datoteka", esc(r.file_name)],
    ["Putanja", esc(r.file_path)], ["SHA-256", r.file_sha2 ? `<span class="mono">${esc(r.file_sha2)}</span>` : ""], ["Ishod", esc(r.disposition_id)],
    ["Poruka sustava", esc(r.message)]], r.raw);
}
async function openSesIncident(uid, sid) {
  const r = await sesApi("incident", sid ? {uid, s: sid} : {uid});
  if (r.error) return;
  drawer(`#${r.ref ?? ""} ${r.summary || ""}`, [["Kreirano", dt(r.created)], ["Promijenjeno", dt(r.modified)], ["Stanje", esc(STATE[r.state_id] || r.state_id)],
    ["Ozbiljnost", sevTag(r.severity_id)], ["Prioritet", esc(PRIO[r.priority_id] || r.priority_id)], ["Vrsta", esc(r.type)],
    ["Zaključak", esc(r.conclusion)], ["Uređaji", esc(JSON.parse(r.device_names || "[]").join(", "))]], r.raw);
}

// ---------------- loaderi ----------------
// poruka iz drugog ESC tenanta istog klijenta: prebaci zaglavlje na taj tenant pa otvori
function openMsgOf(ref, tid) {
  if (tid && tid !== TEN() && escOfClient().some(x => x.id === tid)) { $("#tenant").value = tid; try { localStorage.setItem("esc-tenant", tid); } catch {} }
  openMsg(ref);
}
async function loadHome() {
  const c = cl(), days = +$("#days").value, E = escOfClient(), S = sesOfClient().filter(x => x.config && x.config.configured);
  $("#hTitle").innerHTML = `${esc(c ? c.name : "")} <span>— ${esc(t("sigurnosni pregled"))}</span>`;
  const fd = d => LANG === "hr" ? `${pad(d.getDate())}.${pad(d.getMonth() + 1)}.${d.getFullYear()}.` : `${d.getDate()} ${MON[d.getMonth()]} ${d.getFullYear()}`;
  $("#hSub").textContent = (days === 1 ? t("zadnja 24 h") : `${fd(new Date(Date.now() - (days - 1) * 864e5))} – ${fd(new Date())}`)
    + (E.length + S.length > 2 ? " · " + t("svi tenanti klijenta") : "");
  const [escR, sesR] = await Promise.all([
    Promise.all(E.map(x => Promise.all([api("summary", {t: x.id}), api("incidents", {t: x.id}), api("timeseries", {t: x.id}), api("top", {t: x.id})])
      .then(([s, i, ts, tp]) => ({x, s, i, ts, tp})).catch(() => ({x, s: {}, i: {}, ts: {}, tp: {}})))),
    Promise.all(S.map(x => Promise.all([sesApi("summary", {s: x.id}), sesApi("events", {s: x.id, sev: 4}), sesApi("incidents", {s: x.id, state: "open"}), sesApi("timeseries", {s: x.id}), sesApi("top", {s: x.id})])
      .then(([s, e, i, ts, tp]) => ({x, s, e, i, ts, tp})).catch(() => ({x, s: {}, e: {}, i: {}, ts: {}, tp: {}}))))]);
  const sum = (arr, f) => arr.reduce((a, r) => a + (+f(r) || 0), 0);
  const cat = k => sum(escR, r => (r.s.categories || {})[k]);
  const escOn = E.some(x => x.esc_user), sesOn = S.length > 0;

  // dnevni nizovi (za graf i sparkline)
  const iso = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  const dayKeys = Array.from({length: Math.max(days, 2)}, (_, i) => iso(new Date(Date.now() - (Math.max(days, 2) - 1 - i) * 864e5)));
  const eDay = cats => dayKeys.map(d => sum(escR, r => sum((r.ts.rows || []).filter(x => x.day === d && (!cats || cats.includes(x.category))), x => x.n)));
  const sDay = lv => dayKeys.map(d => sum(sesR, r => sum((r.ts.rows || []).filter(x => x.day === d && (!lv || lv.includes(x.sev))), x => x.n)));
  const spark = (vals, hot) => { const m = Math.max(1, ...vals), n = vals.length - 1 || 1;
    return `<svg viewBox="0 0 64 22" preserveAspectRatio="none"><polyline class="sp ${hot ? "hot" : "mute"}" points="${vals.map((v, i) => `${(i * 64 / n).toFixed(1)},${(20 - 18 * v / m).toFixed(1)}`).join(" ")}"/></svg>`; };

  // presuda razdoblja
  const incOpen = sum(sesR, r => r.s.incidents_open), offline = sum(sesR, r => r.s.offline), outdated = sum(sesR, r => r.s.outdated);
  const critOpen = sum(sesR, r => (r.i.rows || []).filter(x => x.severity_id >= 5).length);
  const thr = cat("Malware") + cat("Phishing/BEC"), aff = sum(escR, r => r.s.affected_recipients);
  const items = [];
  if (incOpen) items.push({lvl: critOpen ? 2 : 1, html: `<b>${nf(incOpen)}</b> ${esc(t("otvorenih Endpoint incidenata"))}${critOpen ? ` · <b>${nf(critOpen)}</b> ${esc(t("kritičnih"))}` : ""}`, go: "ses-incidents", lnk: t("Incidenti →")});
  if (offline || outdated) items.push({lvl: 1, html: `<b>${nf(offline)}</b> ${esc(t("uređaja offline"))} · <b>${nf(outdated)}</b> ${esc(t("sa zastarjelim agentom"))}`, go: "ses-devices", lnk: t("Uređaji →")});
  if (escOn) items.push({lvl: 0, html: `${esc(t("Email: {n} prijetnji (malware + phishing), {a} pogođenih primatelja", {n: nf(thr), a: nf(aff)}))}`, go: "threats", lnk: t("praćenje")});
  if (!escOn && !sesOn) items.push({lvl: 0, html: esc(t("Nijedna platforma nije spojena za ovog klijenta.")), go: "clients", lnk: t("Postavke →")});
  const worst = Math.max(0, ...items.map(x => x.lvl)), act = items.filter(x => x.lvl > 0).length;
  const VS = [["ok", "U redu", "nema stavki za akciju"], ["warn", "Traži pažnju", ""], ["crit", "Kritično", ""]][worst];
  $("#hVerdict").innerHTML = `<div class="vstate ${VS[0]}"><small>${esc(t("Stanje razdoblja"))}</small><b>${esc(t(VS[1]))}</b>
      <p>${esc(act ? t("{n} stavki za akciju", {n: act}) : t(VS[2]))}</p></div>
    <div class="vlist">${items.slice(0, 4).map((x, i) => `<div><span class="n">${i + 1}</span><span>${x.html}</span>${x.lvl
      ? `<button class="linkbtn" data-go2="${x.go}">${esc(x.lnk)}</button>` : `<em>${esc(x.lnk)}</em>`}</div>`).join("")}</div>`;

  // red brojki
  const tile = (pf, first, v, l, sp, go, hot, off) => `<button class="lt ${pf}${off ? " dis" : ""}" ${off ? "disabled" : `data-go2="${go}"`}>
    <div class="pf">${first ? esc(first) : ""}</div><div class="row"><div class="v${hot ? " hot" : ""}">${off ? "–" : v}</div>${off ? "" : sp}</div><div class="l">${esc(l)}</div></button>`;
  $("#hLedger").innerHTML =
    tile("esc", "Email", nf(sum(escR, r => r.s.total)), t("poruka ukupno"), spark(eDay(null)), "overview", 0, !escOn) +
    tile("esc", "", nf(thr), t("malware + phishing"), spark(eDay(["Malware", "Phishing/BEC"]), 1), "threats", 0, !escOn) +
    tile("esc", "", nf(aff), t("pogođenih primatelja"), "", "top", 0, !escOn) +
    tile("esc", "", nf(sum(escR, r => r.s.clicks)), t("click-time klikova"), "", "clicks", 0, !escOn) + `<div class="lgap"></div>` +
    tile("ses", "Endpoint", nf(sum(sesR, r => r.s.detections)), t("detekcija (major+)"), spark(sDay(["critical", "major"]), 1), "ses-events", 0, !sesOn) +
    tile("ses", "", nf(incOpen), t("otvorenih incidenata"), "", "ses-incidents", incOpen > 0, !sesOn) +
    tile("ses", "", nf(sum(sesR, r => r.s.devices)), t("uređaja · {n} offline", {n: nf(offline)}), "", "ses-devices", 0, !sesOn) +
    tile("ses", "", nf(outdated), t("zastarjeli agent"), "", "ses-devices", 0, !sesOn);

  // graf prijetnji
  if (typeof Chart !== "undefined") {
    const ds = [["Malware", eDay(["Malware"]), "--c-malware"], ["Endpoint kritično", sDay(["critical"]), "--sev-crit"], ["Endpoint visoko", sDay(["major"]), "--c-ses"],
      ["Phishing/BEC", eDay(["Phishing/BEC"]), "--c-phish"], ["Spam", eDay(["Spam"]), "--c-spam"]]
      .filter(([, d]) => d.some(v => v))
      .map(([l, d, col], i) => ({label: t(l), data: d, backgroundColor: l === "Endpoint kritično" ? "#4C1D63" : l === "Endpoint visoko" ? "#8B5CB8" : css(col), stack: "s", borderRadius: 2, borderSkipped: false, maxBarThickness: 22}));
    charts.home?.destroy();
    charts.home = new Chart($("#hTs"), { type: "bar", data: { labels: dayKeys.map(dday), datasets: ds },
      options: { maintainAspectRatio: false, animation: false, plugins: { legend: { position: "bottom", labels: { boxWidth: 10, boxHeight: 10 } } },
        scales: { x: { stacked: true, grid: { display: false }, ticks: { maxRotation: 0, autoSkipPadding: 12, font: { family: "JetBrains Mono", size: 10.5 } } },
                  y: { stacked: true, ticks: { font: { family: "JetBrains Mono", size: 10.5 } } } } } });
  }

  // najčešće mete (email) i prijetnje (endpoint), zbrojeno po tenantima klijenta
  const merge = lists => { const m = {}; lists.flat().forEach(r => { if (r && r.k) m[r.k] = (m[r.k] || 0) + (+r.n || 0); });
    return Object.entries(m).sort((a, b) => b[1] - a[1]).slice(0, 5); };
  const topBlock = (cls, title, list, go) => `<div class="tl"><div class="tlh ${cls}">${esc(t(title))}</div>${list.length
    ? list.map(([k, n]) => `<button class="tlr" data-go2="${go}" title="${esc(k)}"><span class="trunc">${esc(k)}</span><b>${nf(n)}</b></button>`).join("")
    : `<div class="empty">${esc(t("Nema prijetnji u razdoblju."))}</div>`}</div>`;
  $("#hTop").innerHTML = (escOn ? topBlock("esc", "Email · najviše ciljani primatelji", merge(escR.map(r => r.tp.recipients || [])), "top") : "")
    + (sesOn ? topBlock("ses", "Endpoint · najčešće prijetnje", merge(sesR.map(r => r.tp.threats || [])), "ses-events") : "")
    || `<div class="empty">${esc(t("Nijedna platforma nije spojena za ovog klijenta."))}</div>`;
  const hm = ts => { const d = new Date(ts * 1000); return `${pad(d.getHours())}:${pad(d.getMinutes())}`; };

  // događaji, grupirani po danu
  const escLvl = k => k === "Malware" ? "high" : k === "Phishing/BEC" ? "medium" : "low";
  const lvlTxt = {high: "visoka", medium: "srednja", low: "niska"};
  const tg = (x, n) => n > 1 ? ` · ${x.name}` : "";
  const rows = [
    ...escR.flatMap(({x, i}) => (i.rows || []).slice(0, 20).map(r => ({ts: r.ts, pf: "esc", tn: tg(x, E.length), ev: `${t(r.category)}${r.verdict ? " · " + r.verdict : ""}`, obj: rcpt(r.env_to), lvl: escLvl(r.category), go: () => openMsgOf(r.x_msg_ref, x.id)}))),
    ...sesR.flatMap(({x, e}) => (e.rows || []).slice(0, 20).map(r => ({ts: r.ts, pf: "ses", tn: tg(x, S.length), ev: `${r.threat_name || typeName(r)} (${r.type_id ?? ""})`, obj: r.device_name || r.user_name, lvl: r.severity_id >= 4 ? "high" : r.severity_id === 3 ? "medium" : "low", go: () => openSesEvent(r.uuid, x.id)}))),
    ...sesR.flatMap(({x, i}) => (i.rows || []).slice(0, 10).map(r => ({ts: r.modified || r.created, pf: "ses", tn: tg(x, S.length), ev: `Incident #${r.ref ?? ""} ${r.summary || ""}`, obj: (r.device_names || []).join(", "), lvl: r.severity_id >= 4 ? "high" : "medium", go: () => openSesIncident(r.uid, x.id)}))),
  ].sort((a, b) => (b.ts || 0) - (a.ts || 0)).slice(0, 25);
  const WD = LANG === "hr" ? ["Nedjelja", "Ponedjeljak", "Utorak", "Srijeda", "Četvrtak", "Petak", "Subota"] : ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
  let lastDay = "", html = th(["Ozbiljnost", "Vrijeme", "Izvor", "Događaj", "Objekt"]);
  rows.forEach((r, i) => { const d = new Date((r.ts || 0) * 1000), k = iso(d);
    if (k !== lastDay) { lastDay = k; html += `<tr class="day"><td colspan="5">${esc(WD[d.getDay()])}, ${esc(fd(d))}</td></tr>`; }
    html += `<tr class="click" data-i="${i}"><td class="nw" style="font-family:var(--sans)"><span class="lvl ${r.lvl}">${esc(t(lvlTxt[r.lvl]))}</span></td><td class="nw">${hm(r.ts)}</td>
      <td><span class="pft ${r.pf}">${esc(r.pf === "esc" ? "Email" : "Endpoint")}${esc(r.tn)}</span></td>${tdx(r.ev, 1)}<td class="trunc mono" title="${esc(r.obj)}">${esc(r.obj)}</td></tr>`; });
  $("#hLatest").innerHTML = rows.length ? html : `<tr><td class="muted">${esc(t("Nema podataka za odabrano razdoblje."))}</td></tr>`;
  $("#hLatest").querySelectorAll("tr.click").forEach(tr => tr.onclick = () => rows[tr.dataset.i].go());
  document.querySelectorAll("#v-home [data-go2]").forEach(b => b.onclick = ev => { ev.stopPropagation(); goto(b.dataset.go2); });
}
async function loadSesOverview() {
  const [s, ts, top, inc] = await Promise.all([sesApi("summary"), sesApi("timeseries"), sesApi("top"), sesApi("incidents", {state: "open"})]);
  sesMissing("#sBanner", s);
  const k = [["Otvoreni incidenti", s.incidents_open, "--sev-crit", "ses-incidents"], ["Detekcije (major+ ili prijetnja)", s.detections, "--sev-major", "ses-events"],
    ["Ukupno događaja", s.events, "--accent", "ses-events"], ["Uređaji", s.devices, "--c-other", "ses-devices"], ["Offline", s.offline, "--c-other", "ses-devices:offline"],
    ["Rizični uređaji", s.at_risk, "--sev-crit", "ses-devices:risk"], ["Zastarjeli agent", s.outdated, "--sev-minor", "ses-devices:outdated"]];
  $("#sKpis").innerHTML = k.map(([l, v, col], i) => `<div class="card kpi" data-i="${i}" style="border-top-color:${css(col)}"><div class="v">${nf(v)}</div><div class="l">${esc(t(l))}</div></div>`).join("");
  $("#sKpis").querySelectorAll(".kpi").forEach(el => el.onclick = () => { const [v, f] = k[el.dataset.i][3].split(":"); show(v);
    if (v === "ses-devices") $("#dF").value = f || "all"; if (v === "ses-events") $("#eSev").value = k[el.dataset.i][0].startsWith("Detek") ? "4" : ""; loaders[v](); });
  const days = [...new Set((ts.rows || []).map(r => r.day))];
  const lv = ["critical", "major", "minor", "info"];
  if (typeof Chart !== "undefined") {
    charts.ses?.destroy();
    charts.ses = new Chart($("#sTs"), { type: "bar", data: { labels: days.map(dday), datasets: lv.map(l => ({ label: t(SEVTXT[l]), backgroundColor: css(SEVCOL[l]), stack: "s",
      data: days.map(d => (ts.rows.find(r => r.day === d && r.sev === l) || {}).n || 0) })) },
      options: { maintainAspectRatio: false, animation: false, plugins: { legend: { position: "bottom" } }, scales: { x: { stacked: true, grid: { display: false } }, y: { stacked: true } } } });
  }
  const c = s.config || {};
  $("#sStat").textContent = [c.last_collect_at ? t("Zadnje prikupljanje: {d} · {s}", {d: dt(c.last_collect_at), s: c.last_collect_status || ""}) : "",
    s.events_to ? t("Podaci do: {d}", {d: dt(s.events_to)}) : "", t("Event-search kvota ovaj sat: {u} / {b} (lokalni limit, klijent ukupno ima 500/h)", {u: s.quota_es || 0, b: s.budget_es})].filter(Boolean).join(" · ");
  bars($("#sThreats"), top.threats || [], r => { show("ses-events"); $("#eQ").value = r.k; loadSesEvents(); });
  bars($("#sTopDev"), top.devices || [], r => { show("ses-events"); $("#eQ").value = r.k; loadSesEvents(); });
  bars($("#sTopUsr"), top.users || [], r => { show("ses-events"); $("#eQ").value = r.k; loadSesEvents(); });
  $("#sTypes").innerHTML = th(["Vrsta", "Broj"]) + (top.types || []).map(r => `<tr><td>${esc(r.type_name || TYPES[r.type_id] || r.name || "")} <span class="muted">${esc(r.type_id ?? "")}</span></td><td>${nf(r.n)}</td></tr>`).join("");
  incTable("#sInc", (inc.rows || []).slice(0, 10));
  loadSesProgress().catch(() => {});
}
async function loadSesEvents() {
  const d = await sesApi("events", {q: $("#eQ").value.trim(), sev: $("#eSev").value});
  $("#eCount").textContent = t("{n} događaja", {n: nf(d.total)}) + (d.total > 500 ? t(", prikazano 500") : "");
  evTable("#eTable", d.rows || []);
}
async function loadSesIncidents() {
  const d = await sesApi("incidents", {state: $("#iState").value});
  $("#iCount").textContent = nf((d.rows || []).length);
  $("#iNote").innerHTML = d.incidents_status === "no_licence" ? `<div class="banner">${esc(t("Incidenti nisu dostupni: aplikacija nema prava ili klijent nema SES Complete licencu."))}</div>` : "";
  incTable("#iTable", d.rows || []);
}
async function loadSesDevices() {
  const d = await sesApi("devices", {f: $("#dF").value});
  $("#dCount").textContent = nf((d.rows || []).length);
  $("#dNewest").textContent = d.newest_agent ? t("Najnovija verzija agenta: {v}", {v: d.newest_agent}) : "";
  $("#dTable").innerHTML = th(["Naziv", "OS", "Grupa", "Status", "Online", "Agent", "Zadnji kontakt", "Događaji (minor+)"]) +
    (d.rows || []).map(r => `<tr>${tdx(r.name)}${tdx([r.os, r.os_ver].filter(Boolean).join(" "))}${tdx(r.grp)}<td class="${r.status && !/^(SECURE|OK)$/i.test(r.status) ? "bad" : ""}">${esc(r.status || "")}</td>
      <td class="${r.online === 0 ? "warn" : r.online === 1 ? "ok" : ""}">${r.online === 1 ? t("da") : r.online === 0 ? t("ne") : ""}</td>
      <td class="${r.outdated ? "warn" : ""}">${esc(r.agent_ver || "")}</td>${tdt(r.last_seen)}<td>${nf(r.events)}</td></tr>`).join("");
}
Object.assign(loaders, {"ses-settings": () => loadSesSettings(), clients: () => loadClientsView(), noesc: () => {}, home: loadHome, "ses-overview": loadSesOverview, "ses-events": loadSesEvents, "ses-incidents": loadSesIncidents,
                        "ses-devices": loadSesDevices});

// ---------------- Postavke › Symantec Endpoint tenanti: popis, uređivanje, brojač ----------------
const EVERY = [5, 15, 30, 60, 180, 360, 1440, 0];
const everyLbl = m => m === 0 ? t("ručno") : m < 60 ? t("svakih {n} min", {n: m}) : m === 60 ? t("svaki sat") : m === 180 ? t("svaka 3 sata") : m === 360 ? t("svakih 6 sati") : t("svaka 24 sata");
const PHASE = {token: "token", events: "događaji", incidents: "incidenti", devices: "uređaji", done: "gotovo"};
let SES_EDIT = null, SES_NEW = false, sesTick = 0;
const isRun = c => !!(c && (c.running || (c.progress && c.progress.running)));
function progHtml(c, full) {
  const p = c.progress;
  if (isRun(c) && p) {
    const parts = [`<b>${esc(t("U tijeku"))}</b> · ${esc(t(PHASE[p.phase] || p.phase || ""))}`,
      `<b>${nf(p.events_seen || 0)}</b> ${esc(t("događaja dohvaćeno"))} (${nf(p.events_new || 0)} ${esc(t("novih"))})`,
      `${esc(t("zahtjeva"))}: ${nf(p.requests || 0)}`];
    if (full && p.window_from) parts.push(`${esc(t("prozor"))}: ${dt(p.window_from)} – ${dt(p.window_to)}`);
    if (full && p.range_from && p.cursor) parts.push(`${esc(t("dovršeno do"))}: ${dt(p.cursor)} / ${dt(p.range_to)}`);
    if (full && p.updated) parts.push(`${esc(t("ažurirano"))} ${esc(ago(p.updated))}`);
    return `<span class="spin">⟳</span> ${parts.join(" · ")}`;
  }
  if (p && p.finished) return `${esc(dt(p.finished))} · ${esc(p.message || "")}${p.stale ? " · " + esc(t("prekinuto")) : ""}`;
  if (c.config && c.config.last_collect_at) return `${esc(dt(c.config.last_collect_at))} · ${esc(c.config.last_collect_status || "")}`;
  return `<span class="muted">${esc(t("još nije prikupljano"))}</span>`;
}
function sesSettingsHtml() {
  return `<div class="grid two"><div class="card"><h2>${t("Symantec Endpoint tenanti")}</h2>
      <p><button class="btn" id="sesNew">${t("Novi SES tenant")}</button></p><div class="scroll"><table id="sesTable"></table></div>
      <p class="muted" style="font-size:12px" id="sesQuota"></p></div>
    <div class="card" id="sesCard"><h2 id="sesTitle"></h2>
    <form id="sesForm" class="form" onsubmit="return false" autocomplete="off">
      <label>${t("Oznaka")}</label><div><input name="id" placeholder="acme-ses" style="width:100%"><div class="muted" style="font-size:12px">${t("mala slova, brojke, crtica; ne mijenja se")}</div></div>
      <label>${t("Naziv")}</label><input name="name">
      <label>${t("Klijent")}</label><select name="client_id" style="justify-self:start"></select>
      <label>${t("Regija")}</label><div><select name="region"><option value="eu">EU (api.sep.eu.securitycloud.symantec.com)</option><option value="us">US (api.sep.securitycloud.symantec.com)</option><option value="in">IN (api.sep.in.securitycloud.symantec.com)</option></select></div>
      <label>${t("OAuth Credentials")}</label><div><input name="credentials" type="password" autocomplete="new-password" style="width:100%">
        <div class="muted" style="font-size:12px">${t("Iz konzole: Integration › Client Applications › ⋯ › Client Secret. Sprema se šifrirano.")}</div></div>
      <label>${t("Dohvaćanje")}</label><select name="collect_every" style="justify-self:start">${EVERY.map(m => `<option value="${m}">${esc(everyLbl(m))}</option>`).join("")}</select>
      <label>${t("Lucene filtar")}</label><input name="query" placeholder="${esc(t("prazno = svi događaji"))}">
      <label>${t("Napomena")}</label><input name="customer_note" placeholder="${esc(t("npr. Customer ID / Environment ID"))}">
      <label>${t("Aktivan")}</label><label style="color:inherit;padding-top:0"><input type="checkbox" name="enabled" checked> ${t("Prikupljati SES podatke")}</label>
      <label></label><div class="row">
        <button type="button" class="btn sec" id="sesTest">${t("Testiraj vezu")}</button><button type="button" class="btn" id="sesSave">${t("Spremi")}</button>
        <button type="button" class="btn sec" id="sesCollect">${t("Prikupi sada")}</button>
        <select id="sesReset"><option value="">${t("bez reseta")}</option><option value="24">${t("reset 24 h")}</option><option value="72">${t("reset 3 dana")}</option><option value="168">${t("reset 7 dana")}</option><option value="720">${t("reset 30 dana")}</option></select>
        <button type="button" class="btn danger hidden" id="sesDel">${t("Obriši tenant")}</button></div>
    </form>
    <div class="prog" id="sesProg"></div><div id="sesMsg"></div></div></div>`;
}
const sesForm = () => { const f = $("#sesForm").elements; return { id: f.id.value.trim().toLowerCase(), name: f.name.value, client_id: f.client_id.value, is_new: SES_NEW,
  region: f.region.value, credentials: f.credentials.value, collect_every: +f.collect_every.value, query: f.query.value, customer_note: f.customer_note.value, enabled: f.enabled.checked }; };
function newSesTenant(clientId) {
  SES_NEW = true; SES_EDIT = null; const f = $("#sesForm"); f.reset();
  [...f.elements].forEach(el => el.disabled = false); f.elements.id.readOnly = false;
  fillClientSelect(f.elements.client_id, clientId || CUR); f.elements.collect_every.value = "15";
  f.elements.credentials.placeholder = t("zalijepite vrijednost");
  $("#sesTitle").textContent = t("Novi SES tenant"); $("#sesDel").classList.add("hidden"); $("#sesCollect").disabled = true;
  $("#sesProg").innerHTML = ""; note("#sesMsg", ""); renderSesTable();
}
function bindSesForm() {
  $("#sesNew").onclick = () => newSesTenant();
  $("#sesTest").onclick = async () => { note("#sesMsg", t("Provjeravam vezu…"), true); const r = await post("/api/ses/test", sesForm()); note("#sesMsg", `HTTP ${r.status}: ${r.message}`, r.ok); };
  $("#sesSave").onclick = async () => { const d = sesForm(); const r = await post("/api/ses/save", d); if (r.error) return note("#sesMsg", r.error, false);
    $("#sesForm").elements.credentials.value = ""; SES_NEW = false; SES_EDIT = d.id; await loadClients(); await loadSesSettings(); note("#sesMsg", t("Spremljeno."), true); };
  $("#sesCollect").onclick = async () => { const r = await post("/api/ses/collect", { id: SES_EDIT, reset_hours: $("#sesReset").value || null });
    note("#sesMsg", r.error || r.message, !r.error); setTimeout(() => loadSesSettings(true), 1500); };
  $("#sesDel").onclick = async () => { const id = SES_EDIT;
    const typed = prompt(t("Brisanje SES tenanta „{id}” briše šifriranu vjerodajnicu i prikupljene SES podatke tog tenanta. Ne može se poništiti.", {id}) + "\n\n" + t("Za potvrdu upišite oznaku tenanta:"));
    if (typed === null) return;
    const r = await post("/api/ses/delete", { id, confirm: typed.trim() }); if (r.error) return note("#sesMsg", r.error, false);
    SES_EDIT = null; await loadClients(); await loadSesSettings(); note("#sesMsg", t("Tenant „{id}” je obrisan.", {id}), true); };
}
function renderSesTable() {
  $("#sesTable").innerHTML = th(["Tenant", "Vjerodajnica", "Zadnje prikupljanje", "U bazi"]) +
    (SESTEN.map(c => { const k = c.config || {};
      return `<tr class="click" data-k="${esc(c.id)}"${c.id === SES_EDIT ? ' style="background:#f1f5fb"' : ""}><td><b>${esc(c.name)}</b><br><span class="muted">${esc(c.id)} · ${esc(c.client_name || c.client_id)}${!k.enabled ? " · " + esc(t("neaktivan")) : ""}</span><br><button class="linkbtn" style="padding:0">${esc(t("Uredi"))}</button></td>
      <td class="nw">${k.has_credentials ? `<span class="ok">${esc(t("spremljena"))}</span>` : `<span class="warn">${esc(t("nema"))}</span>`}<br><span class="muted">${esc((k.region || "").toUpperCase())} · ${esc(everyLbl(k.collect_every ?? 15))}</span></td>
      <td style="min-width:200px">${progHtml(c, false)}</td>
      <td class="nw">${nf(c.events)} ${esc(t("događaja"))}<br><span class="muted">${nf(c.incidents)} ${esc(t("inc."))} · ${nf(c.devices)} ${esc(t("uređ."))}</span></td></tr>`; }).join("")
    || `<tr><td colspan="4" class="muted">${esc(t("Nema SES tenanata."))}</td></tr>`);
  $("#sesTable").querySelectorAll("[data-k]").forEach(b => b.onclick = () => { SES_EDIT = b.dataset.k; SES_NEW = false; fillSesForm(); renderSesTable(); note("#sesMsg", ""); });
  $("#sesQuota").textContent = t("Kvota: event-search najviše {b}/h iz ove aplikacije (klijent dijeli 500/h sa SIEM-om i drugim alatima).", {b: SES_BUDGET}) + " " +
    t("Klijenti se definiraju u Postavke › Klijenti; tenant se ovdje veže uz jednog klijenta.");
}
function renderSesProg() {
  const c = SESTEN.find(x => x.id === SES_EDIT); if (!c || !$("#sesProg")) return;
  const k = c.config || {};
  if (!k.configured) { $("#sesProg").innerHTML = `<span class="muted">${esc(t("SES: nije podešeno"))}</span>`; $("#sesCollect").disabled = true; return; }
  const p = c.progress || {};
  $("#sesProg").innerHTML = `<div class="ctr">
      <div><div class="v">${nf(isRun(c) ? p.events_seen || 0 : c.events)}</div><div class="l">${esc(t(isRun(c) ? "događaja u ovom prolazu" : "događaja u bazi"))}</div></div>
      <div><div class="v">${nf(isRun(c) ? p.events_new || 0 : c.events_24h || 0)}</div><div class="l">${esc(t(isRun(c) ? "novih u ovom prolazu" : "novih u zadnja 24 h"))}</div></div>
      <div><div class="v">${nf(c.incidents)}</div><div class="l">${esc(t("incidenata"))}</div></div>
      <div><div class="v">${nf(c.devices)}</div><div class="l">${esc(t("uređaja"))}</div></div>
      <div><div class="v">${nf(c.quota_es || 0)}<span class="muted" style="font-size:14px"> / ${SES_BUDGET}</span></div><div class="l">${esc(t("event-search ovaj sat"))}</div></div></div>
    <div class="statusline">${progHtml(c, true)}${c.events_to ? " · " + esc(t("Podaci do: {d}", {d: dt(c.events_to)})) : ""}${k.incidents_status === "no_licence" ? " · " + esc(t("Incidenti: {s}", {s: t("SES Complete nije dostupan")})) : ""}</div>`;
  $("#sesCollect").disabled = isRun(c) || !k.has_credentials;
}
function fillSesForm() {
  const f = $("#sesForm"), c = SESTEN.find(x => x.id === SES_EDIT);
  if (!c) return newSesTenant();
  SES_NEW = false; [...f.elements].forEach(el => el.disabled = false);
  const k = c.config || {}, e = f.elements;
  $("#sesTitle").textContent = t("Uredi: {n}", {n: c.name}) + " · Symantec Endpoint";
  e.id.value = c.id; e.id.readOnly = true; e.name.value = c.name; fillClientSelect(e.client_id, c.client_id);
  e.region.value = k.region || "eu"; e.collect_every.value = String(k.collect_every ?? 15);
  e.query.value = k.query || ""; e.customer_note.value = k.customer_note || ""; e.enabled.checked = k.enabled !== 0;
  e.credentials.value = ""; e.credentials.placeholder = t(k.has_credentials ? "•••••••• (prazno = bez promjene)" : "zalijepite vrijednost");
  $("#sesDel").classList.remove("hidden");
  renderSesProg();
}
async function loadSesSettings(light) {
  await refreshSes();
  if (!light && !SES_NEW && (!SES_EDIT || !SESTEN.some(c => c.id === SES_EDIT))) SES_EDIT = (sesOfClient()[0] || SESTEN[0] || {}).id || null;
  renderSesTable();
  if (light) renderSesProg(); else if (SES_NEW) newSesTenant($("#sesForm").elements.client_id.value); else fillSesForm();
}
// brojač: dok traje prikupljanje osvježava se svake 3 s, inače svakih 30 s
setInterval(async () => {
  sesTick++;
  if (document.hidden) return;
  if (view === "ses-settings" && (SESTEN.some(isRun) || sesTick % 10 === 0)) loadSesSettings(true).catch(() => {});
  if (view === "ses-overview" && $("#sProg") && ($("#sProg").dataset.run === "1" || sesTick % 10 === 0)) loadSesProgress().catch(() => {});
}, 3000);
async function loadSesProgress() {
  const d = await (await fetch("/api/ses/tenants", { headers: { "X-ESC-Lang": LANG } })).json();
  const c = (d.tenants || []).find(x => x.id === SES_T()); const el = $("#sProg"); if (!el) return;
  if (!c || !(c.config || {}).configured) { el.innerHTML = ""; el.dataset.run = ""; return; }
  const was = el.dataset.run === "1";
  el.dataset.run = isRun(c) ? "1" : "";
  el.innerHTML = progHtml(c, true) + ` · ${nf(c.events)} ${esc(t("događaja u bazi"))}`;
  if (was && !isRun(c)) loadSesOverview();   // prolaz je završio: osvježi brojke i grafove
}

// ---------------- Postavke › Klijenti ----------------
let CL_EDIT = null, CL_NEW = false;
function clientsHtml() {
  return `<div class="grid two"><div class="card"><h2>${t("Klijenti")}</h2><p><button class="btn" id="cNew">${t("Novi klijent")}</button></p>
      <div class="scroll"><table id="clTable"></table></div></div>
    <div class="card"><h2 id="clTitle"></h2>
      <form id="clForm" class="form" onsubmit="return false" autocomplete="off">
        <label>${t("Oznaka")}</label><div><input name="id" placeholder="${esc(t("npr. acme"))}" style="width:100%"><div class="muted" style="font-size:12px">${t("mala slova, brojke, crtica; ne mijenja se")}</div></div>
        <label>${t("Naziv")}</label><input name="name" placeholder="${esc(t("Naziv d.o.o."))}">
        <label>${t("Opis")}</label><div><textarea name="description" rows="6" style="width:100%"></textarea><div class="muted" style="font-size:12px">${t("Opći opis klijenta: djelatnost, kontakt, ugovor, napomene.")}</div></div>
        <label></label><div class="row"><button type="button" class="btn" id="clSave">${t("Spremi")}</button><button type="button" class="btn danger hidden" id="clDel">${t("Obriši klijenta")}</button></div>
      </form><div id="clMsg"></div>
      <div id="clTen"></div></div></div>`;
}
function bindClientForm() {
  $("#cNew").onclick = () => editClient(null);
  $("#clSave").onclick = async () => { const e = $("#clForm").elements;
    const r = await post("/api/clients/save", { id: e.id.value.trim().toLowerCase(), name: e.name.value, description: e.description.value, is_new: !CL_EDIT });
    if (r.error) return note("#clMsg", r.error, false);
    CL_EDIT = r.client.id; CL_NEW = false; await loadClientsView(); note("#clMsg", t("Spremljeno."), true); };
  $("#clDel").onclick = async () => { const id = CL_EDIT;
    const typed = prompt(t("Brisanje klijenta „{id}”. Klijent ne smije imati tenante.", {id}) + "\n\n" + t("Za potvrdu upišite oznaku klijenta:"));
    if (typed === null) return;
    const r = await post("/api/clients/delete", { id, confirm: typed.trim() }); if (r.error) return note("#clMsg", r.error, false);
    CL_EDIT = null; CL_NEW = false; await loadClientsView(); note("#clMsg", t("Klijent „{id}” je obrisan.", {id}), true); };
}
function editClient(c) {
  CL_EDIT = c ? c.id : null; CL_NEW = !c; const e = $("#clForm").elements; $("#clForm").reset();
  e.id.value = c ? c.id : ""; e.id.readOnly = !!c; e.name.value = c ? c.name : ""; e.description.value = c ? c.description : "";
  $("#clTitle").textContent = c ? t("Uredi: {n}", {n: c.name}) : t("Novi klijent");
  $("#clDel").classList.toggle("hidden", !c); note("#clMsg", "");
  $("#clTen").innerHTML = !c ? "" : `<h3>${esc(t("Tenanti"))}</h3>
    <p><b>Email Security.cloud</b>: ${c.esc.map(x => `<button class="linkbtn" data-et="${esc(x.id)}">${esc(x.name)}</button>`).join(", ") || `<span class="muted">${esc(t("nema"))}</span>`}
      · <button class="linkbtn" id="clAddE">${esc(t("Dodaj Email Security tenant"))}</button></p>
    <p><b>Symantec Endpoint</b>: ${c.ses.map(x => `<button class="linkbtn" data-st="${esc(x.id)}">${esc(x.name)}</button>`).join(", ") || `<span class="muted">${esc(t("nema"))}</span>`}
      · <button class="linkbtn" id="clAddS">${esc(t("Dodaj SES tenant"))}</button></p>`;
  if (!c) return;
  $("#clTen").querySelectorAll("[data-et]").forEach(b => b.onclick = async () => { goto("tenants"); await loadTenants(); editTenant(TENANTS.find(x => x.id === b.dataset.et)); });
  $("#clTen").querySelectorAll("[data-st]").forEach(b => b.onclick = () => { SES_EDIT = b.dataset.st; SES_NEW = false; goto("ses-settings"); });
  $("#clAddE").onclick = async () => { goto("tenants"); await loadTenants(); newTenant(); fillClientSelect($("#kForm").elements.client_id, c.id); };
  $("#clAddS").onclick = async () => { show("ses-settings"); await loadSesSettings(); newSesTenant(c.id); };
}
async function loadClientsView() {
  await loadClients(); renderSide();
  $("#clTable").innerHTML = th(["Klijent", "Opis", "Email Security", "Symantec Endpoint"]) +
    (CLIENTS.map(c => `<tr class="click" data-c="${esc(c.id)}"${c.id === CL_EDIT ? ' style="background:#f1f5fb"' : ""}><td><b>${esc(c.name)}</b><br><span class="muted">${esc(c.id)}</span></td>
      ${tdx(c.description || "", 1)}<td>${esc(c.esc.map(x => x.name).join(", "))}</td><td>${esc(c.ses.map(x => x.name).join(", "))}</td></tr>`).join("")
    || `<tr><td colspan="4" class="muted">${esc(t("Nema klijenata."))}</td></tr>`);
  $("#clTable").querySelectorAll("[data-c]").forEach(tr => tr.onclick = () => { editClient(CLIENTS.find(x => x.id === tr.dataset.c)); loadClientsView(); });
  if (CL_EDIT && !CLIENTS.some(x => x.id === CL_EDIT)) CL_EDIT = null;
  if (CL_EDIT) editClient(CLIENTS.find(x => x.id === CL_EDIT)); else if (!CL_NEW) editClient(CLIENTS.find(x => x.id === CUR) || null);
}

// ---------------- prikaz, jezik, klijent ----------------
const _show = show;
show = v => {
  const noEsc = (ESC_VIEWS.includes(v) || v === "report") && !hasEsc();
  _show(v);
  PF = PF_OF(v);
  if (noEsc) { $("#v-" + v).classList.add("hidden"); $("#v-noesc").classList.remove("hidden"); }
  const esc_ = PF === "esc" && !noEsc;
  $("#dir").classList.toggle("hidden", !esc_);
  if (!esc_) $("#dom").classList.add("hidden");
  $("#days").classList.toggle("hidden", ["reports", "settings"].includes(PF) || v === "ses-devices" || noEsc);
  updateCtrl(); renderNav(); renderSide();
};
// ESC loaderi se ne pozivaju ako klijent nema ESC tenant (inače bi server vratio prvi tenant drugog klijenta)
[...ESC_VIEWS, "report"].forEach(v => { const f = loaders[v]; if (f) loaders[v] = (...a) => hasEsc() ? f(...a) : undefined; });
const _ltl = loadTenantsList;
loadTenantsList = async keep => { const d = await _ltl(keep); applyClientFilter(); return d; };
const _langChange = $("#lang").onchange;
$("#lang").onchange = () => {
  LANG = $("#lang").value === "hr" ? "hr" : "en";
  buildSections();
  _langChange();
  renderNav(); renderSide();
};
const _tenChange = $("#tenant").onchange;
$("#tenant").onchange = async () => { await _tenChange(); renderSide(); };

buildSections();
try { if (!localStorage.getItem("esc-view")) start = "home"; } catch {}
// izravna poveznica: /?view=ses-events&lang=hr&client=acme
const QS = new URLSearchParams(location.search);
if (QS.get("view") && loaders[QS.get("view")]) start = QS.get("view");
if (QS.get("client")) CUR = QS.get("client");
if (QS.get("lang") && QS.get("lang") !== LANG) { $("#lang").value = QS.get("lang"); LANG = QS.get("lang") === "hr" ? "hr" : "en";
  try { localStorage.setItem("esc-lang", LANG); } catch {}; applyLang(); buildSections(); }
// pokretanje: klijenti -> ESC tenanti (filtrirani) -> SES tenanti -> prvi prikaz (index.html poziva bootApp)
window.bootApp = async () => {
  await _ltl(); await loadClients(); applyClientFilter(); await refreshSes(); await loadDomFilter().catch(() => {});
};
setInterval(() => { loadClients().then(() => loadTenantsList(TEN())).then(refreshSes); }, 60000);
})();

// Left sidebar with platforms + Symantec Endpoint (SES) pages + All platforms.
// Loaded after the main script in index.html and uses its helpers ($, t, esc, dt, nf, th, bars, show, loaders...).
(() => {
Object.assign(HR, {
  "Search (device, user, threat, file, SHA-256)": "Pretraga (uređaj, korisnik, prijetnja, datoteka, SHA-256)",
  "empty = all events": "prazno = svi događaji",
  "security briefing": "sigurnosni pregled",
  "last 24 h": "zadnja 24 h",
  "all client tenants": "svi tenanti klijenta",
  "Period status": "Stanje razdoblja",
  "All clear": "U redu",
  "Needs attention": "Traži pažnju",
  "Critical": "Kritično",
  "nothing to act on": "nema stavki za akciju",
  "{n} items to act on": "{n} stavki za akciju",
  "open Endpoint incidents": "otvorenih Endpoint incidenata",
  "critical": "kritičnih",
  "Incidents →": "Incidenti →",
  "devices offline": "uređaja offline",
  "with an outdated agent": "sa zastarjelim agentom",
  "Devices →": "Uređaji →",
  "Email: {n} threats (malware + phishing), {a} affected recipients": "Email: {n} prijetnji (malware + phishing), {a} pogođenih primatelja",
  "watch": "praćenje",
  "No platform is connected for this client.": "Nijedna platforma nije spojena za ovog klijenta.",
  "Settings →": "Postavke →",
  "messages total": "poruka ukupno",
  "affected recipients": "pogođenih primatelja",
  "click-time clicks": "click-time klikova",
  "detections (major+)": "detekcija (major+)",
  "open incidents": "otvorenih incidenata",
  "devices · {n} offline": "uređaja · {n} offline",
  "Threats per day": "Prijetnje po danu",
  "email + endpoint · spam muted": "email + endpoint · spam prigušen",
  "Endpoint critical": "Endpoint kritično",
  "Endpoint high": "Endpoint visoko",
  "Top targets and threats": "Najčešće mete i prijetnje",
  "per platform": "po platformi",
  "events": "događaja",
  "Email · most targeted recipients": "Email · najviše ciljani primatelji",
  "Endpoint · top threats": "Endpoint · najčešće prijetnje",
  "No threats in this period.": "Nema prijetnji u razdoblju.",
  "all sources · newest first": "svi izvori · najnoviji prvi",
  "Source": "Izvor"
});
Object.assign(HR, {
  "Client": "Klijent",
  "Overview": "Pregled",
  "Platforms": "Platforme",
  "Shared": "Zajedničko",
  "All platforms": "Sve platforme",
  "summary": "sažetak",
  "Reports": "Izvještaji",
  "Settings": "Postavke",
  "clients, API, sending": "klijenti, API, slanje",
  "soon": "uskoro",
  "not connected": "nije spojeno",
  "last: {x}": "zadnje: {x}",
  "{n} min ago": "prije {n} min",
  "{n} h ago": "prije {n} h",
  "{n} d ago": "prije {n} d",
  "just now": "upravo",
  "Events": "Događaji",
  "Incidents": "Incidenti",
  "Devices": "Uređaji",
  "Clients": "Klijenti",
  "{n} · security summary": "{n} · sigurnosni sažetak",
  "Last {d} days · data from all connected platforms": "Zadnjih {d} dana · podaci iz svih spojenih platformi",
  "Last 24 h · data from all connected platforms": "Zadnja 24 h · podaci iz svih spojenih platformi",
  "Connected": "Spojeno",
  "Not connected": "Nije spojeno",
  "messages": "poruka",
  "open incidents": "otvoreni incidenti",
  "detections": "detekcije",
  "devices / {n} offline": "uređaja / {n} offline",
  "outdated agent": "zastarjeli agent",
  "alerts": "alerti",
  "devices": "uređaji",
  "Open Email Security →": "Otvori Email Security →",
  "Open Endpoint →": "Otvori Endpoint →",
  "Add SES API credentials →": "Dodaj SES API vjerodajnicu →",
  "Add API credentials in Settings": "Dodaj API vjerodajnicu u Postavkama",
  "Latest across all platforms": "Najnovije po svim platformama",
  "Platform": "Platforma",
  "Event": "Događaj",
  "Object": "Objekt",
  "Severity": "Ozbiljnost",
  "Time": "Vrijeme",
  "high": "visoka",
  "medium": "srednja",
  "low": "niska",
  "No data for the selected period.": "Nema podataka za odabrano razdoblje.",
  "Total events": "Ukupno događaja",
  "Detections (major+ or threat)": "Detekcije (major+ ili prijetnja)",
  "Open incidents": "Otvoreni incidenti",
  "Devices": "Uređaji",
  "At-risk devices": "Rizični uređaji",
  "Outdated agent": "Zastarjeli agent",
  "Events by day and severity": "Događaji po danu i ozbiljnosti",
  "Top threats": "Najčešće prijetnje",
  "Devices with most events (minor+)": "Uređaji s najviše događaja (minor+)",
  "Users with most events (minor+)": "Korisnici s najviše događaja (minor+)",
  "Event types": "Vrste događaja",
  "Type": "Vrsta",
  "Count": "Broj",
  "Latest incidents": "Najnoviji incidenti",
  "Critical": "Kritično",
  "Major": "Visoko",
  "Minor": "Srednje",
  "Last collection: {d} · {s}": "Zadnje prikupljanje: {d} · {s}",
  "Data up to: {d}": "Podaci do: {d}",
  "Event-search quota this hour: {u} / {b} (local limit, client total is 500/h)": "Event-search kvota ovaj sat: {u} / {b} (lokalni limit, klijent ukupno ima 500/h)",
  "Symantec Endpoint is not connected for this client. Add the OAuth Credentials in Symantec Endpoint › Settings.": "Symantec Endpoint nije spojen za ovog klijenta. Dodajte OAuth Credentials u Symantec Endpoint › Postavke.",
  "No SES data. Click Collect now in Symantec Endpoint › Settings.": "Nema SES podataka. Kliknite Prikupi sada u Symantec Endpoint › Postavke.",
  "Search (device, user, threat, file, SHA-256)": "Pretraga (uređaj, korisnik, prijetnja, datoteka, SHA-256)",
  "All severities": "Sve ozbiljnosti",
  "Minor and above": "Minor i više",
  "Major and above": "Major i više",
  "Critical and above": "Critical i više",
  "Search": "Traži",
  "Device": "Uređaj",
  "User": "Korisnik",
  "Threat / file": "Prijetnja / datoteka",
  "Feature": "Značajka",
  "{n} events": "{n} događaja",
  ", showing 500": ", prikazano 500",
  "Open": "Otvoreni",
  "Created in period": "Kreirani u razdoblju",
  "All": "Svi",
  "State": "Stanje",
  "Priority": "Prioritet",
  "Summary": "Sažetak",
  "Conclusion": "Zaključak",
  "Modified": "Promijenjeno",
  "Created": "Kreirano",
  "Incidents not available: the application has no permission or the client has no SES Complete licence.": "Incidenti nisu dostupni: aplikacija nema prava ili klijent nema SES Complete licencu.",
  "All devices": "Svi uređaji",
  "All groups": "Sve grupe",
  "{n} groups": "Grupa: {n}",
  "Offline only": "Samo offline",
  "Outdated agent": "Zastarjeli agent",
  "At risk": "Rizični",
  "Name": "Naziv",
  "Group": "Grupa",
  "Last seen": "Zadnji kontakt",
  "Events (minor+)": "Događaji (minor+)",
  "Newest agent version: {v}": "Najnovija verzija agenta: {v}",
  "yes": "da",
  "no": "ne",
  "Region": "Regija",
  "From the console: Integration › Client Applications › ⋯ › Client Secret. Stored encrypted.": "Iz konzole: Integration › Client Applications › ⋯ › Client Secret. Sprema se šifrirano.",
  "Collection": "Prikupljanje",
  "Lucene filter": "Lucene filtar",
  "empty = all events": "prazno = svi događaji",
  "Note": "Napomena",
  "e.g. Customer ID / Environment ID": "npr. Customer ID / Environment ID",
  "days of SES events and incidents; empty = global setting": "dana SES događaja i incidenata; prazno = globalna postavka",
  "Collect SES data": "Prikupljati SES podatke",
  "Test connection": "Testiraj vezu",
  "Save": "Spremi",
  "Collect now": "Prikupi sada",
  "Remove credentials": "Ukloni vjerodajnicu",
  "no reset": "bez reseta",
  "reset 3 days": "reset 3 dana",
  "reset 7 days": "reset 7 dana",
  "reset 30 days": "reset 30 dana",
  "Save the client first.": "Prvo spremite klijenta.",
  "Saved.": "Spremljeno.",
  "Checking connection…": "Provjeravam vezu…",
  "Status refreshes.": "Status se osvježava.",
  "Remove the SES credentials for this client? Collected data stays.": "Ukloniti SES vjerodajnicu za ovog klijenta? Prikupljeni podaci ostaju.",
  "•••••••• (empty = no change)": "•••••••• (prazno = bez promjene)",
  "paste the value": "zalijepite vrijednost",
  "every {n} min": "svakih {n} min",
  "every hour": "svaki sat",
  "every 3 hours": "svaka 3 sata",
  "every 6 hours": "svakih 6 sati",
  "every 24 hours": "svaka 24 sata",
  "manual": "ručno",
  "saved": "spremljena",
  "none": "nema",
  "Last SES collection: {d} · {s}": "Zadnje SES prikupljanje: {d} · {s}",
  "SES: not configured": "SES: nije podešeno",
  "Incidents: {s}": "Incidenti: {s}",
  "SES Complete not available": "SES Complete nije dostupan",
  "Quota: event-search at most {b}/h from this app (the client shares 500/h with SIEM and other tools).": "Kvota: event-search najviše {b}/h iz ove aplikacije (klijent dijeli 500/h sa SIEM-om i drugim alatima).",
  "Outgoing mail": "Slanje maila",
  "Symantec Endpoint clients": "Symantec Endpoint klijenti",
  "Credentials": "Vjerodajnica",
  "Last collection": "Zadnje prikupljanje",
  "In database": "U bazi",
  "Set up": "Podesi",
  "Edit": "Uredi",
  "inactive": "neaktivan",
  "events": "događaja",
  "dev.": "uređ.",
  "Clients are added in Settings › Clients.": "Klijenti se dodaju u Postavke › Klijenti.",
  "Running": "U tijeku",
  "events fetched": "događaja prikupljeno",
  "new": "novih",
  "requests": "zahtjeva",
  "window": "prozor",
  "completed up to": "dovršeno do",
  "updated": "ažurirano",
  "interrupted": "prekinuto",
  "not collected yet": "još nije prikupljano",
  "events in this run": "događaja u ovom prolazu",
  "events in database": "događaja u bazi",
  "new in this run": "novih u ovom prolazu",
  "new in the last 24 h": "novih u zadnja 24 h",
  "incidents": "incidenata",
  "devices": "uređaja",
  "event-search this hour": "event-search ovaj sat",
  "events": "događaji",
  "incidents": "incidenti",
  "done": "gotovo",
  "Active": "Aktivan",
  "Edit: {n}": "Uredi: {n}",
  "No clients.": "Nema klijenata.",
  "Raw record": "Sirovi zapis",
  "Details": "Detalji",
  "File": "Datoteka",
  "Path": "Putanja",
  "Message": "Poruka sustava",
  "Disposition": "Ishod",
  "Reports currently cover Email Security.cloud only.": "Izvještaji su zasad samo za Email Security.cloud.",
  "Collapse": "Skupi", "Expand": "Proširi", "Menu": "Izbornik",
  "Add client or tenant": "Dodaj klijenta ili tenant",
  "Data is current": "Podaci su aktualni", "No recent data": "Nema novih podataka", "Collection failed": "Prikupljanje nije uspjelo",
  "{p}: collection failed": "{p}: prikupljanje nije uspjelo", "{p}: no recent data": "{p}: nema novih podataka", "{p}: tenant without credentials": "{p}: tenant bez vjerodajnice", "{p}: collection is switched off": "{p}: prikupljanje je isključeno",
  "Some data could not be loaded.": "Dio podataka nije učitan.", "Check →": "Provjeri →", "Connect →": "Spoji →",
  "{p} is not connected and is not part of this status.": "{p} nije spojen i nije uključen u ovo stanje.",
  "Incomplete data": "Nepotpuni podaci", "the status cannot be confirmed": "stanje se ne može potvrditi", "only {p}": "samo {p}",
  "Collection status": "Stanje prikupljanja", "Frequency": "Učestalost", "Status": "Status", "failed": "nije uspjelo", "current": "aktualno", "late": "kasni", "no credentials": "bez vjerodajnice",
  "Automatic collection": "Automatsko prikupljanje",
  "Email Security tenants": "Email Security tenanti",
  "Symantec Endpoint tenants": "Symantec Endpoint tenanti",
  "Description": "Opis",
  "New client": "Novi klijent",
  "New SES tenant": "Novi SES tenant",
  "Delete client": "Obriši klijenta",
  "Delete tenant": "Obriši tenant",
  "ID": "Oznaka",
  "lowercase letters, digits, hyphen; cannot be changed": "mala slova, brojke, crtica; ne mijenja se",
  "General description of the client: business, contact, contract, notes.": "Opći opis klijenta: djelatnost, kontakt, ugovor, napomene.",
  "This client has no Email Security tenant.": "Klijent nema Email Security tenant.",
  "Add one in Settings › Email Security tenants.": "Dodajte ga u Postavke › Email Security tenanti.",
  "Add Email Security tenant": "Dodaj Email Security tenant",
  "Add SES tenant": "Dodaj SES tenant",
  "{n} tenants": "{n} tenanta",
  "Client “{n}”": "Klijent „{n}”",
  "All tenants of the client": "Svi tenanti klijenta",
  "Deleting SES tenant “{id}” removes its encrypted credentials and its collected SES data. This cannot be undone.": "Brisanje SES tenanta „{id}” briše šifriranu vjerodajnicu i prikupljene SES podatke tog tenanta. Ne može se poništiti.",
  "To confirm, type the tenant ID:": "Za potvrdu upišite oznaku tenanta:",
  "To confirm, type the client ID:": "Za potvrdu upišite oznaku klijenta:",
  "Deleting client “{id}”. The client must have no tenants.": "Brisanje klijenta „{id}”. Klijent ne smije imati tenante.",
  "Tenant “{id}” has been deleted.": "Tenant „{id}” je obrisan.",
  "Client “{id}” has been deleted.": "Klijent „{id}” je obrisan.",
  "Client and its tenants": "Klijent i njegovi tenanti",
  "Tenants": "Tenanti",
  "Clients are defined in Settings › Clients; here a tenant is linked to one client.": "Klijenti se definiraju u Postavke › Klijenti; tenant se ovdje veže uz jednog klijenta.",
  "No tenants.": "Nema tenanata.",
  "No SES tenants.": "Nema SES tenanata.",
  "Changes saved.": "Izmjene su spremljene."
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
const SEVTXT = {critical: "Critical", major: "Major", minor: "Minor", info: "Info"};
const sevTag = s => { const l = sevLvl(s ?? 0); return `<span class="lvl ${l}">${esc(t(SEVTXT[l]))}</span>`; };
const SEVCOL = {critical: "--sev-crit", major: "--sev-major", minor: "--sev-minor", info: "--sev-info"};
const STATE = {1: "New", 2: "In progress", 3: "On hold", 4: "Resolved", 5: "Closed"};
const PRIO = {1: "Low", 2: "Medium", 3: "High"};
const ago = ts => { if (!ts) return ""; const m = Math.max(0, Math.round((Date.now() / 1000 - ts) / 60));
  return m < 1 ? t("just now") : m < 60 ? t("{n} min ago", {n: m}) : m < 2880 ? t("{n} h ago", {n: Math.round(m / 60)}) : t("{n} d ago", {n: Math.round(m / 1440)}); };
const sesApi = (p, extra) => getData(`/api/ses/${p}?${params({s: SES_T(), c: CUR || "", ...(extra || {})})}`);
const goto = v => { show(v); loaders[v](); };
window.goto = goto;

// ---------------- platforms and views ----------------
const ESC_VIEWS = ["overview", "threats", "clicks", "auth", "search", "quarantine", "top"];
// The whole navigation is in the sidebar and is the same on every page: [view, label, who may see it]
const MENU = [
  {id: "all", v: "home", ic: "⌂", title: "All platforms"},
  {id: "esc", v: "overview", ic: "ES", title: "Email Security.cloud", sub: [["overview", "Overview"], ["threats", "Threats"], ["clicks", "Click-time"], ["auth", "Authentication"],
    ["search", "Message search"], ["quarantine", "Quarantine"], ["top", "Top lists"]]},
  {id: "ses", v: "ses-overview", ic: "EP", title: "Symantec Endpoint", sub: [["ses-overview", "Overview"], ["ses-events", "Events"], ["ses-incidents", "Incidents"], ["ses-devices", "Devices"]]},
  {id: "cbx", ic: "CB", title: "Symantec CBX", off: true},
  {id: "reports", v: "report", ic: "▤", title: "Reports"},
  {id: "settings", v: "clients", ic: "⚙", title: "Settings", sub: [["add", "Add client or tenant", "full"], ["clients", "Clients"], ["tenants", "Email Security tenants"], ["ses-settings", "Symantec Endpoint tenants"],
    ["organization", "Organisation", "admin"], ["mail", "Outgoing mail", "admin"], ["retention", "Data retention", "admin"], ["privacy", "Privacy", "full"], ["users", "Users", "full"], ["status", "Status"]]}];
const PF_OF = v => (MENU.find(m => m.v === v || (m.sub || []).some(x => x[0] === v)) || MENU[MENU.length - 1]).id;
const PERIOD_VIEWS = [...ESC_VIEWS, "home", "ses-overview", "ses-events", "ses-incidents"];
const pageTitle = v => { const m = MENU.find(x => x.id === PF_OF(v)), s = (m.sub || []).find(x => x[0] === v);
  return {group: m.sub ? m.title : "", page: v === "setup" ? "Setup" : s ? s[1] : m.title}; };
let PF = "all", SESTEN = [], CLIENTS = [], CUR = null, SES_BUDGET = 200;
try { CUR = localStorage.getItem("esc-client"); } catch {}
const cl = () => CLIENTS.find(c => c.id === CUR) || null;
const escOfClient = () => (TENANTS || []).filter(x => x.client_id === CUR);
const sesOfClient = () => SESTEN.filter(x => x.client_id === CUR);
const SES_T = () => ($("#sesTen") && $("#sesTen").value) || "";
const hasEsc = () => !!TEN() && escOfClient().some(x => x.id === TEN());
window.fillClientSelect = (sel, val) => { sel.innerHTML = CLIENTS.map(c => `<option value="${esc(c.id)}">${esc(c.name)} (${esc(c.id)})</option>`).join("");
  sel.value = CLIENTS.some(c => c.id === val) ? val : (CUR || (CLIENTS[0] || {}).id || ""); };
Object.defineProperty(window, "CUR_CLIENT", { get: () => CUR });

window.updateTitle = () => { const p = pageTitle(view); document.title = (p.group ? t(p.group) + " › " : "") + t(p.page) + " · " + ((window.BRAND && window.BRAND.display_name) || "Watchpost"); };
function renderNav() {
  const p = pageTitle(view);
  $("#pfCrumb").textContent = p.group ? t(p.group) : ""; $("#pfTitle").textContent = t(p.page);
  updateTitle();
}
// groups are open until the user closes them; moving between pages never changes the menu
let CLOSED = []; try { CLOSED = JSON.parse(localStorage.getItem("wp-nav-closed") || "[]"); } catch {}
const setClosed = (id, on) => { CLOSED = CLOSED.filter(x => x !== id); if (on) CLOSED.push(id); try { localStorage.setItem("wp-nav-closed", JSON.stringify(CLOSED)); } catch {} };
const RIGHT = {admin: " data-admin", full: " data-full"};
function sideItem(m, sub, dot) {
  const here = PF_OF(view) === m.id, open = m.sub && !CLOSED.includes(m.id), own = here && (!m.sub || !open);
  return `<div class="nv"><div class="nr"><button type="button" class="it${m.off ? " off" : ""}${own ? " on" : here ? " in" : ""}" ${m.off ? "disabled" : `data-go="${m.v}"`}${own ? ' aria-current="page"' : ""}>
    <span class="ic ${m.id === "esc" || m.id === "ses" ? m.id : m.id === "cbx" ? "cbx" : ""}">${m.ic}</span><span class="tx"><b>${esc(t(m.title))}</b>${sub ? `<small>${esc(sub)}</small>` : ""}</span>${dot || ""}</button>
    ${m.sub ? `<button type="button" class="tg" data-tg="${m.id}" aria-expanded="${!!open}" title="${esc(t(open ? "Collapse" : "Expand"))}: ${esc(t(m.title))}">${open ? "▾" : "▸"}</button>` : ""}</div>
    ${open ? `<div class="sb">${m.sub.map(([v, l, r]) => `<button type="button" class="${v === view || (v === "status" && view === "setup") ? "on" : ""}" data-go="${v}"${RIGHT[r] || ""}${v === view ? ' aria-current="page"' : ""}>${esc(t(l))}</button>`).join("")}</div>` : ""}</div>`;
}
// newest successful data per platform: "ok" = fresh for its collection frequency, "warn" = late, "bad" = failed
const freshFor = every => every === 0 ? 24 * 3600 : Math.max(3 * 3600, (every || 15) * 120);
const escState = x => !x.active ? "off" : !x.esc_user || !x.has_password ? "none" : escBad(x) ? "bad" : x.last_collect_at && Date.now() / 1000 - x.last_collect_at < freshFor(x.collect_every) ? "ok" : "warn";
const sesState = x => { const k = x.config || {}; return k.enabled === 0 ? "off" : !k.configured ? "none" : k.last_collect_at && !(k.last_ok_at >= k.last_collect_at) ? "bad"
  : k.last_ok_at && Date.now() / 1000 - k.last_ok_at < freshFor(k.collect_every) ? "ok" : "warn"; };
const escBad = x => x.last_collect_status && /greška|error|401|403|mrežna|network/i.test(x.last_collect_status);
function worstDot(states) {
  const s = states.filter(x => x !== "none" && x !== "off"); if (!s.length) return "";
  const w = s.includes("bad") ? "bad" : s.includes("warn") ? "warn" : "ok";
  return `<span class="dot ${w}" title="${esc(t({ok: "Data is current", warn: "No recent data", bad: "Collection failed"}[w]))}"></span>`;
}
const setHtml = (el, h) => { if (el._h !== h) { el._h = h; el.innerHTML = h; } };   // unchanged menu is not redrawn (keeps the focus)
function renderSide() {
  const e = escOfClient(), ss = sesOfClient().filter(x => x.config && x.config.configured);
  const lastE = Math.max(0, ...e.map(x => x.last_collect_at || 0)), lastS = Math.max(0, ...ss.map(x => x.config.last_collect_at || 0));
  const side = $("#side");
  if (!side.dataset.built) {
    const B = window.BRAND, logoSrc = B && B.logo.custom ? `/branding/logo?v=${B.logo.version}` : "watchpost-logo.svg";
    side.innerHTML = `<div class="logo"><img src="${esc(logoSrc)}" alt=""><span class="brand" title="${esc((B && B.display_name) || "Watchpost")}">${esc((B && B.display_name) || "Watchpost")}</span>
        <button type="button" id="sideTg" aria-controls="sideNav" aria-expanded="false">☰</button></div>
      <div class="tsel" id="sideTen"><div class="grp"></div><select id="clientSel"></select><div class="one hidden" id="sideTenOne"></div></div>
      <nav id="sideNav"></nav>`;
    side.dataset.built = "1";
    side.addEventListener("click", ev => {
      const g = ev.target.closest("[data-tg]"), b = ev.target.closest("[data-go]");
      if (g) { setClosed(g.dataset.tg, !CLOSED.includes(g.dataset.tg)); renderSide(); const n = side.querySelector(`[data-tg="${g.dataset.tg}"]`); if (n) n.focus(); return; }
      if (b) { side.classList.remove("open"); $("#sideTg").setAttribute("aria-expanded", "false"); goto(b.dataset.go); }
    });
    $("#sideTg").onclick = () => $("#sideTg").setAttribute("aria-expanded", side.classList.toggle("open"));
    $("#clientSel").onchange = () => setClient($("#clientSel").value);
  }
  $("#sideTg").title = t("Menu"); $("#clientSel").title = t("Client");
  side.querySelector(".grp").textContent = t("Client");
  const many = CLIENTS.length > 1, c = cl();
  setHtml($("#clientSel"), CLIENTS.map(x => `<option value="${esc(x.id)}">${esc(x.name)}</option>`).join("")); if (CUR) $("#clientSel").value = CUR;
  $("#clientSel").classList.toggle("hidden", !many);
  $("#sideTenOne").classList.toggle("hidden", many);
  $("#sideTenOne").textContent = c ? c.name : t("No clients.");
  const sub = (n, last, on) => !on ? t("not connected") : (n > 1 ? t("{n} tenants", {n}) + (last ? " · " : "") : "") + (last ? t("last: {x}", {x: ago(last)}) : "");
  const info = {esc: [sub(e.length, lastE, e.some(x => x.esc_user)), worstDot(e.map(escState))], ses: [sub(ss.length, lastS, ss.length > 0), worstDot(ss.map(sesState))],
    cbx: ["Carbon Black", `<span class="soon">${esc(t("soon"))}</span>`]};
  setHtml($("#sideNav"), MENU.map(m => sideItem(m, ...(info[m.id] || []))).join(""));
}
async function loadClients() {
  try { const d = await (await fetch("/api/clients", { headers: { "X-ESC-Lang": LANG } })).json(); if (d.clients) CLIENTS = d.clients; } catch {}
  if (!CLIENTS.some(c => c.id === CUR)) {
    const tn = (TENANTS || []).find(x => x.id === TEN());
    CUR = (tn && tn.client_id) || (CLIENTS[0] || {}).id || null;
  }
  window.CLIENT_NAME = Object.fromEntries(CLIENTS.map(c => [c.id, c.name]));
}
async function refreshSes() {
  try { const d = await (await fetch("/api/ses/tenants", { headers: { "X-ESC-Lang": LANG } })).json(); if (d.tenants) SESTEN = d.tenants; SES_BUDGET = d.budget_es || 200; } catch {}
  fillSesTen(); renderSide();
}
// ESC tenant in the header: only tenants of the selected client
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
  $("#tenant").classList.toggle("hidden", !(ESC_VIEWS.includes(view) || view === "report") || escOfClient().length < 2);
  $("#sesTen").classList.toggle("hidden", !(pf === "ses" && view.startsWith("ses-") && view !== "ses-settings") || sesOfClient().length < 2);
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
ddSelect(sesTenSel);
sesTenSel.onchange = () => { try { localStorage.setItem("esc-ses-tenant", SES_T()); } catch {}; loaders[view](); };

// ---------------- sections (HTML is built in JS for translation) ----------------
const SECTIONS = {
  home: () => `<div class="hhead"><h2 id="hTitle"></h2><span class="per" id="hSub"></span></div>
    <div class="alerts" id="hAlerts"></div>
    <section class="verdict" id="hVerdict"></section>
    <div class="ledger" id="hLedger"></div>
    <div class="grid home3"><div class="card"><div class="ph"><h2>${t("Threats per day")}</h2><span>${t("email + endpoint · spam muted")}</span></div>
        <div class="pb"><div><canvas id="hTs"></canvas></div></div></div>
      <div class="card"><div class="ph"><h2>${t("Top targets and threats")}</h2><span>${t("per platform")}</span></div><div id="hTop"></div></div></div>
    <div class="card hEvents"><div class="ph"><h2>${t("Events")}</h2><span>${t("all sources · newest first")}</span></div><div class="scroll" style="max-height:560px"><table id="hLatest"></table></div></div>`,
  "ses-overview": () => `<div class="banner hidden" id="sBanner"></div>
    <div class="card"><h2>${t("Events by day and severity")}</h2><div style="height:280px"><canvas id="sTs"></canvas></div><div class="statusline" id="sStat"></div><div class="statusline" id="sProg" style="margin-top:4px"></div></div>
    <div class="grid two"><div class="card"><h2>${t("Top threats")}</h2><div id="sThreats"></div></div>
      <div class="card"><h2>${t("Event types")}</h2><div class="scroll" style="max-height:300px"><table id="sTypes"></table></div></div></div>
    <div class="grid two"><div class="card"><h2>${t("Devices with most events (minor+)")}</h2><div id="sTopDev"></div></div>
      <div class="card"><h2>${t("Users with most events (minor+)")}</h2><div id="sTopUsr"></div></div></div>
    <div class="card"><h2>${t("Latest incidents")} <span class="muted" id="sIncCount"></span></h2><div class="scroll"><table id="sInc"></table></div><div class="pager" id="sIncPg"></div></div>`,
  "ses-events": () => `<div class="card toolbar"><input id="eQ" placeholder="${esc(t("Search (device, user, threat, file, SHA-256)"))}">
      <select id="eSev"><option value="">${t("All severities")}</option><option value="3">${t("Minor and above")}</option><option value="4">${t("Major and above")}</option><option value="5">${t("Critical and above")}</option></select>
      <button class="btn" id="eGo">${t("Search")}</button><span class="count" id="eCount"></span></div>
    <div class="card"><div class="scroll"><table id="eTable"></table></div><div class="pager" id="ePg"></div></div>`,
  "ses-incidents": () => `<div class="card toolbar"><select id="iState"><option value="open">${t("Open")}</option><option value="period">${t("Created in period")}</option><option value="all">${t("All")}</option></select>
      <span class="count" id="iCount"></span></div><div id="iNote"></div>
    <div class="card"><div class="scroll"><table id="iTable"></table></div><div class="pager" id="iPg"></div></div>`,
  "ses-devices": () => `<div class="card toolbar"><select id="dF"><option value="all">${t("All devices")}</option><option value="offline">${t("Offline only")}</option>
      <option value="outdated">${t("Outdated agent")}</option><option value="risk">${t("At risk")}</option></select><div class="catpick" id="dGrp"></div><span class="muted" id="dNewest"></span><span class="count" id="dCount"></span></div>
    <div class="card"><div class="scroll"><table id="dTable"></table></div><div class="pager" id="dPg"></div></div>`,
  "ses-settings": () => sesSettingsHtml(),
  clients: () => clientsHtml(),
  noesc: () => `<div class="card"><h2>${esc(t("The client has no Email Security tenant."))}</h2><p class="muted">${esc(t("Add one in Settings › Email Security tenants."))}</p>
    <button class="btn" id="noescAdd">${esc(t("Add Email Security tenant"))}</button></div>`,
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
  $("#noescAdd").onclick = () => openGuide({pf: "esc", client: CUR});
  $("#eSev").onchange = loadSesEvents; $("#iState").onchange = loadSesIncidents; $("#dF").onchange = loadSesDevices;
  ["#eSev", "#iState", "#dF"].forEach(x => ddSelect($(x), true));
  { const prev = DGRP; DGRP = multiPick($("#dGrp"), {all: "All groups", many: "{n} groups", onChange: renderSesDevices});
    if (prev) { DGRP.setItems(DROWS_GROUPS()); DGRP.set(DROWS_GROUPS().filter(prev.has)); } }
}

const sesMissing = (el, s) => {
  const b = $(el);
  if (!s.config || !s.config.configured) { b.classList.remove("hidden"); b.innerHTML = esc(t("Symantec Endpoint is not connected for this client. Add the OAuth Credentials in Symantec Endpoint › Settings.")) + ` <button class="linkbtn" data-go2="ses-settings">${esc(t("Settings"))} →</button>`; }
  else if (!s.events && !s.devices) { b.classList.remove("hidden"); b.textContent = t("No SES data. Click Collect now in Symantec Endpoint › Settings."); }
  else b.classList.add("hidden");
  b.querySelectorAll("[data-go2]").forEach(x => x.onclick = () => goto("ses-settings"));
};
const evTable = (el, rows) => {
  $(el).innerHTML = th(["Time", "Severity", "Type", "Device", "User", "Threat / file", "Feature"]) +
    rows.map(r => `<tr class="click" data-u="${esc(r.uuid)}">${tdt(r.ts)}<td>${sevTag(r.severity_id)}</td>${tdx(typeName(r))}${tdx(r.device_name)}${tdx(r.user_name)}
      ${tdx(r.threat_name || r.file_name || r.message || "", 1)}${tdx(r.feature_name)}</tr>`).join("");
  $(el).querySelectorAll("tr.click").forEach(tr => tr.onclick = () => openSesEvent(tr.dataset.u));
};
const incTable = (el, rows) => {
  $(el).innerHTML = th(["Ref", "Created", "Modified", "State", "Severity", "Priority", "Summary", "Devices"]) +
    rows.map(r => `<tr class="click" data-u="${esc(r.uid)}"><td>${esc(r.ref ?? "")}</td>${tdt(r.created)}${tdt(r.modified)}<td>${esc(STATE[r.state_id] || r.state_id || "")}</td>
      <td>${sevTag(r.severity_id)}</td><td>${esc(PRIO[r.priority_id] || r.priority_id || "")}</td>${tdx(r.summary || r.type || "", 1)}${tdx((r.device_names || []).join(", "))}</tr>`).join("");
  $(el).querySelectorAll("tr.click").forEach(tr => tr.onclick = () => openSesIncident(tr.dataset.u));
};
function drawer(title, dl, raw) {
  const d = $("#drawer");
  d.innerHTML = `<p style="text-align:right;margin:0"><button class="linkbtn" id="drClose">✕</button></p><h2 style="margin-top:0">${esc(title)}</h2>
    <dl>${dl.filter(x => x[1] !== null && x[1] !== undefined && x[1] !== "").map(([k, v]) => `<dt>${esc(t(k))}</dt><dd>${v}</dd>`).join("")}</dl>
    <h3>${esc(t("Raw record"))}</h3><pre>${esc(JSON.stringify(raw, null, 2))}</pre>`;
  d.classList.add("open"); $("#drClose").onclick = () => d.classList.remove("open");
}
async function openSesEvent(uuid, sid) {
  const r = await sesApi("event", sid ? {uuid, s: sid} : {uuid});
  if (r.error) return;
  drawer(typeName(r), [["Time", dt(r.ts)], ["Severity", sevTag(r.severity_id)], ["Device", esc(r.device_name)], ["IP", esc(r.device_ip)],
    ["User", esc(r.user_name)], ["Feature", esc(r.feature_name)], ["Threat / file", esc(r.threat_name)], ["File", esc(r.file_name)],
    ["Path", esc(r.file_path)], ["SHA-256", r.file_sha2 ? `<span class="mono">${esc(r.file_sha2)}</span>` : ""], ["Disposition", esc(r.disposition_id)],
    ["Message", esc(r.message)]], r.raw);
}
async function openSesIncident(uid, sid) {
  const r = await sesApi("incident", sid ? {uid, s: sid} : {uid});
  if (r.error) return;
  drawer(`#${r.ref ?? ""} ${r.summary || ""}`, [["Created", dt(r.created)], ["Modified", dt(r.modified)], ["State", esc(STATE[r.state_id] || r.state_id)],
    ["Severity", sevTag(r.severity_id)], ["Priority", esc(PRIO[r.priority_id] || r.priority_id)], ["Type", esc(r.type)],
    ["Conclusion", esc(r.conclusion)], ["Devices", esc(JSON.parse(r.device_names || "[]").join(", "))]], r.raw);
}

// ---------------- loaders ----------------
// message from another ESC tenant of the same client: switch the header to that tenant, then open
function openMsgOf(ref, tid) {
  if (tid && tid !== TEN() && escOfClient().some(x => x.id === tid)) { $("#tenant").value = tid; try { localStorage.setItem("esc-tenant", tid); } catch {} }
  openMsg(ref);
}
// warnings on the home page: certificate expiry, failed collection, failed report sending
async function loadAlerts() {
  let a = [];
  try { a = (await (await fetch(`/api/alerts?c=${encodeURIComponent(CUR || "")}`, { headers: { "X-ESC-Lang": LANG } })).json()).alerts || []; } catch {}
  const box = $("#hAlerts"); if (!box) return;
  box.innerHTML = a.map(x => `<div class="alert ${x.level}" data-av="${esc(x.view)}"><span class="lv-${x.level}" style="width:9px;height:9px;border-radius:50%;flex:0 0 9px"></span>
    <span>${esc(t(x.text, x.args))}</span></div>`).join("");
  box.querySelectorAll("[data-av]").forEach(el => el.onclick = () => goto(el.dataset.av));
}
async function loadHome() {
  const bg = !!window.WP_BG;
  const c = cl(), days = +$("#days").value, E = escOfClient(), S = sesOfClient().filter(x => x.config && x.config.configured);
  $("#hTitle").innerHTML = `${esc(c ? c.name : "")} <span>— ${esc(t("security briefing"))}</span>`;
  loadAlerts();
  const fd = d => LANG === "hr" ? `${pad(d.getDate())}.${pad(d.getMonth() + 1)}.${d.getFullYear()}.` : `${d.getDate()} ${MON[d.getMonth()]} ${d.getFullYear()}`;
  const sub = (days === 1 ? t("last 24 h") : `${fd(new Date(Date.now() - (days - 1) * 864e5))} – ${fd(new Date())}`)
    + (E.length + S.length > 2 ? " · " + t("all client tenants") : "");
  $("#hSub").textContent = sub;
  const [escR, sesR] = await Promise.all([
    Promise.all(E.map(x => Promise.all([api("summary", {t: x.id}), api("incidents", {t: x.id}), api("timeseries", {t: x.id}), api("top", {t: x.id})])
      .then(([s, i, ts, tp]) => ({x, s, i, ts, tp})).catch(err => { if (bg) throw err; return {x, err: 1, s: {}, i: {}, ts: {}, tp: {}}; }))),
    Promise.all(S.map(x => Promise.all([sesApi("summary", {s: x.id}), sesApi("events", {s: x.id, sev: 4}), sesApi("incidents", {s: x.id, state: "open"}), sesApi("timeseries", {s: x.id}), sesApi("top", {s: x.id})])
      .then(([s, e, i, ts, tp]) => ({x, s, e, i, ts, tp})).catch(err => { if (bg) throw err; return {x, err: 1, s: {}, e: {}, i: {}, ts: {}, tp: {}}; })))]);
  const sum = (arr, f) => arr.reduce((a, r) => a + (+f(r) || 0), 0);
  const aggDays = [...escR, ...sesR].filter(r => r.s && r.s.agg).map(r => r.s.detail_days);
  $("#hSub").textContent = sub + (aggDays.length ? " · " + t("details: last {n} days", {n: Math.min(...aggDays)}) : "");
  const cat = k => sum(escR, r => (r.s.categories || {})[k]);
  const escOn = E.some(x => x.esc_user), sesOn = S.length > 0;

  // daily series (for the chart and sparkline)
  const iso = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  const dayKeys = Array.from({length: Math.max(days, 2)}, (_, i) => iso(new Date(Date.now() - (Math.max(days, 2) - 1 - i) * 864e5)));
  const eDay = cats => dayKeys.map(d => sum(escR, r => sum((r.ts.rows || []).filter(x => x.day === d && (!cats || cats.includes(x.category))), x => x.n)));
  const sDay = lv => dayKeys.map(d => sum(sesR, r => sum((r.ts.rows || []).filter(x => x.day === d && (!lv || lv.includes(x.sev))), x => x.n)));
  const spark = (vals, hot) => { const m = Math.max(1, ...vals), n = vals.length - 1 || 1;
    return `<svg viewBox="0 0 64 22" preserveAspectRatio="none"><polyline class="sp ${hot ? "hot" : "mute"}" points="${vals.map((v, i) => `${(i * 64 / n).toFixed(1)},${(20 - 18 * v / m).toFixed(1)}`).join(" ")}"/></svg>`; };

  // period verdict
  const incOpen = sum(sesR, r => r.s.incidents_open), offline = sum(sesR, r => r.s.offline), outdated = sum(sesR, r => r.s.outdated);
  const critOpen = sum(sesR, r => (r.i.rows || []).filter(x => x.severity_id >= 5).length);
  const thr = cat("Malware") + cat("Phishing/BEC"), aff = sum(escR, r => r.s.affected_recipients);
  const items = [];
  if (incOpen) items.push({lvl: critOpen ? 2 : 1, html: `<b>${nf(incOpen)}</b> ${esc(t("open Endpoint incidents"))}${critOpen ? ` · <b>${nf(critOpen)}</b> ${esc(t("critical"))}` : ""}`, go: "ses-incidents", lnk: t("Incidents →")});
  if (offline || outdated) items.push({lvl: 1, html: `<b>${nf(offline)}</b> ${esc(t("devices offline"))} · <b>${nf(outdated)}</b> ${esc(t("with an outdated agent"))}`, go: "ses-devices", lnk: t("Devices →")});
  if (escOn) items.push({lvl: 0, html: `${esc(t("Email: {n} threats (malware + phishing), {a} affected recipients", {n: nf(thr), a: nf(aff)}))}`, go: "threats", lnk: t("watch")});
  // "All clear" only when the connected platforms really delivered data; a platform that is not connected is named
  const allE = E.map(escState), allS = sesOfClient().map(sesState), gaps = [];
  const gap = (st, name, go) => { const w = st.includes("bad") ? "{p}: collection failed" : st.includes("warn") ? "{p}: no recent data" : st.includes("none") ? "{p}: tenant without credentials" : st.length && st.every(x => x === "off") ? "{p}: collection is switched off" : "";
    if (w) gaps.push({lvl: 0, gap: 1, html: esc(t(w, {p: name})), go, lnk: t("Check →")}); };
  gap(allE, "Email Security", "tenants"); gap(allS, "Symantec Endpoint", "ses-settings");
  if ([...escR, ...sesR].some(r => r.err)) gaps.push({lvl: 0, gap: 1, html: esc(t("Some data could not be loaded.")), go: "status", lnk: t("Check →")});
  items.push(...gaps);
  const add = document.body.classList.contains("no-full") ? "" : t("Connect →");
  const missing = [!E.length && "Email Security", !allS.length && "Symantec Endpoint"].filter(Boolean);
  if (missing.length === 2) items.push({lvl: 0, gap: 1, html: esc(t("No platform is connected for this client.")), go: "add", lnk: add});
  else if (missing.length) items.push({lvl: 0, gap: 0, html: esc(t("{p} is not connected and is not part of this status.", {p: missing[0]})), go: "add", lnk: add});
  const worst = Math.max(0, ...items.map(x => x.lvl)), act = items.filter(x => x.lvl > 0).length, partial = items.some(x => x.gap);
  const VS = worst ? [["warn", "Needs attention", ""], ["crit", "Critical", ""]][worst - 1] : partial ? ["na", "Incomplete data", "the status cannot be confirmed"] : ["ok", "All clear", "nothing to act on"];
  const more = !act && !partial && missing.length === 1 ? " · " + t("only {p}", {p: missing[0] === "Email Security" ? "Symantec Endpoint" : "Email Security"}) : "";
  $("#hVerdict").innerHTML = `<div class="vstate ${VS[0]}"><small>${esc(t("Period status"))}</small><b>${esc(t(VS[1]))}</b>
      <p>${esc(act ? t("{n} items to act on", {n: act}) : t(VS[2]) + more)}</p></div>
    <div class="vlist">${items.slice(0, 5).map((x, i) => `<div><span class="n">${i + 1}</span><span>${x.html}</span>${x.lvl || x.gap !== undefined && x.lnk
      ? `<button class="linkbtn" data-go2="${x.go}">${esc(x.lnk)}</button>` : `<em>${esc(x.lnk)}</em>`}</div>`).join("")}</div>`;

  // KPI row
  const tile = (pf, first, v, l, sp, go, hot, off) => `<button class="lt ${pf}${off ? " dis" : ""}" ${off ? "disabled" : `data-go2="${go}"`}>
    <div class="pf">${first ? esc(first) : ""}</div><div class="row"><div class="v${hot ? " hot" : ""}">${off ? "–" : v}</div>${off ? "" : sp}</div><div class="l">${esc(l)}</div></button>`;
  $("#hLedger").innerHTML =
    tile("esc", "Email", nf(sum(escR, r => r.s.total)), t("messages total"), spark(eDay(null)), "overview", 0, !escOn) +
    tile("esc", "", nf(thr), t("malware + phishing"), spark(eDay(["Malware", "Phishing/BEC"]), 1), "mal-phish", 0, !escOn) +
    tile("esc", "", nf(aff), t("affected recipients"), "", "top", 0, !escOn) +
    tile("esc", "", nf(sum(escR, r => r.s.clicks)), t("click-time clicks"), "", "clicks", 0, !escOn) + `<div class="lgap"></div>` +
    tile("ses", "Endpoint", nf(sum(sesR, r => r.s.detections)), t("detections (major+)"), spark(sDay(["critical", "major"]), 1), "ses-events", 0, !sesOn) +
    tile("ses", "", nf(incOpen), t("open incidents"), "", "ses-incidents", incOpen > 0, !sesOn) +
    tile("ses", "", nf(sum(sesR, r => r.s.devices)), t("devices · {n} offline", {n: nf(offline)}), "", "ses-devices", 0, !sesOn) +
    tile("ses", "", nf(outdated), t("outdated agent"), "", "ses-devices", 0, !sesOn);

  // threat chart
  if (typeof Chart !== "undefined") {
    const ds = [["Malware", eDay(["Malware"]), "--c-malware"], ["Endpoint critical", sDay(["critical"]), "--sev-crit"], ["Endpoint high", sDay(["major"]), "--c-ses"],
      ["Phishing/BEC", eDay(["Phishing/BEC"]), "--c-phish"], ["Spam", eDay(["Spam"]), "--c-spam"]]
      .filter(([, d]) => d.some(v => v))
      .map(([l, d, col], i) => ({label: t(l), data: d, backgroundColor: l === "Endpoint critical" ? "#4C1D63" : l === "Endpoint high" ? "#8B5CB8" : css(col), stack: "s", borderRadius: 2, borderSkipped: false, maxBarThickness: 22}));
    charts.home?.destroy();
    charts.home = new Chart($("#hTs"), { type: "bar", data: { labels: dayKeys.map(dday), datasets: ds },
      options: { maintainAspectRatio: false, animation: false, plugins: { legend: { position: "bottom", labels: { boxWidth: 10, boxHeight: 10 } } },
        scales: { x: { stacked: true, grid: { display: false }, ticks: { maxRotation: 0, autoSkipPadding: 12, font: { family: "JetBrains Mono", size: 10.5 } } },
                  y: { stacked: true, ticks: { font: { family: "JetBrains Mono", size: 10.5 } } } } } });
  }

  // top targets (email) and threats (endpoint), summed over the client's tenants
  const merge = lists => { const m = {}; lists.flat().forEach(r => { if (r && r.k) m[r.k] = (m[r.k] || 0) + (+r.n || 0); });
    return Object.entries(m).sort((a, b) => b[1] - a[1]).slice(0, 5); };
  const topBlock = (cls, title, list, go) => `<div class="tl"><div class="tlh ${cls}">${esc(t(title))}</div>${list.length
    ? list.map(([k, n]) => `<button class="tlr" data-go2="${go}" title="${esc(k)}"><span class="trunc">${esc(k)}</span><b>${nf(n)}</b></button>`).join("")
    : `<div class="empty">${esc(t("No threats in this period."))}</div>`}</div>`;
  $("#hTop").innerHTML = (escOn ? topBlock("esc", "Email · most targeted recipients", merge(escR.map(r => r.tp.recipients || [])), "top") : "")
    + (sesOn ? topBlock("ses", "Endpoint · top threats", merge(sesR.map(r => r.tp.threats || [])), "ses-events") : "")
    || `<div class="empty">${esc(t("No platform is connected for this client."))}</div>`;
  const hm = ts => { const d = new Date(ts * 1000); return `${pad(d.getHours())}:${pad(d.getMinutes())}`; };

  // events, grouped by day
  const escLvl = k => k === "Malware" ? "high" : k === "Phishing/BEC" ? "medium" : "low";
  const lvlTxt = {high: "high", medium: "medium", low: "low"};
  const tg = (x, n) => n > 1 ? ` · ${x.name}` : "";
  const rows = [
    ...escR.flatMap(({x, i}) => (i.rows || []).slice(0, 20).map(r => ({ts: r.ts, pf: "esc", tn: tg(x, E.length), ev: `${t(r.category)}${r.verdict ? " · " + r.verdict : ""}`, obj: rcpt(r.env_to), lvl: escLvl(r.category), go: () => openMsgOf(r.x_msg_ref, x.id)}))),
    ...sesR.flatMap(({x, e}) => (e.rows || []).slice(0, 20).map(r => ({ts: r.ts, pf: "ses", tn: tg(x, S.length), ev: `${r.threat_name || typeName(r)} (${r.type_id ?? ""})`, obj: r.device_name || r.user_name, lvl: r.severity_id >= 4 ? "high" : r.severity_id === 3 ? "medium" : "low", go: () => openSesEvent(r.uuid, x.id)}))),
    ...sesR.flatMap(({x, i}) => (i.rows || []).slice(0, 10).map(r => ({ts: r.modified || r.created, pf: "ses", tn: tg(x, S.length), ev: `Incident #${r.ref ?? ""} ${r.summary || ""}`, obj: (r.device_names || []).join(", "), lvl: r.severity_id >= 4 ? "high" : "medium", go: () => openSesIncident(r.uid, x.id)}))),
  ].sort((a, b) => (b.ts || 0) - (a.ts || 0)).slice(0, 25);
  const WD = LANG === "hr" ? ["Nedjelja", "Ponedjeljak", "Utorak", "Srijeda", "Četvrtak", "Petak", "Subota"] : ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];
  let lastDay = "", html = th(["Severity", "Time", "Source", "Event", "Object"]);
  rows.forEach((r, i) => { const d = new Date((r.ts || 0) * 1000), k = iso(d);
    if (k !== lastDay) { lastDay = k; html += `<tr class="day"><td colspan="5">${esc(WD[d.getDay()])}, ${esc(fd(d))}</td></tr>`; }
    html += `<tr class="click" data-i="${i}"><td class="nw" style="font-family:var(--sans)"><span class="lvl ${r.lvl}">${esc(t(lvlTxt[r.lvl]))}</span></td><td class="nw">${hm(r.ts)}</td>
      <td><span class="pft ${r.pf}">${esc(r.pf === "esc" ? "Email" : "Endpoint")}${esc(r.tn)}</span></td>${tdx(r.ev, 1)}<td class="trunc mono" title="${esc(r.obj)}">${esc(r.obj)}</td></tr>`; });
  $("#hLatest").innerHTML = rows.length ? html : `<tr><td class="muted">${esc(t("No data for the selected period."))}</td></tr>`;
  $("#hLatest").querySelectorAll("tr.click").forEach(tr => tr.onclick = () => rows[tr.dataset.i].go());
  document.querySelectorAll("#v-home [data-go2]").forEach(b => b.onclick = ev => { ev.stopPropagation();
    if (b.dataset.go2 === "mal-phish") gotoSearch({category: ["Malware", "Phishing/BEC"]}); else goto(b.dataset.go2); });
}
// KPI tiles above every Symantec Endpoint subpage (Overview, Events, Incidents, Devices)
const SES_KPI_VIEWS = ["ses-overview", "ses-events", "ses-incidents", "ses-devices"];
function renderSesKpis(s) {
  const k = [["Open incidents", s.incidents_open, "--sev-crit", "ses-incidents"], ["Detections (major+ or threat)", s.detections, "--sev-major", "ses-events:4"],
    ["Total events", s.events, "--accent", "ses-events:"], ["Devices", s.devices, "--c-other", "ses-devices:all"], ["Offline", s.offline, "--c-other", "ses-devices:offline"],
    ["At-risk devices", s.at_risk, "--sev-crit", "ses-devices:risk"], ["Outdated agent", s.outdated, "--sev-minor", "ses-devices:outdated"]];
  const cur = ([v, f]) => v === view && (f === undefined || (v === "ses-devices" ? ($("#dF").value || "all") === f : ($("#eSev").value === "4") === (f === "4")));
  $("#sKpis").innerHTML = k.map(([l, v, col, g], i) => `<div class="card kpi${cur(g.split(":").length > 1 ? g.split(":") : [g]) ? " cur" : ""}" data-i="${i}" style="border-top-color:${css(col)}"><div class="v">${nf(v)}</div><div class="l">${esc(t(l))}</div></div>`).join("");
  $("#sKpis").querySelectorAll(".kpi").forEach(el => el.onclick = () => { const [v, f] = k[el.dataset.i][3].split(":"); show(v);
    if (v === "ses-devices") $("#dF").value = f || "all"; if (v === "ses-events") $("#eSev").value = f || ""; loaders[v](); });
}
const loadSesKpis = async () => renderSesKpis(await sesApi("summary"));
const sIncPg = pager("#sIncPg", keep => loadSesOvInc(keep)), ePg = pager("#ePg", keep => loadSesEvents(keep)),
      iPg = pager("#iPg", keep => loadSesIncidents(keep)), dPg = pager("#dPg", keep => renderSesDevices(keep));
async function loadSesOvInc(keep) {
  const inc = await sesApi("incidents", {state: "open", ...sIncPg.q(keep)});
  $("#sIncCount").textContent = countTxt(inc.total || 0);
  incTable("#sInc", inc.rows || []);
  sIncPg.render(inc.total || 0);
}
async function loadSesOverview(keep) {
  if (keep === true) return loadSesOvInc(true);
  const rec = loadSesOvInc(keep);
  const [, s, ts, top] = await Promise.all([rec, sesApi("summary"), sesApi("timeseries"), sesApi("top")]);
  sesMissing("#sBanner", s);
  if (s.agg) { const b = $("#sBanner"); const extra = esc(t(AGG_NOTE, {n: s.detail_days}));
    b.innerHTML = b.classList.contains("hidden") ? extra : b.innerHTML + "<br>" + extra; b.classList.remove("hidden"); }
  renderSesKpis(s);
  const days = [...new Set((ts.rows || []).map(r => r.day))];
  const lv = ["critical", "major", "minor", "info"];
  if (typeof Chart !== "undefined") {
    charts.ses?.destroy();
    charts.ses = new Chart($("#sTs"), { type: "bar", data: { labels: days.map(dday), datasets: lv.map(l => ({ label: t(SEVTXT[l]), backgroundColor: css(SEVCOL[l]), stack: "s",
      data: days.map(d => (ts.rows.find(r => r.day === d && r.sev === l) || {}).n || 0) })) },
      options: { maintainAspectRatio: false, animation: false, plugins: { legend: { position: "bottom" } }, scales: { x: { stacked: true, grid: { display: false } }, y: { stacked: true } } } });
  }
  const c = s.config || {};
  $("#sStat").textContent = [c.last_collect_at ? t("Last collection: {d} · {s}", {d: dt(c.last_collect_at), s: c.last_collect_status || ""}) : "",
    s.events_to ? t("Data up to: {d}", {d: dt(s.events_to)}) : "", c.configured && t("Event-search quota this hour: {u} / {b} (local limit, client total is 500/h)", {u: s.quota_es || 0, b: s.budget_es})].filter(Boolean).join(" · ");
  bars($("#sThreats"), top.threats || [], r => { show("ses-events"); $("#eQ").value = r.k; loadSesEvents(); });
  bars($("#sTopDev"), top.devices || [], r => { show("ses-events"); $("#eQ").value = r.k; loadSesEvents(); });
  bars($("#sTopUsr"), top.users || [], r => { show("ses-events"); $("#eQ").value = r.k; loadSesEvents(); });
  $("#sTypes").innerHTML = th(["Type", "Count"]) + (top.types || []).map(r => `<tr><td>${esc(r.type_name || TYPES[r.type_id] || r.name || "")} <span class="muted">${esc(r.type_id ?? "")}</span></td><td>${nf(r.n)}</td></tr>`).join("");
  loadSesProgress().catch(() => {});
}
async function loadSesEvents(keep) {
  const d = await sesApi("events", {q: $("#eQ").value.trim(), sev: $("#eSev").value, ...ePg.q(keep)});
  $("#eCount").textContent = t("{n} events", {n: nf(d.total)});
  evTable("#eTable", d.rows || []);
  ePg.render(d.total || 0);
}
async function loadSesIncidents(keep) {
  const d = await sesApi("incidents", {state: $("#iState").value, ...iPg.q(keep)});
  $("#iCount").textContent = nf(d.total || 0);
  $("#iNote").innerHTML = d.incidents_status === "no_licence" ? `<div class="banner">${esc(t("Incidents not available: the application has no permission or the client has no SES Complete licence."))}</div>` : "";
  incTable("#iTable", d.rows || []);
  iPg.render(d.total || 0);
}
let DGRP = null, DROWS = [];
const DROWS_GROUPS = () => [...new Set(DROWS.map(r => r.grp || ""))].sort((a, b) => a.localeCompare(b));
async function loadSesDevices(keep) {
  const d = await sesApi("devices", {f: $("#dF").value});
  DROWS = d.rows || [];
  DGRP.setItems(DROWS_GROUPS());
  $("#dNewest").textContent = d.newest_agent ? t("Newest agent version: {v}", {v: d.newest_agent}) : "";
  renderSesDevices(keep);
}
function renderSesDevices(keep) {
  // device groups are filtered here: the device list of one tenant is small and comes in one piece
  const rows = DROWS.filter(r => DGRP.has(r.grp || ""));
  const shown = dPg.slice(rows, keep);
  $("#dCount").textContent = rows.length === DROWS.length ? nf(rows.length) : `${nf(rows.length)} / ${nf(DROWS.length)}`;
  $("#dTable").innerHTML = th(["Name", "OS", "Group", "Status", "Online", "Agent", "Last seen", "Events (minor+)"]) +
    shown.map(r => `<tr>${tdx(r.name)}${tdx([r.os, r.os_ver].filter(Boolean).join(" "))}${tdx(r.grp)}<td class="${r.status && !/^(SECURE|OK)$/i.test(r.status) ? "bad" : ""}">${esc(r.status || "")}</td>
      <td class="${r.online === 0 ? "warn" : r.online === 1 ? "ok" : ""}">${r.online === 1 ? t("yes") : r.online === 0 ? t("no") : ""}</td>
      <td class="${r.outdated ? "warn" : ""}">${esc(r.agent_ver || "")}</td>${tdt(r.last_seen)}<td>${nf(r.events)}</td></tr>`).join("");
}
Object.assign(loaders, {"ses-settings": m => loadSesSettings(m === "refresh"), clients: m => loadClientsView(m), noesc: () => {}, home: loadHome, "ses-overview": loadSesOverview, "ses-events": loadSesEvents, "ses-incidents": loadSesIncidents,
                        "ses-devices": loadSesDevices});
["ses-events", "ses-incidents", "ses-devices"].forEach(v => { const f = loaders[v]; loaders[v] = (...a) => { const k = a[0] !== true ? loadSesKpis() : null;
  if (a[0] !== "refresh") { if (k) k.catch(() => {}); return f(...a); } return Promise.all([k, f(...a)]); }; });

// ---------------- Settings › Symantec Endpoint tenants: list, edit, progress ----------------
const EVERY = [5, 15, 30, 60, 180, 360, 1440, 0];
const everyLbl = m => m === 0 ? t("manual") : m < 60 ? t("every {n} min", {n: m}) : m === 60 ? t("every hour") : m === 180 ? t("every 3 hours") : m === 360 ? t("every 6 hours") : m === 720 ? t("every 12 hours") : t("every 24 hours");
const PHASE = {token: "token", events: "events", incidents: "incidents", devices: "devices", done: "done"};
let SES_EDIT = null, sesTick = 0;
const isRun = c => !!(c && (c.running || (c.progress && c.progress.running)));
function progHtml(c, full) {
  const p = c.progress;
  if (isRun(c) && p) {
    const parts = [`<b>${esc(t("Running"))}</b> · ${esc(t(PHASE[p.phase] || p.phase || ""))}`,
      `<b>${nf(p.events_seen || 0)}</b> ${esc(t("events fetched"))} (${nf(p.events_new || 0)} ${esc(t("new"))})`,
      `${esc(t("requests"))}: ${nf(p.requests || 0)}`];
    if (full && p.window_from) parts.push(`${esc(t("window"))}: ${dt(p.window_from)} – ${dt(p.window_to)}`);
    if (full && p.range_from && p.cursor) parts.push(`${esc(t("completed up to"))}: ${dt(p.cursor)} / ${dt(p.range_to)}`);
    if (full && p.updated) parts.push(`${esc(t("updated"))} ${esc(ago(p.updated))}`);
    return `<span class="spin">⟳</span> ${parts.join(" · ")}`;
  }
  if (p && p.finished) return `${esc(dt(p.finished))} · ${esc(p.message || "")}${p.stale ? " · " + esc(t("interrupted")) : ""}`;
  if (c.config && c.config.last_collect_at) return `${esc(dt(c.config.last_collect_at))} · ${esc(c.config.last_collect_status || "")}`;
  return `<span class="muted">${esc(t("not collected yet"))}</span>`;
}
function sesSettingsHtml() {
  return `<div class="grid two"><div class="card"><h2>${t("Symantec Endpoint tenants")}</h2>
      <p><button class="btn" id="sesNew">${t("New SES tenant")}</button></p><div class="scroll"><table id="sesTable"></table></div>
      <p class="muted" style="font-size:12px" id="sesQuota"></p></div>
    <div class="card hidden" id="sesCard"><h2 id="sesTitle"></h2>
    <form id="sesForm" class="form" onsubmit="return false" autocomplete="off">
      <label>${t("ID")}</label><div><input name="id" placeholder="acme-ses" style="width:100%"><div class="muted" style="font-size:12px">${t("lowercase letters, digits, hyphen; cannot be changed")}</div></div>
      <label>${t("Name")}</label><input name="name">
      <label>${t("Client")}</label><select name="client_id" style="justify-self:start"></select>
      <label>${t("Region")}</label><div><select name="region" style="max-width:100%"><option value="eu">EU (api.sep.eu.securitycloud.symantec.com)</option><option value="us">US (api.sep.securitycloud.symantec.com)</option><option value="in">IN (api.sep.in.securitycloud.symantec.com)</option></select></div>
      <label>${t("OAuth Credentials")}</label><div><input name="credentials" type="password" autocomplete="new-password" style="width:100%">
        <div class="muted" style="font-size:12px">${t("From the console: Integration › Client Applications › ⋯ › Client Secret. Stored encrypted.")}</div></div>
      <label>${t("Collection")}</label><select name="collect_every" style="justify-self:start">${EVERY.map(m => `<option value="${m}">${esc(everyLbl(m))}</option>`).join("")}</select>
      <label>${t("Lucene filter")}</label><input name="query" placeholder="${esc(t("empty = all events"))}">
      <label>${t("Note")}</label><input name="customer_note" placeholder="${esc(t("e.g. Customer ID / Environment ID"))}">
      <label>${t("Active")}</label><label style="color:inherit;padding-top:0"><input type="checkbox" name="enabled" checked> ${t("Collect SES data")}</label>
      <label>${t("Data retention")}</label><div><input name="retention_days" type="number" min="7" max="365" style="width:160px"
>
        <div class="muted" style="font-size:12px">${t("days of SES events and incidents; empty = global setting")}</div></div>
      <label></label><div class="row">
        <button type="button" class="btn sec" id="sesTest">${t("Test connection")}</button><button type="button" class="btn" id="sesSave">${t("Save")}</button>
        <button type="button" class="btn sec" id="sesCollect">${t("Collect now")}</button>
        <select id="sesReset"><option value="">${t("new data only")}</option><option value="24">${t("reset 24 h")}</option><option value="72">${t("reset 3 days")}</option><option value="168">${t("reset 7 days")}</option><option value="720">${t("reset 30 days")}</option></select>
        <button type="button" class="btn danger hidden" id="sesDel">${t("Delete tenant")}</button></div>
    </form>
    <div class="prog" id="sesProg"></div><div id="sesMsg"></div></div></div>`;
}
const sesForm = () => { const f = $("#sesForm").elements; return { id: f.id.value.trim().toLowerCase(), name: f.name.value, client_id: f.client_id.value, is_new: false,
  region: f.region.value, credentials: f.credentials.value, collect_every: +f.collect_every.value, query: f.query.value, customer_note: f.customer_note.value, enabled: f.enabled.checked,
  retention_days: f.retention_days.value }; };
function bindSesForm() {
  $("#sesNew").onclick = () => openGuide({pf: "ses"});
  $("#sesTest").onclick = async () => { note("#sesMsg", t("Checking connection…"), true); const r = await post("/api/ses/test", sesForm()); note("#sesMsg", `HTTP ${r.status}: ${r.message}`, r.ok); };
  $("#sesSave").onclick = async () => { const d = sesForm(); const r = await postConfirm("/api/ses/save", d); if (r.cancelled) return; if (r.error) return note("#sesMsg", r.error, false);
    $("#sesForm").elements.credentials.value = ""; SES_EDIT = d.id; await loadClients(); await loadSesSettings(); note("#sesMsg", t("Saved."), true); };
  $("#sesCollect").onclick = async () => { const r = await post("/api/ses/collect", { id: SES_EDIT, reset_hours: $("#sesReset").value || null });
    note("#sesMsg", r.error || r.message, !r.error); setTimeout(() => loadSesSettings(true), 1500); };
  $("#sesDel").onclick = async () => { const id = SES_EDIT;
    const typed = await ask(t("Deleting SES tenant “{id}” removes its encrypted credentials and its collected SES data. This cannot be undone.", {id}), {typed: id, label: t("To confirm, type the tenant ID:"), ok: "Delete tenant", danger: 1});
    if (typed === null) return;
    const r = await post("/api/ses/delete", { id, confirm: typed.trim() }); if (r.error) return note("#sesMsg", r.error, false);
    SES_EDIT = null; await loadClients(); await loadSesSettings(); note("#sesMsg", t("Tenant “{id}” has been deleted.", {id}), true); };
}
function renderSesTable() {
  $("#sesTable").innerHTML = th(["Tenant", "Credentials", "Last collection", "In database"]) +
    (SESTEN.map(c => { const k = c.config || {};
      return `<tr class="click" data-k="${esc(c.id)}"${c.id === SES_EDIT ? ' style="background:#f1f5fb"' : ""}><td><b>${esc(c.name)}</b><br><span class="muted">${esc(c.id)} · ${esc(c.client_name || c.client_id)}${!k.enabled ? " · " + esc(t("inactive")) : ""}</span><br>${window.guideResumeBtn ? guideResumeBtn("ses", c) : ""}<button type="button" class="linkbtn" style="padding:0">${esc(t("Edit"))}</button></td>
      <td class="nw">${k.has_credentials ? `<span class="ok">${esc(t("saved"))}</span>` : `<span class="warn">${esc(t("none"))}</span>`}<br><span class="muted">${esc((k.region || "").toUpperCase())} · ${esc(everyLbl(k.collect_every ?? 15))}</span></td>
      <td>${progHtml(c, false)}</td>
      <td class="nw">${nf(c.events)} ${esc(t("events"))}<br><span class="muted">${nf(c.incidents)} ${esc(t("inc."))} · ${nf(c.devices)} ${esc(t("dev."))}</span></td></tr>`; }).join("")
    || `<tr><td colspan="4" class="muted">${esc(t("No SES tenants."))}</td></tr>`);
  $("#sesTable").querySelectorAll("[data-k]").forEach(b => b.onclick = () => { SES_EDIT = b.dataset.k; fillSesForm(); renderSesTable(); note("#sesMsg", ""); });
  if (window.bindGuideResume) bindGuideResume($("#sesTable"));
  $("#sesQuota").textContent = t("Quota: event-search at most {b}/h from this app (the client shares 500/h with SIEM and other tools).", {b: SES_BUDGET}) + " " +
    t("Clients are defined in Settings › Clients; here a tenant is linked to one client.");
}
function renderSesProg() {
  const c = SESTEN.find(x => x.id === SES_EDIT); if (!c || !$("#sesProg")) return;
  const k = c.config || {};
  if (!k.configured) { $("#sesProg").innerHTML = `<span class="muted">${esc(t("SES: not configured"))}</span>`; $("#sesCollect").disabled = true; return; }
  const p = c.progress || {};
  $("#sesProg").innerHTML = `<div class="ctr">
      <div><div class="v">${nf(isRun(c) ? p.events_seen || 0 : c.events)}</div><div class="l">${esc(t(isRun(c) ? "events in this run" : "events in database"))}</div></div>
      <div><div class="v">${nf(isRun(c) ? p.events_new || 0 : c.events_24h || 0)}</div><div class="l">${esc(t(isRun(c) ? "new in this run" : "new in the last 24 h"))}</div></div>
      <div><div class="v">${nf(c.incidents)}</div><div class="l">${esc(t("incidents"))}</div></div>
      <div><div class="v">${nf(c.devices)}</div><div class="l">${esc(t("devices"))}</div></div>
      <div><div class="v">${nf(c.quota_es || 0)}<span class="muted" style="font-size:14px"> / ${SES_BUDGET}</span></div><div class="l">${esc(t("event-search this hour"))}</div></div></div>
    <div class="statusline">${progHtml(c, true)}${c.events_to ? " · " + esc(t("Data up to: {d}", {d: dt(c.events_to)})) : ""}${k.incidents_status === "no_licence" ? " · " + esc(t("Incidents: {s}", {s: t("SES Complete not available")})) : ""}</div>`;
  $("#sesCollect").disabled = isRun(c) || !k.has_credentials;
}
const sesRetPh = () => { const g = window.retGlobal && retGlobal("ses_detail");
  $("#sesForm").elements.retention_days.placeholder = g ? t("global ({n} days)", {n: g}) : t("global"); };
function fillSesForm() {
  const f = $("#sesForm"), c = SESTEN.find(x => x.id === SES_EDIT);
  $("#sesCard").classList.toggle("hidden", !c); if (!c) return;
  [...f.elements].forEach(el => el.disabled = false);
  const k = c.config || {}, e = f.elements;
  $("#sesTitle").textContent = t("Edit: {n}", {n: c.name}) + " · Symantec Endpoint";
  e.id.value = c.id; e.id.readOnly = true; e.name.value = c.name; fillClientSelect(e.client_id, c.client_id);
  e.region.value = k.region || "eu"; e.collect_every.value = String(k.collect_every ?? 15);
  e.query.value = k.query || ""; e.customer_note.value = k.customer_note || ""; e.enabled.checked = k.enabled !== 0;
  e.retention_days.value = k.retention_days || ""; sesRetPh();
  e.credentials.value = ""; e.credentials.placeholder = t(k.has_credentials ? "•••••••• (empty = no change)" : "paste the value");
  $("#sesDel").classList.remove("hidden");
  renderSesProg();
}
async function loadSesSettings(light) {
  await Promise.all([refreshSes(), light ? null : loadRetentionInfo()]);
  if (!light && (!SES_EDIT || !SESTEN.some(c => c.id === SES_EDIT))) SES_EDIT = (sesOfClient()[0] || SESTEN[0] || {}).id || null;
  renderSesTable();
  if (light) renderSesProg(); else fillSesForm();
}
// progress: refreshes every 3 s while collecting, otherwise every 30 s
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
  el.innerHTML = progHtml(c, true) + ` · ${nf(c.events)} ${esc(t("events in database"))}`;
  if (was && !isRun(c)) loadSesOverview();   // run finished: refresh numbers and charts
}

// ---------------- Settings › Clients ----------------
let CL_EDIT = null;
function clientsHtml() {
  return `<div class="grid two"><div class="card"><h2>${t("Clients")}</h2><p><button class="btn" id="cNew">${t("New client")}</button></p>
      <div class="scroll"><table id="clTable"></table></div></div>
    <div class="card hidden" id="clCard"><h2 id="clTitle"></h2>
      <form id="clForm" class="form" onsubmit="return false" autocomplete="off">
        <label>${t("ID")}</label><div><input name="id" placeholder="${esc(t("e.g. acme"))}" style="width:100%"><div class="muted" style="font-size:12px">${t("lowercase letters, digits, hyphen; cannot be changed")}</div></div>
        <label>${t("Name")}</label><input name="name" placeholder="${esc(t("Company Ltd"))}">
        <label>${t("Description")}</label><div><textarea name="description" rows="6" style="width:100%"></textarea><div class="muted" style="font-size:12px">${t("General description of the client: business, contact, contract, notes.")}</div></div>
        <label></label><div class="row"><button type="button" class="btn" id="clSave">${t("Save")}</button><button type="button" class="btn danger hidden" id="clDel">${t("Delete client")}</button></div>
      </form><div id="clMsg"></div>
      <div id="clTen"></div></div></div>`;
}
function bindClientForm() {
  $("#cNew").onclick = () => openGuide({});
  $("#clSave").onclick = async () => { const e = $("#clForm").elements;
    const r = await post("/api/clients/save", { id: e.id.value.trim().toLowerCase(), name: e.name.value, description: e.description.value, is_new: false });
    if (r.error) return note("#clMsg", r.error, false);
    CL_EDIT = r.client.id; await loadClientsView(); note("#clMsg", t("Saved."), true); };
  $("#clDel").onclick = async () => { const id = CL_EDIT;
    const typed = await ask(t("Deleting client “{id}”. The client must have no tenants.", {id}), {typed: id, label: t("To confirm, type the client ID:"), ok: "Delete client", danger: 1});
    if (typed === null) return;
    const r = await post("/api/clients/delete", { id, confirm: typed.trim() }); if (r.error) return note("#clMsg", r.error, false);
    CL_EDIT = null; await loadClientsView(); note("#clMsg", t("Client “{id}” has been deleted.", {id}), true); };
}
function editClient(c) {
  CL_EDIT = c ? c.id : null; $("#clCard").classList.toggle("hidden", !c); if (!c) return;
  const e = $("#clForm").elements; $("#clForm").reset();
  e.id.value = c ? c.id : ""; e.id.readOnly = !!c; e.name.value = c ? c.name : ""; e.description.value = c ? c.description : "";
  $("#clTitle").textContent = c ? t("Edit: {n}", {n: c.name}) : t("New client");
  $("#clDel").classList.toggle("hidden", !c); note("#clMsg", "");
  $("#clTen").innerHTML = !c ? "" : `<h3>${esc(t("Tenants"))}</h3>
    <p><b>Email Security.cloud</b>: ${c.esc.map(x => `<button class="linkbtn" data-et="${esc(x.id)}">${esc(x.name)}</button>`).join(", ") || `<span class="muted">${esc(t("none"))}</span>`}
      · <button class="linkbtn" id="clAddE">${esc(t("Add Email Security tenant"))}</button></p>
    <p><b>Symantec Endpoint</b>: ${c.ses.map(x => `<button class="linkbtn" data-st="${esc(x.id)}">${esc(x.name)}</button>`).join(", ") || `<span class="muted">${esc(t("none"))}</span>`}
      · <button class="linkbtn" id="clAddS">${esc(t("Add SES tenant"))}</button></p>`;
  if (!c) return;
  $("#clTen").querySelectorAll("[data-et]").forEach(b => b.onclick = () => { editTenant(TENANTS.find(x => x.id === b.dataset.et)); goto("tenants"); });
  $("#clTen").querySelectorAll("[data-st]").forEach(b => b.onclick = () => { SES_EDIT = b.dataset.st; goto("ses-settings"); });
  $("#clAddE").onclick = () => openGuide({pf: "esc", client: c.id});
  $("#clAddS").onclick = () => openGuide({pf: "ses", client: c.id});
}
async function loadClientsView(mode) {
  await loadClients(); renderSide();
  $("#clTable").innerHTML = th(["Client", "Description", "Email Security", "Symantec Endpoint"]) +
    (CLIENTS.map(c => `<tr class="click" data-c="${esc(c.id)}"${c.id === CL_EDIT ? ' style="background:#f1f5fb"' : ""}><td><b>${esc(c.name)}</b><br><span class="muted">${esc(c.id)}</span></td>
      ${tdx(c.description || "", 1)}<td>${esc(c.esc.map(x => x.name).join(", "))}</td><td>${esc(c.ses.map(x => x.name).join(", "))}</td></tr>`).join("")
    || `<tr><td colspan="4" class="muted">${esc(t("No clients."))}</td></tr>`);
  $("#clTable").querySelectorAll("[data-c]").forEach(tr => tr.onclick = () => { editClient(CLIENTS.find(x => x.id === tr.dataset.c)); loadClientsView(); });
  if (mode === "refresh") return;   // the form on the right may be in use
  if (CL_EDIT && !CLIENTS.some(x => x.id === CL_EDIT)) CL_EDIT = null;
  if (CL_EDIT) editClient(CLIENTS.find(x => x.id === CL_EDIT)); else { editClient(CLIENTS.find(x => x.id === CUR) || null); $("#clTable").querySelectorAll("[data-c]").forEach(r => r.style.background = r.dataset.c === CL_EDIT ? "#f1f5fb" : ""); }
}

// ---------------- view, language, client ----------------
const _show = show;
show = v => {
  const noEsc = (ESC_VIEWS.includes(v) || v === "report") && !hasEsc();
  _show(v);
  PF = PF_OF(v);
  if (noEsc) { $("#v-" + v).classList.add("hidden"); $("#v-noesc").classList.remove("hidden"); }
  const esc_ = PF === "esc" && !noEsc;   // the report form has its own period and domains
  $("#dir").classList.toggle("hidden", !esc_);
  if (!esc_) $("#dom").classList.add("hidden");
  $("#days").classList.toggle("hidden", !PERIOD_VIEWS.includes(v) || noEsc);
  $("#kpis").classList.toggle("hidden", !ESC_VIEWS.includes(v) || noEsc);
  $("#sKpis").classList.toggle("hidden", !SES_KPI_VIEWS.includes(v));
  updateCtrl(); renderNav(); renderSide();
  const on = $("#sideNav .on"); if (on && on.scrollIntoView) on.scrollIntoView({block: "nearest"});
};
// ESC loaders are skipped when the client has no ESC tenant (the server would otherwise return another client's first tenant)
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

// Status: collection of every tenant the user can see, both platforms
const _status = loaders.status;
loaders.status = async () => {
  await Promise.all([loadTenantsList(TEN()), refreshSes()]);
  const S = {ok: ["ok", "current"], warn: ["warn", "late"], bad: ["bad", "failed"], none: ["muted", "no credentials"], off: ["muted", "inactive"]}, nm = window.CLIENT_NAME || {};
  const rows = [...TENANTS.map(x => ({c: nm[x.client_id] || x.client_id, p: "Email Security", n: x.name, on: x.active, every: x.collect_every, at: x.last_collect_at, msg: x.last_collect_status, st: escState(x), run: x.running, v: "tenants"})),
    ...SESTEN.map(x => { const k = x.config || {}; return {c: x.client_name, p: "Symantec Endpoint", n: x.name, on: k.enabled, every: k.collect_every, at: k.last_collect_at, msg: k.last_collect_status, st: sesState(x), run: isRun(x), v: "ses-settings"}; })]
    .sort((a, b) => String(a.c).localeCompare(b.c) || a.p.localeCompare(b.p));
  $("#stAll").innerHTML = th(["Client", "Platform", "Tenant", "Frequency", "Last collection", "Status"]) + (rows.map(r => `<tr><td><b>${esc(r.c)}</b></td><td>${r.p}</td><td>${esc(r.n)}</td>
      <td>${esc(everyLbl(r.every ?? 5))}</td><td class="nw">${esc(dt(r.at)) || "–"}</td><td>${r.run ? `<span class="spin">⟳</span> ${esc(t("Running"))}` : !r.on ? `<span class="muted">${esc(t("inactive"))}</span>` : `<span class="${S[r.st][0]}">${esc(t(S[r.st][1]))}</span>`}
      <br><span class="muted" style="font-size:12px">${esc(r.msg || "")}</span></td></tr>`).join("") || `<tr><td colspan="6" class="muted">${esc(t("No tenants."))}</td></tr>`);
  document.querySelectorAll("#v-status [data-esc]").forEach(x => x.classList.toggle("hidden", !hasEsc()));
  $("#stTen").textContent = hasEsc() ? "· " + ($("#tenant").selectedOptions[0] || {}).text : "";
  return hasEsc() ? _status() : loadAbout();
};
window.WP = { clients: () => CLIENTS, esc: () => TENANTS, ses: () => SESTEN, running: isRun, prog: c => progHtml(c, true), setClient: id => { CUR = id; try { localStorage.setItem("esc-client", id); } catch {}; applyClientFilter(); fillSesTen(); renderSide(); },
  everyLbl, editSes: id => { SES_EDIT = id; }, reload: async () => { await loadTenantsList(TEN()); await loadClients(); applyClientFilter(); await refreshSes(); } };
buildSections();
try { if (!localStorage.getItem("esc-view")) start = "home"; } catch {}
// direct link: /?view=ses-events&lang=hr&client=acme
const QS = new URLSearchParams(location.search);
if (QS.get("view")) start = QS.get("view");
if (QS.get("client")) CUR = QS.get("client");
if (QS.get("lang") && QS.get("lang") !== LANG) { $("#lang").value = QS.get("lang"); LANG = QS.get("lang") === "hr" ? "hr" : "en";
  try { localStorage.setItem("esc-lang", LANG); } catch {}; applyLang(); buildSections(); }
// start-up: clients -> ESC tenants (filtered) -> SES tenants -> first view (index.html calls bootApp)
window.bootApp = async () => {
  if (window.loadBranding) await window.loadBranding();
  await _ltl(); await loadClients(); applyClientFilter(); await refreshSes(); await loadDomFilter().catch(() => {});
};
setInterval(() => { if (!document.hidden) loadClients().then(() => loadTenantsList(TEN())).then(refreshSes).catch(() => {}); }, 60000);
})();

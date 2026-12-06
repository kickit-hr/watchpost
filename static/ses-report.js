// Kartica Izvještaj: vrsta izvještaja Email Security (po ESC tenantu) ili Symantec Endpoint (po klijentu, svi SES tenanti).
// Učitava se NAKON platforms.js. Koristi globalne funkcije iz index.html (loadReport, reportForm, reportQuery, editJob,
// resetReportForm, show, loaders, t, esc, TEN, TENANTS) i window.CUR_CLIENT / window.CLIENT_NAME iz platforms.js.
(() => {
Object.assign(EN, {
  "Vrsta izvještaja": "Report type", "Email Security": "Email Security", "Symantec Endpoint": "Symantec Endpoint",
  "Endpoint": "Endpoint", "Email": "Email", "svi Symantec Endpoint tenanti klijenta": "all Symantec Endpoint tenants of the client",
  "Klijent nema Email Security tenant.": "The client has no Email Security tenant.",
});
let SES_CLIENTS = new Set(), JOBS = [];
const client = () => window.CUR_CLIENT || "";
const hasEscC = () => (TENANTS || []).some(x => x.client_id === client() && x.id === TEN());
const hasSesC = () => SES_CLIENTS.has(client());
async function refreshSesClients() {
  try { const d = await (await fetch("/api/ses/tenants", { headers: { "X-ESC-Lang": LANG } })).json();
    SES_CLIENTS = new Set((d.tenants || []).map(x => x.client_id)); } catch {}
}

// polje "Vrsta izvještaja" na vrhu forme
const form = $("#rForm"), first = form.querySelector("label");
const kLbl = document.createElement("label"), kRow = document.createElement("div");
kLbl.id = "rKindLbl"; kRow.className = "row"; kRow.id = "rKindRow";
kRow.innerHTML = `<select name="kind" id="rKind" data-not><option value="esc"></option><option value="ses"></option></select>`;
form.insertBefore(kLbl, first); form.insertBefore(kRow, first);
const kindSel = $("#rKind");
const kind = () => kindSel.value === "ses" ? "ses" : "esc";
const domRows = () => ["rIn", "rOut"].flatMap(id => { const box = document.getElementById(id).parentElement; return [box, box.previousElementSibling]; });
function applyKind() {
  kLbl.textContent = t("Vrsta izvještaja");
  kindSel.options[0].text = t("Email Security"); kindSel.options[1].text = t("Symantec Endpoint");
  kindSel.options[0].disabled = !hasEscC(); kindSel.options[1].disabled = !hasSesC();
  if (kind() === "esc" && !hasEscC() && hasSesC()) kindSel.value = "ses";
  if (kind() === "ses" && !hasSesC() && hasEscC()) kindSel.value = "esc";
  const both = hasEscC() && hasSesC();  // style.display: .row u formi ima vlastiti display koji nadjačava .hidden
  kRow.style.display = both ? "" : "none"; kLbl.style.display = both ? "" : "none";
  domRows().forEach(el => { if (el) el.style.display = kind() === "ses" ? "none" : ""; });
  const name = kind() === "ses" ? (window.CLIENT_NAME || {})[client()] : ($("#tenant").selectedOptions[0] || {}).text;
  $("#rTenant").textContent = name ? `(${kind() === "ses" ? t("Symantec Endpoint") + " · " : ""}${name})` : "";
}
kindSel.onchange = applyKind;

// /api/jobs uvijek dobiva klijenta; bez ESC tenanta nema popisa domena; odgovor se pamti za oznake u tablici
const _fetch = window.fetch;
window.fetch = async (url, opts) => {
  if (typeof url === "string" && url.startsWith("/api/jobs?")) {
    const u = new URL(url, location.origin);
    u.searchParams.set("c", client()); if (!hasEscC()) u.searchParams.set("t", "");
    const r = await _fetch(u.pathname + u.search, opts);
    try { JOBS = (await r.clone().json()).jobs || []; } catch { JOBS = []; }
    return r;
  }
  if (typeof url === "string" && url.startsWith("/api/domains") && !hasEscC())
    return new Response(JSON.stringify({inbound: [], outbound: []}), {headers: {"Content-Type": "application/json"}});
  return _fetch(url, opts);
};

const _reportForm = reportForm;
reportForm = () => { const d = _reportForm(); d.kind = kind(); d.client_id = client();
  if (d.kind === "ses") { d.in_domains = null; d.out_domains = null; d.tenant_id = ""; } return d; };
const _reportQuery = reportQuery;
reportQuery = d => { const q = _reportQuery(d); if (!q || d.kind !== "ses") return q;
  const p = new URLSearchParams(q); p.delete("t"); p.delete("in"); p.delete("out"); p.set("rk", "ses"); p.set("c", client()); return p.toString(); };
const _loadReport = loadReport;
loadReport = async () => {
  await refreshSesClients(); applyKind();
  if (view === "report" && !hasEscC() && hasSesC()) { $("#v-report").classList.remove("hidden"); $("#v-noesc").classList.add("hidden"); }
  await _loadReport();
  applyKind();
  $("#rJobs").querySelectorAll("[data-run]").forEach(b => {
    const j = JOBS.find(x => x.id === +b.dataset.run), td = b.closest("tr").firstElementChild;
    if (!j || td.dataset.k) return; td.dataset.k = "1";
    const ses = j.kind === "ses";
    td.insertAdjacentHTML("afterbegin", `<span class="tag kind ${ses ? "ses" : "esc"}" style="display:inline-block;padding:0 6px;border-radius:3px;font-size:11px;color:#fff;background:${ses ? "#156082" : "#005B94"}">${esc(t(ses ? "Endpoint" : "Email"))}</span> `);
    if (ses) { const m = td.querySelector(".muted"); if (m) m.textContent = t("svi Symantec Endpoint tenanti klijenta"); }
  });
};
const _editJob = editJob;
editJob = j => { kindSel.value = j.kind === "ses" ? "ses" : "esc"; applyKind(); _editJob(j); applyKind(); };
const _reset = resetReportForm;
resetReportForm = () => { _reset(); kindSel.value = hasEscC() ? "esc" : "ses"; applyKind(); };

// kartica Izvještaj otvara se i klijentu koji ima samo Symantec Endpoint
loaders.report = () => loadReport();
const _show = show;
show = v => {
  _show(v);
  if (v === "report" && !hasEscC() && hasSesC()) { $("#v-report").classList.remove("hidden"); $("#v-noesc").classList.add("hidden"); }
};
refreshSesClients().then(() => { if (view === "report") { show("report"); loadReport(); } });
})();

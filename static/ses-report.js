// Reports tab: report type Email Security (per ESC tenant) or Symantec Endpoint (per client, all SES tenants).
// Loaded AFTER platforms.js. Uses global functions from index.html (loadReport, reportForm, reportQuery, editJob,
// resetReportForm, show, loaders, t, esc, TEN, TENANTS) and window.CUR_CLIENT / window.CLIENT_NAME from platforms.js.
(() => {
Object.assign(HR, {
  "Report type": "Vrsta izvještaja",
  "all Symantec Endpoint tenants of the client": "svi Symantec Endpoint tenanti klijenta",
  "The client has no Email Security tenant.": "Klijent nema Email Security tenant."
});
let SES_CLIENTS = new Set(), JOBS = [];
const client = () => window.CUR_CLIENT || "";
const hasEscC = () => (TENANTS || []).some(x => x.client_id === client() && x.id === TEN());
const hasSesC = () => SES_CLIENTS.has(client());
async function refreshSesClients() {
  try { const d = await (await fetch("/api/ses/tenants", { headers: { "X-ESC-Lang": LANG } })).json();
    SES_CLIENTS = new Set((d.tenants || []).map(x => x.client_id)); } catch {}
}

// "Report type" field at the top of the form
const form = $("#rForm"), first = form.querySelector("label");
const kLbl = document.createElement("label"), kRow = document.createElement("div");
kLbl.id = "rKindLbl"; kRow.className = "row"; kRow.id = "rKindRow";
kRow.innerHTML = `<select name="kind" id="rKind" data-not><option value="esc"></option><option value="ses"></option></select>`;
form.insertBefore(kLbl, first); form.insertBefore(kRow, first);
const kindSel = $("#rKind");
const kind = () => kindSel.value === "ses" ? "ses" : "esc";
const domRows = () => ["rIn", "rOut"].flatMap(id => { const box = document.getElementById(id).parentElement; return [box, box.previousElementSibling]; });
function applyKind() {
  kLbl.textContent = t("Report type");
  kindSel.options[0].text = t("Email Security"); kindSel.options[1].text = t("Symantec Endpoint");
  kindSel.options[0].disabled = !hasEscC(); kindSel.options[1].disabled = !hasSesC();
  if (kind() === "esc" && !hasEscC() && hasSesC()) kindSel.value = "ses";
  if (kind() === "ses" && !hasSesC() && hasEscC()) kindSel.value = "esc";
  const both = hasEscC() && hasSesC();  // style.display: .row in the form has its own display that overrides .hidden
  kRow.style.display = both ? "" : "none"; kLbl.style.display = both ? "" : "none";
  domRows().forEach(el => { if (el) el.style.display = kind() === "ses" ? "none" : ""; });
  const name = kind() === "ses" ? (window.CLIENT_NAME || {})[client()] : ($("#tenant").selectedOptions[0] || {}).text;
  $("#rTenant").textContent = name ? `(${kind() === "ses" ? t("Symantec Endpoint") + " · " : ""}${name})` : "";
}
kindSel.onchange = applyKind;

// /api/jobs always gets the client; without an ESC tenant there is no domain list; the response is kept for table labels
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
loadReport = async keep => {
  await refreshSesClients(); applyKind();
  if (view === "report" && !hasEscC() && hasSesC()) { $("#v-report").classList.remove("hidden"); $("#v-noesc").classList.add("hidden"); }
  await _loadReport(keep);
  applyKind();
  $("#rJobs").querySelectorAll("[data-run]").forEach(b => {
    const j = JOBS.find(x => x.id === +b.dataset.run), td = b.closest("tr").firstElementChild;
    if (!j || td.dataset.k) return; td.dataset.k = "1";
    const ses = j.kind === "ses";
    td.insertAdjacentHTML("afterbegin", `<span class="tag kind ${ses ? "ses" : "esc"}" style="display:inline-block;padding:0 6px;border-radius:3px;font-size:11px;color:#fff;background:${ses ? "#156082" : "#005B94"}">${esc(t(ses ? "Endpoint" : "Email"))}</span> `);
    if (ses) { const m = td.querySelector(".muted"); if (m) m.textContent = t("all Symantec Endpoint tenants of the client"); }
  });
};
const _editJob = editJob;
editJob = j => { kindSel.value = j.kind === "ses" ? "ses" : "esc"; applyKind(); _editJob(j); applyKind(); };
const _reset = resetReportForm;
resetReportForm = () => { _reset(); kindSel.value = hasEscC() ? "esc" : "ses"; applyKind(); };

// the Reports tab also opens for a client that only has Symantec Endpoint
loaders.report = keep => loadReport(keep);
const _show = show;
show = v => {
  _show(v);
  if (v === "report" && !hasEscC() && hasSesC()) { $("#v-report").classList.remove("hidden"); $("#v-noesc").classList.add("hidden"); }
};
refreshSesClients().then(() => { if (view === "report") { show("report"); loadReport(); } });
})();

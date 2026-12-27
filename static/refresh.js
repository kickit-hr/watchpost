// Pages that show data reload themselves 60 seconds after their last load. Page, filters, open details and
// forms stay as they are. Pages that are only forms (settings) are never touched.
(() => {
Object.assign(HR, {
  "Updated {h}": "Osvježeno {h}", "Refresh now": "Osvježi sada",
  "Not updated since {h}": "Nije osvježeno od {h}", "Not updated": "Nije osvježeno",
  "The page refreshes every 60 seconds.": "Ekran se osvježava svakih 60 sekundi."
});
const EVERY = 60000;
const PAGES = ["home", "overview", "threats", "clicks", "auth", "search", "quarantine", "top", "ses-overview", "ses-events", "ses-incidents", "ses-devices",
  "report", "clients", "tenants", "ses-settings", "privacy", "status"];
let last = 0, tried = 0, failed = "", shown = "";
const hm = ms => { const d = new Date(ms); return `${pad(d.getHours())}:${pad(d.getMinutes())}`; };
const btn = $("#refBtn");
function draw() {
  const noEsc = $("#v-noesc") && !$("#v-noesc").classList.contains("hidden");
  btn.classList.toggle("hidden", !PAGES.includes(view) || noEsc || (!last && !failed));
  btn.classList.toggle("err", !!failed);
  btn.innerHTML = `<span class="ri">⟳</span> ${esc(failed ? (last ? t("Not updated since {h}", {h: hm(last)}) : t("Not updated")) : t("Updated {h}", {h: hm(last || Date.now())}))}`;
  btn.title = failed ? `${failed} · ${t("Refresh now")}` : `${t("Refresh now")}. ${t("The page refreshes every 60 seconds.")}`;
}
PAGES.forEach(v => {
  const f = loaders[v];
  loaders[v] = (...a) => {
    if (shown !== v) { shown = v; last = 0; failed = ""; }
    tried = Date.now();
    const p = f(...a);
    Promise.resolve(p).then(() => { if (view === v) { last = Date.now(); failed = ""; draw(); } },
      e => { if (view === v) { failed = e.message || "error"; draw(); } });
    draw();
    return p;
  };
});
function refresh() {
  if (!PAGES.includes(view)) return;
  let p; window.WP_BG = true;
  try { p = loaders[view]("refresh"); } catch (e) { p = Promise.reject(e); } finally { window.WP_BG = false; }
  Promise.resolve(p).catch(() => {});   // shown on the button
}
const busy = () => {
  const s = getSelection();
  return document.hidden || document.querySelector(".askw") || (s && !s.isCollapsed && $("main").contains(s.anchorNode))   // text is being copied
    || (view === "report" && $("#rJobs button:disabled"));                                                                   // a report is being created
};
btn.onclick = refresh;
setInterval(() => { if (PAGES.includes(view) && Date.now() - tried >= EVERY && !busy()) refresh(); }, 1000);
document.addEventListener("visibilitychange", () => { if (!document.hidden && Date.now() - tried >= EVERY && !busy()) refresh(); });
const _show = show;
show = v => { _show(v); if (v !== shown) { last = 0; failed = ""; } draw(); };
const _lang = $("#lang").onchange;
$("#lang").onchange = () => { _lang(); draw(); };
})();
